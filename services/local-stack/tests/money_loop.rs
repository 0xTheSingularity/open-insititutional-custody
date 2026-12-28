//! Public HTTP + real OS-process restart contracts; no production fixture imports.
use ed25519_dalek::{SigningKey, VerifyingKey};
use oic_adapter_api::{ChainAdapter, ChainProfile};
use oic_approval_verifier::{DisplayInputs, IndependentVerifier};
use oic_authorization_state::{family_id_for, Clock, SystemClock};
use oic_domain_types::*;
use oic_service_api::{DispatchState, IntentRecord};
use oic_service_reconciler::OperationsExport;
use rand::rngs::OsRng;
use reqwest::{Client, Method, StatusCode};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};

struct Installation {
    _dir: tempfile::TempDir,
    state: PathBuf,
    handoff: PathBuf,
    key: SigningKey,
}
impl Installation {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("server");
        let handoff = dir.path().join("handoff");
        let key = SigningKey::generate(&mut OsRng);
        let output = Command::new(env!("CARGO_BIN_EXE_oic-local-stack"))
            .args(["bootstrap", "--state"])
            .arg(&state)
            .arg("--handoff")
            .arg(&handoff)
            .arg("--approver-public-key")
            .arg(hex::encode(key.verifying_key().to_bytes()))
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "bootstrap: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        Self {
            _dir: dir,
            state,
            handoff,
            key,
        }
    }
    fn token(&self, name: &str) -> String {
        let v: Value =
            serde_json::from_slice(&fs::read(self.handoff.join(format!("{name}.json"))).unwrap())
                .unwrap();
        v["token"].as_str().unwrap().into()
    }
    fn verifier(&self) -> IndependentVerifier {
        let t: Value =
            serde_json::from_slice(&fs::read(self.handoff.join("trust.json")).unwrap()).unwrap();
        let admins = t["admin_keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| {
                if let Some(passkey) = v.get("passkey") {
                    let key = oic_policy_kernel::AdminKey::Passkey(serde_json::from_value(passkey.clone()).unwrap());
                    return (serde_json::from_value(v["credential_id"].clone()).unwrap(), key);
                }
                (
                    serde_json::from_value(v["credential_id"].clone()).unwrap(),
                    VerifyingKey::from_bytes(
                        &hex::decode(v["public_key_hex"].as_str().unwrap())
                            .unwrap()
                            .try_into()
                            .unwrap(),
                    )
                    .unwrap()
                    .into(),
                )
            })
            .collect();
        let adapters: BTreeMap<AdapterId, Arc<dyn ChainAdapter>> = BTreeMap::from([
            (
                AdapterId::unchecked("evm"),
                Arc::new(oic_adapter_evm::EvmAdapter) as Arc<dyn ChainAdapter>,
            ),
            (
                AdapterId::unchecked("solana"),
                Arc::new(oic_adapter_solana::SolanaAdapter) as Arc<dyn ChainAdapter>,
            ),
            (
                AdapterId::unchecked(oic_adapter_bitcoin::ADAPTER_ID),
                Arc::new(oic_adapter_bitcoin::BitcoinAdapter) as Arc<dyn ChainAdapter>,
            ),
            (
                AdapterId::unchecked(oic_adapter_xrpl::ADAPTER_ID),
                Arc::new(oic_adapter_xrpl::XrplAdapter) as Arc<dyn ChainAdapter>,
            ),
        ]);
        IndependentVerifier::new(
            adapters,
            serde_json::from_value::<Vec<ChainProfile>>(t["chain_profiles"].clone()).unwrap(),
            admins,
            2,
        )
    }
}
struct Server {
    child: Child,
    url: String,
    client: Client,
}
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
impl Server {
    async fn start(install: &Installation, release_fault: bool) -> Self {
        // A start is mostly durable writes (F_FULLFSYNC on macOS), about 80%
        // of it after trust changes: 26 s there on a busy machine.
        Self::start_on(install, release_fault, "in-process", Duration::from_secs(90)).await
    }
    async fn start_on(install: &Installation, release_fault: bool, signer_network: &str, budget: Duration) -> Self {
        let ready = install
            ._dir
            .path()
            .join(format!("ready-{}.json", rand::random::<u64>()));
        let log_path = ready.with_extension("log");
        let log = fs::File::create(&log_path).unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_oic-local-stack"));
        command
            .env("OIC_SIGNER_NETWORK", signer_network)
            .arg("start")
            .arg("--state")
            .arg(&install.state)
            .args(["--listen", "127.0.0.1:0", "--enable-faults", "--ready-file"])
            .arg(&ready)
            .stdout(Stdio::from(log.try_clone().unwrap()))
            .stderr(Stdio::from(log));
        if release_fault {
            command.arg("--fail-after-release");
        }
        let child = command.spawn().unwrap();
        let mut server = Self {
            child,
            url: String::new(),
            client: Client::builder()
                .timeout(Duration::from_secs(15))
                .build()
                .unwrap(),
        };
        let deadline = Instant::now() + budget;
        loop {
            if let Ok(bytes) = fs::read(&ready) {
                if let Ok(v) = serde_json::from_slice::<Value>(&bytes) {
                    server.url = format!("http://{}", v["address"].as_str().unwrap());
                    break;
                }
            }
            assert!(
                server.child.try_wait().unwrap().is_none(),
                "server exited: {}",
                fs::read_to_string(&log_path).unwrap()
            );
            assert!(
                Instant::now() < deadline,
                "startup timeout: {}",
                fs::read_to_string(&log_path).unwrap()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let (status, body) = server
            .call("GET", "/local/v1/catalog", &install.token("reader"), None)
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        server
    }
    async fn call(
        &self,
        method: &str,
        path: &str,
        token: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut r = self
            .client
            .request(
                Method::from_bytes(method.as_bytes()).unwrap(),
                format!("{}{path}", self.url),
            )
            .bearer_auth(token)
            // One key per intent, so a test may create several on one server.
            .header(
                "idempotency-key",
                match body.as_ref().and_then(|b| b["intent_id"].as_str()) {
                    Some(id) if path == "/v1/intents" => format!("{path}#{id}"),
                    _ => path.to_string(),
                },
            );
        if let Some(body) = body {
            r = r.json(&body);
        }
        let response = r.send().await.unwrap();
        let status = response.status();
        let text = response.text().await.unwrap();
        let body = serde_json::from_str(&text).unwrap_or_else(|_| json!({"raw":text}));
        (status, body)
    }
    async fn ok(&self, method: &str, path: &str, token: &str, body: Option<Value>) -> Value {
        let (s, b) = self.call(method, path, token, body).await;
        assert_eq!(s, StatusCode::OK, "{method} {path}: {b}");
        b
    }
    async fn control(
        &self,
        install: &Installation,
        chain: &str,
        id: &str,
        action: &str,
        amount: Option<u128>,
    ) -> Value {
        let mut v = json!({"chain":chain,"id":id,"action":action});
        if let Some(n) = amount {
            v["amount"] = json!(n.to_string());
        }
        if action.starts_with("advance") {
            v["blocks"] = json!(4);
        }
        self.ok(
            "POST",
            "/local/v1/controls",
            &install.token("operator"),
            Some(v),
        )
        .await
    }
    async fn status(&self, i: &Installation) -> Value {
        self.ok("GET", "/local/v1/status", &i.token("reader"), None)
            .await
    }
}
fn inputs(p: &ApprovalPackage) -> DisplayInputs<'_> {
    DisplayInputs {
        intent: &p.intent,
        candidate: &p.candidate,
        wallet: &p.wallet,
        key: &p.key,
        vault: &p.vault,
        asset: &p.asset,
        destination: &p.destination,
        policy: &p.policy,
        evidence: &p.evidence,
    }
}
fn amount(v: &Value) -> u128 {
    serde_json::from_value::<Amount>(v.clone()).unwrap().0
}
fn chain_index(chain: &str) -> usize {
    ["evm", "solana", "bitcoin", "xrpl"].iter().position(|c| *c == chain).unwrap()
}

async fn prepare(install: &Installation, s: &Server, chain: &str, id: &str) -> IntentRecord {
    prepare_with(install, s, chain, id, true, None).await
}

/// As [`prepare`]; `fund_fees` false leaves the wallet with only the
/// received amount, too little for the network fee ceiling.
async fn prepare_with(install: &Installation, s: &Server, chain: &str, id: &str, fund_fees: bool, payee: Option<&CounterpartyDestination>) -> IntentRecord {
    let token = install.token("console");
    let c = s.ok("GET", "/local/v1/catalog", &token, None).await;
    for forbidden in ["secrets", "sealed", "sealing", "token", "signing_key"] {
        assert!(c.get(forbidden).is_none());
    }
    // The signers loaded the provisioned enrollment, so they sign for every
    // provisioned asset; a token enrolled later appears once they put it in force.
    let provisioned: Vec<&Value> = c["assets"].as_array().unwrap().iter().map(|a| &a["asset_id"]).collect();
    let signer: Vec<&Value> = c["signer_assets"].as_array().unwrap().iter().collect();
    assert_eq!(signer.len(), 4, "{c}");
    assert!(provisioned.iter().all(|id| signer.contains(id)), "{c}");
    assert_eq!(
        s.call("GET", "/local/v1/catalog", "invalid", None).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        s.call(
            "POST",
            "/local/v1/controls",
            &token,
            Some(json!({"id":"unauthorized","chain":chain,"action":"advance","blocks":4}))
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    s.control(install, chain, "receive", "receive", Some(10_000_000))
        .await;
    if fund_fees {
    let fee_funding = if chain == "evm" {
        100_000_000_000_000_000
    } else {
        100_000_000
    };
    let first = s
        .control(
            install,
            chain,
            "fee-funding",
            "fund_fees",
            Some(fee_funding),
        )
        .await;
    let replay = s
        .control(
            install,
            chain,
            "fee-funding",
            "fund_fees",
            Some(fee_funding),
        )
        .await;
    assert_eq!(
        first["outcome"], replay["outcome"],
        "same local funding id is idempotent"
    );
    assert_eq!(
        s.call(
            "POST",
            "/local/v1/controls",
            &install.token("operator"),
            Some(json!({"id":"fee-funding","chain":chain,"action":"fund_fees","amount":"2"}))
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    }
    s.control(install, chain, "funding-finality", "advance", None)
        .await;
    if chain == "solana" {
        s.control(install, chain, "funding-finality-next", "advance", None)
            .await;
    }
    approved_intent(install, s, chain, id, payee).await
}

/// Propose and approve a payment of 1_234_567 from the wallet as it is now.
async fn approved_intent(install: &Installation, s: &Server, chain: &str, id: &str, payee: Option<&CounterpartyDestination>) -> IntentRecord {
    let token = install.token("console");
    let c = s.ok("GET", "/local/v1/catalog", &token, None).await;
    let i = chain_index(chain);
    let wallet: ChainWallet = serde_json::from_value(c["wallets"][i].clone()).unwrap();
    let asset: Asset = serde_json::from_value(c["assets"][i].clone()).unwrap();
    let dest: CounterpartyDestination = payee.cloned().unwrap_or_else(|| serde_json::from_value(c["destinations"][i].clone()).unwrap());
    let intent = Intent {
        schema_version: 1,
        intent_id: IntentId::unchecked(id),
        institution_id: serde_json::from_value(c["institution_id"].clone()).unwrap(),
        environment_id: serde_json::from_value(c["environment_id"].clone()).unwrap(),
        vault_id: wallet.vault_id.clone(),
        chain_wallet_id: wallet.chain_wallet_id,
        chain_profile_id: wallet.chain_profile_id,
        operation: IntentOperation::AssetTransfer {
            asset_id: asset.asset_id,
            amount_base_units: Amount(1_234_567),
            destination_id: dest.destination_id,
            destination_version: dest.version,
        },
        constraints: IntentConstraints {
            max_network_fee_base_units: Amount(if chain == "evm" {
                10u128.pow(16)
            } else {
                20_000
            }),
            approval_mode: ApprovalMode::ExactCandidate,
            maximum_successful_payments: 1,
        },
        purpose: OperationPurpose::Settlement,
        external_reference: format!("independent-test-{chain}"),
        proposer_credential_id: serde_json::from_value(c["proposer_credential_id"].clone())
            .unwrap(),
        created_at: SystemClock.now(),
    };
    let v = serde_json::to_value(&intent).unwrap();
    assert_eq!(
        s.call(
            "POST",
            "/v1/intents",
            &install.token("reader"),
            Some(v.clone())
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let created = s.ok("POST", "/v1/intents", &token, Some(v.clone())).await;
    assert_eq!(s.ok("POST", "/v1/intents", &token, Some(v)).await, created);
    let path = format!("/v1/intents/{id}/submit");
    let (status, error) = s.call("POST", &path, &token, None).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(error["code"], "APPROVAL_REQUIRED", "{error}");
    let package: ApprovalPackage = serde_json::from_value(
        s.ok(
            "GET",
            &format!("/v1/intents/{id}/preview"),
            &install.token("approval"),
            None,
        )
        .await,
    )
    .unwrap();
    let verifier = install.verifier();
    let now = SystemClock.now();
    let display = verifier.render(&inputs(&package), now).unwrap();
    assert!(display.destination_matches_registry);
    assert_eq!(display.amount_base_units, "1234567");
    let mut tampered = package.clone();
    let IntentOperation::AssetTransfer {
        ref mut amount_base_units,
        ..
    } = tampered.intent.operation;
    *amount_base_units = Amount(1_234_568);
    assert!(
        verifier
            .approve(
                &display,
                &inputs(&tampered),
                (
                    CredentialId::unchecked("independent-approver"),
                    ApprovalRole::TreasuryApprover,
                    &install.key
                ),
                GrantId::unchecked("bad"),
                now,
                120
            )
            .is_err(),
        "changed operation is never signed by independent verifier"
    );
    let grant = verifier
        .approve(
            &display,
            &inputs(&package),
            (
                CredentialId::unchecked("independent-approver"),
                ApprovalRole::TreasuryApprover,
                &install.key,
            ),
            GrantId::unchecked(format!("grant-{id}")),
            now,
            120,
        )
        .unwrap();
    let path = format!("/v1/intents/{id}/approvals");
    let body = serde_json::to_value(&grant).unwrap();
    assert_eq!(
        s.call("POST", &path, &token, Some(body.clone())).await.0,
        StatusCode::FORBIDDEN,
        "console bearer has no approval scope"
    );
    let mut forged = grant.clone();
    forged.signature.bytes.0[0] ^= 1;
    assert_eq!(
        s.call(
            "POST",
            &path,
            &install.token("approval"),
            Some(serde_json::to_value(forged).unwrap())
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let record: IntentRecord = serde_json::from_value(
        s.ok("POST", &path, &install.token("approval"), Some(body))
            .await,
    )
    .unwrap();
    assert_eq!(record.dispatch, DispatchState::Ready);
    record
}

fn verify_native(record: &IntentRecord, chain: &str) {
    let signed = &record.issuance.as_ref().unwrap().signed.signed;
    let wallet = &record.built.package.wallet;
    let destination = &record.built.package.destination;
    let adapter: Option<Box<dyn ChainAdapter>> = match chain {
        "bitcoin" => Some(Box::new(oic_adapter_bitcoin::BitcoinAdapter)),
        "xrpl" => Some(Box::new(oic_adapter_xrpl::XrplAdapter)),
        _ => None,
    };
    if let Some(adapter) = adapter {
        // The adapter re-derives every input's digest from the approved
        // bytes and checks each signature under the wallet key.
        adapter.verify_signed_transaction(signed, &record.built.candidate, &record.built.package.key).unwrap();
        assert_eq!(record.built.package.key.scheme, if chain == "bitcoin" { SchemeId::EcdsaSecp256k1Sha256dPrehashed } else { SchemeId::Ed25519Pure });
    } else if chain == "evm" {
        let (tx, sig) =
            oic_adapter_evm::tx::EvmTx::decode_signed(signed.signed_bytes.as_slice()).unwrap();
        assert_eq!(
            oic_adapter_evm::recover_address(&tx.signing_digest(), &sig)
                .unwrap()
                .as_slice(),
            wallet.address.as_slice()
        );
        assert_eq!(tx.to().as_slice(), destination.address.as_slice());
        assert_eq!(tx.value(), 1_234_567);
    } else {
        let tx = oic_adapter_solana::message::Transaction::decode(signed.signed_bytes.as_slice())
            .unwrap();
        VerifyingKey::from_bytes(wallet.address.as_slice().try_into().unwrap())
            .unwrap()
            .verify_strict(
                &tx.message.encode(),
                &ed25519_dalek::Signature::from_bytes(&tx.signatures[0]),
            )
            .unwrap();
    }
    assert_eq!(
        record.built.verified.decoded.recipient(),
        &destination.address
    );
}

#[tokio::test]
async fn every_native_chain_survives_approval_and_pending_submission_process_death() {
    for chain in ["evm", "solana", "bitcoin", "xrpl"] {
        let install = Installation::new();
        let s = Server::start(&install, false).await;
        let id = format!("restart-{chain}");
        prepare(&install, &s, chain, &id).await;
        let before = s.status(&install).await;
        let i = chain_index(chain);
        let before_balance = amount(&before["balances"][i]["wallet_balance"]);
        drop(s);
        let s = Server::start(&install, false).await;
        assert_eq!(
            s.ok("GET", "/local/v1/intents", &install.token("reader"), None)
                .await,
            json!([id])
        );
        let path = format!("/v1/intents/{id}/submit");
        let issued: IntentRecord =
            serde_json::from_value(s.ok("POST", &path, &install.token("console"), None).await)
                .unwrap();
        verify_native(&issued, chain);
        let txid = issued
            .issuance
            .as_ref()
            .unwrap()
            .signed
            .signed
            .chain_tx_id
            .clone();
        assert_eq!(
            amount(&s.status(&install).await["balances"][i]["beneficiary_balance"]),
            0,
            "broadcast acknowledgement is not an economic effect"
        );
        drop(s);
        let s = Server::start(&install, false).await;
        let reissued: IntentRecord =
            serde_json::from_value(s.ok("POST", &path, &install.token("console"), None).await)
                .unwrap();
        assert_eq!(
            reissued.issuance, issued.issuance,
            "only identical stored bytes rebroadcast after restart"
        );
        let mut finalized = s
            .control(&install, chain, "payment-finality", "advance", None)
            .await;
        if chain == "solana" {
            assert!(
                amount(&finalized["status"]["balances"][i]["holdings"]["reserved"]) >= 1_234_567,
                "inclusion before finality must not release exposure"
            );
            finalized = s
                .control(&install, chain, "payment-finality-next", "advance", None)
                .await;
        }
        let balance = &finalized["status"]["balances"][i];
        assert_eq!(amount(&balance["beneficiary_balance"]), 1_234_567);
        let expected_fee = match chain {
            "evm" => 21_000 * 1_100_000_000u128,
            "solana" => 5_200,
            // Bitcoin's fee is inputs minus outputs and XRPL's is the
            // signed `Fee` field: both exactly the approved candidate's.
            _ => issued.built.verified.decoded.max_native_fee().0,
        };
        assert_eq!(
            amount(&balance["wallet_balance"]),
            before_balance - 1_234_567 - expected_fee
        );
        assert_eq!(amount(&balance["holdings"]["reserved"]), 0);
        let export = s
            .ok("GET", "/v1/export", &install.token("reader"), None)
            .await;
        let data: OperationsExport = serde_json::from_value(export["operations"].clone()).unwrap();
        let catalog = s
            .ok("GET", "/local/v1/catalog", &install.token("reader"), None)
            .await;
        data.verify(
            &VerifyingKey::from_bytes(
                &hex::decode(catalog["event_verifying_key"].as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        assert!(!data.journal.is_empty());
        let journal = data.journal.clone();
        let events = data.events.clone();
        let head = balance["head"].clone();
        drop(s);
        let s = Server::start(&install, false).await;
        let status = s.status(&install).await;
        assert_eq!(status["balances"][i]["head"], head);
        assert_eq!(
            amount(&status["balances"][i]["beneficiary_balance"]),
            1_234_567
        );
        let recovered: IntentRecord = serde_json::from_value(
            s.ok(
                "GET",
                &format!("/v1/intents/{id}"),
                &install.token("reader"),
                None,
            )
            .await,
        )
        .unwrap();
        assert_eq!(recovered.issuance.unwrap().signed.signed.chain_tx_id, txid);
        let export = s
            .ok("GET", "/v1/export", &install.token("reader"), None)
            .await;
        let data: OperationsExport = serde_json::from_value(export["operations"].clone()).unwrap();
        assert_eq!(
            data.journal, journal,
            "no duplicate debit/credit on full-store reopen"
        );
        assert!(
            data.events.starts_with(&events),
            "persisted event prefix survives reopen"
        );
        assert!(
            data.events[events.len()..]
                .iter()
                .all(|e| matches!(e.body.kind, LifecycleEventKind::CheckpointPublished { .. })),
            "refresh may publish new checkpoints, but never duplicate movement/operation events"
        );
        eprintln!("{chain}: independent approval, real native signature, three OS-process restarts, pending mempool replay, one beneficiary payment, actual fee {expected_fee}, verified journal/export");
    }
}

/// A Bitcoin payment larger than any one UTXO spends two inputs, one
/// signing session per input, through the stack's signer endpoints.
#[tokio::test]
async fn bitcoin_payment_spends_two_utxos_through_the_stack() {
    let install = Installation::new();
    let s = Server::start(&install, false).await;
    let token = install.token("console");
    let c = s.ok("GET", "/local/v1/catalog", &token, None).await;
    // Two 1 000 000 sat outputs: 1 500 000 needs both.
    for id in ["utxo-1", "utxo-2"] {
        s.control(&install, "bitcoin", id, "receive", Some(1_000_000)).await;
    }
    s.control(&install, "bitcoin", "funding-finality", "advance", None).await;
    let i = chain_index("bitcoin");
    let wallet: ChainWallet = serde_json::from_value(c["wallets"][i].clone()).unwrap();
    let asset: Asset = serde_json::from_value(c["assets"][i].clone()).unwrap();
    let dest: CounterpartyDestination = serde_json::from_value(c["destinations"][i].clone()).unwrap();
    let id = "two-inputs";
    let intent = Intent {
        schema_version: 1,
        intent_id: IntentId::unchecked(id),
        institution_id: serde_json::from_value(c["institution_id"].clone()).unwrap(),
        environment_id: serde_json::from_value(c["environment_id"].clone()).unwrap(),
        vault_id: wallet.vault_id.clone(),
        chain_wallet_id: wallet.chain_wallet_id,
        chain_profile_id: wallet.chain_profile_id,
        operation: IntentOperation::AssetTransfer {
            asset_id: asset.asset_id,
            amount_base_units: Amount(1_500_000),
            destination_id: dest.destination_id,
            destination_version: dest.version,
        },
        constraints: IntentConstraints { max_network_fee_base_units: Amount(20_000), approval_mode: ApprovalMode::ExactCandidate, maximum_successful_payments: 1 },
        purpose: OperationPurpose::Settlement,
        external_reference: "two-inputs".into(),
        proposer_credential_id: serde_json::from_value(c["proposer_credential_id"].clone()).unwrap(),
        created_at: SystemClock.now(),
    };
    s.ok("POST", "/v1/intents", &token, Some(serde_json::to_value(&intent).unwrap())).await;
    let package: ApprovalPackage =
        serde_json::from_value(s.ok("GET", &format!("/v1/intents/{id}/preview"), &install.token("approval"), None).await).unwrap();
    let verifier = install.verifier();
    let now = SystemClock.now();
    let display = verifier.render(&inputs(&package), now).unwrap();
    let grant = verifier
        .approve(&display, &inputs(&package), (CredentialId::unchecked("independent-approver"), ApprovalRole::TreasuryApprover, &install.key), GrantId::unchecked("grant-two-inputs"), now, 120)
        .unwrap();
    s.ok("POST", &format!("/v1/intents/{id}/approvals"), &install.token("approval"), Some(serde_json::to_value(&grant).unwrap())).await;
    let issued: IntentRecord = serde_json::from_value(s.ok("POST", &format!("/v1/intents/{id}/submit"), &token, None).await).unwrap();
    verify_native(&issued, "bitcoin");
    let tx = oic_adapter_bitcoin::tx::Transaction::decode(issued.issuance.as_ref().unwrap().signed.signed.signed_bytes.as_slice()).unwrap();
    assert_eq!(tx.inputs.len(), 2, "both UTXOs are spent");
    let finalized = s.control(&install, "bitcoin", "payment-finality", "advance", None).await;
    let balance = &finalized["status"]["balances"][i];
    assert_eq!(amount(&balance["beneficiary_balance"]), 1_500_000);
    assert_eq!(amount(&balance["holdings"]["reserved"]), 0);
}

#[tokio::test]
async fn both_native_chains_keep_lost_submission_ack_and_never_pay_twice() {
    for chain in ["evm", "solana"] {
        let install = Installation::new();
        let s = Server::start(&install, false).await;
        let id = format!("lost-ack-{chain}");
        prepare(&install, &s, chain, &id).await;
        s.control(
            &install,
            chain,
            "lose-ack",
            "lose_next_submission_ack",
            None,
        )
        .await;
        let path = format!("/v1/intents/{id}/submit");
        s.ok("POST", &path, &install.token("console"), None).await;
        let family = family_id_for(&IntentId::unchecked(&id)).unwrap();
        let operation = s
            .ok(
                "GET",
                &format!("/v1/operations/{family}"),
                &install.token("reader"),
                None,
            )
            .await;
        assert_eq!(serde_json::from_value::<LifecycleState>(operation["lifecycle"].clone()).unwrap(), LifecycleState::SubmissionUnknown, "HTTP 200 means the request was processed, not that the native RPC acknowledged submission");
        let stored: IntentRecord = serde_json::from_value(
            s.ok(
                "GET",
                &format!("/v1/intents/{id}"),
                &install.token("reader"),
                None,
            )
            .await,
        )
        .unwrap();
        assert_eq!(stored.dispatch, DispatchState::Signed);
        assert!(stored.issuance.is_some());
        drop(s);
        let s = Server::start(&install, false).await;
        let restored: IntentRecord =
            serde_json::from_value(s.ok("POST", &path, &install.token("console"), None).await)
                .unwrap();
        assert_eq!(restored.issuance, stored.issuance);
        let result = s
            .control(&install, chain, "ack-finality", "advance", None)
            .await;
        assert_eq!(
            amount(&result["status"]["balances"][chain_index(chain)]["beneficiary_balance"]),
            1_234_567
        );
        s.ok("POST", &path, &install.token("console"), None).await;
        s.control(&install, chain, "one-more-block-batch", "advance", None)
            .await;
        assert_eq!(
            amount(
                &s.status(&install).await["balances"][chain_index(chain)]["beneficiary_balance"]
            ),
            1_234_567
        );
        eprintln!("{chain}: RPC acknowledgement lost after durable native submission; process death recovered identical signed bytes and one payment");
    }
}

#[tokio::test]
async fn both_native_chains_keep_exposure_and_refuse_retry_after_ambiguous_release() {
    for chain in ["evm", "solana"] {
        let install = Installation::new();
        let s = Server::start(&install, true).await;
        let id = format!("release-uncertain-{chain}");
        let prepared = prepare(&install, &s, chain, &id).await;
        let path = format!("/v1/intents/{id}/submit");
        let (_, error) = s.call("POST", &path, &install.token("console"), None).await;
        assert_eq!(error["code"], "ISSUANCE_UNCERTAIN");
        drop(s);
        let s = Server::start(&install, false).await;
        let (_, error) = s.call("POST", &path, &install.token("console"), None).await;
        assert_eq!(error["code"], "ISSUANCE_UNCERTAIN");
        let state: IntentRecord = serde_json::from_value(
            s.ok(
                "GET",
                &format!("/v1/intents/{id}"),
                &install.token("reader"),
                None,
            )
            .await,
        )
        .unwrap();
        assert_eq!(state.dispatch, DispatchState::Dispatching);
        assert!(state.issuance.is_none());
        let family = family_id_for(&prepared.intent.intent_id).unwrap();
        let operation = s
            .ok(
                "GET",
                &format!("/v1/operations/{family}"),
                &install.token("reader"),
                None,
            )
            .await;
        assert!(
            operation.to_string().contains("issuance_unknown")
                || operation.to_string().contains("ISSUANCE_UNKNOWN"),
            "{operation}"
        );
        s.control(&install, chain, "empty-finality", "advance", None)
            .await;
        let status = s.status(&install).await;
        let b = &status["balances"][chain_index(chain)];
        assert_eq!(amount(&b["beneficiary_balance"]), 0);
        assert!(
            amount(&b["holdings"]["reserved"]) >= 1_234_567,
            "native spend+fee exposure stays reserved: {b}"
        );
        eprintln!("{chain}: acknowledgement lost after release/share output; restart retained issuance uncertainty/exposure and refused new signing");
    }
}

#[tokio::test]
async fn simulator_reopen_recovers_torn_tail_but_rejects_changed_outcome_or_local_rollback() {
    let install = Installation::new();
    let s = Server::start(&install, false).await;
    for (chain, funding) in [("evm", 123_456), ("solana", 654_321)] {
        s.control(&install, chain, chain, "receive", Some(funding))
            .await;
        s.control(&install, chain, &format!("mine-{chain}"), "advance", None)
            .await;
    }
    let before = s.status(&install).await;
    drop(s);
    let path = install.state.join("simulator.jsonl");
    let complete = fs::read(&path).unwrap();
    let mut file = fs::OpenOptions::new().append(true).open(&path).unwrap();
    file.write_all(b"{\"sequence\":").unwrap();
    file.sync_all().unwrap();
    drop(file);
    let s = Server::start(&install, false).await;
    let after = s.status(&install).await;
    for i in 0..2 {
        assert_eq!(before["balances"][i]["head"], after["balances"][i]["head"]);
        assert_eq!(
            before["balances"][i]["wallet_balance"],
            after["balances"][i]["wallet_balance"]
        );
    }
    assert_eq!(fs::read(&path).unwrap(), complete);
    drop(s);

    let mut lines: Vec<_> = complete.split_inclusive(|b| *b == b'\n').collect();
    let last = lines.pop().unwrap();
    let prefix = lines.concat();
    let mut entry: Value = serde_json::from_slice(last).unwrap();
    entry["outcome"]["lost_ack"] = json!(true);
    let mut changed = prefix.clone();
    changed.extend(serde_json::to_vec(&entry).unwrap());
    changed.push(b'\n');
    fs::write(&path, changed).unwrap();
    assert_open_rejected(&install).await;
    fs::write(&path, prefix).unwrap();
    assert_open_rejected(&install).await;
    fs::write(&path, complete).unwrap();
    let s = Server::start(&install, false).await;
    let after = s.status(&install).await;
    assert_eq!(after["balances"][0]["wallet_balance"], "123456");
    assert_eq!(after["balances"][1]["wallet_balance"], "654321");
    eprintln!("simulator journal: both-chain heads/balances survive torn-tail recovery; changed replay outcome and journal below retained floor fail closed");
}

/// Bootstrap hands out `administrator.json` (read, administer, recover); its
/// bearer reaches the governance routes the console bearer cannot, and the
/// credential and its proposals survive a restart from durable state.
#[tokio::test]
async fn administrator_credential_reaches_governance_routes_and_console_does_not() {
    let install = Installation::new();
    let handoff: Value =
        serde_json::from_slice(&fs::read(install.handoff.join("administrator.json")).unwrap()).unwrap();
    assert_eq!(handoff["scopes"], json!(["read", "administer", "recover"]));
    assert_eq!(handoff["credential_id"], json!("local-administrator"));
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(install.handoff.join("administrator.json")).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let (admin, console) = (install.token("administrator"), install.token("console"));
    assert_ne!(admin, console);
    let catalog: Value = serde_json::from_slice(&fs::read(install.handoff.join("catalog.json")).unwrap()).unwrap();
    let mut destination = catalog["destinations"][0].clone();
    destination["version"] = json!(destination["version"].as_u64().unwrap() + 1);
    destination["administrative_signatures"] = json!([]);
    for restart in 0..2 {
        let s = Server::start(&install, false).await;
        let path = "/v1/destinations/proposals";
        assert_eq!(s.call("POST", path, &console, Some(destination.clone())).await.0, StatusCode::FORBIDDEN);
        // The same proposal again (and after a restart) returns the stored record.
        let proposal = s.ok("POST", path, &admin, Some(destination.clone())).await;
        assert_eq!(proposal["state"], json!("pending_approvals"), "restart {restart}: {proposal}");
        assert_eq!(proposal["proposed_by"], json!("local-administrator"));
        let read = s.ok("GET", &format!("/v1/configuration-proposals/{}", proposal["proposal_id"].as_str().unwrap()), &admin, None).await;
        assert_eq!(read, proposal);
        // The recover scope passes the halt route's scope gate (then the body is
        // checked); the console bearer is refused before parsing.
        assert_eq!(s.call("POST", "/v1/halt", &admin, Some(json!("malformed"))).await.0, StatusCode::BAD_REQUEST);
        assert_eq!(s.call("POST", "/v1/halt", &console, Some(json!("malformed"))).await.0, StatusCode::FORBIDDEN);
    }
}

/// DEVELOPMENT ONLY governance helpers on the real process: the
/// administrator bearer finishes propose → approve → activate for a
/// destination and a policy, creates and provisions a vault, and freezes and
/// unfreezes a vault and the whole institution across a restart.
#[tokio::test]
async fn development_governance_flows_finish_end_to_end() {
    let install = Installation::new();
    let keys_path = install.state.join("development-admin-keys.json");
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&keys_path).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(String::from_utf8(fs::read(&keys_path).unwrap()).unwrap().contains("DEVELOPMENT ONLY"));
        assert!(!install.handoff.join("development-admin-keys.json").exists(), "private keys never enter the handoff directory");
    }
    let (admin, console, reader) = (install.token("administrator"), install.token("console"), install.token("reader"));
    let catalog: Value = serde_json::from_slice(&fs::read(install.handoff.join("catalog.json")).unwrap()).unwrap();
    let s = Server::start(&install, false).await;

    // A new vault: provisioned for the administrator, which keeps institution-wide access.
    let vault = json!({
        "vault_id": "local-treasury", "institution_id": "local-institution", "environment_id": "dev",
        "tier": "treasury", "policy_id": "local-policy", "display_name": "Treasury",
    });
    assert_eq!(s.call("POST", "/local/v1/vaults", &console, Some(vault.clone())).await.0, StatusCode::FORBIDDEN);
    assert_eq!(s.ok("POST", "/local/v1/vaults", &admin, Some(vault.clone())).await, vault);
    assert_eq!(s.ok("POST", "/local/v1/vaults", &admin, Some(vault.clone())).await, vault, "repeat is idempotent");
    let mut other = vault.clone();
    other["vault_id"] = json!("local-reserve");
    assert_eq!(s.call("POST", "/v1/vaults", &admin, Some(other)).await.0, StatusCode::FORBIDDEN, "the public route still needs provisioning first");

    // Destination and policy: propose → two development admins approve → active.
    let mut destination = catalog["destinations"][0].clone();
    destination["version"] = json!(destination["version"].as_u64().unwrap() + 1);
    destination["administrative_signatures"] = json!([]);
    let mut policy = catalog["policy"].clone();
    policy["policy_epoch"] = json!(policy["policy_epoch"].as_u64().unwrap() + 1);
    policy["administrative_signatures"] = json!([]);
    for (route, object) in [("/v1/destinations/proposals", destination), ("/v1/policies/proposals", policy)] {
        let proposal = s.ok("POST", route, &admin, Some(object)).await;
        let id = proposal["proposal_id"].as_str().unwrap().to_string();
        let approve = format!("/local/v1/configuration-proposals/{id}/approve");
        assert_eq!(s.call("POST", &approve, &console, Some(json!({"credential_id": "local-admin-1"}))).await.0, StatusCode::FORBIDDEN);
        assert_eq!(s.call("POST", &approve, &admin, Some(json!({"credential_id": "nobody"}))).await.0, StatusCode::NOT_FOUND);
        let one = s.ok("POST", &approve, &admin, Some(json!({"credential_id": "local-admin-1"}))).await;
        assert_eq!(one["state"], json!("pending_approvals"), "{one}");
        let two = s.ok("POST", &approve, &admin, Some(json!({"credential_id": "local-admin-2"}))).await;
        assert!(two["state"]["active"].is_object(), "{route}: {two}");
        let activated = s.ok("POST", &format!("/v1/configuration-proposals/{id}/activate"), &admin, None).await;
        assert_eq!(activated, two, "activate returns the active proposal unchanged");
    }
    let events = s.ok("GET", "/v1/events?after=0&limit=1000", &reader, None).await;
    let kinds: Vec<String> = events.as_array().unwrap().iter().filter_map(|e| e["body"]["kind"].as_object()?.keys().next().cloned()).collect();
    assert!(kinds.contains(&"destination_activated".to_string()) && kinds.contains(&"policy_activated".to_string()), "{kinds:?}");

    // Freeze → restart → unfreeze, then halt → lift.
    let freeze = "/local/v1/vaults/operating/freeze";
    let unfreeze = "/local/v1/vaults/operating/unfreeze";
    let lift_of = |n: &Value| Some(json!({"at_commit_sequence": n}));
    assert_eq!(s.call("POST", unfreeze, &admin, lift_of(&json!(1))).await.0, StatusCode::NOT_FOUND, "nothing to unfreeze yet");
    assert_eq!(s.call("POST", freeze, &console, Some(json!({"reason": "drill"}))).await.0, StatusCode::FORBIDDEN);
    let receipt = s.ok("POST", freeze, &admin, Some(json!({"reason": "drill"}))).await;
    assert!(receipt["commit_sequence"].is_u64() && receipt["unfreeze_hash"].is_string(), "{receipt}");
    drop(s);
    let s = Server::start(&install, false).await;
    // A lift names the freeze it was approved for; any other commit point is refused unsigned.
    let older = json!(receipt["commit_sequence"].as_u64().unwrap() - 1);
    assert_eq!(s.call("POST", unfreeze, &admin, lift_of(&older)).await.0, StatusCode::CONFLICT, "approved for another freeze");
    assert_eq!(s.call("POST", unfreeze, &admin, None).await.0, StatusCode::BAD_REQUEST, "the approved commit point is required");
    s.ok("POST", unfreeze, &admin, lift_of(&receipt["commit_sequence"])).await;
    assert_eq!(s.call("POST", unfreeze, &admin, lift_of(&receipt["commit_sequence"])).await.0, StatusCode::NOT_FOUND, "lifted");
    let halted = s.ok("POST", "/local/v1/halt", &admin, Some(json!({"reason": "drill"}))).await;
    assert_eq!(halted["scope"], json!("global"), "{halted}");
    s.ok("POST", "/local/v1/halt/lift", &admin, lift_of(&halted["commit_sequence"])).await;
    assert_eq!(s.call("POST", "/local/v1/halt/lift", &admin, lift_of(&halted["commit_sequence"])).await.0, StatusCode::NOT_FOUND);
}

/// An activated destination is payable only once the signers enroll it, by a
/// second administrator-signed proposal. Covers a payee that went active
/// before that proposal existed (activation alone, then a restart, as an
/// upgrade leaves it), a replaced version, payment to finality and a restart.
/// Verify: `cargo test -p oic-service-local-stack --test money_loop activated_destinations`
#[tokio::test]
async fn activated_destinations_are_listed_and_can_be_paid() {
    let install = Installation::new();
    let (admin, reader, console) = (install.token("administrator"), install.token("reader"), install.token("console"));
    async fn approve(s: &Server, admin: &str, proposal: &Value) -> Value {
        let path = format!("/local/v1/configuration-proposals/{}/approve", proposal["proposal_id"].as_str().unwrap());
        let one = s.ok("POST", &path, admin, Some(json!({"credential_id": "local-admin-1"}))).await;
        assert!(one["state"]["active"].is_null(), "one administrator is not a quorum: {one}");
        s.ok("POST", &path, admin, Some(json!({"credential_id": "local-admin-2"}))).await
    }
    let listed = |c: &Value| -> Vec<(String, u64)> { c["destinations"].as_array().unwrap().iter().map(|d| (d["destination_id"].as_str().unwrap().into(), d["version"].as_u64().unwrap())).collect() };

    let s = Server::start(&install, false).await;
    let before = s.ok("GET", "/local/v1/catalog", &reader, None).await;
    let provisioned: Vec<CounterpartyDestination> = serde_json::from_value(before["destinations"].clone()).unwrap();
    // A new version of the EVM destination, and a new Solana payee.
    let mut replaced = provisioned[0].clone();
    replaced.version = 2;
    replaced.administrative_signatures.clear();
    let mut payee = provisioned[1].clone();
    payee.destination_id = DestinationId::unchecked("return-payee");
    payee.display_name = "Return payee".into();
    payee.administrative_signatures.clear();
    for destination in [&replaced, &payee] {
        let proposal = s.ok("POST", "/v1/destinations/proposals", &admin, Some(serde_json::to_value(destination).unwrap())).await;
        let done = approve(&s, &admin, &proposal).await;
        assert!(done["state"]["active"].is_object(), "{done}");
    }
    // The state an install is left in without the enrollment: active, not
    // signable. The signers refuse, and nothing stays reserved.
    drop(s);
    let s = Server::start(&install, false).await;
    assert_eq!(listed(&s.ok("GET", "/local/v1/catalog", &reader, None).await), listed(&before)[1..].to_vec());
    let _ = prepare_with(&install, &s, "solana", "too-early", true, Some(&payee)).await;
    let (status, body) = s.call("POST", "/v1/intents/too-early/submit", &console, None).await;
    assert_eq!((status, body["code"].as_str()), (StatusCode::FORBIDDEN, Some("SCOPE_MISMATCH")), "{body}");
    assert_eq!(amount(&s.status(&install).await["balances"][1]["holdings"]["reserved"]), 0, "the refusal released the reservation");

    let proposal = s.ok("POST", "/v1/material-enrollment/proposals", &admin, Some(json!({"min_signatures": 2}))).await;
    assert_eq!(proposal["diff"]["direction"], "widening", "{proposal}");
    let done = approve(&s, &admin, &proposal).await;
    assert!(done["state"]["active"].is_object(), "{done}");
    let mut expected = listed(&before);
    expected[0].1 = 2;
    expected.push(("return-payee".into(), 1));
    assert_eq!(listed(&s.ok("GET", "/local/v1/catalog", &reader, None).await), expected);
    let held: MaterialEnrollment = serde_json::from_slice(&fs::read(install.state.join("signer-enrollment.json")).unwrap()).unwrap();
    let hash = |d: &CounterpartyDestination| oic_policy_kernel::destination_hash(d).unwrap();
    assert!(!held.destinations.contains(&hash(&provisioned[0])), "the replaced version stops being payable");
    assert!(held.destinations.contains(&hash(&payee)));

    // Pay it to finality, restart, and pay it again.
    let mut s = s;
    for (n, id) in ["return-1", "return-2"].into_iter().enumerate() {
        if n == 1 {
            drop(s);
            s = Server::start(&install, false).await;
            assert_eq!(listed(&s.ok("GET", "/local/v1/catalog", &reader, None).await), expected);
        }
        let _ = prepare_with(&install, &s, "solana", id, true, Some(&payee)).await;
        s.ok("POST", &format!("/v1/intents/{id}/submit"), &console, None).await;
        s.control(&install, "solana", &format!("{id}-mined"), "advance", None).await;
        let done = s.control(&install, "solana", &format!("{id}-final"), "advance", None).await;
        let balance = &done["status"]["balances"][1];
        assert_eq!(amount(&balance["beneficiary_balance"]), 1_234_567 * (n as u128 + 1), "{balance}");
        assert_eq!(amount(&balance["holdings"]["reserved"]), 0, "{balance}");
    }
}

/// Two people each add an approval passkey, the administrators sign them in,
/// and a policy asking for two approvals pays once both have tapped: the
/// authority and every signer accept the grants the approver page builds.
/// Verify: `cargo test -p oic-service-local-stack --test money_loop two_people`
#[tokio::test]
async fn two_people_approve_with_passkeys_and_the_payment_finalizes() {
    use base64::Engine as _;
    use p256::ecdsa::signature::Signer as _;
    use sha2::Digest as _;
    let install = Installation::new();
    let (admin, console, approval) = (install.token("administrator"), install.token("console"), install.token("approval"));
    let s = Server::start(&install, false).await;
    async fn sign_in(s: &Server, admin: &str, proposal: &Value) {
        let path = format!("/local/v1/configuration-proposals/{}/approve", proposal["proposal_id"].as_str().unwrap());
        s.ok("POST", &path, admin, Some(json!({"credential_id": "local-admin-1"}))).await;
        let done = s.ok("POST", &path, admin, Some(json!({"credential_id": "local-admin-2"}))).await;
        assert!(done["state"]["active"].is_object(), "{done}");
    }
    let key = |seed: u8| p256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap();
    for (person, seed) in [("naman", 7), ("lena", 8)] {
        let request = json!({
            "credential": {
                "credential_id": format!("key-{person}"), "person_id": person, "role": "treasury_approver",
                "verifying_key": oic_policy_kernel::ApproverKey::WebAuthn {
                    public_key_sec1: Bytes(key(seed).verifying_key().to_encoded_point(true).as_bytes().to_vec()),
                    rp_id: PASSKEY_RP.into(), allowed_origins: vec![PASSKEY_ORIGIN.into()], backup_eligible: false, aaguid: None,
                },
            },
            "raw_credential_id": hex::encode([seed; 16]), "label": "Ledger",
        });
        let proposals = s.ok("POST", "/v1/approval-credentials/enrollments", &admin, Some(request)).await;
        for proposal in proposals.as_array().unwrap() {
            sign_in(&s, &admin, proposal).await;
        }
    }
    assert_eq!(s.ok("GET", "/v1/approval-credentials", &approval, None).await.as_array().unwrap().len(), 2);
    let mut policy = s.ok("GET", "/local/v1/catalog", &console, None).await["policy"].clone();
    policy["policy_epoch"] = json!(policy["policy_epoch"].as_u64().unwrap() + 1);
    policy["administrative_signatures"] = json!([]);
    // Funding first: `prepare` pays under the provisioned one-approval policy.
    let mut intent = prepare(&install, &s, "solana", "funding-only").await.intent;
    for rule in policy["rules"].as_array_mut().unwrap() {
        rule["required_approvals"] = json!(2);
    }
    let proposal = s.ok("POST", "/v1/policies/proposals", &admin, Some(policy)).await;
    sign_in(&s, &admin, &proposal).await;

    intent.intent_id = IntentId::unchecked("two-taps");
    intent.constraints.approval_mode = ApprovalMode::BoundedDirectTransfer;
    // As the console does: its bearer names the signed-in member.
    intent.proposer_credential_id = CredentialId::unchecked("priya");
    intent.created_at = SystemClock.now();
    s.ok("POST", "/v1/intents", &console, Some(serde_json::to_value(&intent).unwrap())).await;
    let trust = fs::read(install.handoff.join("trust.json")).unwrap();
    for (person, seed) in [("naman", 7), ("lena", 8)] {
        let (status, refused) = s.call("POST", "/v1/intents/two-taps/submit", &console, None).await;
        assert_eq!((status, &refused["code"]), (StatusCode::CONFLICT, &json!("APPROVAL_REQUIRED")), "before {person}: {refused}");
        let package = s.ok("GET", "/v1/intents/two-taps/preview", &approval, None).await.to_string();
        let request = oic_approval_web::passkey_request(&trust, package.as_bytes(), SystemClock.now().0, &format!("grant-{person}"), &format!("key-{person}"), "treasury_approver").unwrap();
        let request: Value = serde_json::from_str(&request).unwrap();
        let challenge = Hash32::from_hex(request["challenge"].as_str().unwrap()).unwrap();
        let client = json!({"type": "webauthn.get", "challenge": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(challenge.0), "origin": PASSKEY_ORIGIN, "crossOrigin": false}).to_string();
        let mut auth = sha2::Sha256::digest(PASSKEY_RP.as_bytes()).to_vec();
        auth.extend_from_slice(&[0x05, 0, 0, 0, 1]);
        let signature: p256::ecdsa::Signature = key(seed).sign(&[auth.as_slice(), sha2::Sha256::digest(client.as_bytes()).as_slice()].concat());
        let answer = json!({"authenticator_data": hex::encode(&auth), "client_data_json": hex::encode(&client), "signature": hex::encode(signature.to_der().as_bytes())});
        let grant: Value = serde_json::from_str(&oic_approval_web::passkey_grant(&request["body"].to_string(), &answer.to_string()).unwrap()).unwrap();
        let mut moved = grant.clone();
        moved["body"]["grant_id"] = json!("another-grant");
        assert_eq!(s.call("POST", "/v1/intents/two-taps/approvals", &approval, Some(moved)).await.0, StatusCode::FORBIDDEN, "a tap covers one grant only");
        s.ok("POST", "/v1/intents/two-taps/approvals", &approval, Some(grant)).await;
    }
    s.ok("POST", "/v1/intents/two-taps/submit", &console, None).await;
    s.control(&install, "solana", "two-taps-mined", "advance", None).await;
    let done = s.control(&install, "solana", "two-taps-final", "advance", None).await;
    assert_eq!(amount(&done["status"]["balances"][1]["beneficiary_balance"]), 1_234_567, "{done}");
}

/// Signer trust and governance proposals reach the running signers
/// (RFC 0001 §4.2): removing an administrator and lengthening the delay
/// narrow and go in force at the quorum; adding an approver then widens and
/// waits on the signers' own clock. A restart reopens the signers with the
/// configuration they put in force and keeps the scheduled change.
/// Verify: `cargo test -p oic-service-local-stack --test money_loop signer_trust`
#[tokio::test]
async fn signer_trust_proposals_reach_the_signers_and_survive_a_restart() {
    let install = Installation::new();
    let (admin, reader) = (install.token("administrator"), install.token("reader"));
    let s = Server::start(&install, false).await;
    let in_force = |catalog: &Value| serde_json::from_value::<oic_signer::SignerTrustConfig>(catalog["signer_trust_config"].clone()).unwrap();
    let genesis = in_force(&s.ok("GET", "/local/v1/catalog", &reader, None).await);
    let view = s.ok("GET", "/v1/signer-trust", &reader, None).await;
    assert_eq!(serde_json::from_value::<oic_signer::SignerTrustConfig>(view["current"].clone()).unwrap(), genesis);

    async fn adopt(s: &Server, admin: &str, config: &oic_signer::SignerTrustConfig) -> Value {
        let proposal = s.ok("POST", "/v1/signer-trust/proposals", admin, Some(serde_json::to_value(config).unwrap())).await;
        let approve = format!("/local/v1/configuration-proposals/{}/approve", proposal["proposal_id"].as_str().unwrap());
        s.ok("POST", &approve, admin, Some(json!({"credential_id": "local-admin-1"}))).await;
        s.ok("POST", &approve, admin, Some(json!({"credential_id": "local-admin-2"}))).await
    }
    let mut removed = genesis.successor().unwrap();
    removed.governance.approvers.clear();
    let done = adopt(&s, &admin, &removed).await;
    assert!(done["state"]["active"].is_object() && done["diff"]["direction"] == "narrowing", "{done}");
    let held = in_force(&s.ok("GET", "/local/v1/catalog", &reader, None).await);
    assert_eq!((held.config_epoch, held.governance.approvers.len()), (Epoch(2), 0), "the signers put it in force");

    let mut slower = held.successor().unwrap();
    slower.privilege_expansion_delay_seconds = 3_600;
    assert!(adopt(&s, &admin, &slower).await["state"]["active"].is_object(), "a longer delay narrows");
    let held = in_force(&s.ok("GET", "/local/v1/catalog", &reader, None).await);
    assert_eq!(held.config_epoch, Epoch(3));

    let mut wider = held.successor().unwrap();
    wider.governance.approvers.push(oic_approval_verifier::ApproverCredential {
        credential_id: CredentialId::unchecked("second-approver"),
        person_id: CredentialId::unchecked("second-approver"),
        verifying_key: SigningKey::from_bytes(&[5; 32]).verifying_key().into(),
        role: ApprovalRole::TreasuryApprover,
    });
    let scheduled = adopt(&s, &admin, &wider).await;
    assert!(scheduled["state"]["scheduled"].is_object(), "{scheduled}");
    assert_eq!(in_force(&s.ok("GET", "/local/v1/catalog", &reader, None).await).config_epoch, Epoch(3), "waits for the delay");

    drop(s);
    // Codex finding on PR #113: a stop after the signers put epochs 2 and
    // 3 in force but before the stack saved them leaves the genesis
    // configuration in signer-trust.json; the signers still reopen with
    // what they hold.
    std::fs::write(install.state.join("signer-trust.json"), serde_json::to_vec(&genesis).unwrap()).unwrap();
    let s = Server::start(&install, false).await;
    assert_eq!(in_force(&s.ok("GET", "/local/v1/catalog", &reader, None).await), held, "the signers reopen with what they put in force");
    let view = s.ok("GET", "/v1/signer-trust", &reader, None).await;
    assert_eq!(view["pending"].as_array().unwrap().iter().map(|p| p["proposal_id"].clone()).collect::<Vec<_>>(), vec![scheduled["proposal_id"].clone()]);
    assert_eq!(s.ok("GET", "/v1/signer-trust/proposals", &reader, None).await.as_array().unwrap().len(), 3);
    let store = oic_signer::FileTrustChangeStore::new(install.state.join("trust-changes-0.cbor"));
    let kept = oic_signer::TrustChangeStore::load(&store).unwrap();
    assert_eq!(kept.len(), 1, "the signer keeps the scheduled change across the restart");
    assert_eq!(kept[0].outcome.epoch, Epoch(4));
    // The signers reopen with the enrollment they put in force, which the
    // stack keeps beside the configuration.
    let held: MaterialEnrollment = serde_json::from_slice(&std::fs::read(install.state.join("signer-enrollment.json")).unwrap()).unwrap();
    assert_eq!(held.enrollment_epoch, Epoch(1));

    // CodeRabbit finding on PR #113: snapshots ahead of what a signer holds
    // (another signer took the scheduled configuration and a newer
    // enrollment, under a delay this one still waits out) do not block its
    // restart: it reopens with the older ones it holds.
    drop(s);
    let enrolled = held;
    let mut ahead: oic_signer::SignerTrustConfig = serde_json::from_value(scheduled["change"]["signer_trust"]["config"].clone()).unwrap();
    ahead.administrative_signatures = serde_json::from_value(scheduled["signatures"].clone()).unwrap();
    std::fs::write(install.state.join("signer-trust.json"), serde_json::to_vec(&ahead).unwrap()).unwrap();
    let keys: Value = serde_json::from_slice(&std::fs::read(install.state.join("development-admin-keys.json")).unwrap()).unwrap();
    let admins: Vec<(CredentialId, SigningKey)> = serde_json::from_value::<Vec<(CredentialId, [u8; 32])>>(keys["admins"].clone())
        .unwrap()
        .into_iter()
        .map(|(id, seed)| (id, SigningKey::from_bytes(&seed)))
        .collect();
    let mut newer = enrolled.clone();
    newer.enrollment_epoch = Epoch(2);
    let newer = oic_policy_kernel::sign_material_enrollment(newer, &admins).unwrap();
    std::fs::write(install.state.join("signer-enrollment.json"), serde_json::to_vec(&newer).unwrap()).unwrap();
    let s = Server::start(&install, false).await;
    assert_eq!(in_force(&s.ok("GET", "/local/v1/catalog", &reader, None).await).config_epoch, Epoch(3), "the signers reopen with the configuration they hold");
    let reopened: MaterialEnrollment = serde_json::from_slice(&std::fs::read(install.state.join("signer-enrollment.json")).unwrap()).unwrap();
    assert_eq!(reopened, enrolled, "and the enrollment they hold, saved again");
}

/// Admin roster proposals reach the D1 authority and the running signers
/// (RFC 0001 §4.2): removing an administrator narrows and goes in force on
/// both at the quorum, the removed administrator's signature is refused
/// from then on, and a restart reopens the signers with that roster.
/// Verify: `cargo test -p oic-service-local-stack --test money_loop admin_roster`
#[tokio::test]
async fn admin_roster_reaches_the_authority_and_signers_and_survives_a_restart() {
    let install = Installation::new();
    let (admin, reader) = (install.token("administrator"), install.token("reader"));
    let s = Server::start(&install, false).await;
    let held = |catalog: &Value| serde_json::from_value::<oic_signer::AdminRoster>(catalog["admin_roster"].clone()).unwrap();
    let genesis = held(&s.ok("GET", "/local/v1/catalog", &reader, None).await);
    let view = s.ok("GET", "/v1/admin-roster", &reader, None).await;
    assert_eq!(oic_signer::admin_roster_hash(&serde_json::from_value(view["current"].clone()).unwrap()).unwrap(), oic_signer::admin_roster_hash(&genesis).unwrap());

    let mut removed = genesis.successor().unwrap();
    removed.admin_keys.retain(|(id, _)| id.as_str() != "local-admin-3");
    let proposal = s.ok("POST", "/v1/admin-roster/proposals", &admin, Some(serde_json::to_value(&removed).unwrap())).await;
    assert_eq!(proposal["diff"]["direction"], "narrowing", "{proposal}");
    let approve = format!("/local/v1/configuration-proposals/{}/approve", proposal["proposal_id"].as_str().unwrap());
    s.ok("POST", &approve, &admin, Some(json!({"credential_id": "local-admin-1"}))).await;
    let done = s.ok("POST", &approve, &admin, Some(json!({"credential_id": "local-admin-2"}))).await;
    assert!(done["state"]["active"].is_object(), "{done}");
    let now = held(&s.ok("GET", "/local/v1/catalog", &reader, None).await);
    assert_eq!((now.roster_epoch, now.admin_keys.len()), (Epoch(2), 2), "the signers put it in force");
    let view = s.ok("GET", "/v1/admin-roster", &reader, None).await;
    assert_eq!(view["current"]["roster_epoch"], json!(2), "{view}");

    // local-admin-3 no longer counts, on a policy as on a roster.
    let catalog = s.ok("GET", "/local/v1/catalog", &reader, None).await;
    let mut policy = catalog["policy"].clone();
    policy["policy_epoch"] = json!(policy["policy_epoch"].as_u64().unwrap() + 1);
    policy["administrative_signatures"] = json!([]);
    let p = s.ok("POST", "/v1/policies/proposals", &admin, Some(policy)).await;
    let approve = format!("/local/v1/configuration-proposals/{}/approve", p["proposal_id"].as_str().unwrap());
    assert_eq!(s.call("POST", &approve, &admin, Some(json!({"credential_id": "local-admin-3"}))).await.0, StatusCode::FORBIDDEN);

    drop(s);
    let s = Server::start(&install, false).await;
    assert_eq!(held(&s.ok("GET", "/local/v1/catalog", &reader, None).await), now, "the signers reopen with the roster they put in force");
}

/// Codex finding on PR #113: when proposal B supersedes scheduled proposal
/// A in the API and the process stops before B reaches the signers, their
/// stores still hold A. After both are due, a restart must put B in force
/// on the signers, never A.
/// Verify: `cargo test -p oic-service-local-stack --test money_loop superseded_schedule`
#[tokio::test]
async fn superseded_schedule_never_reaches_the_signers_after_a_restart() {
    let install = Installation::new();
    let (admin, reader) = (install.token("administrator"), install.token("reader"));
    let s = Server::start(&install, false).await;
    let in_force = |catalog: &Value| serde_json::from_value::<oic_signer::SignerTrustConfig>(catalog["signer_trust_config"].clone()).unwrap();
    async fn adopt(s: &Server, admin: &str, config: &oic_signer::SignerTrustConfig) -> Value {
        let proposal = s.ok("POST", "/v1/signer-trust/proposals", admin, Some(serde_json::to_value(config).unwrap())).await;
        let approve = format!("/local/v1/configuration-proposals/{}/approve", proposal["proposal_id"].as_str().unwrap());
        s.ok("POST", &approve, admin, Some(json!({"credential_id": "local-admin-1"}))).await;
        s.ok("POST", &approve, admin, Some(json!({"credential_id": "local-admin-2"}))).await
    }
    // A must still be scheduled when B reaches its quorum; on a loaded
    // machine proposing and approving B took more than 2 seconds, A went in
    // force first and B was refused as stale.
    const DELAY: u64 = 10;
    let mut slower = in_force(&s.ok("GET", "/local/v1/catalog", &reader, None).await).successor().unwrap();
    slower.privilege_expansion_delay_seconds = DELAY;
    assert!(adopt(&s, &admin, &slower).await["state"]["active"].is_object(), "a longer delay narrows");
    let held = in_force(&s.ok("GET", "/local/v1/catalog", &reader, None).await);
    let with_approver = |id: &str, seed: u8| {
        let mut c = held.successor().unwrap();
        c.governance.approvers.push(oic_approval_verifier::ApproverCredential {
            credential_id: CredentialId::unchecked(id),
            person_id: CredentialId::unchecked(id),
            verifying_key: SigningKey::from_bytes(&[seed; 32]).verifying_key().into(),
            role: ApprovalRole::TreasuryApprover,
        });
        c
    };
    assert!(adopt(&s, &admin, &with_approver("approver-a", 6)).await["state"]["scheduled"].is_object());
    let stores: Vec<PathBuf> = (0..8).map(|i| install.state.join(format!("trust-changes-{i}.cbor"))).filter(|p| p.exists()).collect();
    assert!(!stores.is_empty());
    let before_b: Vec<Vec<u8>> = stores.iter().map(|p| fs::read(p).unwrap()).collect();
    assert!(adopt(&s, &admin, &with_approver("approver-b", 7)).await["state"]["scheduled"].is_object());
    drop(s);
    // The stop came before B reached the signers: their stores hold A.
    for (p, bytes) in stores.iter().zip(&before_b) {
        fs::write(p, bytes).unwrap();
    }
    tokio::time::sleep(Duration::from_secs(DELAY + 1)).await;

    let s = Server::start(&install, false).await;
    let names = |c: &oic_signer::SignerTrustConfig| c.governance.approvers.iter().map(|a| a.credential_id.to_string()).collect::<Vec<_>>();
    let now = in_force(&s.ok("GET", "/local/v1/catalog", &reader, None).await);
    assert!(!names(&now).contains(&"approver-a".to_string()), "the API rejected A: {:?}", names(&now));
    // B now waits its delay on the signers' own clock, then goes in force.
    tokio::time::sleep(Duration::from_secs(DELAY + 1)).await;
    s.ok("GET", "/local/v1/catalog", &reader, None).await;
    let now = in_force(&s.ok("GET", "/local/v1/catalog", &reader, None).await);
    assert_eq!(now.config_epoch, Epoch(held.config_epoch.0 + 1));
    assert!(names(&now).contains(&"approver-b".to_string()) && !names(&now).contains(&"approver-a".to_string()), "{:?}", names(&now));
}

/// One person's administrator key: a software security key.
struct Admin {
    key: p256::ecdsa::SigningKey,
    raw_id: Vec<u8>,
}
impl Admin {
    fn new(seed: u8) -> Self {
        Admin { key: p256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap(), raw_id: vec![seed; 20] }
    }
    fn credential_id(&self) -> String {
        use sha2::Digest as _;
        format!("admin-{}", &hex::encode(sha2::Sha256::digest(&self.raw_id))[..32])
    }
    fn on_roster(&self) -> Value {
        let sec1 = self.key.verifying_key().to_encoded_point(true);
        json!([self.credential_id(), {"web_authn": {
            "public_key_sec1": format!("0x{}", hex::encode(sec1.as_bytes())), "rp_id": PASSKEY_RP,
            "allowed_origins": [PASSKEY_ORIGIN], "backup_eligible": false,
        }}])
    }
    /// What the approver page posts for `change`: the hash it rebuilt from
    /// the record, signed by this key.
    fn sign(&self, change: &str) -> String {
        use base64::Engine as _;
        use p256::ecdsa::signature::Signer as _;
        use sha2::Digest as _;
        let card: Value = serde_json::from_str(&oic_approval_web::admin_request(change).unwrap()).unwrap();
        let challenge = hex::decode(card["signed_hash"].as_str().unwrap().trim_start_matches("0x")).unwrap();
        let client = json!({"type": "webauthn.get", "challenge": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(challenge), "origin": PASSKEY_ORIGIN, "crossOrigin": false}).to_string();
        let mut auth = sha2::Sha256::digest(PASSKEY_RP.as_bytes()).to_vec();
        auth.push(0x05);
        auth.extend_from_slice(&0u32.to_be_bytes());
        let mut signed = auth.clone();
        signed.extend_from_slice(&sha2::Sha256::digest(client.as_bytes()));
        let signature: p256::ecdsa::Signature = self.key.sign(&signed);
        let answer = json!({"authenticator_data": hex::encode(auth), "client_data_json": hex::encode(client), "signature": hex::encode(signature.to_der().as_bytes())});
        oic_approval_web::admin_signature(&self.credential_id(), &answer.to_string()).unwrap()
    }
}

/// The approver page's origin in front of a running stack.
struct Page(axum::Router);
impl Page {
    fn open(install: &Installation, s: &Server) -> Self {
        assert_eq!(install.handoff.file_name().unwrap(), "handoff");
        let origin = "http://127.0.0.1:8788".to_string();
        let install = install.handoff.parent().unwrap().to_path_buf();
        Page(oic_service_local_stack::approver::router(oic_service_local_stack::approver::ApproverOrigin { web: install.clone(), install, stack: s.url.clone(), origin, public_origin: None }).unwrap())
    }
    async fn send(&self, method: &str, path: &str, body: String) -> (StatusCode, String) {
        use tower::ServiceExt as _;
        let request = axum::http::Request::builder().method(method).uri(path).header("host", "127.0.0.1:8788").header("origin", "http://127.0.0.1:8788").body(axum::body::Body::from(body)).unwrap();
        let reply = self.0.clone().oneshot(request).await.unwrap();
        let status = StatusCode::from_u16(reply.status().as_u16()).unwrap();
        (status, String::from_utf8(axum::body::to_bytes(reply.into_body(), 1 << 22).await.unwrap().to_vec()).unwrap())
    }
    async fn waiting(&self) -> Vec<String> {
        let (status, body) = self.send("GET", "/api/admin/changes", String::new()).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        serde_json::from_str::<Vec<Value>>(&body).unwrap().iter().map(|c| c["proposal_id"].as_str().unwrap().to_string()).collect()
    }
    async fn sign(&self, id: &str, who: &Admin) -> (StatusCode, Value) {
        let (status, change) = self.send("GET", &format!("/api/admin/changes/{id}"), String::new()).await;
        assert_eq!(status, StatusCode::OK, "{change}");
        let (status, body) = self.send("POST", &format!("/api/admin/changes/{id}/signatures"), who.sign(&change)).await;
        (status, serde_json::from_str(&body).unwrap_or_else(|_| json!({ "raw": body })))
    }
}

/// Three people take the administrator keys over from the ones bootstrap
/// generated: they sign on the approver page's origin with the page's own
/// code, one signature is never a quorum, this host cannot sign any more,
/// and the wallet still restarts, pays, freezes and unfreezes.
/// Verify: `cargo test -p oic-service-local-stack --test money_loop people_take_over`
#[tokio::test]
async fn people_take_over_the_administrator_keys() {
    let install = Installation::new();
    let (admin, reader) = (install.token("administrator"), install.token("reader"));
    let people = [Admin::new(31), Admin::new(32), Admin::new(33)];
    let stranger = Admin::new(34);
    let body = |who: &[Admin]| Some(json!({"people": who.iter().map(Admin::on_roster).collect::<Vec<_>>()}));
    let s = Server::start(&install, false).await;
    let page = Page::open(&install, &s);
    let take_over = "/local/v1/admin-people";
    assert_eq!(s.call("POST", take_over, &reader, body(&people)).await.0, StatusCode::FORBIDDEN);
    assert_eq!(s.call("POST", take_over, &admin, body(&people[..2])).await.0, StatusCode::BAD_REQUEST, "nobody could replace a lost key");
    assert_eq!(s.ok("GET", take_over, &reader, None).await["server_signs"], json!(true));

    s.ok("POST", take_over, &admin, body(&people)).await;
    let mut rounds = 0;
    loop {
        let waiting = page.waiting().await;
        let Some(id) = waiting.first() else { break };
        rounds += 1;
        assert!(rounds < 20, "still waiting: {waiting:?}");
        assert_eq!(page.sign(id, &stranger).await.0, StatusCode::FORBIDDEN, "not an administrator");
        let refused = s.call("POST", &format!("/local/v1/configuration-proposals/{id}/approve"), &admin, Some(json!({"credential_id": "local-admin-1"}))).await;
        assert_eq!(refused.0, StatusCode::CONFLICT, "this host signs nothing for people: {}", refused.1);
        let (_, one) = page.sign(id, &people[rounds % 3]).await;
        assert_eq!(one["state"], json!("pending_approvals"), "one person is not a quorum: {one}");
        let (_, two) = page.sign(id, &people[(rounds + 1) % 3]).await;
        assert!(two["state"]["active"].is_object(), "{two}");
    }
    let now = s.ok("GET", take_over, &reader, None).await;
    assert_eq!(now["server_signs"], json!(false));
    let ids: Vec<&Value> = now["admin_keys"].as_array().unwrap().iter().map(|k| &k[0]).collect();
    assert_eq!(ids, people.iter().map(|p| json!(p.credential_id())).collect::<Vec<_>>().iter().collect::<Vec<_>>());
    drop(s);

    // Restarted from disk, where only the freeze responder's key is left.
    let s = Server::start(&install, false).await;
    let page = Page::open(&install, &s);
    let (status, roots) = page.send("GET", "/install/trust.json", String::new()).await;
    assert_eq!(status, StatusCode::OK, "{roots}");
    fs::write(install.handoff.join("trust.json"), roots).unwrap();
    let _ = prepare(&install, &s, "solana", "after-take-over").await;
    s.ok("POST", "/v1/intents/after-take-over/submit", &install.token("console"), None).await;
    s.control(&install, "solana", "mined", "advance", None).await;
    let paid = s.control(&install, "solana", "final", "advance", None).await;
    assert_eq!(amount(&paid["status"]["balances"][1]["beneficiary_balance"]), 1_234_567, "{paid}");

    // An address the people allow is payable after they also sign it into
    // the signers' enrollment, which is offered to them by itself.
    let catalog = s.ok("GET", "/local/v1/catalog", &reader, None).await;
    let mut payee: CounterpartyDestination = serde_json::from_value(catalog["destinations"][1].clone()).unwrap();
    payee.destination_id = DestinationId::unchecked("people-payee");
    payee.administrative_signatures.clear();
    s.ok("POST", "/v1/destinations/proposals", &admin, Some(serde_json::to_value(&payee).unwrap())).await;
    for step in ["the address", "the enrollment"] {
        let waiting = page.waiting().await;
        assert_eq!(waiting.len(), 1, "{step}");
        page.sign(&waiting[0], &people[0]).await;
        assert!(page.sign(&waiting[0], &people[2]).await.1["state"]["active"].is_object(), "{step}");
    }
    let listed = s.ok("GET", "/local/v1/catalog", &reader, None).await;
    assert!(listed["destinations"].as_array().unwrap().iter().any(|d| d["destination_id"] == "people-payee"), "{listed}");

    let frozen = s.ok("POST", "/local/v1/vaults/operating/freeze", &admin, Some(json!({"reason": "drill"}))).await;
    let lift = Some(json!({"at_commit_sequence": frozen["commit_sequence"]}));
    let request = s.ok("POST", "/local/v1/vaults/operating/unfreeze", &admin, lift.clone()).await;
    let id = request["proposal_id"].as_str().unwrap();
    assert_eq!(page.waiting().await, [id]);
    assert_eq!(page.sign(id, &people[0]).await.1["state"], json!("pending_approvals"));
    assert_eq!(page.sign(id, &people[0]).await.1["state"], json!("pending_approvals"), "the same person again counts once");
    assert!(page.sign(id, &people[1]).await.1["state"]["active"].is_object());
    assert_eq!(s.call("POST", "/local/v1/vaults/operating/unfreeze", &admin, lift).await.0, StatusCode::NOT_FOUND, "lifted");
    assert!(page.waiting().await.is_empty());
}

async fn assert_open_rejected(install: &Installation) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_oic-local-stack"))
        .arg("start")
        .arg("--state")
        .arg(&install.state)
        .args(["--listen", "127.0.0.1:0"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(!status.success(), "invalid durable state must fail startup");
            return;
        }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("invalid durable state started a server instead of refusing");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[test]
fn signer_ledger_restored_from_an_older_copy_refuses_to_start() {
    let install = Installation::new();
    let open = || oic_service_local_stack::Stack::open(&install.state, false, false);
    drop(open().unwrap());
    // Snapshot everything signer 0 keeps locally: its one-time-state ledger,
    // the ledger's sidecar mark, and its generation store. Restoring all
    // three together defeats every local check (the sidecar and the
    // signer's generation probe agree with the restored ledger).
    let files = ["ledger-0", "ledger-0.hwm", "generation-0.json"].map(|f| install.state.join(f));
    let snapshot = files.clone().map(|f| fs::read(f).unwrap());
    // Every start opens the signers again, which advances each ledger (the
    // generation fence) and the authority-held mark with it.
    drop(open().unwrap());
    for (f, bytes) in files.iter().zip(snapshot) {
        fs::write(f, bytes).unwrap();
    }
    let err = open().err().expect("a rolled-back signer ledger must not open");
    assert_eq!(err.code, ErrorCode::RecoveryRequired, "{}", err.detail);
}

/// CodeRabbit findings on PR #113: an install provisioned before signer
/// governance or before the admin roster (its signers bound that
/// configuration's hash) refuses to open
/// with a recovery instruction, and a malformed configuration is refused
/// rather than replaced by a new genesis.
/// Verify: `cargo test -p oic-service-local-stack --test money_loop earlier_trust_config`
#[test]
fn earlier_trust_config_refuses_to_open_and_malformed_is_invalid() {
    let install = Installation::new();
    let open = || oic_service_local_stack::Stack::open(&install.state, false, false);
    drop(open().unwrap());
    let path = install.state.join("provisioned.json");
    // provisioned.json is sealed at rest under the install's storage key.
    let key = oic_at_rest::AtRestKey::load(install.state.join("storage.key")).unwrap();
    const PURPOSE: &str = "OIC/AT_REST/local-provisioned/v1";
    let provisioned: Value = serde_json::from_slice(&oic_at_rest::open(&key, PURPOSE, &fs::read(&path).unwrap()).unwrap()).unwrap();
    let write = |v: &Value| fs::write(&path, oic_at_rest::seal(&key, PURPOSE, &serde_json::to_vec(v).unwrap()).unwrap()).unwrap();
    let mut earlier = provisioned.clone();
    earlier["trust_config"].as_object_mut().unwrap().remove("governance");
    write(&earlier);
    let err = open().err().expect("an install from before signer governance must not open");
    assert_eq!(err.code, ErrorCode::RecoveryRequired, "{}", err.detail);
    assert!(err.detail.contains("bootstrap.sh"), "{}", err.detail);
    // The shape with administrators in signer governance, before the
    // admin roster.
    let mut governed = provisioned.clone();
    governed["trust_config"]["governance"]["admin_keys"] = json!([]);
    fs::write(&path, serde_json::to_vec(&governed).unwrap()).unwrap();
    assert_eq!(open().err().expect("an install from before the admin roster must not open").code, ErrorCode::RecoveryRequired);
    let mut malformed = provisioned;
    malformed["trust_config"] = json!(false);
    write(&malformed);
    let err = open().err().expect("a malformed configuration must not open");
    assert!(err.detail.contains("trust_config"), "{}", err.detail);
}

/// Codex finding on PR #117: an install that saved its signer trust
/// configuration before the admin roster (administrators in the signer
/// governance, signed under the earlier encoding) refuses to open with a
/// recovery instruction instead of failing inside the signers.
/// Verify: `cargo test -p oic-service-local-stack --test money_loop signer_trust_saved_before`
#[test]
fn signer_trust_saved_before_the_admin_roster_refuses_to_open() {
    let install = Installation::new();
    let open = || oic_service_local_stack::Stack::open(&install.state, false, false);
    drop(open().unwrap());
    let file = install.state.join("signer-trust.json");
    let mut saved: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    saved["governance"]["admin_keys"] = json!([]);
    saved["governance"]["admin_quorum"] = json!(2);
    fs::write(&file, serde_json::to_vec(&saved).unwrap()).unwrap();
    let err = open().err().expect("a signer trust configuration saved before the admin roster must not open");
    assert_eq!(err.code, ErrorCode::RecoveryRequired, "{}", err.detail);
    assert!(err.detail.contains("bootstrap.sh"), "{}", err.detail);
}

/// Opening a state directory without provisioned.json gives advice that
/// matches what is in it: any store means restore, the key ceremony alone
/// means keep it and rerun bootstrap, nothing at all means bootstrap.
#[test]
fn unprovisioned_state_advice_matches_what_the_directory_holds() {
    use std::os::unix::fs::PermissionsExt;
    let advice = |files: &[&str]| {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        for f in files {
            fs::write(dir.path().join(f), b"{}").unwrap();
        }
        let err = oic_service_local_stack::Stack::open(dir.path(), false, false).err().expect("must not open");
        err.detail
    };
    for store in ["ledger-1", "generation-0.json", "evm-simulator.json", "secrets.json"] {
        let detail = advice(&[store, "key-ceremony.json"]);
        assert!(detail.contains("restore the complete state directory"), "{store}: {detail}");
    }
    let detail = advice(&["key-ceremony.json", "scan-anchors.json"]);
    assert!(detail.contains("keep this directory") && !detail.contains("delete this directory"), "{detail}");
    assert!(advice(&[]).contains("was never provisioned"));
}

/// Every state file that is not a simulated chain, byte for byte, with the
/// SQLite WAL folded in by the caller's checkpoint.
fn state_files(state: &std::path::Path) -> Vec<(String, Vec<u8>)> {
    let mut files: Vec<_> = fs::read_dir(state)
        .unwrap()
        .map(|e| e.unwrap())
        .filter(|e| e.file_type().unwrap().is_file())
        .map(|e| (e.file_name().to_string_lossy().into_owned(), fs::read(e.path()).unwrap()))
        // The simulators are the (public) chains themselves, not custody
        // stores: a destination on chain is public by construction.
        .filter(|(name, _)| !name.contains("simulator"))
        .collect();
    files.sort();
    files
}

/// `file: needle` for every needle a state file holds in plaintext.
fn leaks(state: &std::path::Path, needles: &[String]) -> Vec<String> {
    state_files(state)
        .into_iter()
        .flat_map(|(name, bytes)| {
            needles
                .iter()
                .filter(|n| bytes.windows(n.len()).any(|w| w == n.as_bytes()))
                .map(|n| format!("{name}: {n}"))
                .collect::<Vec<_>>()
        })
        .collect()
}

/// Turn a sealed installation back into the layout every installation had
/// before audit 0001-19: the same files, plaintext, and no storage.key.
fn unseal_to_legacy(state: &std::path::Path) {
    let key = oic_at_rest::AtRestKey::load(state.join("storage.key")).unwrap();
    for (name, purpose) in [
        ("provisioned.json", "OIC/AT_REST/local-provisioned/v1"),
        ("authority.json", oic_authorization_state::SEALED_SNAPSHOT_PURPOSE),
        ("operations.json", oic_service_reconciler::SEALED_OPERATIONS_SNAPSHOT_PURPOSE),
    ] {
        let path = state.join(name);
        fs::write(&path, oic_at_rest::open(&key, purpose, &fs::read(&path).unwrap()).unwrap()).unwrap();
    }
    for (name, purpose) in [
        ("coordinator.jsonl", oic_service_coordinator::SEALED_OPERATIONS_PURPOSE),
        ("submissions.jsonl", oic_service_broadcaster::SEALED_SUBMISSIONS_PURPOSE),
    ] {
        let path = state.join(name);
        let mut plain = Vec::new();
        for line in fs::read(&path).unwrap().split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
            plain.extend(oic_at_rest::open_line(&key, purpose, line).unwrap());
            plain.push(b'\n');
        }
        fs::write(&path, plain).unwrap();
    }
    let db = rusqlite::Connection::open(state.join("api.sqlite")).unwrap();
    for table in ["api_intents", "api_records"] {
        let rows: Vec<(i64, String)> = db
            .prepare(&format!("SELECT rowid, body FROM {table}"))
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        for (rowid, body) in rows {
            // A sealed row holds [id, body]; its key is a tag of the id.
            let (id, plain): (String, String) =
                serde_json::from_slice(&oic_at_rest::open_line(&key, oic_service_api::SEALED_BODY_PURPOSE, body.as_bytes()).unwrap()).unwrap();
            db.execute(&format!("UPDATE {table} SET id=?1, body=?2 WHERE rowid=?3"), rusqlite::params![id, plain, rowid]).unwrap();
        }
    }
    db.execute_batch("DELETE FROM api_index; PRAGMA wal_checkpoint(TRUNCATE);").unwrap();
    drop(db);
    fs::remove_file(state.join("storage.key")).unwrap();
}

fn seal_state(install: &Installation) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_oic-local-stack"))
        .args(["seal-state", "--state"])
        .arg(&install.state)
        .output()
        .unwrap();
    assert!(output.status.success(), "seal-state: {}", String::from_utf8_lossy(&output.stderr));
    serde_json::from_slice(&output.stdout).unwrap()
}

/// Audit 0001-19: no local-stack store holds Class C data (intents,
/// candidates, destinations) in plaintext; an installation from before
/// sealing is refused at startup, sealed once by `seal-state`, and keeps
/// its payments. Control: the same sweep finds every needle in the legacy
/// plaintext layout, so a sweep that finds nothing is meaningful.
#[tokio::test(flavor = "multi_thread")]
async fn existing_plaintext_install_is_migrated_once_and_holds_no_class_c_plaintext() {
    let install = Installation::new();
    let s = Server::start(&install, false).await;
    let id = "class-c-sweep-evm";
    prepare(&install, &s, "evm", id).await;
    let issued_json = s.ok("POST", &format!("/v1/intents/{id}/submit"), &install.token("console"), None).await;
    let issued: IntentRecord = serde_json::from_value(issued_json.clone()).unwrap();
    let catalog = s.ok("GET", "/local/v1/catalog", &install.token("reader"), None).await;
    drop(s);
    // The destination prepare() paid, as the catalog serializes it.
    let destination = catalog["destinations"][chain_index("evm")]["address"].as_str().unwrap().to_string();
    let tx = issued_json["issuance"]["signed"]["signed"]["chain_tx_id"].as_str().unwrap().to_string();
    let needles = vec![id.to_string(), destination, tx];

    assert_eq!(leaks(&install.state, &needles), Vec::<String>::new(), "a sealed install leaks Class C");

    unseal_to_legacy(&install.state);
    // A legacy process stopped between writing a snapshot temporary and
    // renaming it (Codex finding on PR #112): the authority store's
    // `<path>.tmp` and the reconciler's tempfile `.tmpXXXXXX` each hold a
    // whole plaintext snapshot.
    let interrupted = [("authority.json", "authority.json.tmp"), ("authority.json.hwm", "authority.json.hwm.tmp"), ("operations.json", ".tmpQx7Zk2")];
    for (store, temporary) in interrupted {
        fs::copy(install.state.join(store), install.state.join(temporary)).unwrap();
    }
    let legacy = leaks(&install.state, &needles);
    for store in ["provisioned.json", "api.sqlite", "coordinator.jsonl", "submissions.jsonl", "authority.json.tmp"] {
        assert!(legacy.iter().any(|l| l.starts_with(&format!("{store}: "))), "control: {store} missing from {legacy:?}");
    }
    let refused = oic_service_local_stack::Stack::open(&install.state, false, false).err().expect("a plaintext install must not open");
    assert_eq!(refused.code, ErrorCode::RecoveryRequired);
    assert!(refused.detail.contains("seal-state"), "{}", refused.detail);

    // A testnet bootstrap retried before sealing set its first attempt aside
    // with plaintext stores (Codex review on PR #112): seal-state refuses,
    // names it and changes nothing until the operator moves it away.
    let archive = install.state.join("incomplete-bootstrap-1700000000");
    fs::create_dir_all(archive.join("handoff")).unwrap();
    fs::copy(install.state.join("provisioned.json"), archive.join("provisioned.json")).unwrap();
    let refused = Command::new(env!("CARGO_BIN_EXE_oic-local-stack")).args(["seal-state", "--state"]).arg(&install.state).output().unwrap();
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(!refused.status.success() && stderr.contains("incomplete-bootstrap-1700000000") && stderr.contains("move it out of the state directory"), "{stderr}");
    assert!(!install.state.join("storage.key").exists(), "a refused migration created the key");
    assert!(install.state.join("authority.json.tmp").exists(), "a refused migration removed a temporary");
    fs::remove_dir_all(&archive).unwrap();

    let report = seal_state(&install);
    assert_eq!(report["created_key"], true, "{report}");
    assert!(report["sealed_api_records"].as_u64().unwrap() > 0, "{report}");
    let sealed: Vec<&str> = report["sealed_files"].as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect();
    assert_eq!(sealed, ["provisioned.json", "authority.json", "operations.json", "coordinator.jsonl", "submissions.jsonl"], "{report}");
    assert_eq!(report["removed_temporaries"], json!([".tmpQx7Zk2", "authority.json.hwm.tmp", "authority.json.tmp"]), "{report}");
    for (_, temporary) in interrupted {
        assert!(!install.state.join(temporary).exists(), "{temporary} survived the migration");
    }
    assert_eq!(leaks(&install.state, &needles), Vec::<String>::new(), "the migration left Class C plaintext");

    let again = seal_state(&install);
    assert_eq!(again, json!({"created_key": false, "sealed_files": [], "sealed_api_records": 0, "removed_temporaries": []}));

    let s = Server::start(&install, false).await;
    let reread: IntentRecord = serde_json::from_value(
        s.ok("POST", &format!("/v1/intents/{id}/submit"), &install.token("console"), None).await,
    )
    .unwrap();
    assert_eq!(reread.issuance, issued.issuance, "the sealed install rebroadcasts the identical stored bytes");
}

// ---------------------------------------------------------------------------
// Super wallet users on the local stack (FROST Ed25519). Not audited; never
// use with real funds.
// ---------------------------------------------------------------------------

const PASSKEY_RP: &str = "wallet.singularity.example";
const PASSKEY_ORIGIN: &str = "https://wallet.singularity.example";

fn user_root() -> oic_crypto_provider::RootId {
    oic_crypto_provider::RootId::from_canonical_address("0x1111111111111111111111111111111111111111").unwrap()
}

fn user_share() -> oic_crypto_provider_frost_ed25519::user_share::UserShareKey {
    oic_crypto_provider_frost_ed25519::user_share::UserShareKey::derive(&user_root(), &oic_crypto_provider::ShareSecret::from_prf_output([9; 32])).unwrap()
}

fn passkey() -> p256::ecdsa::SigningKey {
    p256::ecdsa::SigningKey::from_slice(&[7; 32]).unwrap()
}

/// A WebAuthn assertion by [`passkey`] over `statement`.
fn passkey_assertion(statement: &Hash32) -> Bytes {
    use base64::Engine as _;
    use p256::ecdsa::signature::Signer as _;
    use sha2::Digest as _;
    let mut auth = sha2::Sha256::digest(PASSKEY_RP.as_bytes()).to_vec();
    auth.push(0x05);
    auth.extend_from_slice(&1u32.to_be_bytes());
    let client = serde_json::to_vec(&json!({
        "type": "webauthn.get",
        "challenge": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(statement.0),
        "origin": PASSKEY_ORIGIN,
        "crossOrigin": false,
    }))
    .unwrap();
    let mut signed = auth.clone();
    signed.extend_from_slice(&sha2::Sha256::digest(&client));
    let signature: p256::ecdsa::Signature = passkey().sign(&signed);
    let der = signature.to_der();
    Bytes(oic_webauthn::encode_assertion(oic_webauthn::Assertion { authenticator_data: &auth, client_data_json: &client, signature: der.as_bytes() }).unwrap())
}

/// The device's own envelope verifier, from what a client can read: the
/// handoff's trust.json, the catalog's authority key, the approver's public
/// key and the material enrollment `POST /local/v1/users/{root}/wallet`
/// returned.
fn device_verifier(install: &Installation, catalog: &Value, enrollment: &MaterialEnrollment) -> oic_signer::PolicyVerifier {
    let t: Value = serde_json::from_slice(&fs::read(install.handoff.join("trust.json")).unwrap()).unwrap();
    let key = |hex_str: &str| VerifyingKey::from_bytes(&hex::decode(hex_str).unwrap().try_into().unwrap()).unwrap();
    let admin_keys = t["admin_keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| (serde_json::from_value(v["credential_id"].clone()).unwrap(), key(v["public_key_hex"].as_str().unwrap()).into()))
        .collect();
    let trust_config: oic_signer::SignerTrustConfig = serde_json::from_value(catalog["signer_trust_config"].clone()).unwrap();
    let admin_roster: oic_signer::AdminRoster = serde_json::from_value(catalog["admin_roster"].clone()).unwrap();
    // The catalog's signed roster and governance must be the ones handed
    // off out of band.
    assert_eq!((admin_roster.admin_keys.clone(), admin_roster.admin_quorum), (admin_keys, 2));
    assert_eq!(
        trust_config.governance,
        oic_signer::SignerGovernance {
            authority_key_id: KeyId::unchecked("local-d1-authority"),
            authority_pubkey: key(catalog["authority_verifying_key"].as_str().unwrap()),
            approvers: vec![oic_approval_verifier::ApproverCredential {
                credential_id: CredentialId::unchecked("independent-approver"),
                person_id: CredentialId::unchecked("independent-approver"),
                verifying_key: install.key.verifying_key().into(),
                role: ApprovalRole::TreasuryApprover,
            }],
        }
    );
    let roots = oic_signer::TrustRoots {
        admin_roster,
        trust_config,
        enrolled_materials: Some(enrollment.clone()),
        max_clock_skew_seconds: 30,
    };
    let adapter: Arc<dyn ChainAdapter> = Arc::new(oic_adapter_solana::SolanaAdapter);
    oic_signer::PolicyVerifier::new(
        serde_json::from_value(catalog["institution_id"].clone()).unwrap(),
        serde_json::from_value(catalog["environment_id"].clone()).unwrap(),
        roots,
        BTreeMap::from([(adapter.manifest().adapter_id, adapter)]),
    )
    .unwrap()
}

/// The user's device: polls `GET /v1/users/{root}/sessions` with the console
/// bearer and answers every step with its own `UserSignerEndpoint` (it holds
/// `a_u`; the stack never does) until `stop` is set.
fn spawn_device(
    url: String,
    token: String,
    endpoint: Arc<oic_service_coordinator::UserSignerEndpoint>,
    stop: Arc<std::sync::atomic::AtomicBool>,
) -> tokio::task::JoinHandle<()> {
    use oic_service_api::{PendingUserStep, UserReply, UserStep};
    use oic_service_coordinator::SignerEndpoint as _;
    tokio::spawn(async move {
        let client = Client::builder().timeout(Duration::from_secs(15)).build().unwrap();
        let root = user_root().to_hex();
        while !stop.load(std::sync::atomic::Ordering::Acquire) {
            let pending = client.get(format!("{url}/v1/users/{root}/sessions")).bearer_auth(&token).send().await.unwrap();
            assert_eq!(pending.status(), StatusCode::OK);
            for p in pending.json::<Vec<PendingUserStep>>().await.unwrap() {
                let reply = match p.step {
                    UserStep::Open { envelope, materials, now, statement } => match endpoint.open_session(&envelope, &materials, now) {
                        Ok(oic_crypto_provider::ProtocolStep::Send(m)) if m.len() == 1 => {
                            UserReply::Opened { round1: (&m[0]).into(), assertion: Some(passkey_assertion(&statement)) }
                        }
                        Ok(_) => UserReply::Refused { error: OicError::internal("unexpected open step") },
                        Err(error) => UserReply::Refused { error },
                    },
                    UserStep::Release { messages, release_receipt, now } => {
                        let fed = messages.into_iter().try_for_each(|m| endpoint.receive(&p.session_id, &m.into()).map(|_| ()));
                        match fed.and_then(|()| endpoint.release(&p.session_id, &release_receipt, now)) {
                            Ok(steps) => match steps.into_iter().find_map(|s| match s {
                                oic_crypto_provider::ProtocolStep::Share(share) => Some(share),
                                _ => None,
                            }) {
                                Some(share) => UserReply::Released { share },
                                None => UserReply::Refused { error: OicError::internal("no share on release") },
                            },
                            Err(error) => UserReply::Refused { error },
                        }
                    }
                    UserStep::Abort => {
                        let _ = endpoint.abort(&p.session_id);
                        UserReply::Aborted
                    }
                };
                let answered = client.post(format!("{url}/v1/users/{root}/sessions/{}", p.session_id)).bearer_auth(&token).json(&reply).send().await.unwrap();
                assert_eq!(answered.status(), StatusCode::OK, "{}", answered.text().await.unwrap());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
}

/// Create, approve (independent verifier) and submit intent `id` paying
/// 1_234_567 lamports from the user's wallet to the Solana beneficiary while
/// the device answers the user side; returns the issued record.
async fn pay_from_user_wallet(install: &Installation, s: &Server, wallet: &ChainWallet, device: Arc<oic_service_coordinator::UserSignerEndpoint>, id: &str) -> IntentRecord {
    let token = install.token("console");
    let c = s.ok("GET", "/local/v1/catalog", &token, None).await;
    let dest: CounterpartyDestination = serde_json::from_value(c["destinations"][1].clone()).unwrap();
    let asset: Asset = serde_json::from_value(c["assets"][1].clone()).unwrap();
    let intent = Intent {
        schema_version: 1,
        intent_id: IntentId::unchecked(id),
        institution_id: serde_json::from_value(c["institution_id"].clone()).unwrap(),
        environment_id: serde_json::from_value(c["environment_id"].clone()).unwrap(),
        vault_id: wallet.vault_id.clone(),
        chain_wallet_id: wallet.chain_wallet_id.clone(),
        chain_profile_id: wallet.chain_profile_id.clone(),
        operation: IntentOperation::AssetTransfer {
            asset_id: asset.asset_id,
            amount_base_units: Amount(1_234_567),
            destination_id: dest.destination_id,
            destination_version: dest.version,
        },
        constraints: IntentConstraints { max_network_fee_base_units: Amount(20_000), approval_mode: ApprovalMode::ExactCandidate, maximum_successful_payments: 1 },
        purpose: OperationPurpose::Settlement,
        external_reference: format!("super-wallet-{id}"),
        proposer_credential_id: serde_json::from_value(c["proposer_credential_id"].clone()).unwrap(),
        created_at: SystemClock.now(),
    };
    // One idempotency key per intent (`Server::call` keys by path).
    let created = s.client.post(format!("{}/v1/intents", s.url)).bearer_auth(&token).header("idempotency-key", id).json(&intent).send().await.unwrap();
    assert_eq!(created.status(), StatusCode::OK, "{}", created.text().await.unwrap());
    let package: ApprovalPackage = serde_json::from_value(s.ok("GET", &format!("/v1/intents/{id}/preview"), &install.token("approval"), None).await).unwrap();
    let verifier = install.verifier();
    let now = SystemClock.now();
    let display = verifier.render(&inputs(&package), now).unwrap();
    let grant = verifier
        .approve(
            &display,
            &inputs(&package),
            (CredentialId::unchecked("independent-approver"), ApprovalRole::TreasuryApprover, &install.key),
            GrantId::unchecked(format!("grant-{id}")),
            now,
            120,
        )
        .unwrap();
    s.ok("POST", &format!("/v1/intents/{id}/approvals"), &install.token("approval"), Some(serde_json::to_value(&grant).unwrap())).await;
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let task = spawn_device(s.url.clone(), token.clone(), device, stop.clone());
    let (status, body) = s.call("POST", &format!("/v1/intents/{id}/submit"), &token, None).await;
    stop.store(true, std::sync::atomic::Ordering::Release);
    task.await.unwrap();
    assert_eq!(status, StatusCode::OK, "{body}");
    serde_json::from_value(body).unwrap()
}

/// A running `oic-local-stack` serves super wallet users end to end on its
/// FROST 2-of-3 Solana key, over HTTP only (not audited; never use with real
/// funds): enroll the user, register its passkey, enroll and activate the
/// wallet at `X_u`, enroll the user key and wallet in the signers' material
/// enrollment, fund it, and pay from it with the Rust device answering the
/// user side; the signature verifies under `X_u` and the beneficiary is paid
/// after finality. After a restart the user key still signs.
///
/// Verify: `cargo test -p oic-service-local-stack --test money_loop super_wallet`
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn super_wallet_user_enrolls_and_pays_over_http_and_survives_a_restart() {
    use oic_service_api::{EnrolledUser, PasskeyRegistration, UserNetwork};
    let install = Installation::new();
    let s = Server::start(&install, false).await;
    let first_enrollment = fs::read(install.state.join("signer-enrollment.json")).unwrap();
    // Every user step below runs with the console's bearer only.
    let console = install.token("console");
    let handoff: Value = serde_json::from_slice(&fs::read(install.handoff.join("console.json")).unwrap()).unwrap();
    assert_eq!(handoff["scopes"], json!(["read", "propose", "propose_for_members", "submit", "manage_users"]));
    let catalog = s.ok("GET", "/local/v1/catalog", &console, None).await;
    let network: KeyDescriptor = serde_json::from_value(catalog["keys"][1].clone()).unwrap();
    let profile: ChainProfile = serde_json::from_value(catalog["profiles"][1].clone()).unwrap();
    let root = user_root();

    // 1. The network's validators and their identity keys.
    let user_network: UserNetwork = serde_json::from_value(s.ok("GET", &format!("/v1/user-networks/{}", network.key_id), &console, None).await).unwrap();
    assert_eq!((user_network.committee.len(), user_network.validator_identities.len(), user_network.threshold), (3, 3, 2));
    // 2. Enroll the user (manage_users; a read-only bearer is refused).
    let registration = user_share().register(&root, &mut rand::rngs::OsRng).unwrap();
    let body = json!({ "network_key_id": network.key_id, "registration": registration });
    assert_eq!(s.call("POST", "/v1/users", &install.token("reader"), Some(body.clone())).await.0, StatusCode::FORBIDDEN);
    let enrolled: EnrolledUser = serde_json::from_value(s.ok("POST", "/v1/users", &console, Some(body)).await).unwrap();
    // 3. Register the passkey.
    let sec1 = passkey().verifying_key().to_encoded_point(true).as_bytes().to_vec();
    let passkey = PasskeyRegistration { public_key_sec1: Bytes(sec1), rp_id: PASSKEY_RP.into(), allowed_origins: vec![PASSKEY_ORIGIN.into()], signature: None };
    s.ok("POST", &format!("/v1/users/{root}/passkeys"), &console, Some(serde_json::to_value(passkey).unwrap())).await;
    // 4. One call enrolls and activates the wallet at X_u and adds it and
    // the user key to every signer's material enrollment; a repeat returns
    // the same wallet.
    let path = format!("/local/v1/users/{root}/wallet");
    assert_eq!(s.call("POST", &path, &install.token("reader"), None).await.0, StatusCode::FORBIDDEN);
    let reply = s.ok("POST", &path, &console, None).await;
    assert_eq!(reply.as_object().unwrap().keys().collect::<Vec<_>>(), vec!["material_enrollment", "signers_activate_at", "wallet"]);
    assert_eq!(reply["signers_activate_at"], Value::Null, "the install's signers set no expansion delay, so they hold it in force");
    let wallet: ChainWallet = serde_json::from_value(reply["wallet"].clone()).unwrap();
    let enrollment: MaterialEnrollment = serde_json::from_value(reply["material_enrollment"].clone()).unwrap();
    let key = enrolled.key.clone();
    let (address, address_display) = oic_adapter_solana::SolanaAdapter.derive_address(&key.public_key).unwrap();
    assert_eq!(address.as_slice(), enrolled.view.address_key.as_slice(), "the Solana address is X_u");
    let expected = ChainWallet {
        chain_wallet_id: ChainWalletId::unchecked(format!("sw-user-wallet-{}", root.to_hex())),
        vault_id: VaultId::unchecked("operating"),
        chain_profile_id: profile.chain_profile_id.clone(),
        network_id: profile.network_id.clone(),
        key_id: key.key_id.clone(),
        key_epoch: key.key_epoch,
        address,
        address_display,
        active: true,
    };
    assert_eq!(wallet, expected);
    assert_eq!(serde_json::from_value::<ChainWallet>(s.ok("GET", &format!("/v1/wallets/{}", wallet.chain_wallet_id), &console, None).await).unwrap(), wallet);
    assert!(enrollment.keys.contains(&oic_policy_kernel::key_descriptor_hash(&key).unwrap()));
    assert!(enrollment.wallets.contains(&oic_policy_kernel::chain_wallet_hash(&wallet).unwrap()));
    assert_eq!(s.ok("POST", &path, &console, None).await, reply, "repeating the call changes nothing");
    // The API store keeps the same enrollment, so a token proposal builds on
    // it (with the user key and wallet) rather than on an older epoch.
    let stored = s.ok("GET", "/v1/material-enrollment", &install.token("administrator"), None).await;
    assert_eq!(serde_json::from_value::<MaterialEnrollment>(stored).unwrap(), enrollment);
    // 7. Fund X_u.
    let to = format!("0x{}", hex::encode(wallet.address.as_slice()));
    s.ok("POST", "/local/v1/controls", &install.token("operator"), Some(json!({"id":"fund-user","chain":"solana","action":"receive","amount":"200000000","to":to}))).await;
    s.control(&install, "solana", "fund-user-final", "advance", None).await;
    s.control(&install, "solana", "fund-user-final-next", "advance", None).await;
    // The reconciler watches X_u, so the deposit reaches the journal.
    let held = s.ok("GET", &format!("/v1/wallets/{}/balances", wallet.chain_wallet_id), &console, None).await;
    let native = held["balances"].as_array().unwrap().iter().find(|b| b["asset_id"] == catalog["assets"][1]["asset_id"]).expect("native holdings");
    assert_eq!(amount(&native["settled"]), 200_000_000);
    // The console's read models list the wallet and its holdings, so it can send from it.
    let listed = s.ok("GET", "/local/v1/catalog", &console, None).await;
    let ids: Vec<&Value> = listed["wallets"].as_array().unwrap().iter().map(|w| &w["chain_wallet_id"]).collect();
    assert_eq!((ids[0], ids[1]), (&catalog["wallets"][0]["chain_wallet_id"], &catalog["wallets"][1]["chain_wallet_id"]), "provisioned wallets stay first");
    assert!(ids.contains(&&json!(wallet.chain_wallet_id)));
    let status = s.status(&install).await;
    let mine = status["balances"].as_array().unwrap().iter().find(|b| b["holdings"]["chain_wallet_id"] == json!(wallet.chain_wallet_id)).expect("status lists the user wallet");
    assert_eq!((mine["chain"].as_str(), amount(&mine["wallet_balance"]), amount(&mine["holdings"]["available"])), (Some("solana"), 200_000_000, 200_000_000));

    // 8. Pay from the user's wallet with the device answering the user side.
    let device = |view| {
        let signer = oic_crypto_provider_frost_ed25519::user_share::FrostEd25519UserSigner::new(user_share(), view, Box::new(rand::rngs::OsRng)).unwrap();
        Arc::new(oic_service_coordinator::UserSignerEndpoint::new(
            signer,
            device_verifier(&install, &catalog, &enrollment),
            Arc::new(oic_one_time_state_ledger::InMemoryLedger::new()),
            None,
        ))
    };
    let live: EnrolledUser = serde_json::from_value(s.ok("GET", &format!("/v1/users/{root}"), &console, None).await).unwrap();
    assert_eq!(live.validator_identities, user_network.validator_identities);
    let issued = pay_from_user_wallet(&install, &s, &wallet, device(live.view.clone()), "user-pay-1").await;
    verify_native(&issued, "solana");
    let co_sign = &issued.issuance.as_ref().unwrap().co_sign;
    assert!(matches!(co_sign, Some(oic_service_coordinator::UserCoSign::Ed25519 { record, .. }) if record.entries.len() == 2), "{co_sign:?}");
    s.control(&install, "solana", "user-pay-1-final", "advance", None).await;
    let settled = s.control(&install, "solana", "user-pay-1-final-next", "advance", None).await;
    assert_eq!(amount(&settled["status"]["balances"][1]["beneficiary_balance"]), 1_234_567);

    // After a restart every signer reloads the user key and the enrollment,
    // even after a stop before the stack saved the enrollment the signers
    // put in force (Codex finding on PR #113): the saved one is the first.
    drop(s);
    fs::write(install.state.join("signer-enrollment.json"), first_enrollment).unwrap();
    let s = Server::start(&install, false).await;
    let live: EnrolledUser = serde_json::from_value(s.ok("GET", &format!("/v1/users/{root}"), &install.token("reader"), None).await).unwrap();
    assert_eq!(live.view.address_key, enrolled.view.address_key);
    let issued = pay_from_user_wallet(&install, &s, &wallet, device(live.view), "user-pay-2").await;
    verify_native(&issued, "solana");
    s.control(&install, "solana", "user-pay-2-final", "advance", None).await;
    let settled = s.control(&install, "solana", "user-pay-2-final-next", "advance", None).await;
    assert_eq!(amount(&settled["status"]["balances"][1]["beneficiary_balance"]), 2 * 1_234_567);
}

/// CodeRabbit finding on PR #113: when the development admins no longer
/// make up the admin roster's quorum (an outside administrator now holds it
/// with local-admin-3), the wallet route refuses before the wallet goes
/// active, so no active wallet is left without deposit monitoring.
/// Verify: `cargo test -p oic-service-local-stack --test money_loop super_wallet_refused`
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn super_wallet_refused_by_the_signer_quorum_leaves_no_active_wallet() {
    use oic_service_api::EnrolledUser;
    let install = Installation::new();
    let s = Server::start(&install, false).await;
    let (admin, console, reader) = (install.token("administrator"), install.token("console"), install.token("reader"));
    let catalog = s.ok("GET", "/local/v1/catalog", &console, None).await;
    let network: KeyDescriptor = serde_json::from_value(catalog["keys"][1].clone()).unwrap();
    let root = user_root();
    let registration = user_share().register(&root, &mut rand::rngs::OsRng).unwrap();
    let _: EnrolledUser =
        serde_json::from_value(s.ok("POST", "/v1/users", &console, Some(json!({ "network_key_id": network.key_id, "registration": registration }))).await).unwrap();

    let outsider = (CredentialId::unchecked("outside-admin"), SigningKey::from_bytes(&[11; 32]));
    let approve = |proposal: Value, local: &'static [&'static str], outside: bool| {
        let (s, admin, outsider) = (&s, admin.clone(), outsider.clone());
        async move {
            let id = proposal["proposal_id"].as_str().unwrap().to_string();
            let mut last = proposal.clone();
            // The outside administrator signs first: the local ones may
            // already make up a quorum.
            if outside {
                let hash: Hash32 = serde_json::from_value(proposal["signed_hash"].clone()).unwrap();
                let signature = CredentialSignature {
                    credential_id: outsider.0.clone(),
                    signature: SignatureBytes { scheme: SchemeId::Ed25519Pure, bytes: Bytes(ed25519_dalek::Signer::sign(&outsider.1, &hash.0).to_bytes().to_vec()) },
                };
                last = s.ok("POST", &format!("/v1/configuration-proposals/{id}/approvals"), &admin, Some(serde_json::to_value(signature).unwrap())).await;
            }
            for c in local {
                last = s.ok("POST", &format!("/local/v1/configuration-proposals/{id}/approve"), &admin, Some(json!({ "credential_id": c }))).await;
            }
            assert!(last["state"]["active"].is_object(), "{last}");
        }
    };
    let in_force = || async { serde_json::from_value::<oic_signer::AdminRoster>(s.ok("GET", "/v1/admin-roster", &reader, None).await["current"].clone()).unwrap() };
    // The outside administrator joins the admin roster.
    let mut joined = in_force().await.successor().unwrap();
    joined.admin_keys.push((outsider.0.clone(), outsider.1.verifying_key().into()));
    approve(s.ok("POST", "/v1/admin-roster/proposals", &admin, Some(serde_json::to_value(&joined).unwrap())).await, &["local-admin-1", "local-admin-2"], false).await;
    // It signs the enrollment, the policy, the signer trust configuration
    // and every destination with local-admin-3, so it and local-admin-3
    // alone can make up the roster.
    let resign = s.ok("POST", "/v1/material-enrollment/proposals", &admin, Some(json!({ "min_signatures": 3 }))).await;
    approve(resign, &["local-admin-1", "local-admin-3"], true).await;
    let mut policy = s.ok("GET", "/local/v1/catalog", &reader, None).await["policy"].clone();
    policy["policy_epoch"] = json!(policy["policy_epoch"].as_u64().unwrap() + 1);
    policy["administrative_signatures"] = json!([]);
    approve(s.ok("POST", "/v1/policies/proposals", &admin, Some(policy)).await, &["local-admin-3"], true).await;
    let resign = s.ok("POST", "/v1/signer-trust/resign", &admin, Some(json!({ "min_signatures": 3 }))).await;
    approve(resign, &["local-admin-1", "local-admin-3"], true).await;
    for d in catalog["destinations"].as_array().unwrap() {
        let resign = s.ok("POST", "/v1/destinations/resign", &admin, Some(json!({ "destination_id": d["destination_id"], "min_signatures": 3 }))).await;
        approve(resign, &["local-admin-1", "local-admin-3"], true).await;
    }
    let mut narrowed = in_force().await.successor().unwrap();
    narrowed.admin_keys.retain(|(id, _)| id.as_str() == "local-admin-3" || *id == outsider.0);
    approve(s.ok("POST", "/v1/admin-roster/proposals", &admin, Some(serde_json::to_value(&narrowed).unwrap())).await, &["local-admin-3"], true).await;
    assert_eq!(in_force().await.admin_keys.len(), 2);

    let (status, body) = s.call("POST", &format!("/local/v1/users/{root}/wallet"), &console, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let wallet = format!("/v1/wallets/sw-user-wallet-{}", root.to_hex());
    let (status, body) = s.call("GET", &wallet, &reader, None).await;
    assert!(status == StatusCode::NOT_FOUND || body["active"] == json!(false), "the refusal left the wallet active: {body}");
}

/// CodeRabbit findings on PR #113: under a signer privilege expansion
/// delay the wallet route reports when the signers put the wider
/// enrollment in force (deposits are monitored meanwhile), and a repeat
/// after a call that stopped before `material-enrollment.json` took the
/// enrollment finishes that write.
/// Verify: `cargo test -p oic-service-local-stack --test money_loop super_wallet_scheduled`
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn super_wallet_scheduled_by_the_signers_reports_when_and_a_repeat_finishes() {
    let install = Installation::new();
    let s = Server::start(&install, false).await;
    let (admin, console, reader) = (install.token("administrator"), install.token("console"), install.token("reader"));
    let mut slower = serde_json::from_value::<oic_signer::SignerTrustConfig>(s.ok("GET", "/v1/signer-trust", &reader, None).await["current"].clone()).unwrap().successor().unwrap();
    slower.privilege_expansion_delay_seconds = 3_600;
    let proposal = s.ok("POST", "/v1/signer-trust/proposals", &admin, Some(serde_json::to_value(&slower).unwrap())).await;
    let approve = format!("/local/v1/configuration-proposals/{}/approve", proposal["proposal_id"].as_str().unwrap());
    s.ok("POST", &approve, &admin, Some(json!({"credential_id": "local-admin-1"}))).await;
    assert!(s.ok("POST", &approve, &admin, Some(json!({"credential_id": "local-admin-2"}))).await["state"]["active"].is_object(), "a longer delay narrows");

    let catalog = s.ok("GET", "/local/v1/catalog", &console, None).await;
    let network: KeyDescriptor = serde_json::from_value(catalog["keys"][1].clone()).unwrap();
    let root = user_root();
    let registration = user_share().register(&root, &mut rand::rngs::OsRng).unwrap();
    s.ok("POST", "/v1/users", &console, Some(json!({ "network_key_id": network.key_id, "registration": registration }))).await;
    let file = install.state.join("material-enrollment.json");
    let before = fs::read(&file).unwrap();

    let started = SystemClock.now().0;
    let path = format!("/local/v1/users/{root}/wallet");
    let reply = s.ok("POST", &path, &console, None).await;
    assert_eq!(reply["wallet"]["active"], json!(true), "{reply}");
    let at = reply["signers_activate_at"].as_u64().expect("the signers scheduled the wider enrollment");
    assert!((started + 3_600..=SystemClock.now().0 + 3_600).contains(&at), "{at}");
    // A stop after the API store took the enrollment, before the file did.
    fs::write(&file, &before).unwrap();
    assert_eq!(s.ok("POST", &path, &console, None).await, reply, "the repeat reports the same schedule");
    let filed: MaterialEnrollment = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    assert_eq!(serde_json::to_value(&filed).unwrap(), reply["material_enrollment"], "the repeat finishes the file write");
}

#[tokio::test]
async fn unfunded_wallet_is_refused_before_signing_with_an_insufficient_gas_case() {
    let install = Installation::new();
    let s = Server::start(&install, false).await;
    prepare_with(&install, &s, "evm", "no-gas", false, None).await;
    let console = install.token("console");
    let gas_cases = |export: &Value| -> Vec<Value> {
        export["operations"]["cases"].as_object().unwrap().values().filter(|c| c["kind"] == "insufficient_gas").cloned().collect()
    };
    for _ in 0..2 {
        let (status, error) = s.call("POST", "/v1/intents/no-gas/submit", &console, None).await;
        assert_eq!((status, error["code"].as_str()), (StatusCode::CONFLICT, Some("RESOURCE_CONFLICT")), "{error}");
    }
    let record: IntentRecord = serde_json::from_value(s.ok("GET", "/v1/intents/no-gas", &console, None).await).unwrap();
    assert_eq!((record.dispatch, record.issuance.is_none()), (DispatchState::Ready, true), "nothing was reserved or signed");
    let export = s.ok("GET", "/v1/export", &install.token("reader"), None).await;
    let cases = gas_cases(&export);
    assert_eq!(cases.len(), 1, "a repeated refusal keeps one case: {cases:?}");
    let case = &cases[0];
    assert_eq!((case["case_id"].as_str(), case["state"].as_str(), case["chain_wallet_id"].as_str()), (Some("insufficient-gas-no-gas-r1"), Some("open"), Some(record.intent.chain_wallet_id.as_str())));
    // Only 10_000_000 wei arrived; the transfer needs 1_234_567 plus its
    // worst-case fee, so the shortfall is that fee minus the 8_765_433 left over.
    let shortfall = amount(&case["amount_base_units"]);
    let fee = record.built.verified.claims.native_fees.iter().map(|f| f.amount_base_units.0).sum::<u128>();
    assert_eq!(shortfall, 1_234_567 + fee - 10_000_000, "{case}");

    s.control(&install, "evm", "late-fee-funding", "fund_fees", Some(100_000_000_000_000_000)).await;
    s.control(&install, "evm", "late-fee-finality", "advance", None).await;
    let signed: IntentRecord = serde_json::from_value(s.ok("POST", "/v1/intents/no-gas/submit", &console, None).await).unwrap();
    verify_native(&signed, "evm");
    let export = s.ok("GET", "/v1/export", &install.token("reader"), None).await;
    let resolved = &gas_cases(&export)[0]["state"]["resolved"];
    assert_eq!((resolved["resolution"].as_str(), resolved["resolved_by"].as_array().map(Vec::len)), (Some("native funds covered the transfer when it was sent to signing"), Some(0)));
}

/// Codex finding on PR #110: a fee replacement is charged once with the
/// candidates it replaces, not on top of them. The wallet holds enough for
/// either candidate but not for both.
#[tokio::test]
async fn fee_replacement_needs_funds_for_one_candidate_not_both() {
    let install = Installation::new();
    let s = Server::start(&install, false).await;
    let record = prepare_with(&install, &s, "evm", "bump-funds", false, None).await;
    let console = install.token("console");
    let fee = record.built.verified.claims.native_fees.iter().map(|f| f.amount_base_units.0).sum::<u128>();
    // 10_000_000 wei arrived with the payment; bring the wallet to the
    // amount plus 1.5 fees. The replacement bumps the fee by a tenth.
    s.control(&install, "evm", "bump-funding", "fund_fees", Some(1_234_567 + fee * 3 / 2 - 10_000_000)).await;
    s.control(&install, "evm", "bump-funding-finality", "advance", None).await;
    let signed: IntentRecord = serde_json::from_value(s.ok("POST", "/v1/intents/bump-funds/submit", &console, None).await).unwrap();
    verify_native(&signed, "evm");
    let replaced: IntentRecord = serde_json::from_value(s.ok("POST", "/v1/intents/bump-funds/replacement", &console, None).await).unwrap();
    let bumped_fee = replaced.built.verified.claims.native_fees.iter().map(|f| f.amount_base_units.0).sum::<u128>();
    assert!(bumped_fee > fee && bumped_fee <= fee * 3 / 2, "{bumped_fee} vs {fee}");
    approve_current(&install, &s, "bump-funds").await;
    let (status, body) = s.call("POST", "/v1/intents/bump-funds/submit", &console, None).await;
    assert_eq!(status, StatusCode::OK, "the replacement fits beside nothing but its own family: {body}");
    let bumped: IntentRecord = serde_json::from_value(body).unwrap();
    assert_eq!(bumped.issuance.as_ref().unwrap().signed.signed.candidate_revision, 2);
    let export = s.ok("GET", "/v1/export", &install.token("reader"), None).await;
    assert!(!export["operations"]["cases"].as_object().unwrap().values().any(|c| c["kind"] == "insufficient_gas"), "{export}");
}

/// Codex finding on PR #110: a fee replacement short of funds opens its own
/// case instead of hiding behind the original's resolved one.
#[tokio::test]
async fn a_refused_fee_bump_opens_its_own_case_after_the_original_was_funded() {
    let install = Installation::new();
    let s = Server::start(&install, false).await;
    let record = prepare_with(&install, &s, "evm", "bump-short", false, None).await;
    let console = install.token("console");
    let gas = |export: &Value, id: &str| export["operations"]["cases"][id].clone();
    assert_eq!(s.call("POST", "/v1/intents/bump-short/submit", &console, None).await.0, StatusCode::CONFLICT);
    // Exactly the amount plus the original's fee: the original fits, a
    // bump that raises the fee by at least a tenth does not.
    let fee = record.built.verified.claims.native_fees.iter().map(|f| f.amount_base_units.0).sum::<u128>();
    s.control(&install, "evm", "short-funding", "fund_fees", Some(1_234_567 + fee - 10_000_000)).await;
    s.control(&install, "evm", "short-funding-finality", "advance", None).await;
    let signed: IntentRecord = serde_json::from_value(s.ok("POST", "/v1/intents/bump-short/submit", &console, None).await).unwrap();
    verify_native(&signed, "evm");
    s.ok("POST", "/v1/intents/bump-short/replacement", &console, None).await;
    approve_current(&install, &s, "bump-short").await;
    let (status, error) = s.call("POST", "/v1/intents/bump-short/submit", &console, None).await;
    assert_eq!((status, error["code"].as_str()), (StatusCode::CONFLICT, Some("RESOURCE_CONFLICT")), "{error}");
    let export = s.ok("GET", "/v1/export", &install.token("reader"), None).await;
    assert!(gas(&export, "insufficient-gas-bump-short-r1")["state"]["resolved"].is_object(), "{export}");
    let bump = gas(&export, "insufficient-gas-bump-short-r2");
    assert_eq!(bump["state"].as_str(), Some("open"), "{export}");
    assert!(amount(&bump["amount_base_units"]) > 0, "{bump}");
}

/// Approve the intent's current candidate with the independent verifier.
async fn approve_current(install: &Installation, s: &Server, id: &str) {
    let package: ApprovalPackage = serde_json::from_value(s.ok("GET", &format!("/v1/intents/{id}/preview"), &install.token("approval"), None).await).unwrap();
    let verifier = install.verifier();
    let now = SystemClock.now();
    let display = verifier.render(&inputs(&package), now).unwrap();
    let grant = verifier
        .approve(
            &display,
            &inputs(&package),
            (CredentialId::unchecked("independent-approver"), ApprovalRole::TreasuryApprover, &install.key),
            GrantId::unchecked(format!("grant-{id}-{}", package.candidate.candidate_revision)),
            now,
            120,
        )
        .unwrap();
    s.ok("POST", &format!("/v1/intents/{id}/approvals"), &install.token("approval"), Some(serde_json::to_value(&grant).unwrap())).await;
}

#[tokio::test]
async fn halting_one_frost_signer_still_signs_and_records_a_drill() {
    let install = Installation::new();
    let s = Server::start(&install, false).await;
    let (reader, operator, admin, console) = (install.token("reader"), install.token("operator"), install.token("administrator"), install.token("console"));
    let roster = s.ok("GET", "/v1/signers", &reader, None).await;
    let signers = roster["signers"].as_array().unwrap();
    // Three for the 2-of-3 cggmp24 EVM key, one for the 1-of-1 Bitcoin key,
    // three each for the 2-of-3 Solana and XRPL FROST keys.
    assert_eq!(signers.len(), 10, "{roster}");
    assert!(signers.iter().all(|s| s["halt"]["state"] == "running" && s["domain_id"].is_null() && s["ledger_mark"].is_u64()), "{roster}");
    let catalog = s.ok("GET", "/local/v1/catalog", &reader, None).await;
    let solana_key = catalog["wallets"][1]["key_id"].clone();
    let frost: Vec<String> = signers.iter().filter(|s| s["key_id"] == solana_key).map(|s| s["participant_id"].as_str().unwrap().to_string()).collect();
    assert_eq!(frost.len(), 3);
    let halt = |p: &str| format!("/local/v1/signers/{p}/halt");
    let reason = Some(json!({"reason":"drill: lose one permitted signer"}));

    // Only the signer's domain operator halts it; a halt is not a freeze.
    assert_eq!(s.call("POST", &halt(&frost[0]), &admin, reason.clone()).await.0, StatusCode::FORBIDDEN);
    let halted = s.ok("POST", &halt(&frost[0]), &operator, reason.clone()).await;
    assert_eq!((halted["halt"]["state"].as_str(), halted["halt"]["sequence"].as_u64()), (Some("halted"), Some(1)));
    assert_eq!(s.call("POST", &halt(&frost[0]), &operator, reason.clone()).await.0, StatusCode::CONFLICT);
    assert_eq!(s.ok("GET", "/v1/freezes", &reader, None).await, json!([]));
    // Drill evidence needs the halt in an earlier whole second than the
    // release; a halt in the release's second cannot be ordered against it.
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;

    // The other two FROST signers still meet the 2-of-3 threshold.
    prepare(&install, &s, "solana", "drill-pay").await;
    let signed: IntentRecord = serde_json::from_value(s.ok("POST", "/v1/intents/drill-pay/submit", &console, None).await).unwrap();
    verify_native(&signed, "solana");
    let set = &signed.issuance.as_ref().unwrap().envelope.body.participant_set;
    assert_eq!(set.len(), 2);
    assert!(!set.iter().any(|p| p.as_str() == frost[0]), "{set:?}");
    let drill = json!({"failure_class":"one_permitted_signer_loss","intent_id":"drill-pay","lost_participant":frost[0],"note":"2-of-3 FROST transfer with one signer halted"});
    let drill_request = drill.clone();
    let (status, early) = s.call("POST", "/v1/recovery-drills", &admin, Some(drill.clone())).await;
    assert_eq!(status, StatusCode::CONFLICT, "an unsettled transfer proves nothing yet: {early}");
    s.control(&install, "solana", "drill-final", "advance", None).await;
    s.control(&install, "solana", "drill-final-next", "advance", None).await;
    assert_eq!(s.call("POST", "/v1/recovery-drills", &console, Some(drill.clone())).await.0, StatusCode::FORBIDDEN, "recording needs the recover scope");
    let mut other_class = drill.clone();
    other_class["failure_class"] = json!("authority_restore");
    assert_eq!(s.call("POST", "/v1/recovery-drills", &admin, Some(other_class)).await.0, StatusCode::BAD_REQUEST, "unverifiable classes are unsupported");
    let mut signed_it = drill.clone();
    signed_it["lost_participant"] = json!(set[0]);
    assert_eq!(s.call("POST", "/v1/recovery-drills", &admin, Some(signed_it)).await.0, StatusCode::CONFLICT, "a participant that signed was not lost");
    let recorded = s.ok("POST", "/v1/recovery-drills", &admin, Some(drill.clone())).await;
    assert_eq!((recorded["lost_participant"].as_str(), recorded["participant_set"].as_array().map(Vec::len), recorded["signers"].as_array().map(Vec::len)), (Some(frost[0].as_str()), Some(2), Some(3)));
    assert_eq!(s.ok("POST", "/v1/recovery-drills", &admin, Some(drill)).await, recorded, "recording again returns the same drill");
    let drills = s.ok("GET", "/v1/recovery-drills", &reader, None).await;
    assert_eq!((drills.as_array().map(Vec::len), drills[0]["stale_reason"].is_null()), (Some(1), true), "{drills}");

    // Below the threshold nothing is reserved or signed.
    s.ok("POST", &halt(&frost[1]), &operator, reason.clone()).await;
    prepare(&install, &s, "solana", "below-threshold").await;
    let (status, error) = s.call("POST", "/v1/intents/below-threshold/submit", &console, None).await;
    assert_eq!((status, error["code"].as_str()), (StatusCode::CONFLICT, Some("NODE_HALTED")), "{error}");
    let record: IntentRecord = serde_json::from_value(s.ok("GET", "/v1/intents/below-threshold", &console, None).await).unwrap();
    assert_eq!(record.dispatch, DispatchState::Ready);

    // Halts survive a restart; resuming needs the same credential.
    drop(s);
    let s = Server::start(&install, false).await;
    // Restarted signers open at a new generation, so the drill no longer
    // describes the signers as deployed.
    let drills = s.ok("GET", "/v1/recovery-drills", &reader, None).await;
    assert!(drills[0]["stale_reason"].as_str().is_some_and(|r| r.contains("restarted as generation")), "{drills}");
    // Evidence released before the signers' current generations cannot be
    // recorded as a drill of the signers running now.
    let (status, error) = s.call("POST", "/v1/recovery-drills", &admin, Some(drill_request.clone())).await;
    assert_eq!((status, error["code"].as_str()), (StatusCode::CONFLICT, Some("POLICY_DENIED")), "{error}");
    let roster = s.ok("GET", "/v1/signers", &reader, None).await;
    let halted: Vec<&str> = roster["signers"].as_array().unwrap().iter().filter(|s| s["halt"]["state"] == "halted").map(|s| s["participant_id"].as_str().unwrap()).collect();
    assert_eq!(halted, vec![frost[0].as_str(), frost[1].as_str()]);
    let resume = format!("/local/v1/signers/{}/resume", frost[1]);
    assert_eq!(s.call("POST", &resume, &admin, reason.clone()).await.0, StatusCode::FORBIDDEN);
    s.ok("POST", &resume, &operator, reason).await;
    let signed: IntentRecord = serde_json::from_value(s.ok("POST", "/v1/intents/below-threshold/submit", &console, None).await).unwrap();
    verify_native(&signed, "solana");
}

/// The Solana key's signers can move to Commonware nodes and back between
/// starts: the wallet keeps its address, two of three signers still pay when
/// one is halted, and one signer alone signs nothing.
/// Verify: `cargo test -p oic-service-local-stack --test money_loop commonware`
#[tokio::test]
async fn commonware_signers_pay_from_the_same_wallet_and_respect_halts() {
    let budget = Duration::from_secs(300);
    let install = Installation::new();
    let (reader, operator, console) = (install.token("reader"), install.token("operator"), install.token("console"));
    let s = Server::start(&install, false).await;
    let before = s.ok("GET", "/local/v1/catalog", &reader, None).await;
    drop(s);

    let s = Server::start_on(&install, false, "commonware", budget).await;
    let catalog = s.ok("GET", "/local/v1/catalog", &reader, None).await;
    assert_eq!(catalog["wallets"], before["wallets"], "the transport never changes a key or address");
    let roster = s.ok("GET", "/v1/signers", &reader, None).await;
    assert!(roster.to_string().contains("Commonware nodes"), "{roster}");
    let frost: Vec<String> = roster["signers"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| s["key_id"] == catalog["wallets"][1]["key_id"])
        .map(|s| s["participant_id"].as_str().unwrap().to_string())
        .collect();
    let halt = |p: &str| format!("/local/v1/signers/{p}/halt");
    let reason = Some(json!({"reason":"test: lose a signer"}));
    s.ok("POST", &halt(&frost[0]), &operator, reason.clone()).await;
    prepare(&install, &s, "solana", "networked").await;
    let signed: IntentRecord = serde_json::from_value(s.ok("POST", "/v1/intents/networked/submit", &console, None).await).unwrap();
    verify_native(&signed, "solana");
    assert!(!signed.issuance.as_ref().unwrap().envelope.body.participant_set.iter().any(|p| p.as_str() == frost[0]));

    // The next payment needs the nonce the first one holds until it is final.
    s.control(&install, "solana", "networked-final", "advance", None).await;
    s.control(&install, "solana", "networked-final-next", "advance", None).await;
    s.ok("POST", &halt(&frost[1]), &operator, reason).await;
    prepare(&install, &s, "solana", "one-signer").await;
    let (status, error) = s.call("POST", "/v1/intents/one-signer/submit", &console, None).await;
    assert_eq!((status, error["code"].as_str()), (StatusCode::CONFLICT, Some("NODE_HALTED")), "{error}");
    drop(s);

    // A killed process leaves its sockets behind; the next start replaces them.
    let s = Server::start_on(&install, false, "commonware", budget).await;
    s.ok("POST", &format!("/local/v1/signers/{}/resume", frost[1]), &operator, Some(json!({"reason":"test: signer back"}))).await;
    let signed: IntentRecord = serde_json::from_value(s.ok("POST", "/v1/intents/one-signer/submit", &console, None).await).unwrap();
    verify_native(&signed, "solana");
    drop(s);

    let s = Server::start(&install, false).await;
    assert_eq!(s.ok("GET", "/local/v1/catalog", &reader, None).await["wallets"], before["wallets"]);
}

/// Codex finding on PR #113: a stop after saving a higher-quorum admin
/// roster but before saving the re-signed enrollment it needs leaves
/// `signer-enrollment.json` with an enrollment that lacks the new quorum.
/// The signers still reopen with the pair they hold, taken from the
/// recorded hand-offs.
/// Verify: `cargo test -p oic-service-local-stack --test money_loop mixed_checkpoint`
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mixed_checkpoint_reopens_with_the_enrollment_the_signers_hold() {
    let install = Installation::new();
    let first_enrollment = fs::read(install.state.join("signer-enrollment.json")).unwrap();
    let s = Server::start(&install, false).await;
    let (admin, reader) = (install.token("administrator"), install.token("reader"));
    let catalog = s.ok("GET", "/local/v1/catalog", &reader, None).await;
    // Every trust object carries all three administrators' signatures
    // before the roster asks for three.
    let approve = |proposal: Value| {
        let (s, admin) = (&s, admin.clone());
        async move {
            let id = proposal["proposal_id"].as_str().unwrap().to_string();
            let mut last = proposal.clone();
            for c in ["local-admin-1", "local-admin-2", "local-admin-3"] {
                last = s.ok("POST", &format!("/local/v1/configuration-proposals/{id}/approve"), &admin, Some(json!({ "credential_id": c }))).await;
            }
            assert!(last["state"]["active"].is_object(), "{last}");
        }
    };
    let three = Some(json!({ "min_signatures": 3 }));
    approve(s.ok("POST", "/v1/material-enrollment/proposals", &admin, three.clone()).await).await;
    approve(s.ok("POST", "/v1/policies/resign", &admin, three.clone()).await).await;
    approve(s.ok("POST", "/v1/signer-trust/resign", &admin, three.clone()).await).await;
    for d in catalog["destinations"].as_array().unwrap() {
        approve(s.ok("POST", "/v1/destinations/resign", &admin, Some(json!({ "destination_id": d["destination_id"], "min_signatures": 3 }))).await).await;
    }
    let roster = || async { serde_json::from_value::<oic_signer::AdminRoster>(s.ok("GET", "/v1/admin-roster", &reader, None).await["current"].clone()).unwrap() };
    let mut higher = roster().await.successor().unwrap();
    higher.admin_quorum = 3;
    approve(s.ok("POST", "/v1/admin-roster/proposals", &admin, Some(serde_json::to_value(&higher).unwrap())).await).await;
    let held = roster().await;
    assert_eq!(held.admin_quorum, 3);
    let resigned: MaterialEnrollment = serde_json::from_slice(&fs::read(install.state.join("signer-enrollment.json")).unwrap()).unwrap();
    assert_eq!(resigned.enrollment_epoch, Epoch(2));

    drop(s);
    // The stop: the roster was saved, the enrollment it needs was not.
    fs::write(install.state.join("signer-enrollment.json"), &first_enrollment).unwrap();
    let s = Server::start(&install, false).await;
    let reopened = serde_json::from_value::<oic_signer::AdminRoster>(s.ok("GET", "/v1/admin-roster", &reader, None).await["current"].clone()).unwrap();
    assert_eq!(oic_signer::admin_roster_hash(&reopened).unwrap(), oic_signer::admin_roster_hash(&held).unwrap(), "the signers reopen with the roster they hold");
    let saved: MaterialEnrollment = serde_json::from_slice(&fs::read(install.state.join("signer-enrollment.json")).unwrap()).unwrap();
    assert_eq!(saved, resigned, "and the enrollment they hold, saved again");
}

/// Codex finding on PR #117: a stop after the signers put a roster in force
/// but before `admin-roster.json` saved it leaves an older roster in the
/// file, below each signer's roster floor. The signers still reopen with
/// the roster they hold, taken from the API's roster proposals.
/// Verify: `cargo test -p oic-service-local-stack --test money_loop roster_checkpoint`
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn roster_checkpoint_behind_the_signers_reopens_with_the_roster_they_hold() {
    let install = Installation::new();
    let s = Server::start(&install, false).await;
    let (admin, reader) = (install.token("administrator"), install.token("reader"));
    let held = |v: &Value| serde_json::from_value::<oic_signer::AdminRoster>(v["admin_roster"].clone()).unwrap();
    let genesis = held(&s.ok("GET", "/local/v1/catalog", &reader, None).await);
    let mut removed = genesis.successor().unwrap();
    removed.admin_keys.retain(|(id, _)| id.as_str() != "local-admin-3");
    let proposal = s.ok("POST", "/v1/admin-roster/proposals", &admin, Some(serde_json::to_value(&removed).unwrap())).await;
    let approve = format!("/local/v1/configuration-proposals/{}/approve", proposal["proposal_id"].as_str().unwrap());
    s.ok("POST", &approve, &admin, Some(json!({"credential_id": "local-admin-1"}))).await;
    assert!(s.ok("POST", &approve, &admin, Some(json!({"credential_id": "local-admin-2"}))).await["state"]["active"].is_object());
    let now = held(&s.ok("GET", "/local/v1/catalog", &reader, None).await);
    assert_eq!(now.roster_epoch, Epoch(2));

    drop(s);
    // The stop: the signers hold epoch 2, the file still names epoch 1.
    fs::write(install.state.join("admin-roster.json"), serde_json::to_vec(&genesis).unwrap()).unwrap();
    let s = Server::start(&install, false).await;
    let reopened = held(&s.ok("GET", "/local/v1/catalog", &reader, None).await);
    assert_eq!(oic_signer::admin_roster_hash(&reopened).unwrap(), oic_signer::admin_roster_hash(&now).unwrap(), "the signers reopen with the roster they hold");
}

/// A deposit the scan never saw: the administrators re-anchor past it, the
/// gap opens a difference case, and only the signed correction makes it
/// spendable. Refused below quorum, with mistyped amounts, while a payment is
/// in flight, and once a balance changed after signing.
#[tokio::test]
async fn a_re_anchor_leaves_the_gap_to_a_signed_correction() {
    const COUNTED: u128 = 500_000;
    const MISSED: u128 = 1_000_000;
    let install = Installation::new();
    let (admin, console, reader) = (install.token("administrator"), install.token("console"), install.token("reader"));
    let s = Server::start(&install, false).await;
    s.control(&install, "solana", "counted", "receive", Some(COUNTED)).await;
    s.control(&install, "solana", "counted-final", "advance", None).await;
    let done = s.control(&install, "solana", "counted-final-2", "advance", None).await;
    let holdings = |status: &Value| amount(&status["balances"][1]["holdings"]["settled"]);
    assert_eq!(holdings(&done["status"]), COUNTED);
    s.control(&install, "solana", "missed", "receive_unscanned", Some(MISSED)).await;

    let profile = s.ok("GET", "/local/v1/catalog", &reader, None).await["wallets"][1]["chain_profile_id"].clone();
    let request = json!({"chain_profile_id": profile, "reason": "history lost"});
    assert_eq!(s.call("POST", "/v1/reconciliation/reanchor", &console, Some(request.clone())).await.0, StatusCode::FORBIDDEN);
    // The scan read to the head; the new anchor is a finalized block past it.
    finalize_unscanned(&install, &s, "missed-final").await;
    let proposal = s.ok("POST", "/v1/reconciliation/reanchor", &admin, Some(request.clone())).await;
    let id = proposal["proposal_id"].as_str().unwrap().to_string();
    let activate = format!("/v1/configuration-proposals/{id}/activate");
    assert_eq!(s.call("POST", &activate, &admin, None).await.1["code"], "APPROVAL_REQUIRED");
    // One of the two signatures the quorum needs leaves it pending.
    let keys: Value = serde_json::from_slice(&fs::read(install.state.join("development-admin-keys.json")).unwrap()).unwrap();
    let key = SigningKey::from_bytes(&serde_json::from_value(keys["admins"][0][1].clone()).unwrap());
    let hash: Hash32 = serde_json::from_value(proposal["signed_hash"].clone()).unwrap();
    let one = CredentialSignature {
        credential_id: serde_json::from_value(keys["admins"][0][0].clone()).unwrap(),
        signature: SignatureBytes { scheme: SchemeId::Ed25519Pure, bytes: Bytes(ed25519_dalek::Signer::sign(&key, &hash.0).to_bytes().to_vec()) },
    };
    let pending = s.ok("POST", &format!("/v1/configuration-proposals/{id}/approvals"), &admin, Some(serde_json::to_value(one).unwrap())).await;
    assert_eq!(pending["state"], "pending_approvals", "{pending}");
    let generic = format!("/local/v1/configuration-proposals/{id}/approve");
    assert_eq!(s.call("POST", &generic, &admin, Some(json!({"credential_id": "local-admin-1"}))).await.0, StatusCode::BAD_REQUEST);
    let approve = format!("/local/v1/reanchors/{id}/approve");
    let wallet = proposal["change"]["reanchor"]["reanchor"]["balances"][0]["chain_wallet_id"].clone();
    let asset = proposal["change"]["reanchor"]["reanchor"]["balances"][0]["asset_id"].clone();
    let typed = |amount: u128, chain_has: &str| json!({"reason": "history lost", "differences": [{"chain_wallet_id": wallet, "asset_id": asset, "chain_has": chain_has, "amount": amount.to_string()}]});
    assert_eq!(s.call("POST", &approve, &admin, Some(typed(MISSED - 1, "more"))).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(s.call("POST", &approve, &admin, Some(typed(MISSED, "less"))).await.0, StatusCode::BAD_REQUEST);
    let applied = s.ok("POST", &approve, &admin, Some(typed(MISSED, "more"))).await;
    assert!(applied["state"]["active"].is_object(), "{applied}");

    // Restart, then sync: the gap is a case, not money.
    drop(s);
    let s = Server::start(&install, false).await;
    let status = s.status(&install).await;
    assert_eq!(holdings(&status), COUNTED, "{status}");
    let _ = approved_intent(&install, &s, "solana", "too-much", None).await;
    let (refused, body) = s.call("POST", "/v1/intents/too-much/submit", &console, None).await;
    assert!(refused != StatusCode::OK && body["detail"].as_str().is_some_and(|d| d.contains("native available 500000")), "only the journal balance is spendable: {body}");
    assert_eq!(holdings(&s.status(&install).await), COUNTED);

    let export = s.ok("GET", "/v1/export", &reader, None).await["operations"].clone();
    let latest = export["checkpoints"].as_array().unwrap().iter().rev().find(|c| c["body"]["chain_profile_id"] == profile).unwrap()["body"]["checkpoint_id"].clone();
    let case = export["cases"].as_object().unwrap().values().find(|c| c["checkpoint_id"] == latest && c["state"] == "open").unwrap()["case_id"].as_str().unwrap().to_string();
    let journal_before = export["journal"].as_array().unwrap().len();
    let correct = format!("/local/v1/cases/{case}/correct");
    let signed = |amount: u128, chain_has: &str| json!({"reason": "missed deposit", "chain_has": chain_has, "amount": amount.to_string()});
    for wrong in [signed(1, "more"), signed(MISSED, "less")] {
        assert_eq!(s.call("POST", &correct, &admin, Some(wrong)).await.0, StatusCode::BAD_REQUEST);
    }
    // Read without a scan: one would publish a newer checkpoint than the case's.
    let journal = |v: &Value| v["operations"]["journal"].as_array().unwrap().len();
    assert_eq!(journal(&s.ok("GET", "/v1/export", &reader, None).await), journal_before, "a refused correction books nothing");
    s.ok("POST", &correct, &admin, Some(signed(MISSED, "more"))).await;
    assert_eq!(holdings(&s.status(&install).await), COUNTED + MISSED);

    // Pay nearly all of it, and refuse a re-anchor while that is in flight.
    let _ = approved_intent(&install, &s, "solana", "spend", None).await;
    s.ok("POST", "/v1/intents/spend/submit", &console, None).await;
    let (status, body) = s.call("POST", "/v1/reconciliation/reanchor", &admin, Some(request.clone())).await;
    assert_eq!((status, body["code"].as_str()), (StatusCode::CONFLICT, Some("RESOURCE_CONFLICT")), "{body}");
    s.control(&install, "solana", "spend-mined", "advance", None).await;
    let done = s.control(&install, "solana", "spend-final", "advance", None).await;
    assert_eq!(amount(&done["status"]["balances"][1]["holdings"]["reserved"]), 0, "{done}");

    // A balance that changes after the proposal makes the signature stale.
    finalize_unscanned(&install, &s, "later").await;
    let stale = s.ok("POST", "/v1/reconciliation/reanchor", &admin, Some(request)).await;
    s.control(&install, "solana", "after-proposal", "receive_unscanned", Some(7_000_000)).await;
    finalize_unscanned(&install, &s, "after-proposal-final").await;
    let approve = format!("/local/v1/reanchors/{}/approve", stale["proposal_id"].as_str().unwrap());
    let rejected = s.ok("POST", &approve, &admin, Some(json!({"reason": "history lost", "differences": []}))).await;
    assert!(rejected["state"]["rejected"]["reason"].as_str().is_some_and(|r| r.contains("balance changed")), "{rejected}");
}

/// Advance the Solana simulator past finality without a scan.
async fn finalize_unscanned(install: &Installation, s: &Server, id: &str) {
    for n in 0..3 {
        s.control(install, "solana", &format!("{id}-{n}"), "advance_unscanned", None).await;
    }
}
