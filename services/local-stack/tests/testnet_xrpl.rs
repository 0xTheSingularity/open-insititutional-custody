//! One XRPL testnet payment through the testnet stack, end to end: the
//! `keys` ceremony (FROST Ed25519 2-of-3 XRPL key among the four), faucet
//! funding, `bootstrap --network testnet`, deposit detection, independent
//! approval, a coordinator-run 2-of-3 signature, broadcast, validation and
//! reconciliation, all over the stack's HTTP API.
//!
//! **Not audited; never use with real funds.** Testnet XRP only.
//!
//! Needs network access: bootstrap connects every live chain (Sepolia,
//! Solana devnet, Bitcoin signet, XRPL testnet) and the XRPL testnet faucet
//! funds the wallet. Public endpoints flake, so reads that report stale
//! evidence or a transport failure are retried. Takes several minutes: the
//! ceremony also generates the cggmp24 EVM and Bitcoin keys.
//!
//! Verify: `cargo test -p oic-service-local-stack --test testnet_xrpl -- --ignored --nocapture`
use ed25519_dalek::{SigningKey, VerifyingKey};
use oic_adapter_api::{ChainAdapter, ChainProfile};
use oic_approval_verifier::{DisplayInputs, IndependentVerifier};
use oic_authorization_state::{Clock, SystemClock};
use oic_domain_types::*;
use oic_service_api::{DispatchState, IntentRecord};
use oic_service_chain_rpc::xrpl::{XrplNetwork, XrplRpcClient, XrplRpcConfig};
use rand::rngs::OsRng;
use reqwest::{Client, Method, StatusCode};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Two XRP: above the account reserve, so the fresh beneficiary account is
/// created by this payment, and below the 10-unit per-operation limit.
const AMOUNT: u128 = 2_000_000;

fn run(args: &[&str], dir: &Path) -> String {
    for attempt in 1..=3 {
        let out = Command::new(env!("CARGO_BIN_EXE_oic-local-stack")).args(args).current_dir(dir).output().unwrap();
        if out.status.success() {
            return String::from_utf8(out.stdout).unwrap();
        }
        let err = String::from_utf8_lossy(&out.stderr);
        // A public endpoint that did not answer leaves no partial state:
        // the ceremony file and anchors are written whole or not at all.
        assert!(attempt < 3 && (err.contains("STALE_EVIDENCE") || err.contains("transport")), "{args:?}: {err}");
        std::thread::sleep(Duration::from_secs(10));
    }
    unreachable!()
}

async fn faucet(address: &str) {
    for attempt in 1..=5 {
        let r = Client::new()
            .post("https://faucet.altnet.rippletest.net/accounts")
            .json(&json!({ "destination": address }))
            .timeout(Duration::from_secs(60))
            .send()
            .await;
        if let Ok(r) = r {
            let body: Value = r.json().await.unwrap_or(Value::Null);
            if let Some(hash) = body["transactionHash"].as_str() {
                eprintln!("faucet funded {address}: {hash}");
                return;
            }
            eprintln!("faucet attempt {attempt}: {body}");
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
    panic!("the XRPL testnet faucet did not fund {address}");
}

struct Server {
    child: Child,
    url: String,
    client: Client,
    handoff: std::path::PathBuf,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Server {
    fn token(&self, name: &str) -> String {
        let v: Value = serde_json::from_slice(&std::fs::read(self.handoff.join(format!("{name}.json"))).unwrap()).unwrap();
        v["token"].as_str().unwrap().into()
    }

    /// One call; a stale-evidence or unavailable answer is retried for up
    /// to two minutes, since it reports a public endpoint lagging.
    async fn call(&self, method: &str, path: &str, token: &str, body: Option<Value>) -> (StatusCode, Value) {
        let deadline = Instant::now() + Duration::from_secs(120);
        loop {
            let mut r = self
                .client
                .request(Method::from_bytes(method.as_bytes()).unwrap(), format!("{}{path}", self.url))
                .bearer_auth(token)
                .header("idempotency-key", path);
            if let Some(b) = &body {
                r = r.json(b);
            }
            let response = r.send().await.unwrap();
            let status = response.status();
            let text = response.text().await.unwrap();
            let v: Value = serde_json::from_str(&text).unwrap_or_else(|_| json!({ "raw": text }));
            let flaky = v["code"] == "STALE_EVIDENCE" || status == StatusCode::SERVICE_UNAVAILABLE;
            if !flaky || Instant::now() > deadline {
                return (status, v);
            }
            eprintln!("{method} {path}: {v}; retrying");
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    }

    async fn ok(&self, method: &str, path: &str, token: &str, body: Option<Value>) -> Value {
        let (s, b) = self.call(method, path, token, body).await;
        assert_eq!(s, StatusCode::OK, "{method} {path}: {b}");
        b
    }

    /// The `/local/v1/status` row of the provisioned XRPL wallet.
    async fn xrpl_row(&self) -> Value {
        let status = self.ok("GET", "/local/v1/status", &self.token("reader"), None).await;
        status["balances"].as_array().unwrap().iter().find(|r| r["chain"] == "xrpl" && r["chain_wallet_id"] == "wallet-xrpl").cloned().unwrap_or_else(|| panic!("no XRPL row: {status}"))
    }

    /// Poll the XRPL row until `done` holds; a scan error on the row is
    /// a public endpoint flaking and is waited out.
    async fn wait_row(&self, what: &str, minutes: u64, done: impl Fn(&Value) -> bool) -> Value {
        let deadline = Instant::now() + Duration::from_secs(minutes * 60);
        loop {
            let row = self.xrpl_row().await;
            if done(&row) {
                return row;
            }
            assert!(Instant::now() < deadline, "{what}: {row}");
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    }
}

fn amount(v: &Value) -> u128 {
    serde_json::from_value::<Amount>(v.clone()).map(|a| a.0).unwrap_or(0)
}

fn verifier(handoff: &Path) -> IndependentVerifier {
    let t: Value = serde_json::from_slice(&std::fs::read(handoff.join("trust.json")).unwrap()).unwrap();
    let admins = t["admin_keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| {
            (
                serde_json::from_value(v["credential_id"].clone()).unwrap(),
                VerifyingKey::from_bytes(&hex::decode(v["public_key_hex"].as_str().unwrap()).unwrap().try_into().unwrap()).unwrap().into(),
            )
        })
        .collect();
    let adapters: BTreeMap<AdapterId, Arc<dyn ChainAdapter>> = BTreeMap::from([
        (AdapterId::unchecked("evm"), Arc::new(oic_adapter_evm::EvmAdapter) as Arc<dyn ChainAdapter>),
        (AdapterId::unchecked("solana"), Arc::new(oic_adapter_solana::SolanaAdapter) as Arc<dyn ChainAdapter>),
        (AdapterId::unchecked(oic_adapter_bitcoin::ADAPTER_ID), Arc::new(oic_adapter_bitcoin::BitcoinAdapter) as Arc<dyn ChainAdapter>),
        (AdapterId::unchecked(oic_adapter_xrpl::ADAPTER_ID), Arc::new(oic_adapter_xrpl::XrplAdapter) as Arc<dyn ChainAdapter>),
    ]);
    IndependentVerifier::new(adapters, serde_json::from_value::<Vec<ChainProfile>>(t["chain_profiles"].clone()).unwrap(), admins, 2)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs every public testnet the stack connects to and the XRPL testnet faucet"]
async fn xrpl_testnet_payment_runs_through_ceremony_coordinator_broadcast_and_reconcile() {
    let dir = tempfile::tempdir().unwrap();
    let (state, handoff) = (dir.path().join("server"), dir.path().join("handoff"));
    let (state_s, handoff_s) = (state.to_str().unwrap(), handoff.to_str().unwrap());

    // The ceremony, then the scan anchors, before anyone funds the wallet.
    let addresses: Value = serde_json::from_str(&run(&["keys", "--state", state_s], dir.path())).unwrap();
    let xrpl_address = addresses["xrpl"].as_str().unwrap_or_else(|| panic!("no XRPL address: {addresses}")).to_string();
    assert!(xrpl_address.starts_with('r'), "{addresses}");
    assert_eq!(serde_json::from_str::<Value>(&run(&["keys", "--state", state_s], dir.path())).unwrap(), addresses, "keys never generates again");
    faucet(&xrpl_address).await;

    let approver = SigningKey::generate(&mut OsRng);
    run(
        &["bootstrap", "--network", "testnet", "--state", state_s, "--handoff", handoff_s, "--approver-public-key", &hex::encode(approver.verifying_key().to_bytes())],
        dir.path(),
    );
    let ready = dir.path().join("ready.json");
    let log_path = dir.path().join("server.log");
    let log = std::fs::File::create(&log_path).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_oic-local-stack"))
        .args(["start", "--state", state_s, "--listen", "127.0.0.1:0", "--ready-file"])
        .arg(&ready)
        .stdout(Stdio::from(log.try_clone().unwrap()))
        .stderr(Stdio::from(log))
        .spawn()
        .unwrap();
    let mut s = Server { child, url: String::new(), client: Client::builder().timeout(Duration::from_secs(120)).build().unwrap(), handoff: handoff.clone() };
    let deadline = Instant::now() + Duration::from_secs(180);
    while s.url.is_empty() {
        if let Some(v) = std::fs::read(&ready).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()) {
            s.url = format!("http://{}", v["address"].as_str().unwrap());
        }
        assert!(s.child.try_wait().unwrap().is_none() && Instant::now() < deadline, "start: {}", std::fs::read_to_string(&log_path).unwrap());
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    let console = s.token("console");
    let c = s.ok("GET", "/local/v1/catalog", &console, None).await;
    assert!(c["profile"].as_str().unwrap().contains("XRPL testnet"), "{c}");
    assert!(c["backend_limits"]["xrpl"].as_str().unwrap().contains("FROST Ed25519 2-of-3"), "{c}");
    let wallet: ChainWallet = serde_json::from_value(c["wallets"][3].clone()).unwrap();
    let asset: Asset = serde_json::from_value(c["assets"].as_array().unwrap().iter().find(|a| a["asset_id"] == "native-xrpl").unwrap().clone()).unwrap();
    let dest: CounterpartyDestination = serde_json::from_value(c["destinations"][3].clone()).unwrap();
    assert_eq!((wallet.network_id.as_str(), wallet.address_display.as_str()), ("xrpl-testnet", xrpl_address.as_str()));

    // The faucet deposit lands above the scan anchor, so the reconciler
    // observes it and the wallet's holdings become spendable.
    let funded = s.wait_row("faucet deposit observed", 10, |r| amount(&r["holdings"]["available"]) > AMOUNT * 2).await;
    let before = amount(&funded["wallet_balance"]);
    eprintln!("XRPL wallet {xrpl_address} holds {before} drops");

    let id = "xrpl-testnet-payment";
    let intent = Intent {
        schema_version: 1,
        intent_id: IntentId::unchecked(id),
        institution_id: serde_json::from_value(c["institution_id"].clone()).unwrap(),
        environment_id: serde_json::from_value(c["environment_id"].clone()).unwrap(),
        vault_id: wallet.vault_id.clone(),
        chain_wallet_id: wallet.chain_wallet_id.clone(),
        chain_profile_id: wallet.chain_profile_id.clone(),
        operation: IntentOperation::AssetTransfer {
            asset_id: asset.asset_id.clone(),
            amount_base_units: Amount(AMOUNT),
            destination_id: dest.destination_id.clone(),
            destination_version: dest.version,
        },
        constraints: IntentConstraints { max_network_fee_base_units: Amount(20_000), approval_mode: ApprovalMode::ExactCandidate, maximum_successful_payments: 1 },
        purpose: OperationPurpose::Settlement,
        external_reference: "xrpl-testnet-live".into(),
        proposer_credential_id: serde_json::from_value(c["proposer_credential_id"].clone()).unwrap(),
        created_at: SystemClock.now(),
    };
    s.ok("POST", "/v1/intents", &console, Some(serde_json::to_value(&intent).unwrap())).await;
    let package: ApprovalPackage = serde_json::from_value(s.ok("GET", &format!("/v1/intents/{id}/preview"), &s.token("approval"), None).await).unwrap();
    let verifier = verifier(&handoff);
    let now = SystemClock.now();
    let inputs = DisplayInputs {
        intent: &package.intent,
        candidate: &package.candidate,
        wallet: &package.wallet,
        key: &package.key,
        vault: &package.vault,
        asset: &package.asset,
        destination: &package.destination,
        policy: &package.policy,
        evidence: &package.evidence,
    };
    let display = verifier.render(&inputs, now).unwrap();
    assert!(display.destination_matches_registry);
    assert_eq!(display.amount_base_units, AMOUNT.to_string());
    let grant = verifier
        .approve(&display, &inputs, (CredentialId::unchecked("independent-approver"), ApprovalRole::TreasuryApprover, &approver), GrantId::unchecked(format!("grant-{id}")), now, 120)
        .unwrap();
    let record: IntentRecord =
        serde_json::from_value(s.ok("POST", &format!("/v1/intents/{id}/approvals"), &s.token("approval"), Some(serde_json::to_value(&grant).unwrap())).await).unwrap();
    assert_eq!(record.dispatch, DispatchState::Ready);

    // The coordinator runs the FROST 2-of-3 rounds; the broadcaster submits.
    let issued: IntentRecord = serde_json::from_value(s.ok("POST", &format!("/v1/intents/{id}/submit"), &console, None).await).unwrap();
    let signed = &issued.issuance.as_ref().unwrap().signed.signed;
    oic_adapter_xrpl::XrplAdapter.verify_signed_transaction(signed, &issued.built.candidate, &issued.built.package.key).unwrap();
    assert_eq!(issued.built.package.key.scheme, SchemeId::Ed25519Pure);
    let fee = issued.built.verified.decoded.max_native_fee().0;
    eprintln!("submitted XRPL testnet payment {}", signed.chain_tx_id);

    // Validated and reconciled: the exposure is released and the wallet
    // paid exactly the amount and the signed fee.
    let settled = s.wait_row("payment validated and reconciled", 10, |r| amount(&r["wallet_balance"]) == before - AMOUNT - fee && amount(&r["holdings"]["reserved"]) == 0).await;
    eprintln!("settled: {settled}");
    let (beneficiary, _) = oic_adapter_xrpl::address::split_destination(dest.address.as_slice()).unwrap();
    // The chain client blocks, so it runs off the async runtime.
    let received = tokio::task::spawn_blocking(move || XrplRpcClient::connect(XrplRpcConfig::public(XrplNetwork::Testnet))?.validated_balance(&beneficiary))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(u128::from(received), AMOUNT, "the beneficiary account was created with exactly the approved amount");
}
