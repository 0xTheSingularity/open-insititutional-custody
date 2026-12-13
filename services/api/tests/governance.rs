//! RFC 0001 §4.2 and §13.1/§13.3 over HTTP: configuration proposals with an
//! administrative quorum, before/after diffs, and a privilege-expansion delay
//! for widening changes; wallet enrollment that stays inactive until
//! approved; freeze, halt, and unfreeze; recovery-ceremony proposals; the
//! full scope set; and signed, sequenced, retried webhooks.
#[path = "../../coordinator/tests/common/mod.rs"]
mod common;
use axum::{
    body::{to_bytes, Body},
    http::{Request, StatusCode},
    Router,
};
use common::*;
use ed25519_dalek::{Signer as _, SigningKey, Verifier as _};
use oic_authorization_state::{Clock as _, FreezeScope, InMemoryAuthorityStore};
use oic_canonical_encoding::{domain_hash, sha256};
use oic_domain_types::*;
use oic_policy_kernel::destination_hash;
use oic_service_api::*;
use oic_service_broadcaster::*;
use oic_service_coordinator::InMemoryOperationStore;
use oic_service_reconciler::*;
use parking_lot::Mutex;
use serde_json::{json, Value};
use std::sync::Arc;
use tower::ServiceExt;

const EVENT_KEY: [u8; 32] = [44; 32];
const DELAY: u64 = 3_600;

/// One single-scope credential per role, plus the combined roles the
/// flows use. Token `only-<scope>` holds exactly that scope.
fn credentials() -> Vec<ApiCredential> {
    let all = [
        Scope::Read,
        Scope::Propose,
        Scope::Approve,
        Scope::Submit,
        Scope::Broadcast,
        Scope::Administer,
        Scope::Audit,
        Scope::Reconcile,
        Scope::Recover,
        Scope::ManageUsers,
    ];
    let mut out: Vec<(String, String, Vec<Scope>)> = all
        .iter()
        .map(|s| {
            let name = serde_json::to_value(s).unwrap().as_str().unwrap().to_string();
            (format!("only-{name}"), format!("cred-{name}"), vec![*s])
        })
        .collect();
    out.push(("proposer".into(), "proposer-1".into(), vec![Scope::Read, Scope::Propose, Scope::Submit]));
    out.push(("admin".into(), "api-admin".into(), vec![Scope::Read, Scope::Administer]));
    out.push(("recover-all".into(), "recover-all".into(), vec![Scope::Recover]));
    out.into_iter()
        .map(|(token, id, scopes)| ApiCredential {
            token_hash: sha256(token.as_bytes()),
            // The administrator is provisioned ahead for a vault it may create.
            vaults: if token == "admin" || token == "recover-all" { vec![vault_id(), VaultId::unchecked("vault-3")] } else { vec![vault_id()] },
            credential_id: CredentialId::unchecked(id),
            scopes,
        })
        .collect()
}

/// A token directory that answers from fixed facts: `0xmeme` is a plain
/// ERC-20, `0x2022` stands in for a watch-only (Token-2022-like) token.
struct FixedTokens(NetworkId);
impl TokenDirectory for FixedTokens {
    fn token_network(&self) -> NetworkId {
        self.0.clone()
    }
    fn token_facts(&self, address: &str) -> OicResult<TokenFacts> {
        let (contract, behavior) = match address {
            "0xmeme" => (vec![0x4d; 20], AssetBehaviorProfile::Standard),
            "0x2022" => (vec![0x22; 20], AssetBehaviorProfile::Nonstandard),
            "0xlate" => (vec![0x1a; 20], AssetBehaviorProfile::Standard),
            _ => return Err(OicError::invalid_request("not a token")),
        };
        Ok(TokenFacts {
            network_id: self.0.clone(),
            asset: AssetKind::Erc20 { contract: Bytes(contract) },
            decimals: 9,
            symbol: Some(address.trim_start_matches("0x").to_uppercase()),
            behavior,
            note: (behavior == AssetBehaviorProfile::Nonstandard).then(|| "transfer hook".into()),
        })
    }
    fn balance(&self, _owner: &Bytes, asset: &AssetKind) -> OicResult<Amount> {
        Ok(Amount(if *asset == AssetKind::Native { 5 } else { 777 }))
    }
}

fn store_key() -> oic_at_rest::AtRestKey {
    oic_at_rest::AtRestKey::from_bytes([0x5a; 32])
}

fn api(world: &World, c: &Chain, path: &std::path::Path) -> Arc<Api<InMemoryAuthorityStore>> {
    api_with(world, c, path, false, None)
}

/// As [`api`]; `mainnet` declares the chain's network a mainnet and
/// `ceremonies` opens the ceremonies active recovery proposals authorize.
fn api_with(world: &World, c: &Chain, path: &std::path::Path, mainnet: bool, ceremonies: Option<Arc<dyn CeremonyRunner>>) -> Arc<Api<InMemoryAuthorityStore>> {
    let mut catalog = Catalog::default();
    if mainnet {
        catalog.mainnet_networks.insert(c.asset.network_id.clone());
    }
    catalog.vaults.insert(vault_id(), vault());
    catalog.wallets.insert(c.wallet.chain_wallet_id.clone(), c.wallet.clone());
    catalog.keys.insert(c.key.key_id.clone(), c.key.clone());
    catalog.assets.insert(c.asset.asset_id.clone(), c.asset.clone());
    catalog.destinations.insert((c.destination.destination_id.clone(), c.destination.version), c.destination.clone());
    catalog.profiles.insert(c.profile.chain_profile_id.clone(), c.profile.clone());
    catalog.adapters.insert(c.profile.adapter_id.clone(), c.adapter.clone());
    catalog.evidence.insert(c.profile.chain_profile_id.clone(), c.source.clone());
    catalog
        .participants
        .insert(c.key.key_id.clone(), c.nodes.iter().take(c.key.threshold as usize).map(|n| n.id.clone()).collect());
    let broadcaster = Broadcaster::new(world.authority.clone(), Arc::new(MemorySubmissionStore::new()), world.clock.clone());
    Arc::new(Api {
        // Sealed, as every deployment opens it (audit 0001-19).
        store: Arc::new(ApiStore::open_sealed(path, inst(), env_id(), store_key()).unwrap()),
        coordinator: Arc::new(coordinator(world, c, in_process(&c.nodes), Arc::new(InMemoryOperationStore::new()))),
        broadcaster: Arc::new(broadcaster),
        reconciler: Arc::new(
            Reconciler::open(Arc::new(OperationsStore::memory()), inst(), env_id(), KeyId::unchecked("events"), SigningKey::from_bytes(&EVENT_KEY))
                .unwrap(),
        ),
        catalog,
        credentials: credentials(),
        approvers: world.approver_credentials(),
        clock: world.clock.clone(),
        users: None,
        tokens: [(c.asset.network_id.clone(), Arc::new(FixedTokens(c.asset.network_id.clone())) as Arc<dyn TokenDirectory>)].into(),
        checks: PreSignChecks::default(),
        ceremonies,
        signer_domains: None,
        wallet_locks: Default::default(),
    })
}

/// A world whose active policy (epoch 1) imposes `delay` on widening changes.
fn setup(delay: u64) -> (World, EvmChain, tempfile::TempDir, Arc<Api<InMemoryAuthorityStore>>, Router) {
    let world = World::new();
    let evm = evm_chain(&world);
    let mut p = policy(1, vec![rule(&evm.chain.asset.asset_id, 1, 10_000_000)]);
    p.privilege_expansion_delay_seconds = delay;
    world.authority.set_policy(&world.sign_policy(p)).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let api = api(&world, &evm.chain, &dir.path().join("api.sqlite"));
    let app = router(api.clone());
    (world, evm, dir, api, app)
}

async fn call(app: &Router, method: &str, path: &str, token: &str, body: Option<Value>) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(method)
        .uri(path)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .header("idempotency-key", "governance-1")
        .body(Body::from(body.map(|v| v.to_string()).unwrap_or_default()))
        .unwrap();
    let response = app.clone().oneshot(req).await.unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 4_194_304).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&bytes) })))
}

fn sign(key: &SigningKey, id: &CredentialId, hash: &Hash32) -> CredentialSignature {
    CredentialSignature {
        credential_id: id.clone(),
        signature: SignatureBytes { scheme: SchemeId::Ed25519Pure, bytes: Bytes(key.sign(&hash.0).to_bytes().to_vec()) },
    }
}

/// Post administrator `n`'s signature over the proposal's `signed_hash`.
async fn admin_approves(app: &Router, world: &World, proposal: &Value, n: usize) -> (StatusCode, Value) {
    let hash: Hash32 = serde_json::from_value(proposal["signed_hash"].clone()).unwrap();
    let (id, key) = &world.admins[n];
    let path = format!("/v1/configuration-proposals/{}/approvals", proposal["proposal_id"].as_str().unwrap());
    call(app, "POST", &path, "admin", Some(serde_json::to_value(sign(key, id, &hash)).unwrap())).await
}

fn state(proposal: &Value) -> String {
    match &proposal["state"] {
        Value::String(s) => s.clone(),
        Value::Object(m) => m.keys().next().unwrap().clone(),
        other => panic!("unexpected state {other}"),
    }
}

#[tokio::test]
async fn every_scope_reaches_only_its_routes() {
    let (_world, _evm, _dir, _api, app) = setup(0);
    let routes: &[(&str, Scope)] = &[
        ("/v1/intents", Scope::Propose),
        ("/v1/intents/i-1/approvals", Scope::Approve),
        ("/v1/vaults", Scope::Administer),
        ("/v1/vaults/vault-1/wallets", Scope::Administer),
        ("/v1/vaults/vault-1/freeze", Scope::Recover),
        ("/v1/vaults/vault-1/unfreeze", Scope::Administer),
        ("/v1/halt", Scope::Recover),
        ("/v1/halt/lift", Scope::Administer),
        ("/v1/destinations/proposals", Scope::Administer),
        ("/v1/policies/proposals", Scope::Administer),
        ("/v1/recovery-ceremonies/proposals", Scope::Recover),
        ("/v1/recovery-drills", Scope::Recover),
        ("/v1/api-credentials/proposals", Scope::Administer),
        ("/v1/api-credentials/x/revocations", Scope::Administer),
        ("/v1/approval-credentials/retirements", Scope::Administer),
        ("/v1/assets/lookup", Scope::Administer),
        ("/v1/assets/proposals", Scope::Administer),
        ("/v1/configuration-proposals/cfg-x/approvals", Scope::Administer),
        ("/v1/configuration-proposals/cfg-x/activate", Scope::Administer),
        ("/v1/reconciliation/corrections", Scope::Reconcile),
        ("/v1/webhooks", Scope::Audit),
        ("/v1/operations/x/rebroadcast", Scope::Broadcast),
        ("/v1/users", Scope::ManageUsers),
        ("/v1/users/x/passkeys", Scope::ManageUsers),
        ("/v1/users/x/sessions/s", Scope::Submit),
        ("/v1/users/x/rotations", Scope::ManageUsers),
        ("/v1/users/x/rotations/complete", Scope::ManageUsers),
        ("/v1/users/x/rotations/cancel", Scope::ManageUsers),
        ("/v1/users/x/network-delegation", Scope::ManageUsers),
        ("/v1/users/x/recoveries", Scope::ManageUsers),
        ("/v1/users/x/recoveries/cancel", Scope::ManageUsers),
        ("/v1/users/x/recoveries/complete", Scope::ManageUsers),
        ("/v1/users/x/escrow/requests", Scope::ManageUsers),
        ("/v1/users/x/escrow/requests/cancel", Scope::ManageUsers),
        ("/v1/users/x/escrow/requests/complete", Scope::ManageUsers),
        ("/v1/users/x/escrow/withdraw", Scope::ManageUsers),
        ("/v1/users/x/agent", Scope::ManageUsers),
        ("/v1/users/x/agent/change", Scope::ManageUsers),
    ];
    for credential in credentials().iter().filter(|c| c.scopes.len() == 1) {
        let held = credential.scopes[0];
        let token = format!("only-{}", serde_json::to_value(held).unwrap().as_str().unwrap());
        for (path, required) in routes {
            // A malformed body: an allowed caller gets past the scope gate
            // (400 or 404), an under-scoped one is refused before parsing.
            let (status, body) = call(&app, "POST", path, &token, Some(json!("malformed"))).await;
            if held.grants(*required) {
                assert_ne!(status, StatusCode::FORBIDDEN, "{token} must reach {path}: {body}");
            } else {
                assert_eq!(status, StatusCode::FORBIDDEN, "{token} must not reach {path}: {body}");
            }
        }
    }
    // Audit is a superset of read; submit may refresh (broadcast) what it submitted.
    assert!(Scope::Audit.grants(Scope::Read) && Scope::Submit.grants(Scope::Broadcast));
    assert!(!Scope::Read.grants(Scope::Audit) && !Scope::Broadcast.grants(Scope::Submit));
    assert_eq!(call(&app, "GET", "/v1/events", "only-audit", None).await.0, StatusCode::OK);
}

/// openapi.json documents exactly the router's operations: each documented
/// operation is routed (an unauthenticated call gets 401, not 404 or 405),
/// and the router declares no route the document omits.
#[tokio::test]
async fn openapi_documents_every_routed_operation() {
    let (_world, _evm, _dir, _api, app) = setup(0);
    let spec: Value = serde_json::from_str(include_str!("../openapi.json")).unwrap();
    let mut documented = 0;
    for (path, item) in spec["paths"].as_object().unwrap() {
        for method in ["get", "post"].into_iter().filter(|m| item.get(*m).is_some()) {
            documented += 1;
            let req = Request::builder().method(method.to_uppercase().as_str()).uri(path.replace("{id}", "x").replace("{session}", "s")).body(Body::empty()).unwrap();
            let status = app.clone().oneshot(req).await.unwrap().status();
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {path} is documented but not routed");
        }
    }
    let routed = include_str!("../src/http.rs").matches(".route(\"").count();
    assert_eq!(documented, routed, "every router route is documented in openapi.json");
}

#[tokio::test]
async fn widening_destination_waits_for_the_delay_and_narrowing_applies_at_once() {
    let (world, evm, _dir, api, app) = setup(DELAY);
    let c = &evm.chain;
    let mut proposed = c.destination.clone();
    proposed.version += 1;
    proposed.administrative_signatures.clear();
    proposed.address = c.wallet.address.clone(); // a new address: widening
    proposed.address_display = c.wallet.address_display.clone();

    // Signatures on the proposal body are refused: they come from approvals.
    let (status, error) = call(&app, "POST", "/v1/destinations/proposals", "admin", Some(serde_json::to_value(world.sign_destination(proposed.clone())).unwrap())).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");

    let (status, proposal) = call(&app, "POST", "/v1/destinations/proposals", "admin", Some(serde_json::to_value(&proposed).unwrap())).await;
    assert_eq!(status, StatusCode::OK, "{proposal}");
    assert_eq!(state(&proposal), "pending_approvals");
    assert_eq!(proposal["diff"]["direction"], "widening");
    assert_eq!(proposal["signed_hash"], serde_json::to_value(destination_hash(&proposed).unwrap()).unwrap());
    let address = proposal["diff"]["entries"].as_array().unwrap().iter().find(|e| e["path"] == "address").expect("address entry");
    assert_eq!(address["widens"], true);
    assert_ne!(address["before"], address["after"]);

    // A signature from someone who is not an administrator is refused.
    let stranger = SigningKey::from_bytes(&[9; 32]);
    let hash: Hash32 = serde_json::from_value(proposal["signed_hash"].clone()).unwrap();
    let path = format!("/v1/configuration-proposals/{}/approvals", proposal["proposal_id"].as_str().unwrap());
    let forged = sign(&stranger, &CredentialId::unchecked("admin-1"), &hash);
    assert_eq!(call(&app, "POST", &path, "admin", Some(serde_json::to_value(forged).unwrap())).await.0, StatusCode::FORBIDDEN);

    let (status, one) = admin_approves(&app, &world, &proposal, 0).await;
    assert_eq!((status, state(&one)), (StatusCode::OK, "pending_approvals".into()), "{one}");
    let (status, two) = admin_approves(&app, &world, &proposal, 1).await;
    assert_eq!(status, StatusCode::OK, "{two}");
    assert_eq!(two["state"]["scheduled"]["activates_at"], json!(world.clock.now().0 + DELAY));
    assert_eq!(api.destination_versions(&c.destination.destination_id).unwrap().len(), 1, "not in force during the delay");

    let activate = format!("/v1/configuration-proposals/{}/activate", proposal["proposal_id"].as_str().unwrap());
    let (status, early) = call(&app, "POST", &activate, "admin", None).await;
    assert_eq!((status, early["code"].clone()), (StatusCode::CONFLICT, json!("POLICY_DENIED")), "{early}");
    world.clock.advance(DELAY);
    let (status, active) = call(&app, "POST", &activate, "admin", None).await;
    assert_eq!((status, state(&active)), (StatusCode::OK, "active".into()), "{active}");
    let versions = api.destination_versions(&c.destination.destination_id).unwrap();
    assert_eq!(versions.last().unwrap().version, proposed.version);
    assert_eq!(versions.last().unwrap().administrative_signatures.len(), 2, "approvals become the destination's admin signatures");
    // The activated version supersedes the catalog version for new intents.
    let (status, error) = call(&app, "POST", "/v1/intents", "proposer", Some(serde_json::to_value(c.intent("old-version", 1, 10u128.pow(16), ApprovalMode::ExactCandidate)).unwrap())).await;
    assert_eq!(status, StatusCode::CONFLICT, "{error}");
    assert!(error["detail"].as_str().unwrap().contains("superseded"), "{error}");

    // Restricting the same address to one asset narrows: in force on quorum.
    let mut narrower = versions.last().unwrap().clone();
    narrower.version += 1;
    narrower.administrative_signatures.clear();
    narrower.allowed_assets = vec![c.asset.asset_id.clone()];
    let (_, proposal) = call(&app, "POST", "/v1/destinations/proposals", "admin", Some(serde_json::to_value(&narrower).unwrap())).await;
    assert_eq!(proposal["diff"]["direction"], "narrowing", "{proposal}");
    admin_approves(&app, &world, &proposal, 0).await;
    let (_, done) = admin_approves(&app, &world, &proposal, 2).await;
    assert_eq!(state(&done), "active", "{done}");
    let (status, read) = call(&app, "GET", &format!("/v1/configuration-proposals/{}", proposal["proposal_id"].as_str().unwrap()), "only-read", None).await;
    assert_eq!((status, read), (StatusCode::OK, done));
    let events = api.reconciler.events_since(0, 100).unwrap();
    let activated: Vec<u32> = events
        .iter()
        .filter_map(|e| match &e.body.kind {
            LifecycleEventKind::DestinationActivated { version, .. } => Some(*version),
            _ => None,
        })
        .collect();
    assert_eq!(activated, vec![proposed.version, narrower.version]);
}

#[tokio::test]
async fn widening_policy_is_scheduled_and_narrowing_policy_is_immediate() {
    let (world, evm, _dir, _api, app) = setup(DELAY);
    let asset = &evm.chain.asset.asset_id;
    let mut wider = policy(2, vec![rule(asset, 1, 20_000_000)]);
    wider.privilege_expansion_delay_seconds = DELAY;
    let (status, proposal) = call(&app, "POST", "/v1/policies/proposals", "admin", Some(serde_json::to_value(&wider).unwrap())).await;
    assert_eq!(status, StatusCode::OK, "{proposal}");
    assert_eq!(proposal["diff"]["direction"], "widening");
    let limit = proposal["diff"]["entries"].as_array().unwrap().iter().find(|e| e["path"].as_str().unwrap().contains("rolling_limits")).expect("limit entry");
    assert_eq!((limit["widens"].clone(), limit["before"].is_string(), limit["after"].is_string()), (json!(true), true, true), "{limit}");
    admin_approves(&app, &world, &proposal, 0).await;
    let (_, scheduled) = admin_approves(&app, &world, &proposal, 1).await;
    assert_eq!(scheduled["state"]["scheduled"]["activates_at"], json!(world.clock.now().0 + DELAY), "{scheduled}");
    assert_eq!(world.authority.current_policy().unwrap().0, Epoch(1), "still the old policy during the delay");
    assert!(world.authority.scheduled_policy().unwrap().is_some());

    let activate = format!("/v1/configuration-proposals/{}/activate", proposal["proposal_id"].as_str().unwrap());
    assert_eq!(call(&app, "POST", &activate, "admin", None).await.0, StatusCode::CONFLICT);
    world.clock.advance(DELAY);
    let (status, active) = call(&app, "POST", &activate, "admin", None).await;
    assert_eq!((status, state(&active)), (StatusCode::OK, "active".into()), "{active}");
    assert!(active["state"]["active"]["commit_sequence"].is_u64(), "authority commit sequence is the audit receipt");
    assert_eq!(world.authority.current_policy().unwrap().0, Epoch(2));

    // Lowering the limit narrows: active as soon as the quorum signs.
    let mut lower = policy(3, vec![rule(asset, 1, 5_000_000)]);
    lower.privilege_expansion_delay_seconds = DELAY;
    let (_, proposal) = call(&app, "POST", "/v1/policies/proposals", "admin", Some(serde_json::to_value(&lower).unwrap())).await;
    assert_eq!(proposal["diff"]["direction"], "narrowing", "{proposal}");
    admin_approves(&app, &world, &proposal, 1).await;
    let (_, done) = admin_approves(&app, &world, &proposal, 2).await;
    assert_eq!(state(&done), "active", "{done}");
    assert_eq!(world.authority.current_policy().unwrap().0, Epoch(3));

    // An epoch that is not newer is refused at proposal time.
    let (status, stale) = call(&app, "POST", "/v1/policies/proposals", "admin", Some(serde_json::to_value(policy(3, vec![])).unwrap())).await;
    assert_eq!((status, stale["code"].clone()), (StatusCode::CONFLICT, json!("STALE_POLICY")));
}

#[tokio::test]
async fn enrolled_wallet_is_inactive_until_its_proposal_activates() {
    let (world, evm, _dir, api, app) = setup(0);
    let c = &evm.chain;
    let mut wallet = c.wallet.clone();
    wallet.chain_wallet_id = ChainWalletId::unchecked("wallet-enrolled-2");
    let mut wrong = wallet.clone();
    wrong.address = Bytes(vec![1; 20]);
    let (status, error) = call(&app, "POST", "/v1/vaults/vault-1/wallets", "admin", Some(json!({ "wallet": wrong, "key": c.key }))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "an address the adapter does not derive from the key: {error}");

    let (status, proposal) = call(&app, "POST", &format!("/v1/vaults/{}/wallets", vault_id()), "admin", Some(json!({ "wallet": wallet, "key": c.key }))).await;
    assert_eq!(status, StatusCode::OK, "{proposal}");
    assert_eq!(proposal["diff"]["direction"], "widening");
    // A vault no credential is provisioned for would lock administrators out
    // of institution-wide routes, so creating one is refused.
    let unprovisioned = Vault { vault_id: VaultId::unchecked("vault-2"), ..vault() };
    assert_eq!(call(&app, "POST", "/v1/vaults", "admin", Some(serde_json::to_value(&unprovisioned).unwrap())).await.0, StatusCode::FORBIDDEN);
    // Domain-local provisioning extends the credential, after which it may create the vault.
    assert!(api.provision_vault(&CredentialId::unchecked("nobody"), &unprovisioned.vault_id).is_err());
    api.provision_vault(&CredentialId::unchecked("api-admin"), &unprovisioned.vault_id).unwrap();
    let (status, created) = call(&app, "POST", "/v1/vaults", "admin", Some(serde_json::to_value(&unprovisioned).unwrap())).await;
    assert_eq!(status, StatusCode::OK, "{created}");
    assert_eq!(call(&app, "POST", "/v1/vaults", "only-administer", Some(serde_json::to_value(&unprovisioned).unwrap())).await.0, StatusCode::FORBIDDEN, "the grant is per credential");
    let provisioned = Vault { vault_id: VaultId::unchecked("vault-3"), ..vault() };
    let (status, created) = call(&app, "POST", "/v1/vaults", "admin", Some(serde_json::to_value(&provisioned).unwrap())).await;
    assert_eq!((status, created), (StatusCode::OK, serde_json::to_value(&provisioned).unwrap()));
    // The creator still reaches institution-wide routes after the new vault exists.
    assert_eq!(call(&app, "POST", "/v1/policies/proposals", "admin", Some(json!("malformed"))).await.0, StatusCode::BAD_REQUEST);
    let (status, read) = call(&app, "GET", "/v1/wallets/wallet-enrolled-2", "only-read", None).await;
    assert_eq!((status, read["active"].clone()), (StatusCode::OK, json!(false)), "{read}");

    let mut intent = c.intent("via-new-wallet", 1_000, 10u128.pow(16), ApprovalMode::ExactCandidate);
    intent.chain_wallet_id = wallet.chain_wallet_id.clone();
    let (status, error) = call(&app, "POST", "/v1/intents", "proposer", Some(serde_json::to_value(&intent).unwrap())).await;
    assert_eq!(status, StatusCode::CONFLICT, "{error}");
    assert!(error["detail"].as_str().unwrap().contains("not an active wallet"), "{error}");

    admin_approves(&app, &world, &proposal, 0).await;
    let (_, done) = admin_approves(&app, &world, &proposal, 1).await;
    assert_eq!(state(&done), "active", "{done}");
    assert_eq!(call(&app, "GET", "/v1/wallets/wallet-enrolled-2", "only-read", None).await.1["active"], json!(true));
    let (status, balances) = call(&app, "GET", "/v1/wallets/wallet-enrolled-2/balances", "only-read", None).await;
    assert_eq!((status, &balances["chain_wallet_id"]), (StatusCode::OK, &json!("wallet-enrolled-2")), "an enrolled wallet has balances: {balances}");
    let (status, created) = call(&app, "POST", "/v1/intents", "proposer", Some(serde_json::to_value(&intent).unwrap())).await;
    assert_eq!(status, StatusCode::OK, "{created}");
    assert_eq!(created["built"]["package"]["wallet"]["chain_wallet_id"], json!("wallet-enrolled-2"));
}

#[tokio::test]
async fn freeze_halt_and_unfreeze_over_http() {
    let (world, _evm, _dir, api, app) = setup(0);
    let responder = (CredentialId::unchecked("responder-1"), SigningKey::from_bytes(&[77; 32]));
    let vault_scope = FreezeScope::Vault { vault_id: vault_id() };
    let request = |scope: FreezeScope, key: &SigningKey| {
        let hash = api.freeze_proposal(scope, &responder.0, "incident 42").hash().unwrap();
        json!({ "by": responder.0, "reason": "incident 42", "signature": sign(key, &responder.0, &hash).signature })
    };
    let freeze = format!("/v1/vaults/{}/freeze", vault_id());
    let (status, _) = call(&app, "POST", &freeze, "only-recover", Some(request(vault_scope.clone(), &SigningKey::from_bytes(&[78; 32])))).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "only a designated responder's key freezes");
    let (status, receipt) = call(&app, "POST", &freeze, "only-recover", Some(request(vault_scope.clone(), &responder.1))).await;
    assert_eq!(status, StatusCode::OK, "{receipt}");
    let receipt: FreezeReceipt = serde_json::from_value(receipt).unwrap();
    assert_eq!(world.authority.freeze_record(&vault_scope).unwrap().unwrap().at_commit_sequence, receipt.commit_sequence);
    // The listing names the freeze, its commit point and the hash to lift it.
    let (status, listed) = call(&app, "GET", "/v1/freezes", "only-read", None).await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    let listed: Vec<FreezeView> = serde_json::from_value(listed).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!((&listed[0].scope, listed[0].at_commit_sequence, &listed[0].by, listed[0].reason.as_str()), (&vault_scope, receipt.commit_sequence, &responder.0, "incident 42"));
    assert_eq!(listed[0].unfreeze_hash, receipt.unfreeze_hash);
    assert_eq!(call(&app, "GET", "/v1/freezes", "nobody", None).await.0, StatusCode::UNAUTHORIZED);

    let unfreeze = format!("/v1/vaults/{}/unfreeze", vault_id());
    let sigs = |n: usize, h: &Hash32| world.admins[..n].iter().map(|(id, k)| sign(k, id, h)).collect::<Vec<_>>();
    let (status, _) = call(&app, "POST", &unfreeze, "admin", Some(json!({ "signatures": sigs(1, &receipt.unfreeze_hash) }))).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "one administrator is below quorum");
    let (status, _) = call(&app, "POST", &unfreeze, "admin", Some(json!({ "signatures": sigs(2, &receipt.unfreeze_hash) }))).await;
    assert_eq!(status, StatusCode::OK);
    assert!(world.authority.freeze_record(&vault_scope).unwrap().is_none());
    assert_eq!(call(&app, "GET", "/v1/freezes", "only-read", None).await.1, json!([]));

    let (status, halted) = call(&app, "POST", "/v1/halt", "only-recover", Some(request(FreezeScope::Global, &responder.1))).await;
    assert_eq!(status, StatusCode::OK, "{halted}");
    let halted: FreezeReceipt = serde_json::from_value(halted).unwrap();
    assert!(world.authority.freeze_record(&FreezeScope::Global).unwrap().is_some());
    let listed: Vec<FreezeView> = serde_json::from_value(call(&app, "GET", "/v1/freezes", "only-read", None).await.1).unwrap();
    assert_eq!((listed.len(), &listed[0].scope, &listed[0].unfreeze_hash), (1, &FreezeScope::Global, &halted.unfreeze_hash));
    // Signatures over the earlier vault freeze cannot lift a later halt.
    let (status, _) = call(&app, "POST", "/v1/halt/lift", "admin", Some(json!({ "signatures": sigs(2, &receipt.unfreeze_hash) }))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = call(&app, "POST", "/v1/halt/lift", "admin", Some(json!({ "signatures": sigs(2, &halted.unfreeze_hash) }))).await;
    assert_eq!(status, StatusCode::OK);
    assert!(world.authority.freeze_record(&FreezeScope::Global).unwrap().is_none());
}

#[tokio::test]
async fn recovery_ceremony_proposal_needs_the_recover_scope_and_admin_quorum() {
    let (world, evm, _dir, _api, app) = setup(0);
    let key = &evm.chain.key;
    let ceremony = json!({
        "key_id": key.key_id,
        "kind": "share_replacement",
        "new_participants": [pid(1), pid(2), pid(9)],
        "new_threshold": key.threshold,
        "recovery_profile": key.recovery_profile,
        "reason": "node 3 hardware retired",
    });
    assert_eq!(call(&app, "POST", "/v1/recovery-ceremonies/proposals", "admin", Some(ceremony.clone())).await.0, StatusCode::FORBIDDEN);
    let (status, proposal) = call(&app, "POST", "/v1/recovery-ceremonies/proposals", "only-recover", Some(ceremony)).await;
    assert_eq!(status, StatusCode::OK, "{proposal}");
    assert_eq!(proposal["diff"]["direction"], "widening");
    assert!(proposal["diff"]["entries"].as_array().unwrap().iter().any(|e| e["path"].as_str().unwrap().ends_with(".participants")), "{proposal}");
    admin_approves(&app, &world, &proposal, 0).await;
    let (_, done) = admin_approves(&app, &world, &proposal, 1).await;
    assert_eq!(state(&done), "active", "{done}");
}

/// Records every ceremony the API opens; refuses with `refuse` when set.
#[derive(Default)]
struct Ceremonies {
    opened: Mutex<Vec<oic_peer_wire::CeremonyOpen>>,
    refuse: Mutex<Option<ErrorCode>>,
    /// The descriptor each completed ceremony produced.
    completed: Mutex<std::collections::BTreeMap<String, KeyDescriptor>>,
    /// The core dropped every ceremony status (deadline passed or restart):
    /// it answers only from its durable record of the ceremonies it
    /// completed and still holds the output of.
    swept: Mutex<bool>,
}

impl CeremonyRunner for Ceremonies {
    fn open(&self, open: oic_peer_wire::CeremonyOpen) -> OicResult<()> {
        if let Some(code) = *self.refuse.lock() {
            return Err(OicError::new(code, "refused"));
        }
        self.opened.lock().push(open);
        Ok(())
    }

    fn completed(&self, id: &SigningSessionId) -> OicResult<Option<KeyDescriptor>> {
        let done = self.completed.lock().get(id.as_str()).cloned();
        if *self.swept.lock() {
            return done.map(Some).ok_or_else(|| OicError::new(ErrorCode::NotFound, "no record of this ceremony"));
        }
        if !self.opened.lock().iter().any(|o| o.ceremony_id == *id) {
            return Err(OicError::new(ErrorCode::NotFound, "no such ceremony"));
        }
        Ok(done)
    }
}

/// RFC 0001 §6.1/§7.4 over the API: an active recovery-ceremony proposal
/// opens exactly the signer-core ceremony it authorizes, at the key's next
/// epoch; a change the signer cores cannot run, or a core's refusal, leaves
/// the proposal rejected rather than active. Not audited; never use with
/// real funds.
#[tokio::test]
async fn an_active_recovery_proposal_opens_its_signer_core_ceremony() {
    let world = World::new();
    let evm = evm_chain(&world);
    world.authority.set_policy(&world.sign_policy(policy(1, vec![rule(&evm.chain.asset.asset_id, 1, 10_000_000)]))).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let runner = Arc::new(Ceremonies::default());
    let mut api = api_with(&world, &evm.chain, &dir.path().join("api.sqlite"), false, Some(runner.clone()));
    let c = &evm.chain;
    // A super wallet user key on the network key, with its own wallet: a
    // refresh moves its shares, so its enrollment moves with the network key.
    let user_id = oic_crypto_provider::UserKeyId::new(oic_crypto_provider::RootId::from_canonical_address("user-wallet-1").unwrap(), c.key.scheme);
    let user_key = oic_crypto_provider::user_key_descriptor(&c.key, &user_id, c.key.public_key.clone()).unwrap();
    // Its wallet sits in another vault, which every ceremony and enrollment
    // on the network key must also be authorized for.
    let vault_3 = Vault { vault_id: VaultId::unchecked("vault-3"), display_name: "Users".into(), ..vault() };
    let user_wallet = ChainWallet { chain_wallet_id: ChainWalletId::unchecked("user-wallet-1"), key_id: user_key.key_id.clone(), vault_id: vault_3.vault_id.clone(), ..c.wallet.clone() };
    {
        let catalog = &mut Arc::get_mut(&mut api).unwrap().catalog;
        catalog.vaults.insert(vault_3.vault_id.clone(), vault_3.clone());
        catalog.keys.insert(user_key.key_id.clone(), user_key.clone());
        catalog.wallets.insert(user_wallet.chain_wallet_id.clone(), user_wallet.clone());
    }
    api.install_material_enrollment(
        &oic_policy_kernel::sign_material_enrollment(
            oic_policy_kernel::material_enrollment(inst(), env_id(), Epoch(1), [&c.asset], [&c.wallet, &user_wallet], [&vault(), &vault_3], [&c.key, &user_key], [&c.destination]).unwrap(),
            &world.admins,
        )
        .unwrap(),
    )
    .unwrap();
    let app = router(api.clone());
    let key = &evm.chain.key;
    let ceremony = |kind: &str, participants: Value, replaced: Option<ParticipantId>, reason: &str| {
        let mut c = json!({
            "key_id": key.key_id,
            "kind": kind,
            "new_participants": participants,
            "new_threshold": key.threshold,
            "recovery_profile": key.recovery_profile,
            "reason": reason,
        });
        if let Some(r) = replaced {
            c["replaced"] = json!(r);
        }
        c
    };
    let approve = |c: Value| {
        let (app, world) = (app.clone(), &world);
        async move {
            let (status, proposal) = call(&app, "POST", "/v1/recovery-ceremonies/proposals", "recover-all", Some(c)).await;
            assert_eq!(status, StatusCode::OK, "{proposal}");
            admin_approves(&app, world, &proposal, 0).await;
            let (_, done) = admin_approves(&app, world, &proposal, 1).await;
            (proposal["proposal_id"].as_str().unwrap().to_string(), done)
        }
    };

    // Recover on the network key's vault alone does not cover the user wallet's.
    let (status, error) = call(&app, "POST", "/v1/recovery-ceremonies/proposals", "only-recover", Some(ceremony("rotation", json!(key.participants), None, "x"))).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{error}");

    // Rotation: a refresh among the same participants at the next epoch.
    let (id, done) = approve(ceremony("rotation", json!(key.participants), None, "scheduled rotation")).await;
    assert_eq!(state(&done), "active", "{done}");
    let opened = runner.opened.lock().clone();
    assert_eq!(opened.len(), 1);
    assert_eq!(opened[0].ceremony_id.as_str(), format!("recovery-{id}"));
    assert_eq!(opened[0].procedure, oic_peer_wire::CeremonyProcedure::Refresh);
    assert_eq!((opened[0].ceremony.key_id.clone(), opened[0].ceremony.key_epoch), (key.key_id.clone(), Epoch(key.key_epoch.0 + 1)));
    assert_eq!(opened[0].ceremony.participants, key.participants);

    // Until its descriptor is enrolled, the new epoch signs nothing: the
    // enrollment is proposed from the completed ceremony and needs the
    // admin quorum. It narrows (same participants), so it applies at quorum.
    let enroll = format!("/v1/recovery-ceremonies/{id}/enrollment");
    assert_eq!(call(&app, "POST", &enroll, "only-recover", None).await.0, StatusCode::FORBIDDEN, "the enrollment moves the user wallet's vault too");
    let (status, error) = call(&app, "POST", &enroll, "recover-all", None).await;
    assert_eq!(status, StatusCode::CONFLICT, "the ceremony still runs: {error}");
    let refreshed = KeyDescriptor { key_epoch: Epoch(key.key_epoch.0 + 1), ..key.clone() };
    // A second rotation targets the same epoch: the first ceremony aborted
    // (no record on the core) and this one produced epoch 2.
    let (other, done) = approve(ceremony("rotation", json!(key.participants), None, "retry after abort")).await;
    assert_eq!(state(&done), "active", "{done}");
    assert_eq!(runner.opened.lock()[1].ceremony.key_epoch, refreshed.key_epoch);
    runner.completed.lock().insert(format!("recovery-{other}"), refreshed.clone());
    // The core already dropped every ceremony status: it answers from its
    // per-ceremony record, so the aborted proposal cannot enroll the other
    // ceremony's key although it targeted the same epoch.
    *runner.swept.lock() = true;
    let (status, error) = call(&app, "POST", &enroll, "recover-all", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{error}");
    let enroll = format!("/v1/recovery-ceremonies/{other}/enrollment");
    assert_eq!(call(&app, "POST", &enroll, "only-read", None).await.0, StatusCode::FORBIDDEN);
    let (status, proposal) = call(&app, "POST", &enroll, "recover-all", None).await;
    assert_eq!(status, StatusCode::OK, "{proposal}");
    assert_eq!(proposal["diff"]["direction"], "narrowing", "{proposal}");
    assert_eq!(api.wallet(&c.wallet.chain_wallet_id).unwrap().1, *key, "not enrolled before the quorum");
    admin_approves(&app, &world, &proposal, 0).await;
    let (_, done) = admin_approves(&app, &world, &proposal, 1).await;
    assert_eq!(state(&done), "active", "{done}");
    assert_eq!(api.wallet(&c.wallet.chain_wallet_id).unwrap().1, refreshed, "wallets now sign with the new epoch");
    let enrollment = api.material_enrollment().unwrap();
    assert_eq!(enrollment.enrollment_epoch, Epoch(2));
    assert!(enrollment.keys.contains(&oic_policy_kernel::key_descriptor_hash(&refreshed).unwrap()));
    assert!(!enrollment.keys.contains(&oic_policy_kernel::key_descriptor_hash(key).unwrap()), "the retired epoch is unenrolled");
    let wallet_at = |epoch: u64| oic_policy_kernel::chain_wallet_hash(&ChainWallet { key_epoch: Epoch(epoch), ..c.wallet.clone() }).unwrap();
    assert!(enrollment.wallets.contains(&wallet_at(2)) && !enrollment.wallets.contains(&wallet_at(1)), "the wallet moved to the new key epoch");
    // The user key and its wallet moved with it, as the signer cores reload them.
    let user_refreshed = oic_crypto_provider::user_key_descriptor(&refreshed, &user_id, c.key.public_key.clone()).unwrap();
    assert_eq!(api.wallet(&user_wallet.chain_wallet_id).unwrap(), (ChainWallet { key_epoch: Epoch(2), ..user_wallet.clone() }, user_refreshed.clone()));
    assert!(enrollment.keys.contains(&oic_policy_kernel::key_descriptor_hash(&user_refreshed).unwrap()));
    assert!(!enrollment.keys.contains(&oic_policy_kernel::key_descriptor_hash(&user_key).unwrap()), "the user key's retired epoch is unenrolled");
    let user_wallet_at = |epoch: u64| oic_policy_kernel::chain_wallet_hash(&ChainWallet { key_epoch: Epoch(epoch), ..user_wallet.clone() }).unwrap();
    assert!(enrollment.wallets.contains(&user_wallet_at(2)) && !enrollment.wallets.contains(&user_wallet_at(1)), "the user wallet moved to the new key epoch");
    // A transfer from the wallet now builds against the new epoch.
    let (status, created) = call(&app, "POST", "/v1/intents", "proposer", Some(serde_json::to_value(c.intent("after-refresh", 1, 10u128.pow(16), ApprovalMode::ExactCandidate)).unwrap())).await;
    assert_eq!(status, StatusCode::OK, "{created}");
    assert_eq!((&created["built"]["package"]["key"]["key_epoch"], &created["built"]["package"]["wallet"]["key_epoch"]), (&json!(2), &json!(2)), "{created}");
    // Signing never selects a member a refresh dropped from the committee.
    assert_eq!(api.participants(&refreshed).unwrap(), api.participants(key).unwrap());
    let dropped = KeyDescriptor { participants: vec![pid(8), pid(9)], ..refreshed.clone() };
    assert!(!dropped.participants.contains(&api.participants(key).unwrap()[0]));
    let chosen = api.participants(&dropped).unwrap();
    assert!(chosen.len() >= usize::from(dropped.threshold) && chosen.iter().all(|p| dropped.participants.contains(p)), "{chosen:?}");
    let (status, _) = call(&app, "POST", &enroll, "recover-all", None).await;
    assert_ne!(status, StatusCode::OK, "the same epoch is not enrolled twice");
    *runner.swept.lock() = false;
    let key = &refreshed;

    // Share replacement: a repair of the named participant's share.
    let target = key.participants[0].clone();
    let (_, done) = approve(ceremony("share_replacement", json!(key.participants), Some(target.clone()), "lost disk")).await;
    assert_eq!(state(&done), "active", "{done}");
    let helpers: Vec<ParticipantId> = key.participants.iter().filter(|p| **p != target).cloned().collect();
    assert_eq!(runner.opened.lock()[2].procedure, oic_peer_wire::CeremonyProcedure::Repair { helpers, target: target.clone() });
    // It builds on the enrolled epoch 2, not on the catalog's retired epoch 1.
    let next = if key.backend_id == "frost-ed25519" { key.key_epoch } else { Epoch(key.key_epoch.0 + 1) };
    assert_eq!(runner.opened.lock()[2].ceremony.key_epoch, next);
    // A FROST repair rebuilds the share at the epoch the helpers hold; a
    // cggmp24 repair is a refresh the target joins, at the next epoch.
    let replacement = RecoveryCeremony {
        key_id: key.key_id.clone(),
        kind: RecoveryCeremonyKind::ShareReplacement,
        new_participants: key.participants.clone(),
        new_threshold: key.threshold,
        recovery_profile: key.recovery_profile.clone(),
        reason: "lost disk".into(),
        replaced: Some(target),
    };
    for (backend, epoch) in [("frost-ed25519", key.key_epoch), ("cggmp24-secp256k1", Epoch(key.key_epoch.0 + 1))] {
        let key = KeyDescriptor { backend_id: backend.into(), ..key.clone() };
        assert_eq!(recovery_ceremony_open("p", &key, &replacement, UnixSeconds(T0)).unwrap().ceremony.key_epoch, epoch, "{backend}");
    }

    // Adding a new participant is a reshare, which signer cores do not run.
    let (_, done) = approve(ceremony("share_replacement", json!([key.participants[0].clone(), pid(9)]), None, "new hardware")).await;
    assert_eq!(state(&done), "rejected", "{done}");
    let mut widened = key.participants.clone();
    widened[0] = pid(9);
    let (_, done) = approve(ceremony("rotation", json!(widened), None, "rotate onto new hardware")).await;
    assert_eq!(state(&done), "rejected", "a rotation never adds a member: {done}");
    assert_eq!(runner.opened.lock().len(), 3);

    // A core's refusal (a ceremony on this key is already running) rejects.
    *runner.refuse.lock() = Some(ErrorCode::Conflict);
    let (_, done) = approve(ceremony("recovery", json!(key.participants), None, "restore after incident")).await;
    assert_eq!(state(&done), "rejected", "{done}");
    assert_eq!(runner.opened.lock().len(), 3);

    // `replaced` belongs only to a share replacement among the new participants.
    let (status, _) = call(&app, "POST", "/v1/recovery-ceremonies/proposals", "recover-all", Some(ceremony("rotation", json!(key.participants), Some(key.participants[0].clone()), "x"))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // An enrollment activates only while the signer cores still hold the
    // ceremony's share set: here a later refresh (run outside the API)
    // replaced epoch 3 before the quorum approved it.
    *runner.refuse.lock() = None;
    let (id, done) = approve(ceremony("rotation", json!(key.participants), None, "rotation to epoch 3")).await;
    assert_eq!(state(&done), "active", "{done}");
    let epoch3 = KeyDescriptor { key_epoch: Epoch(key.key_epoch.0 + 1), ..key.clone() };
    runner.completed.lock().insert(format!("recovery-{id}"), epoch3.clone());
    let (status, proposal) = call(&app, "POST", &format!("/v1/recovery-ceremonies/{id}/enrollment"), "recover-all", None).await;
    assert_eq!(status, StatusCode::OK, "{proposal}");
    runner.completed.lock().remove(&format!("recovery-{id}"));
    *runner.swept.lock() = true;
    admin_approves(&app, &world, &proposal, 0).await;
    let (_, done) = admin_approves(&app, &world, &proposal, 1).await;
    assert_eq!(state(&done), "rejected", "{done}");
    assert!(done["state"]["rejected"]["reason"].as_str().is_some_and(|r| r.contains("no longer hold")), "{done}");
    assert_eq!(api.wallet(&c.wallet.chain_wallet_id).unwrap().1, *key, "the wallet stays at the epoch the cores last confirmed");
}

/// Records each POST; answers 500 once for `fail_sequence`.
struct Recorder {
    posts: Mutex<Vec<(String, u64)>>,
    fail_sequence: Mutex<Option<u64>>,
}

impl WebhookTransport for Recorder {
    fn post(&self, url: &str, headers: &[(&str, String)], body: &[u8]) -> OicResult<u16> {
        let event: LifecycleEvent = serde_json::from_slice(body).unwrap();
        let header = headers.iter().find(|(n, _)| *n == "oic-event-sequence").unwrap().1.clone();
        assert_eq!(header, event.body.sequence.to_string());
        let key = SigningKey::from_bytes(&EVENT_KEY).verifying_key();
        let hash = domain_hash(domains::WEBHOOK, &event.body).unwrap();
        key.verify(&hash.0, &ed25519_dalek::Signature::from_slice(&event.signature.bytes.0).unwrap()).expect("event is signed by the event key");
        self.posts.lock().push((url.to_string(), event.body.sequence));
        let mut fail = self.fail_sequence.lock();
        if *fail == Some(event.body.sequence) {
            *fail = None;
            return Ok(500);
        }
        Ok(204)
    }
}

#[tokio::test]
async fn webhooks_deliver_signed_events_in_order_and_retry() {
    let (world, evm, dir, api, app) = setup(0);
    let subscribe = |id: &str, kinds: Value| json!({ "subscription_id": id, "url": format!("https://hooks.example/{id}"), "kinds": kinds });
    assert_eq!(call(&app, "POST", "/v1/webhooks", "only-read", Some(subscribe("all", json!([])))).await.0, StatusCode::FORBIDDEN);
    let insecure = json!({ "subscription_id": "x", "url": "http://hooks.example/x", "kinds": [] });
    assert_eq!(call(&app, "POST", "/v1/webhooks", "only-audit", Some(insecure)).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(call(&app, "POST", "/v1/webhooks", "only-audit", Some(subscribe("all", json!([])))).await.0, StatusCode::OK);
    assert_eq!(call(&app, "POST", "/v1/webhooks", "only-audit", Some(subscribe("policies", json!(["policy_activated"])))).await.0, StatusCode::OK);

    // Three configuration events: two destination versions, then a narrowing policy.
    let c = &evm.chain;
    let mut d = c.destination.clone();
    d.administrative_signatures.clear();
    for allowed in [vec![c.asset.asset_id.clone()], vec![]] {
        d.version += 1;
        d.allowed_assets = allowed;
        let (_, p) = call(&app, "POST", "/v1/destinations/proposals", "admin", Some(serde_json::to_value(&d).unwrap())).await;
        admin_approves(&app, &world, &p, 0).await;
        assert_eq!(state(&admin_approves(&app, &world, &p, 1).await.1), "active");
    }
    let (_, p) = call(&app, "POST", "/v1/policies/proposals", "admin", Some(serde_json::to_value(policy(2, vec![rule(&c.asset.asset_id, 1, 1_000)])).unwrap())).await;
    admin_approves(&app, &world, &p, 0).await;
    assert_eq!(state(&admin_approves(&app, &world, &p, 1).await.1), "active");
    let sequences: Vec<u64> = api.reconciler.events_since(0, 100).unwrap().iter().map(|e| e.body.sequence).collect();
    assert_eq!(sequences.len(), 3);

    let views = |v: Value| serde_json::from_value::<Vec<WebhookView>>(v).unwrap();
    assert_eq!(call(&app, "GET", "/v1/webhooks", "only-read", None).await.0, StatusCode::FORBIDDEN);
    let listed = views(call(&app, "GET", "/v1/webhooks", "only-audit", None).await.1);
    assert_eq!(listed.iter().map(|w| (w.subscription.subscription_id.as_str(), w.delivery.is_none())).collect::<Vec<_>>(), vec![("all", true), ("policies", true)]);

    let recorder = Recorder { posts: Mutex::new(vec![]), fail_sequence: Mutex::new(Some(sequences[1])) };
    let first = api.deliver_webhooks(&recorder, 100).unwrap();
    let all = first.iter().find(|d| d.subscription_id.as_str() == "all").unwrap();
    assert_eq!((all.delivered, all.acknowledged_sequence), (1, sequences[0]));
    assert!(all.stopped.as_deref().unwrap().contains("HTTP 500"), "{all:?}");
    let health = views(call(&app, "GET", "/v1/webhooks", "only-audit", None).await.1)[0].delivery.clone().unwrap();
    assert_eq!((health.delivered_total, health.consecutive_failures), (1, 1));
    assert!(health.last_failure.as_deref().unwrap().contains(&format!("HTTP 500 at sequence {}", sequences[1])), "{health:?}");
    let second = api.deliver_webhooks(&recorder, 100).unwrap();
    let all = second.iter().find(|d| d.subscription_id.as_str() == "all").unwrap();
    assert_eq!((all.delivered, all.acknowledged_sequence, all.stopped.clone()), (2, sequences[2], None));
    let posts = recorder.posts.lock().clone();
    let to = |id: &str| posts.iter().filter(|(u, _)| u.ends_with(id)).map(|(_, s)| *s).collect::<Vec<_>>();
    assert_eq!(to("/all"), vec![sequences[0], sequences[1], sequences[1], sequences[2]], "in order, the refused event retried");
    assert_eq!(to("/policies"), vec![sequences[2]], "kind filter delivers only policy_activated");
    let listed = views(call(&app, "GET", "/v1/webhooks", "only-audit", None).await.1);
    let health = listed[0].delivery.clone().unwrap();
    assert_eq!((listed[0].subscription.acknowledged_sequence, health.delivered_total, health.consecutive_failures, health.last_failure), (sequences[2], 3, 0, None));
    assert!(health.last_success_at.is_some());
    let (status, read) = call(&app, "GET", "/v1/webhooks/all", "only-audit", None).await;
    assert_eq!((status, read["acknowledged_sequence"].clone()), (StatusCode::OK, json!(sequences[2])));
    assert!(api.deliver_webhooks(&recorder, 100).unwrap().iter().all(|d| d.delivered == 0), "nothing redelivered after acknowledgment");
    // Codex review on PR #112: delivery health is written sealed under its
    // row tag, so the sealed store still opens (a plaintext row is refused).
    ApiStore::open_sealed(dir.path().join("api.sqlite"), inst(), env_id(), store_key()).unwrap();
}

/// Offboarding a member: their custody approval passkey stays enrolled until
/// the administrative quorum signs its retirement, then the authority refuses
/// it. Verify: `cargo test --locked -p oic-service-api --test governance offboarded_members_approval_key_retires_at_admin_quorum`.
#[tokio::test]
async fn offboarded_members_approval_key_retires_at_admin_quorum() {
    let (world, _evm, _dir, api, app) = setup(0);
    let credential = world.approver_credentials().into_iter().next().unwrap();
    let change = oic_authorization_state::CredentialChange {
        institution_id: world.authority.config().institution_id.clone(),
        environment_id: world.authority.config().environment_id.clone(),
        credential_id: credential.credential_id.clone(),
        previous_change: 0,
        credential: Some(credential.clone()),
    };
    let hash = change.hash().unwrap();
    let signatures = world.admins[..2].iter().map(|(id, key)| sign(key, id, &hash)).collect();
    world.authority.change_credential(change, signatures).unwrap();
    let request = json!({ "person_id": credential.person_id, "reason": "offboarded" });

    assert_eq!(call(&app, "POST", "/v1/approval-credentials/retirements", "admin", Some(json!({ "person_id": "nobody", "reason": "x" }))).await.0, StatusCode::NOT_FOUND);
    let (status, proposals) = call(&app, "POST", "/v1/approval-credentials/retirements", "admin", Some(request.clone())).await;
    assert_eq!(status, StatusCode::OK, "{proposals}");
    let proposal = &proposals[0];
    assert_eq!(proposal["diff"]["direction"], "narrowing", "{proposal}");
    assert_eq!(call(&app, "POST", "/v1/approval-credentials/retirements", "admin", Some(request)).await.1, proposals, "proposing again returns the same proposals");

    // One admin signature is not the quorum: the credential still counts.
    let (_, one) = admin_approves(&app, &world, proposal, 0).await;
    assert_eq!(state(&one), "pending_approvals", "{one}");
    assert!(api.coordinator.authority().approval_credentials().unwrap().unwrap().iter().any(|c| c.credential_id == credential.credential_id));
    // Simulate a lost acknowledgement: the authority retires the credential
    // with the quorum's signatures, but the API never records it.
    let change: oic_authorization_state::CredentialChange = serde_json::from_value(proposal["change"]["approval_credential"]["change"].clone()).unwrap();
    let hash: Hash32 = serde_json::from_value(proposal["signed_hash"].clone()).unwrap();
    let quorum = world.admins[..2].iter().map(|(id, key)| sign(key, id, &hash)).collect();
    let committed = world.authority.change_credential(change, quorum).unwrap();
    let (_, done) = admin_approves(&app, &world, proposal, 1).await;
    assert_eq!(state(&done), "active", "{done}");
    assert_eq!(done["state"]["active"]["commit_sequence"], committed, "{done}");
    assert!(!api.coordinator.authority().approval_credentials().unwrap().unwrap().iter().any(|c| c.credential_id == credential.credential_id));
}

/// Adding a token is an admin-quorum change: lookups and proposals need
/// `administer`, a watch-only token is refused, the token is unusable until
/// two admins sign, and their signatures over the next material enrollment
/// re-enroll the signers' asset set. A second proposal built on the old
/// enrollment is rejected instead of dropping the first token.
/// Verify: `cargo test -p oic-service-api --test governance token_enrollment`.
#[tokio::test]
async fn token_enrollment_needs_admin_quorum_and_reenrolls_the_signers() {
    let (world, evm, _dir, api, app) = setup(0);
    let c = &evm.chain;
    let network = c.asset.network_id.to_string();
    let lookup = json!({ "network_id": network, "address": "0xmeme" });
    let propose = |address: &str, id: &str| json!({ "network_id": network, "address": address, "asset_id": id });
    let (status, error) = call(&app, "POST", "/v1/assets/proposals", "admin", Some(propose("0xmeme", "meme"))).await;
    assert_eq!((status, &error["code"]), (StatusCode::BAD_REQUEST, &json!("UNSUPPORTED_CAPABILITY")), "no enrollment installed yet: {error}");
    let provisioned = oic_policy_kernel::sign_material_enrollment(
        oic_policy_kernel::material_enrollment(inst(), env_id(), Epoch(1), [&c.asset], [&c.wallet], [&vault()], [&c.key], [&c.destination]).unwrap(),
        &world.admins,
    )
    .unwrap();
    api.install_material_enrollment(&provisioned).unwrap();

    assert_eq!(call(&app, "POST", "/v1/assets/lookup", "only-read", Some(lookup.clone())).await.0, StatusCode::FORBIDDEN);
    let (status, found) = call(&app, "POST", "/v1/assets/lookup", "admin", Some(lookup)).await;
    assert_eq!((status, &found["facts"]["decimals"], &found["facts"]["symbol"]), (StatusCode::OK, &json!(9), &json!("MEME")), "{found}");
    let (status, error) = call(&app, "POST", "/v1/assets/proposals", "admin", Some(propose("0x2022", "hooked"))).await;
    assert_eq!(status, StatusCode::CONFLICT, "a watch-only token cannot be enrolled for sending: {error}");
    assert_eq!(call(&app, "POST", "/v1/assets/proposals", "only-read", Some(propose("0xmeme", "meme"))).await.0, StatusCode::FORBIDDEN);

    let (status, proposal) = call(&app, "POST", "/v1/assets/proposals", "admin", Some(propose("0xmeme", "meme"))).await;
    assert_eq!((status, &proposal["diff"]["direction"]), (StatusCode::OK, &json!("widening")), "{proposal}");
    let (_, stale) = call(&app, "POST", "/v1/assets/proposals", "admin", Some(propose("0xlate", "late"))).await;
    let (status, again) = call(&app, "POST", "/v1/assets/proposals", "admin", Some(propose("0xmeme", "meme-2"))).await;
    assert_eq!(status, StatusCode::CONFLICT, "the same token is already proposed: {again}");
    let listed = |v: &Value, id: &str| v.as_array().unwrap().iter().find(|e| e["asset"]["asset_id"] == id).map(|e| e["state"].clone());
    let (_, assets) = call(&app, "GET", "/v1/assets", "only-read", None).await;
    assert_eq!(listed(&assets, "meme"), Some(json!("pending")), "{assets}");
    assert!(api.asset(&AssetId::unchecked("meme")).is_err(), "unusable before the quorum");

    let (_, one) = admin_approves(&app, &world, &proposal, 0).await;
    assert_eq!(state(&one), "pending_approvals", "one admin is not a quorum: {one}");
    let (_, done) = admin_approves(&app, &world, &proposal, 1).await;
    assert_eq!(state(&done), "active", "{done}");
    let (_, assets) = call(&app, "GET", "/v1/assets", "only-read", None).await;
    assert_eq!(listed(&assets, "meme"), Some(json!("active")));
    let meme = api.asset(&AssetId::unchecked("meme")).unwrap();
    assert_eq!((meme.decimals, meme.symbol.as_str()), (9, "MEME"));

    // The signed enrollment the signers load next: one epoch up, the new
    // asset added, every earlier entry kept, and the admin quorum's signatures.
    assert_eq!(call(&app, "GET", "/v1/material-enrollment", "only-read", None).await.0, StatusCode::FORBIDDEN);
    let (status, enrolled) = call(&app, "GET", "/v1/material-enrollment", "admin", None).await;
    assert_eq!(status, StatusCode::OK, "{enrolled}");
    let enrolled: MaterialEnrollment = serde_json::from_value(enrolled).unwrap();
    assert_eq!(enrolled.enrollment_epoch, Epoch(2));
    assert!(enrolled.assets.contains(&oic_policy_kernel::asset_hash(&meme).unwrap()) && provisioned.assets.is_subset(&enrolled.assets));
    let keys: Vec<_> = world.admins.iter().map(|(id, k)| (id.clone(), k.verifying_key())).collect();
    oic_policy_kernel::verify_material_enrollment_admin_signatures(&enrolled, &keys, 2).unwrap();
    // A restart installs the provisioned epoch-1 enrollment again; the newer one stays.
    assert_eq!(api.install_material_enrollment(&provisioned).unwrap().enrollment_epoch, Epoch(2));

    admin_approves(&app, &world, &stale, 0).await;
    let (_, late) = admin_approves(&app, &world, &stale, 1).await;
    assert_eq!(state(&late), "rejected", "built on epoch 1, which moved: {late}");
    assert!(api.asset(&AssetId::unchecked("late")).is_err());
    let (status, balances) = call(&app, "GET", &format!("/v1/wallets/{}/chain-balances", c.wallet.chain_wallet_id), "only-read", None).await;
    assert_eq!(status, StatusCode::OK, "{balances}");
    assert!(balances["balances"].as_array().unwrap().iter().any(|b| b["asset_id"] == "meme" && b["amount_base_units"] == "777"), "{balances}");
}

/// On a mainnet network a policy proposal cannot go below the mainnet
/// floor, and the mainnet default rule passes; the same weak policy on a
/// testnet deployment is accepted.
/// Verify: `cargo test -p oic-service-api --test governance mainnet`.
#[tokio::test]
async fn mainnet_policy_is_held_to_the_stricter_floor() {
    let world = World::new();
    let evm = evm_chain(&world);
    let c = &evm.chain;
    world.authority.set_policy(&world.sign_policy(policy(1, vec![rule(&c.asset.asset_id, 1, 10_000_000)]))).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let app = router(api_with(&world, c, &dir.path().join("api.sqlite"), true, None));
    let weak = policy(2, vec![rule(&c.asset.asset_id, 1, 10_000_000)]);
    let (status, error) = call(&app, "POST", "/v1/policies/proposals", "admin", Some(serde_json::to_value(&weak).unwrap())).await;
    assert_eq!(status, StatusCode::CONFLICT, "{error}");
    assert!(error["detail"].as_str().unwrap().contains("at least 2 approvers"), "{error}");

    // The active (provisioned) policy is weak, so a token on this mainnet
    // network cannot be enrolled under it.
    let api = api_with(&world, c, &dir.path().join("api-2.sqlite"), true, None);
    let (status, error) = call(&router(api), "POST", "/v1/assets/proposals", "admin", Some(json!({ "network_id": c.asset.network_id, "address": "0xmeme", "asset_id": "meme" }))).await;
    assert_eq!(status, StatusCode::CONFLICT, "{error}");

    let mut strict = policy(2, vec![oic_policy_kernel::mainnet_default_rule(&c.asset, vault_id(), vec![c.destination.destination_id.clone()], Amount(10u128.pow(17))).unwrap()]);
    strict.privilege_expansion_delay_seconds = oic_policy_kernel::MAINNET_MIN_EXPANSION_DELAY_SECONDS;
    // A weak rule for a token not enrolled yet counts as mainnet: it cannot
    // wait in the policy for its token to arrive.
    let mut waiting = strict.clone();
    waiting.rules.push(PolicyRule { rule_id: "later".into(), ..rule(&AssetId::unchecked("future-token"), 1, 10_000_000) });
    let (status, error) = call(&app, "POST", "/v1/policies/proposals", "admin", Some(serde_json::to_value(&waiting).unwrap())).await;
    assert!(status == StatusCode::CONFLICT && error["detail"].as_str().unwrap().contains("later:"), "{error}");
    let (status, proposal) = call(&app, "POST", "/v1/policies/proposals", "admin", Some(serde_json::to_value(&strict).unwrap())).await;
    assert_eq!(status, StatusCode::OK, "{proposal}");

    let (_w, _e, _d, _api, testnet) = setup(0);
    let (status, accepted) = call(&testnet, "POST", "/v1/policies/proposals", "admin", Some(serde_json::to_value(&weak).unwrap())).await;
    assert_eq!(status, StatusCode::OK, "testnet keeps its own limits: {accepted}");
}

#[tokio::test]
async fn governed_api_credential_activates_after_quorum_and_delay_then_revokes() {
    let (world, evm, _dir, _api, app) = setup(DELAY);
    let wallet = format!("/v1/wallets/{}", evm.chain.wallet.chain_wallet_id);
    let token = "service-token-generated-by-the-caller";
    let hash = sha256(token.as_bytes());
    let request = json!({
        "credential_id": "settlement-bot",
        "token_hash": hash,
        "vaults": [vault_id()],
        "scopes": ["read"],
        "expires_at": world.clock.now().0 + 3 * DELAY,
        "reason": "reads balances for the settlement report",
    });
    // Enrolling a credential is administration: the read-only bearer cannot.
    assert_eq!(call(&app, "POST", "/v1/api-credentials/proposals", "only-read", Some(request.clone())).await.0, StatusCode::FORBIDDEN);
    let mut past = request.clone();
    past["expires_at"] = json!(world.clock.now().0);
    assert_eq!(call(&app, "POST", "/v1/api-credentials/proposals", "admin", Some(past)).await.0, StatusCode::BAD_REQUEST);
    for id in ["", "two words", ".", ".."] {
        let mut unaddressable = request.clone();
        unaddressable["credential_id"] = json!(id);
        assert_eq!(call(&app, "POST", "/v1/api-credentials/proposals", "admin", Some(unaddressable)).await.0, StatusCode::BAD_REQUEST, "{id:?} could never be revoked by path");
    }
    for scope in ["administer", "recover", "propose_for_members", "manage_users"] {
        let mut privileged = request.clone();
        privileged["scopes"] = json!(["read", scope]);
        assert_eq!(call(&app, "POST", "/v1/api-credentials/proposals", "admin", Some(privileged)).await.0, StatusCode::BAD_REQUEST, "{scope} stays with deployment credentials");
    }
    let mut reused = request.clone();
    reused["token_hash"] = json!(sha256(b"admin"));
    assert_eq!(call(&app, "POST", "/v1/api-credentials/proposals", "admin", Some(reused)).await.0, StatusCode::CONFLICT, "a token in use is refused");

    let (status, proposal) = call(&app, "POST", "/v1/api-credentials/proposals", "admin", Some(request.clone())).await;
    assert_eq!((status, state(&proposal), proposal["diff"]["direction"].as_str()), (StatusCode::OK, "pending_approvals".into(), Some("widening")), "{proposal}");
    assert_eq!(call(&app, "POST", "/v1/api-credentials/proposals", "admin", Some(request)).await.1, proposal, "proposing again returns the same proposal");
    let listed = |rows: &Value| rows.as_array().unwrap().iter().find(|r| r["credential_id"] == "settlement-bot").cloned().unwrap();
    let (_, rows) = call(&app, "GET", "/v1/api-credentials", "only-audit", None).await;
    assert_eq!(listed(&rows)["state"], "pending_approval");
    assert!(!rows.to_string().contains(&hash.to_hex()), "the inventory never carries a token hash");
    assert_eq!(call(&app, "GET", &wallet, token, None).await.0, StatusCode::UNAUTHORIZED, "not before the quorum");

    admin_approves(&app, &world, &proposal, 0).await;
    let (_, scheduled) = admin_approves(&app, &world, &proposal, 1).await;
    assert_eq!(state(&scheduled), "scheduled", "{scheduled}");
    assert_eq!(call(&app, "GET", &wallet, token, None).await.0, StatusCode::UNAUTHORIZED, "not during the expansion delay");
    world.clock.advance(DELAY);
    let activate = format!("/v1/configuration-proposals/{}/activate", proposal["proposal_id"].as_str().unwrap());
    assert_eq!(state(&call(&app, "POST", &activate, "admin", None).await.1), "active");
    assert_eq!(call(&app, "GET", &wallet, token, None).await.0, StatusCode::OK);
    assert_eq!(call(&app, "POST", "/v1/intents", token, Some(json!("malformed"))).await.0, StatusCode::FORBIDDEN, "only its scopes");
    assert_eq!(listed(&call(&app, "GET", "/v1/api-credentials", "admin", None).await.1)["state"], "active");

    // Revocation narrows: in force at the quorum, and the next call fails.
    let revoke = call(&app, "POST", "/v1/api-credentials/settlement-bot/revocations", "admin", Some(json!({"reason":"report retired"}))).await.1;
    assert_eq!(revoke["diff"]["direction"], "narrowing", "{revoke}");
    assert_eq!(listed(&call(&app, "GET", "/v1/api-credentials", "admin", None).await.1)["revocation_proposal_id"], revoke["proposal_id"]);
    admin_approves(&app, &world, &revoke, 0).await;
    let (_, done) = admin_approves(&app, &world, &revoke, 2).await;
    assert_eq!(state(&done), "active", "{done}");
    assert_eq!(call(&app, "GET", &wallet, token, None).await.0, StatusCode::UNAUTHORIZED);
    let row = listed(&call(&app, "GET", "/v1/api-credentials", "admin", None).await.1);
    assert_eq!((row["state"].as_str(), row["revoked"]["reason"].as_str()), (Some("revoked"), Some("report retired")));
    assert_eq!(call(&app, "POST", "/v1/api-credentials/settlement-bot/revocations", "admin", Some(json!({"reason":"again"}))).await.0, StatusCode::NOT_FOUND);

    // An expiring credential stops at its expiry without a revocation.
    let short = "short-lived-token";
    let one_day = json!({
        "credential_id": "one-day", "token_hash": sha256(short.as_bytes()), "vaults": [vault_id()], "scopes": ["read", "propose"],
        "expires_at": world.clock.now().0 + DELAY + 60, "reason": "one audit export",
    });
    let (_, proposal) = call(&app, "POST", "/v1/api-credentials/proposals", "admin", Some(one_day.clone())).await;
    admin_approves(&app, &world, &proposal, 0).await;
    admin_approves(&app, &world, &proposal, 1).await;
    world.clock.advance(DELAY);
    call(&app, "POST", &format!("/v1/configuration-proposals/{}/activate", proposal["proposal_id"].as_str().unwrap()), "admin", None).await;
    assert_eq!(call(&app, "GET", &wallet, short, None).await.0, StatusCode::OK);
    // Its propose scope passes the HTTP scope gate: the malformed body is
    // what the route refuses, not the credential.
    assert_eq!(call(&app, "POST", "/v1/intents", short, Some(json!("malformed"))).await.0, StatusCode::BAD_REQUEST, "a governed propose scope reaches the write route");
    world.clock.advance(60);
    assert_eq!(call(&app, "GET", &wallet, short, None).await.0, StatusCode::UNAUTHORIZED);
    let rows = call(&app, "GET", "/v1/api-credentials", "admin", None).await.1;
    let expired = rows.as_array().unwrap().iter().find(|r| r["credential_id"] == "one-day").unwrap();
    assert_eq!(expired["state"], "expired");
    // A retry that lost its response still gets the proposal back after the expiry.
    let (status, again) = call(&app, "POST", "/v1/api-credentials/proposals", "admin", Some(one_day)).await;
    assert_eq!((status, &again["proposal_id"]), (StatusCode::OK, &proposal["proposal_id"]), "{again}");

    // Two pending enrollments may name one token hash; only the first to
    // activate claims it, so one bearer never maps to two credentials.
    let shared = sha256(b"shared-token");
    let enroll = |id: &str| json!({"credential_id": id, "token_hash": shared, "vaults": [vault_id()], "scopes": ["read"], "expires_at": world.clock.now().0 + 10 * DELAY, "reason": "twin"});
    let (_, first) = call(&app, "POST", "/v1/api-credentials/proposals", "admin", Some(enroll("twin-a"))).await;
    let (_, second) = call(&app, "POST", "/v1/api-credentials/proposals", "admin", Some(enroll("twin-b"))).await;
    for p in [&first, &second] {
        admin_approves(&app, &world, p, 0).await;
        admin_approves(&app, &world, p, 1).await;
    }
    world.clock.advance(DELAY);
    let activate = |p: &Value| format!("/v1/configuration-proposals/{}/activate", p["proposal_id"].as_str().unwrap());
    assert_eq!(state(&call(&app, "POST", &activate(&first), "admin", None).await.1), "active");
    let (_, lost) = call(&app, "POST", &activate(&second), "admin", None).await;
    assert_eq!(lost["state"]["rejected"]["reason"], "another governed credential uses this token", "{lost}");
    // A deployment that reports no signers says so instead of an empty roster.
    let (status, error) = call(&app, "GET", "/v1/signers", "only-read", None).await;
    assert_eq!((status, error["code"].as_str()), (StatusCode::BAD_REQUEST, Some("UNSUPPORTED_CAPABILITY")));
}
