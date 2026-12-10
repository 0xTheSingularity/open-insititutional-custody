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
    out.into_iter()
        .map(|(token, id, scopes)| ApiCredential {
            token_hash: sha256(token.as_bytes()),
            // The administrator is provisioned ahead for a vault it may create.
            vaults: if token == "admin" { vec![vault_id(), VaultId::unchecked("vault-3")] } else { vec![vault_id()] },
            credential_id: CredentialId::unchecked(id),
            scopes,
        })
        .collect()
}

fn api(world: &World, c: &Chain, path: &std::path::Path) -> Arc<Api<InMemoryAuthorityStore>> {
    let mut catalog = Catalog::default();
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
        store: Arc::new(ApiStore::open(path, inst(), env_id()).unwrap()),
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
        checks: PreSignChecks::default(),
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
        ("/v1/approval-credentials/retirements", Scope::Administer),
        ("/v1/configuration-proposals/cfg-x/approvals", Scope::Administer),
        ("/v1/configuration-proposals/cfg-x/activate", Scope::Administer),
        ("/v1/reconciliation/corrections", Scope::Reconcile),
        ("/v1/webhooks", Scope::Audit),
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

    let unfreeze = format!("/v1/vaults/{}/unfreeze", vault_id());
    let sigs = |n: usize, h: &Hash32| world.admins[..n].iter().map(|(id, k)| sign(k, id, h)).collect::<Vec<_>>();
    let (status, _) = call(&app, "POST", &unfreeze, "admin", Some(json!({ "signatures": sigs(1, &receipt.unfreeze_hash) }))).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "one administrator is below quorum");
    let (status, _) = call(&app, "POST", &unfreeze, "admin", Some(json!({ "signatures": sigs(2, &receipt.unfreeze_hash) }))).await;
    assert_eq!(status, StatusCode::OK);
    assert!(world.authority.freeze_record(&vault_scope).unwrap().is_none());

    let (status, halted) = call(&app, "POST", "/v1/halt", "only-recover", Some(request(FreezeScope::Global, &responder.1))).await;
    assert_eq!(status, StatusCode::OK, "{halted}");
    let halted: FreezeReceipt = serde_json::from_value(halted).unwrap();
    assert!(world.authority.freeze_record(&FreezeScope::Global).unwrap().is_some());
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
    let (world, evm, _dir, api, app) = setup(0);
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

    let recorder = Recorder { posts: Mutex::new(vec![]), fail_sequence: Mutex::new(Some(sequences[1])) };
    let first = api.deliver_webhooks(&recorder, 100).unwrap();
    let all = first.iter().find(|d| d.subscription_id.as_str() == "all").unwrap();
    assert_eq!((all.delivered, all.acknowledged_sequence), (1, sequences[0]));
    assert!(all.stopped.as_deref().unwrap().contains("HTTP 500"), "{all:?}");
    let second = api.deliver_webhooks(&recorder, 100).unwrap();
    let all = second.iter().find(|d| d.subscription_id.as_str() == "all").unwrap();
    assert_eq!((all.delivered, all.acknowledged_sequence, all.stopped.clone()), (2, sequences[2], None));
    let posts = recorder.posts.lock().clone();
    let to = |id: &str| posts.iter().filter(|(u, _)| u.ends_with(id)).map(|(_, s)| *s).collect::<Vec<_>>();
    assert_eq!(to("/all"), vec![sequences[0], sequences[1], sequences[1], sequences[2]], "in order, the refused event retried");
    assert_eq!(to("/policies"), vec![sequences[2]], "kind filter delivers only policy_activated");
    let (status, read) = call(&app, "GET", "/v1/webhooks/all", "only-audit", None).await;
    assert_eq!((status, read["acknowledged_sequence"].clone()), (StatusCode::OK, json!(sequences[2])));
    assert!(api.deliver_webhooks(&recorder, 100).unwrap().iter().all(|d| d.delivered == 0), "nothing redelivered after acknowledgment");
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
