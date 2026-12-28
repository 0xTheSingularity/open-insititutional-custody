//! RFC 0001 §4.2 and §13.1/§13.3 over HTTP: configuration proposals with an
//! administrative quorum, before/after diffs, and a privilege-expansion delay
//! for widening changes; wallet enrollment that stays inactive until
//! approved; freeze, halt, and unfreeze; recovery-ceremony proposals; the
//! full scope set; signer trust and signer governance proposals; and
//! signed, sequenced, retried webhooks.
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
        scan_movers: Default::default(),
        wallet_locks: Default::default(),
    })
}

/// A world whose active policy (epoch 1) imposes `delay` on widening
/// changes; all three provisioned administrators signed it and the
/// destination, so a roster that raises the quorum or drops one of them
/// keeps both valid.
fn setup(delay: u64) -> (World, EvmChain, tempfile::TempDir, Arc<Api<InMemoryAuthorityStore>>, Router) {
    setup_signed(delay, 3)
}

/// As [`setup`], with the destination signed by the first `signers`
/// administrators only.
fn setup_signed(delay: u64, signers: usize) -> (World, EvmChain, tempfile::TempDir, Arc<Api<InMemoryAuthorityStore>>, Router) {
    let world = World::new();
    let mut evm = evm_chain(&world);
    let dh = oic_policy_kernel::destination_hash(&evm.chain.destination).unwrap();
    evm.chain.destination.administrative_signatures = world.admins[..signers].iter().map(|(id, key)| sign(key, id, &dh)).collect();
    let mut p = policy(1, vec![rule(&evm.chain.asset.asset_id, 1, 10_000_000)]);
    p.privilege_expansion_delay_seconds = delay;
    let h = oic_policy_kernel::policy_hash(&p).unwrap();
    p.administrative_signatures = world.admins.iter().map(|(id, key)| sign(key, id, &h)).collect();
    world.authority.set_policy(&p).unwrap();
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
    if serde_json::from_slice::<Value>(&bytes).is_ok_and(|v| v["signed_hash"].is_string() && v["change"].is_object()) {
        signing_page_agrees(std::str::from_utf8(&bytes).unwrap());
    }
    (status, serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&bytes) })))
}

/// The browser signing page rebuilds this proposal and gets the hash the API
/// reports. It refuses, by name, the kinds no console flow proposes.
fn signing_page_agrees(proposal: &str) {
    let shown = oic_approval_web::admin_request(proposal);
    let v: Value = serde_json::from_str(proposal).unwrap();
    let kind = v["change"].as_object().unwrap().keys().next().unwrap().clone();
    if ["wallet", "recovery_ceremony", "key_enrollment"].contains(&kind.as_str()) {
        assert!(shown.unwrap_err().contains("cannot show this change"), "{kind}");
        return;
    }
    let card: Value = serde_json::from_str(&shown.unwrap_or_else(|e| panic!("{kind}: {e}"))).unwrap();
    assert_eq!(card["signed_hash"], v["signed_hash"], "{kind}");
    // A hash for anything else is refused.
    let mut other = v.clone();
    other["signed_hash"] = json!(format!("0x{}", "11".repeat(32)));
    assert!(oic_approval_web::admin_request(&other.to_string()).unwrap_err().starts_with("Refused"), "{kind}");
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
        ("/v1/approval-credentials/enrollments", Scope::Administer),
        ("/v1/approval-credentials/retirements", Scope::Administer),
        ("/v1/signer-trust/proposals", Scope::Administer),
        ("/v1/admin-roster/proposals", Scope::Administer),
        ("/v1/assets/lookup", Scope::Administer),
        ("/v1/assets/proposals", Scope::Administer),
        ("/v1/material-enrollment/proposals", Scope::Administer),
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
    // One operation per method handler on each `.route(` line.
    let routed: usize = include_str!("../src/http.rs")
        .lines()
        .filter(|l| l.contains(".route(\""))
        .map(|l| [" get(", " post(", ".get(", ".post("].iter().map(|m| l.matches(m).count()).sum::<usize>())
        .sum();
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

    // A key ID names one group key: a wallet cannot bind it to another.
    let mut other_key = c.key.clone();
    other_key.public_key.bytes = Bytes(vec![2; 33]);
    let (status, error) = call(&app, "POST", "/v1/vaults/vault-1/wallets", "admin", Some(json!({ "wallet": wallet, "key": other_key }))).await;
    assert_eq!(status, StatusCode::CONFLICT, "{error}");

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
        key_epoch: Some(key.key_epoch),
        vaults: None,
    };
    for (backend, epoch) in [("frost-ed25519", key.key_epoch), ("cggmp24-secp256k1", Epoch(key.key_epoch.0 + 1))] {
        let key = KeyDescriptor { backend_id: backend.into(), ..key.clone() };
        assert_eq!(recovery_ceremony_open("p", &key, &replacement, UnixSeconds(T0)).unwrap().ceremony.key_epoch, epoch, "{backend}");
    }
    // A proposal made for an earlier epoch does not open on the current one.
    let stale = RecoveryCeremony { key_epoch: Some(Epoch(key.key_epoch.0 - 1)), ..replacement.clone() };
    assert_eq!(recovery_ceremony_open("p", &key, &stale, UnixSeconds(T0)).unwrap_err().code, ErrorCode::InvalidRequest);
    // Nor does one stored before proposals recorded their epoch.
    let unbound = RecoveryCeremony { key_epoch: None, ..replacement.clone() };
    assert_eq!(recovery_ceremony_open("p", &key, &unbound, UnixSeconds(T0)).unwrap_err().code, ErrorCode::InvalidRequest);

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

/// A new approval passkey needs two admin-quorum changes in order: the
/// signers' trust configuration, then the authority's enrollment. Until both
/// are in force the key is not offered to approvers.
/// Verify: `cargo test -p oic-service-api --test governance approval_passkey`.
#[tokio::test]
async fn approval_passkey_enrolls_at_admin_quorum_after_the_signers_learn_it() {
    let (world, evm, _dir, api, app) = setup(0);
    let genesis = world.trust_roots(vec![evm.chain.profile.clone()]).trust_config;
    api.install_signer_trust(&oic_signer::sign_signer_trust_config(genesis, &world.admins[..2]).unwrap()).unwrap();
    let path = "/v1/approval-credentials/enrollments";
    // The P-256 generator, a valid public key nobody holds.
    let sec1 = "036b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296";
    let credential = oic_approval_verifier::ApproverCredential {
        credential_id: CredentialId::unchecked("passkey-1"),
        person_id: CredentialId::unchecked("naman"),
        verifying_key: oic_policy_kernel::ApproverKey::WebAuthn {
            public_key_sec1: Bytes((0..33).map(|i| u8::from_str_radix(&sec1[2 * i..2 * i + 2], 16).unwrap()).collect()),
            rp_id: "wallet.example".into(),
            allowed_origins: vec!["https://wallet.example".into()],
            backup_eligible: false,
            aaguid: None,
        },
        role: ApprovalRole::TreasuryApprover,
    };
    let request = |label: &str| {
        Some(serde_json::to_value(oic_service_api::ApproverEnrollment { credential: credential.clone(), raw_credential_id: Bytes(vec![7; 16]), label: label.into() }).unwrap())
    };

    assert_eq!(call(&app, "POST", path, "only-read", request("Ledger")).await.0, StatusCode::FORBIDDEN);
    assert_eq!(call(&app, "POST", path, "admin", request(" ")).await.0, StatusCode::BAD_REQUEST);
    let mut software = request("Ledger").unwrap();
    software["credential"] = serde_json::to_value(&world.approver_credentials()[0]).unwrap();
    assert_eq!(call(&app, "POST", path, "admin", Some(software)).await.0, StatusCode::BAD_REQUEST, "only passkeys");

    let (status, proposals) = call(&app, "POST", path, "admin", request("Ledger")).await;
    assert_eq!(status, StatusCode::OK, "{proposals}");
    let (trust, enroll) = (&proposals[0], &proposals[1]);
    assert!(trust["change"]["signer_trust"].is_object() && enroll["change"]["approval_credential"].is_object(), "{proposals}");
    assert_eq!((&trust["diff"]["direction"], &enroll["diff"]["direction"]), (&json!("widening"), &json!("widening")));
    assert_eq!(call(&app, "POST", path, "admin", request("Ledger")).await.1, proposals, "asking again returns the same proposals");
    assert_eq!(call(&app, "POST", path, "admin", request("Other")).await.0, StatusCode::CONFLICT);

    // Out of order: the quorum is met, but the key waits for the signers.
    admin_approves(&app, &world, enroll, 0).await;
    assert_eq!(admin_approves(&app, &world, enroll, 1).await.0, StatusCode::CONFLICT);
    let enrolled = || api.coordinator.authority().approval_enrollments().unwrap().contains_key(&credential.credential_id);
    assert!(!enrolled());
    admin_approves(&app, &world, trust, 0).await;
    let (_, done) = admin_approves(&app, &world, trust, 1).await;
    assert_eq!(state(&done), "active", "{done}");
    assert_eq!(call(&app, "GET", "/v1/approval-credentials", "only-read", None).await, (StatusCode::OK, json!([])));
    let left = call(&app, "POST", path, "admin", request("Ledger")).await.1;
    assert_eq!(left.as_array().unwrap().len(), 1, "only the enrollment is left: {left}");

    let activate = format!("/v1/configuration-proposals/{}/activate", enroll["proposal_id"].as_str().unwrap());
    let (_, done) = call(&app, "POST", &activate, "admin", None).await;
    assert_eq!(state(&done), "active", "{done}");
    assert!(enrolled());
    let (status, listed) = call(&app, "GET", "/v1/approval-credentials", "only-read", None).await;
    assert_eq!((status, &listed[0]["label"], &listed[0]["person_id"]), (StatusCode::OK, &json!("Ledger"), &json!("naman")), "{listed}");
    assert_eq!(call(&app, "POST", path, "admin", request("Ledger")).await.0, StatusCode::CONFLICT, "ids are never reused");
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
    let keys: Vec<_> = world.admins.iter().map(|(id, k)| (id.clone(), k.verifying_key().into())).collect();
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

/// Signer trust and governance proposals (RFC 0001 §4.2): the next
/// configuration is proposed unsigned against the one in force, with a
/// before/after diff; a quorum of the signer administrators in force signs
/// it; a widening change waits for the signer trust's own expansion delay,
/// a narrowing one applies at once, and a removed administrator's signature
/// no longer counts. A15: one administrator's signature leaves the proposal
/// pending. A quorum-signed configuration passes the signers' own checks.
/// Verify: `cargo test -p oic-service-api --test governance signer_trust`
#[tokio::test]
async fn signer_trust_proposals_carry_governance_diffs_quorum_and_delay() {
    use oic_signer::{signer_trust_hash, verify_signer_trust_config, verify_signer_trust_succession, SignerTrustConfig};
    let (world, evm, _dir, api, app) = setup(0);
    let (status, error) = call(&app, "GET", "/v1/signer-trust", "only-read", None).await;
    assert_eq!((status, &error["code"]), (StatusCode::BAD_REQUEST, &json!("UNSUPPORTED_CAPABILITY")), "nothing installed yet: {error}");
    let mut genesis = world.trust_roots(vec![evm.chain.profile.clone()]).trust_config;
    genesis.privilege_expansion_delay_seconds = DELAY;
    let genesis = oic_signer::sign_signer_trust_config(genesis, &world.admins[..2]).unwrap();
    api.install_signer_trust(&genesis).unwrap();

    let (status, view) = call(&app, "GET", "/v1/signer-trust", "only-read", None).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(serde_json::from_value::<SignerTrustConfig>(view["current"].clone()).unwrap(), genesis);
    assert_eq!(view["pending"], json!([]));

    let next = |from: &SignerTrustConfig, f: &dyn Fn(&mut SignerTrustConfig)| {
        let mut c = from.successor().unwrap();
        f(&mut c);
        c
    };
    let approver = |c: &mut SignerTrustConfig| {
        c.governance.approvers.push(oic_approval_verifier::ApproverCredential {
            credential_id: CredentialId::unchecked("approver-3"),
            person_id: CredentialId::unchecked("approver-3"),
            verifying_key: SigningKey::from_bytes(&[63; 32]).verifying_key().into(),
            role: ApprovalRole::TreasuryApprover,
        })
    };
    let wider = next(&genesis, &approver);
    let body = |c: &SignerTrustConfig| Some(serde_json::to_value(c).unwrap());
    assert_eq!(call(&app, "POST", "/v1/signer-trust/proposals", "only-read", body(&wider)).await.0, StatusCode::FORBIDDEN);
    let signed = oic_signer::sign_signer_trust_config(wider.clone(), &world.admins[..2]).unwrap();
    assert_eq!(call(&app, "POST", "/v1/signer-trust/proposals", "admin", body(&signed)).await.0, StatusCode::BAD_REQUEST, "signatures come from approvals");
    let mut skipped = wider.clone();
    skipped.config_epoch = Epoch(3);
    assert_eq!(call(&app, "POST", "/v1/signer-trust/proposals", "admin", body(&skipped)).await.0, StatusCode::CONFLICT);

    // A second widening proposal at the same epoch, to be superseded.
    let other = next(&genesis, &|c| {
        approver(c);
        c.privilege_expansion_delay_seconds = DELAY + 1;
    });
    let (_, superseded) = call(&app, "POST", "/v1/signer-trust/proposals", "admin", body(&other)).await;
    let (status, proposal) = call(&app, "POST", "/v1/signer-trust/proposals", "admin", body(&wider)).await;
    assert_eq!(status, StatusCode::OK, "{proposal}");
    assert_eq!((state(&proposal), &proposal["diff"]["direction"]), ("pending_approvals".into(), &json!("widening")));
    assert_eq!(proposal["signed_hash"], serde_json::to_value(signer_trust_hash(&wider).unwrap()).unwrap());
    let paths: Vec<&str> = proposal["diff"]["entries"].as_array().unwrap().iter().map(|e| e["path"].as_str().unwrap()).collect();
    assert_eq!(paths, ["governance.approvers[approver-3]"]);
    let key: String = SigningKey::from_bytes(&[63; 32]).verifying_key().to_bytes().iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        proposal["diff"]["entries"][0]["after"],
        json!(format!("credential approver-3 role=treasury_approver person=approver-3 key=ed25519 {key}")),
        "administrators approve readable text, not Debug output"
    );

    admin_approves(&app, &world, &superseded, 0).await;
    let (_, first) = admin_approves(&app, &world, &superseded, 2).await;
    assert_eq!(state(&first), "scheduled", "{first}");
    let (_, one) = admin_approves(&app, &world, &proposal, 0).await;
    assert_eq!(state(&one), "pending_approvals", "{one}");
    let (_, two) = admin_approves(&app, &world, &proposal, 1).await;
    assert_eq!(two["state"]["scheduled"]["activates_at"], json!(world.clock.now().0 + DELAY), "the signer trust's delay, not the policy's: {two}");
    let (_, first) = call(&app, "GET", &format!("/v1/configuration-proposals/{}", superseded["proposal_id"].as_str().unwrap()), "only-read", None).await;
    assert_eq!(state(&first), "rejected", "signers keep only the newest scheduled change: {first}");

    // The quorum-signed configuration is what every signer checks again.
    let record: ConfigurationProposal = serde_json::from_value(two.clone()).unwrap();
    let handed = record.signed_signer_trust().unwrap();
    let roster = world.authority.admin_roster().unwrap();
    verify_signer_trust_config(&handed, &roster, &inst(), &env_id()).unwrap();
    verify_signer_trust_succession(&genesis, &handed, &roster).unwrap();
    let (_, view) = call(&app, "GET", "/v1/signer-trust", "only-read", None).await;
    assert_eq!(view["pending"].as_array().unwrap().iter().map(|p| p["proposal_id"].clone()).collect::<Vec<_>>(), vec![two["proposal_id"].clone()]);
    assert_eq!(view["current"]["config_epoch"], json!(1), "not in force during the delay");

    let activate = format!("/v1/configuration-proposals/{}/activate", proposal["proposal_id"].as_str().unwrap());
    assert_eq!(call(&app, "POST", &activate, "admin", None).await.0, StatusCode::CONFLICT);
    world.clock.advance(DELAY);
    let (status, active) = call(&app, "POST", &activate, "admin", None).await;
    assert_eq!((status, state(&active)), (StatusCode::OK, "active".into()), "{active}");
    assert_eq!(api.current_signer_trust().unwrap(), handed);
    // A restart installs the epoch-1 configuration again; epoch 2 stays.
    assert_eq!(api.install_signer_trust(&genesis).unwrap(), handed);

    // Removing approver-3 narrows: in force at the quorum, no delay.
    let removed = next(&handed, &|c| {
        c.governance.approvers.retain(|a| a.credential_id.as_str() != "approver-3");
    });
    let (_, proposal) = call(&app, "POST", "/v1/signer-trust/proposals", "admin", body(&removed)).await;
    assert_eq!(proposal["diff"]["direction"], "narrowing", "{proposal}");
    admin_approves(&app, &world, &proposal, 0).await;
    let (_, done) = admin_approves(&app, &world, &proposal, 1).await;
    assert_eq!(state(&done), "active", "{done}");
    assert_eq!(api.current_signer_trust().unwrap().config_epoch, Epoch(3));

    // A shorter delay widens; one signature leaves it pending (A15).
    let shorter = next(&api.current_signer_trust().unwrap(), &|c| c.privilege_expansion_delay_seconds = 1);
    let (_, proposal) = call(&app, "POST", "/v1/signer-trust/proposals", "admin", body(&shorter)).await;
    assert_eq!(proposal["diff"]["direction"], "widening", "a shorter delay widens: {proposal}");
    let (_, one) = admin_approves(&app, &world, &proposal, 2).await;
    assert_eq!(state(&one), "pending_approvals", "{one}");

    let (status, all) = call(&app, "GET", "/v1/signer-trust/proposals", "only-read", None).await;
    assert_eq!(status, StatusCode::OK, "{all}");
    let mut states: Vec<String> = all.as_array().unwrap().iter().map(state).collect();
    states.sort();
    assert_eq!(states, ["active", "active", "pending_approvals", "rejected"]);
}

/// Post `roster`, unsigned, to `POST /v1/admin-roster/proposals`.
async fn propose_roster(app: &Router, roster: &oic_signer::AdminRoster) -> (StatusCode, Value) {
    call(app, "POST", "/v1/admin-roster/proposals", "admin", Some(serde_json::to_value(roster).unwrap())).await
}

/// An administrator outside the provisioned roster.
fn admin4() -> (CredentialId, SigningKey) {
    (CredentialId::unchecked("admin-4"), SigningKey::from_bytes(&[64; 32]))
}

/// The successor of `r` that adds admin-4 (widening) with `quorum`.
fn with_admin4(r: &oic_signer::AdminRoster, quorum: u8) -> oic_signer::AdminRoster {
    let mut next = r.successor().unwrap();
    next.admin_keys.push((admin4().0, admin4().1.verifying_key().into()));
    next.admin_quorum = quorum;
    next
}

/// CodeRabbit finding on PR #115: a recovery proposal records the vaults
/// with a wallet on its key, and activation is rejected once a wallet in
/// another vault joined the key, so the ceremony never opens for a vault
/// the proposer's `recover` scope and the administrators did not cover.
///
/// Verify: `cargo test -p oic-service-api --test governance recovery_rejects_a_vault`
#[tokio::test]
async fn recovery_rejects_a_vault_added_after_the_proposal() {
    let world = World::new();
    let evm = evm_chain(&world);
    let c = &evm.chain;
    let mut p = policy(1, vec![rule(&c.asset.asset_id, 1, 10_000_000)]);
    p.privilege_expansion_delay_seconds = DELAY;
    world.authority.set_policy(&world.sign_policy(p)).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let runner = Arc::new(Ceremonies::default());
    let api = api_with(&world, c, &dir.path().join("api.sqlite"), false, Some(runner.clone()));
    let app = router(api.clone());
    let key = &c.key;
    let rotation = json!({
        "key_id": key.key_id, "kind": "rotation", "new_participants": key.participants,
        "new_threshold": key.threshold, "recovery_profile": key.recovery_profile, "reason": "scheduled rotation",
    });
    let (status, ceremony) = call(&app, "POST", "/v1/recovery-ceremonies/proposals", "recover-all", Some(rotation)).await;
    assert_eq!(status, StatusCode::OK, "{ceremony}");
    assert_eq!(ceremony["change"]["recovery_ceremony"]["ceremony"]["vaults"], json!([vault_id()]), "{ceremony}");
    admin_approves(&app, &world, &ceremony, 0).await;
    admin_approves(&app, &world, &ceremony, 1).await;

    // A wallet on the key in a vault the proposal did not cover.
    let other = Vault { vault_id: VaultId::unchecked("vault-3"), ..vault() };
    api.provision_vault(&CredentialId::unchecked("api-admin"), &other.vault_id).unwrap();
    assert_eq!(call(&app, "POST", "/v1/vaults", "admin", Some(serde_json::to_value(&other).unwrap())).await.0, StatusCode::OK);
    let wallet = ChainWallet { chain_wallet_id: ChainWalletId::unchecked("wallet-vault-3"), vault_id: other.vault_id.clone(), ..c.wallet.clone() };
    let (status, enrolled) = call(&app, "POST", "/v1/vaults/vault-3/wallets", "admin", Some(json!({ "wallet": wallet, "key": key }))).await;
    assert_eq!(status, StatusCode::OK, "{enrolled}");

    world.clock.advance(DELAY);
    let id = ceremony["proposal_id"].as_str().unwrap();
    let (_, done) = call(&app, "POST", &format!("/v1/configuration-proposals/{id}/activate"), "admin", None).await;
    assert_eq!(state(&done), "rejected", "{done}");
    assert!(done["state"]["rejected"]["reason"].as_str().is_some_and(|r| r.contains("vault-3")), "{done}");
    assert!(runner.opened.lock().is_empty(), "no ceremony opened");
}

/// CodeRabbit finding on PR #115: a key enrollment from a recovery
/// ceremony collects the quorum of a scheduled admin roster as well as the
/// roster in force, as asset and policy proposals do, so the signers accept
/// the enrollment once that roster is in force. admin-4, whom only the
/// scheduled roster lists, may sign it.
///
/// Verify: `cargo test -p oic-service-api --test governance key_enrollment_waits`
#[tokio::test]
async fn key_enrollment_waits_for_a_scheduled_roster_quorum() {
    let world = World::new();
    let mut evm = evm_chain(&world);
    // A roster raising the quorum to three needs the policy and destination
    // in force signed by three.
    let dh = oic_policy_kernel::destination_hash(&evm.chain.destination).unwrap();
    evm.chain.destination.administrative_signatures = world.admins.iter().map(|(id, key)| sign(key, id, &dh)).collect();
    let c = &evm.chain;
    let mut p = policy(1, vec![rule(&c.asset.asset_id, 1, 10_000_000)]);
    p.privilege_expansion_delay_seconds = DELAY;
    let h = oic_policy_kernel::policy_hash(&p).unwrap();
    p.administrative_signatures = world.admins.iter().map(|(id, key)| sign(key, id, &h)).collect();
    world.authority.set_policy(&p).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let runner = Arc::new(Ceremonies::default());
    let api = api_with(&world, c, &dir.path().join("api.sqlite"), false, Some(runner.clone()));
    api.install_material_enrollment(
        &oic_policy_kernel::sign_material_enrollment(
            oic_policy_kernel::material_enrollment(inst(), env_id(), Epoch(1), [&c.asset], [&c.wallet], [&vault()], [&c.key], [&c.destination]).unwrap(),
            &world.admins,
        )
        .unwrap(),
    )
    .unwrap();
    let app = router(api.clone());
    let key = &c.key;
    let rotation = json!({
        "key_id": key.key_id, "kind": "rotation", "new_participants": key.participants,
        "new_threshold": key.threshold, "recovery_profile": key.recovery_profile, "reason": "scheduled rotation",
    });
    let (status, ceremony) = call(&app, "POST", "/v1/recovery-ceremonies/proposals", "recover-all", Some(rotation)).await;
    assert_eq!(status, StatusCode::OK, "{ceremony}");
    admin_approves(&app, &world, &ceremony, 0).await;
    admin_approves(&app, &world, &ceremony, 1).await;
    world.clock.advance(DELAY);
    let id = ceremony["proposal_id"].as_str().unwrap();
    let (_, done) = call(&app, "POST", &format!("/v1/configuration-proposals/{id}/activate"), "admin", None).await;
    assert_eq!(state(&done), "active", "{done}");
    let refreshed = KeyDescriptor { key_epoch: Epoch(key.key_epoch.0 + 1), ..key.clone() };
    runner.completed.lock().insert(format!("recovery-{id}"), refreshed.clone());

    let (status, roster) = propose_roster(&app, &with_admin4(&world.authority.admin_roster().unwrap(), 3)).await;
    assert_eq!(status, StatusCode::OK, "{roster}");
    for n in 0..3 {
        admin_approves(&app, &world, &roster, n).await;
    }
    let (status, proposal) = call(&app, "POST", &format!("/v1/recovery-ceremonies/{id}/enrollment"), "recover-all", None).await;
    assert_eq!(status, StatusCode::OK, "{proposal}");
    admin_approves(&app, &world, &proposal, 0).await;
    let (_, two) = admin_approves(&app, &world, &proposal, 1).await;
    assert_eq!(state(&two), "pending_approvals", "the quorum in force alone is not the scheduled roster's: {two}");
    let hash: Hash32 = serde_json::from_value(proposal["signed_hash"].clone()).unwrap();
    let approvals = format!("/v1/configuration-proposals/{}/approvals", proposal["proposal_id"].as_str().unwrap());
    let (outsider, admin4_key) = admin4();
    let (status, done) = call(&app, "POST", &approvals, "admin", Some(serde_json::to_value(sign(&admin4_key, &outsider, &hash)).unwrap())).await;
    assert_eq!((status, state(&done)), (StatusCode::OK, "active".into()), "{done}");
    assert_eq!(api.wallet(&c.wallet.chain_wallet_id).unwrap().1, refreshed);
}

/// Admin roster proposals (RFC 0001 §4.2): the next roster is proposed
/// unsigned against the authority's roster in force, with a readable
/// before/after diff; a quorum of the administrators in force and of the
/// proposed ones signs it; adding an administrator widens and waits for the
/// policy's expansion delay, removing one narrows and applies at once, and
/// from then on the removed administrator's signature counts for nothing.
/// Verify: `cargo test -p oic-service-api --test governance admin_roster`
#[tokio::test]
async fn admin_roster_proposals_carry_diffs_quorum_and_delay() {
    use oic_signer::{admin_roster_hash, AdminRoster};
    let (world, evm, _dir, _api, app) = setup(DELAY);
    let (status, view) = call(&app, "GET", "/v1/admin-roster", "only-read", None).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    let genesis: AdminRoster = serde_json::from_value(view["current"].clone()).unwrap();
    assert_eq!(genesis, world.authority.admin_roster().unwrap());
    assert_eq!((&view["pending"], &view["scheduled"]), (&json!([]), &Value::Null));

    let wider = with_admin4(&genesis, 2);
    let body = Some(serde_json::to_value(&wider).unwrap());
    assert_eq!(call(&app, "POST", "/v1/admin-roster/proposals", "only-read", body).await.0, StatusCode::FORBIDDEN);
    let signed = oic_signer::sign_admin_roster(wider.clone(), &world.admins[..2]).unwrap();
    assert_eq!(propose_roster(&app, &signed).await.0, StatusCode::BAD_REQUEST, "signatures come from approvals");
    let mut skipped = wider.clone();
    skipped.roster_epoch = Epoch(genesis.roster_epoch.0 + 2);
    assert_eq!(propose_roster(&app, &skipped).await.0, StatusCode::CONFLICT);
    let mut rotated = genesis.successor().unwrap();
    rotated.admin_keys[0].1 = admin4().1.verifying_key().into();
    let (status, error) = propose_roster(&app, &rotated).await;
    assert_eq!((status, &error["code"]), (StatusCode::BAD_REQUEST, &json!("INVALID_REQUEST")), "a key rotates under a new credential id: {error}");

    let (status, proposal) = propose_roster(&app, &wider).await;
    assert_eq!(status, StatusCode::OK, "{proposal}");
    assert_eq!((state(&proposal), &proposal["diff"]["direction"]), ("pending_approvals".into(), &json!("widening")));
    assert_eq!(proposal["signed_hash"], serde_json::to_value(admin_roster_hash(&wider).unwrap()).unwrap());
    let key: String = admin4().1.verifying_key().to_bytes().iter().map(|b| format!("{b:02x}")).collect();
    let entries = proposal["diff"]["entries"].as_array().unwrap();
    assert_eq!((entries.len(), &entries[0]["path"], &entries[0]["after"]), (1, &json!("admin_keys[admin-4]"), &json!(key)), "{proposal}");

    let (_, one) = admin_approves(&app, &world, &proposal, 0).await;
    assert_eq!(state(&one), "pending_approvals", "one administrator is not a quorum (A15): {one}");
    let (_, two) = admin_approves(&app, &world, &proposal, 1).await;
    assert_eq!(two["state"]["scheduled"]["activates_at"], json!(world.clock.now().0 + DELAY), "{two}");
    let record: ConfigurationProposal = serde_json::from_value(two.clone()).unwrap();
    let handed = record.signed_admin_roster().unwrap();
    oic_signer::verify_admin_roster(&handed, &inst(), &env_id()).unwrap();
    oic_signer::verify_admin_roster_succession(&genesis, &handed).unwrap();
    assert_eq!(world.authority.admin_roster().unwrap(), genesis, "not in force during the delay");
    let (_, view) = call(&app, "GET", "/v1/admin-roster", "only-read", None).await;
    assert_eq!(view["pending"].as_array().unwrap().len(), 1, "{view}");
    assert!(view["scheduled"].is_object(), "{view}");

    let activate = format!("/v1/configuration-proposals/{}/activate", proposal["proposal_id"].as_str().unwrap());
    assert_eq!(call(&app, "POST", &activate, "admin", None).await.0, StatusCode::CONFLICT);
    world.clock.advance(DELAY);
    let (status, active) = call(&app, "POST", &activate, "admin", None).await;
    assert_eq!((status, state(&active)), (StatusCode::OK, "active".into()), "{active}");
    assert_eq!(world.authority.admin_roster().unwrap(), handed);

    // Removing admin-3 narrows: in force at the quorum, no delay.
    let mut removed = handed.successor().unwrap();
    removed.admin_keys.retain(|(id, _)| id.as_str() != "admin-3");
    let (_, proposal) = propose_roster(&app, &removed).await;
    assert_eq!(proposal["diff"]["direction"], "narrowing", "{proposal}");
    admin_approves(&app, &world, &proposal, 0).await;
    let (_, done) = admin_approves(&app, &world, &proposal, 1).await;
    assert_eq!(state(&done), "active", "{done}");
    let in_force = world.authority.admin_roster().unwrap();
    assert_eq!(in_force.roster_epoch, Epoch(genesis.roster_epoch.0 + 2));

    // admin-3's signature now counts for nothing, on a roster or a policy.
    let mut lower = in_force.successor().unwrap();
    lower.admin_quorum = 1;
    let (_, proposal) = propose_roster(&app, &lower).await;
    assert_eq!(proposal["diff"]["direction"], "widening", "a lower quorum widens: {proposal}");
    assert_eq!(admin_approves(&app, &world, &proposal, 2).await.0, StatusCode::FORBIDDEN);
    let next_policy = policy(2, vec![rule(&evm.chain.asset.asset_id, 1, 10_000_000)]);
    let (status, policy_proposal) = call(&app, "POST", "/v1/policies/proposals", "admin", Some(serde_json::to_value(&next_policy).unwrap())).await;
    assert_eq!(status, StatusCode::OK, "{policy_proposal}");
    assert_eq!(admin_approves(&app, &world, &policy_proposal, 2).await.0, StatusCode::FORBIDDEN);

    let (_, all) = call(&app, "GET", "/v1/admin-roster/proposals", "only-read", None).await;
    let mut states: Vec<String> = all.as_array().unwrap().iter().map(state).collect();
    states.sort();
    assert_eq!(states, ["active", "active", "pending_approvals"]);
}

/// A scheduled roster activates only if the material enrollment in force
/// then still carries a quorum of its administrators: one that changed
/// during the delay is checked again, as the signers do. A rejected roster
/// leaves the authority's schedule too.
///
/// Verify: `cargo test -p oic-service-api --test governance admin_roster_activation`
#[tokio::test]
async fn admin_roster_activation_rechecks_the_enrollment_in_force() {
    let (world, evm, _dir, api, app) = setup(DELAY);
    let c = &evm.chain;
    let enrollment = |epoch: u64, admins: &[(CredentialId, SigningKey)]| {
        oic_policy_kernel::sign_material_enrollment(
            oic_policy_kernel::material_enrollment(inst(), env_id(), Epoch(epoch), [&c.asset], [&c.wallet], [&vault()], [&c.key], [&c.destination]).unwrap(),
            admins,
        )
        .unwrap()
    };
    api.install_material_enrollment(&enrollment(1, &world.admins)).unwrap();
    let genesis = world.authority.admin_roster().unwrap();

    // Widening (admin-4) that also raises the quorum to three.
    let (_, proposal) = propose_roster(&app, &with_admin4(&genesis, 3)).await;
    for n in 0..3 {
        admin_approves(&app, &world, &proposal, n).await;
    }
    let id = proposal["proposal_id"].as_str().unwrap();
    let (_, scheduled) = call(&app, "GET", &format!("/v1/configuration-proposals/{id}"), "only-read", None).await;
    assert_eq!(state(&scheduled), "scheduled", "{scheduled}");

    // During the delay a newer enrollment signed by only two goes in force.
    api.store.advance_material_enrollment(&enrollment(2, &world.admins[..2])).unwrap();
    world.clock.advance(DELAY);
    let (status, done) = call(&app, "POST", &format!("/v1/configuration-proposals/{id}/activate"), "admin", None).await;
    assert_eq!((status, state(&done)), (StatusCode::OK, "rejected".into()), "{done}");
    assert_eq!(world.authority.admin_roster().unwrap(), genesis, "the signers could not activate it either");
    // Codex finding on PR #117: the authority drops the rejected schedule,
    // so later changes need only the quorum in force again.
    assert_eq!(world.authority.scheduled_admin_roster().unwrap(), None);
    let (_, resign) = call(&app, "POST", "/v1/material-enrollment/proposals", "admin", Some(json!({ "min_signatures": 2 }))).await;
    admin_approves(&app, &world, &resign, 0).await;
    let (_, two) = admin_approves(&app, &world, &resign, 1).await;
    assert_eq!(state(&two), "active", "two of the roster in force suffice: {two}");
}

/// Codex finding on PR #117: a narrowing roster that goes in force while a
/// widening one is scheduled clears the authority's schedule, and the
/// scheduled proposal is rejected with it, so its quorum stops gating
/// other changes.
///
/// Verify: `cargo test -p oic-service-api --test governance immediate_roster`
#[tokio::test]
async fn immediate_roster_rejects_the_displaced_schedule() {
    let (world, evm, _dir, api, app) = setup(DELAY);
    let c = &evm.chain;
    api.install_material_enrollment(
        &oic_policy_kernel::sign_material_enrollment(
            oic_policy_kernel::material_enrollment(inst(), env_id(), Epoch(1), [&c.asset], [&c.wallet], [&vault()], [&c.key], [&c.destination]).unwrap(),
            &world.admins,
        )
        .unwrap(),
    )
    .unwrap();
    let genesis = world.authority.admin_roster().unwrap();
    let (_, wider) = propose_roster(&app, &with_admin4(&genesis, 3)).await;
    for n in 0..3 {
        admin_approves(&app, &world, &wider, n).await;
    }
    let wider_id = wider["proposal_id"].as_str().unwrap();
    let get = |id: String| { let app = app.clone(); async move { call(&app, "GET", &format!("/v1/configuration-proposals/{id}"), "only-read", None).await.1 } };
    assert_eq!(state(&get(wider_id.into()).await), "scheduled");

    let mut narrower = genesis.successor().unwrap();
    narrower.admin_keys.retain(|(id, _)| id.as_str() != "admin-3");
    let (status, proposal) = propose_roster(&app, &narrower).await;
    assert_eq!(status, StatusCode::OK, "{proposal}");
    admin_approves(&app, &world, &proposal, 0).await;
    let (_, done) = admin_approves(&app, &world, &proposal, 1).await;
    assert_eq!(state(&done), "active", "{done}");
    assert_eq!(world.authority.scheduled_admin_roster().unwrap(), None);
    assert_eq!(state(&get(wider_id.into()).await), "rejected", "the displaced proposal");

    let (_, resign) = call(&app, "POST", "/v1/material-enrollment/proposals", "admin", Some(json!({ "min_signatures": 2 }))).await;
    admin_approves(&app, &world, &resign, 0).await;
    let (_, two) = admin_approves(&app, &world, &resign, 1).await;
    assert_eq!(state(&two), "active", "the displaced roster's quorum of three no longer counts: {two}");
}

/// While a roster raising the administrator quorum is scheduled, an asset
/// enrollment needs that quorum too: two signatures leave it pending rather
/// than activating an enrollment that would later make the API reject the
/// roster while the signers put it in force. The third signature lets it
/// proceed, and both then go in force on schedule.
///
/// Verify: `cargo test -p oic-service-api --test governance enrollment_waits`
#[tokio::test]
async fn enrollment_waits_for_a_scheduled_roster_quorum() {
    let (world, evm, _dir, api, app) = setup(DELAY);
    let c = &evm.chain;
    let provisioned = oic_policy_kernel::sign_material_enrollment(
        oic_policy_kernel::material_enrollment(inst(), env_id(), Epoch(1), [&c.asset], [&c.wallet], [&vault()], [&c.key], [&c.destination]).unwrap(),
        &world.admins,
    )
    .unwrap();
    api.install_material_enrollment(&provisioned).unwrap();
    let (_, roster) = propose_roster(&app, &with_admin4(&world.authority.admin_roster().unwrap(), 3)).await;
    for n in 0..3 {
        admin_approves(&app, &world, &roster, n).await;
    }
    let roster_id = roster["proposal_id"].as_str().unwrap();

    let body = json!({ "network_id": c.asset.network_id, "address": "0xmeme", "asset_id": "meme" });
    let (status, asset) = call(&app, "POST", "/v1/assets/proposals", "admin", Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{asset}");
    admin_approves(&app, &world, &asset, 0).await;
    let (_, two) = admin_approves(&app, &world, &asset, 1).await;
    assert_eq!(state(&two), "pending_approvals", "the scheduled roster needs three: {two}");
    let (_, three) = admin_approves(&app, &world, &asset, 2).await;
    assert_eq!(state(&three), "scheduled", "{three}");

    world.clock.advance(DELAY);
    for id in [roster_id, asset["proposal_id"].as_str().unwrap()] {
        let (status, done) = call(&app, "POST", &format!("/v1/configuration-proposals/{id}/activate"), "admin", None).await;
        assert_eq!((status, state(&done)), (StatusCode::OK, "active".into()), "{done}");
    }
    let in_force = world.authority.admin_roster().unwrap();
    let enrolled = api.store.material_enrollment().unwrap().unwrap();
    assert_eq!(enrolled.enrollment_epoch, Epoch(2));
    oic_policy_kernel::verify_material_enrollment_admin_signatures(&enrolled, &in_force.admin_keys, in_force.admin_quorum)
        .expect("the signers accept the enrollment under the roster they put in force");
}

/// Codex finding on PR #113: a narrowing configuration that goes in force
/// at once rejects the widening one scheduled against the same
/// predecessor in the same transaction, since that one can never activate.
///
/// Verify: `cargo test -p oic-service-api --test governance immediate_signer_trust`
#[tokio::test]
async fn immediate_signer_trust_rejects_the_schedule_it_displaces() {
    let (world, evm, _dir, api, app) = setup(0);
    let c = &evm.chain;
    let mut genesis = world.trust_roots(vec![c.profile.clone()]).trust_config;
    genesis.privilege_expansion_delay_seconds = DELAY;
    let genesis = oic_signer::sign_signer_trust_config(genesis, &world.admins[..2]).unwrap();
    api.install_signer_trust(&genesis).unwrap();

    let mut wider = genesis.successor().unwrap();
    wider.governance.approvers.push(oic_approval_verifier::ApproverCredential {
        credential_id: CredentialId::unchecked("approver-3"),
        person_id: CredentialId::unchecked("approver-3"),
        verifying_key: SigningKey::from_bytes(&[63; 32]).verifying_key().into(),
        role: ApprovalRole::TreasuryApprover,
    });
    let (_, scheduled) = call(&app, "POST", "/v1/signer-trust/proposals", "admin", Some(serde_json::to_value(&wider).unwrap())).await;
    admin_approves(&app, &world, &scheduled, 0).await;
    admin_approves(&app, &world, &scheduled, 1).await;
    let scheduled_id = scheduled["proposal_id"].as_str().unwrap();
    let (_, read) = call(&app, "GET", &format!("/v1/configuration-proposals/{scheduled_id}"), "only-read", None).await;
    assert_eq!(state(&read), "scheduled", "{read}");

    let mut narrower = genesis.successor().unwrap();
    assert!(narrower.governance.approvers.len() >= 2);
    narrower.governance.approvers.pop();
    let (status, immediate) = call(&app, "POST", "/v1/signer-trust/proposals", "admin", Some(serde_json::to_value(&narrower).unwrap())).await;
    assert_eq!(status, StatusCode::OK, "{immediate}");
    assert_eq!(immediate["diff"]["direction"], "narrowing", "{immediate}");
    admin_approves(&app, &world, &immediate, 0).await;
    let (_, done) = admin_approves(&app, &world, &immediate, 1).await;
    assert_eq!(state(&done), "active", "{done}");
    let (_, read) = call(&app, "GET", &format!("/v1/configuration-proposals/{scheduled_id}"), "only-read", None).await;
    assert_eq!(state(&read), "rejected", "the displaced schedule can never activate: {read}");
}

/// Codex finding on PR #113: a deployment that signs its own enrollment
/// (the local stack's super wallet users) goes through the admin roster
/// quorum check before anything is stored. Two signatures under a roster
/// quorum of three are refused and the stored enrollment stays; three go
/// in force; a stale epoch is a conflict.
///
/// Verify: `cargo test -p oic-service-api --test governance signed_enrollment`
#[tokio::test]
async fn signed_enrollment_write_checks_the_roster_quorum_first() {
    let (world, evm, _dir, api, app) = setup(0);
    let c = &evm.chain;
    let base = oic_policy_kernel::material_enrollment(inst(), env_id(), Epoch(1), [&c.asset], [&c.wallet], [&vault()], [&c.key], [&c.destination]).unwrap();
    let provisioned = oic_policy_kernel::sign_material_enrollment(base.clone(), &world.admins).unwrap();
    api.install_material_enrollment(&provisioned).unwrap();
    let mut higher = world.authority.admin_roster().unwrap().successor().unwrap();
    higher.admin_quorum = 3;
    let (status, roster) = propose_roster(&app, &higher).await;
    assert_eq!(status, StatusCode::OK, "{roster}");
    for n in 0..3 {
        admin_approves(&app, &world, &roster, n).await;
    }
    assert_eq!(world.authority.admin_roster().unwrap().admin_quorum, 3, "a higher quorum narrows");

    let mut next = base;
    next.enrollment_epoch = Epoch(2);
    next.wallets.insert(Hash32([9; 32]));
    let two = oic_policy_kernel::sign_material_enrollment(next.clone(), &world.admins[..2]).unwrap();
    assert_eq!(api.advance_signed_material_enrollment(&two).unwrap_err().code, ErrorCode::InvalidSignature);
    assert_eq!(api.store.material_enrollment().unwrap().unwrap(), provisioned, "nothing stored");
    let three = oic_policy_kernel::sign_material_enrollment(next, &world.admins).unwrap();
    api.advance_signed_material_enrollment(&three).unwrap();
    assert_eq!(api.store.material_enrollment().unwrap().unwrap(), three);
    assert_eq!(api.advance_signed_material_enrollment(&three).unwrap_err().code, ErrorCode::Conflict, "epoch 2 is no longer the next");
}

/// Codex finding on PR #113: an administrator only a scheduled roster names
/// can co-sign an asset enrollment, since signers check the enrollment
/// against that roster too; the quorum in force still counts only the
/// roster in force.
///
/// Verify: `cargo test -p oic-service-api --test governance scheduled_roster_admin_cosigns`
#[tokio::test]
async fn scheduled_roster_admin_cosigns_an_enrollment() {
    let (world, evm, _dir, api, app) = setup(DELAY);
    let c = &evm.chain;
    let provisioned = oic_policy_kernel::sign_material_enrollment(
        oic_policy_kernel::material_enrollment(inst(), env_id(), Epoch(1), [&c.asset], [&c.wallet], [&vault()], [&c.key], [&c.destination]).unwrap(),
        &world.admins,
    )
    .unwrap();
    api.install_material_enrollment(&provisioned).unwrap();
    let (_, roster) = propose_roster(&app, &with_admin4(&world.authority.admin_roster().unwrap(), 2)).await;
    admin_approves(&app, &world, &roster, 0).await;
    let (_, scheduled) = admin_approves(&app, &world, &roster, 1).await;
    assert_eq!(state(&scheduled), "scheduled", "{scheduled}");

    let body = json!({ "network_id": c.asset.network_id, "address": "0xmeme", "asset_id": "meme" });
    let (_, asset) = call(&app, "POST", "/v1/assets/proposals", "admin", Some(body)).await;
    let hash: Hash32 = serde_json::from_value(asset["signed_hash"].clone()).unwrap();
    let approvals = format!("/v1/configuration-proposals/{}/approvals", asset["proposal_id"].as_str().unwrap());
    let (outsider, key) = admin4();
    let (status, one) = call(&app, "POST", &approvals, "admin", Some(serde_json::to_value(sign(&key, &outsider, &hash)).unwrap())).await;
    assert_eq!((status, state(&one)), (StatusCode::OK, "pending_approvals".into()), "accepted, but not in force: {one}");
    let (_, two) = admin_approves(&app, &world, &asset, 0).await;
    assert_eq!(state(&two), "pending_approvals", "one administrator in force is not the quorum in force: {two}");
    let (_, three) = admin_approves(&app, &world, &asset, 1).await;
    assert_eq!(state(&three), "scheduled", "{three}");
}

/// Codex finding on PR #113: while a roster adding admin-4 at quorum three
/// is scheduled, a policy proposal accepts admin-4's signature and stays
/// pending until that roster's quorum is met as well as the quorum in
/// force, so the policy it activates is one the signers accept under
/// either roster.
///
/// Verify: `cargo test -p oic-service-api --test governance policy_waits_for_a_scheduled`
#[tokio::test]
async fn policy_waits_for_a_scheduled_roster_quorum() {
    let (world, evm, _dir, _api, app) = setup(DELAY);
    let c = &evm.chain;
    let (_, roster) = propose_roster(&app, &with_admin4(&world.authority.admin_roster().unwrap(), 3)).await;
    for n in 0..3 {
        admin_approves(&app, &world, &roster, n).await;
    }
    let next = policy(2, vec![rule(&c.asset.asset_id, 1, 10_000_000)]);
    let (status, proposal) = call(&app, "POST", "/v1/policies/proposals", "admin", Some(serde_json::to_value(&next).unwrap())).await;
    assert_eq!(status, StatusCode::OK, "{proposal}");
    admin_approves(&app, &world, &proposal, 0).await;
    let (_, two) = admin_approves(&app, &world, &proposal, 1).await;
    assert_eq!(state(&two), "pending_approvals", "the quorum in force alone is not the scheduled roster's: {two}");
    let hash: Hash32 = serde_json::from_value(proposal["signed_hash"].clone()).unwrap();
    let approvals = format!("/v1/configuration-proposals/{}/approvals", proposal["proposal_id"].as_str().unwrap());
    let (outsider, key) = admin4();
    let (status, done) = call(&app, "POST", &approvals, "admin", Some(serde_json::to_value(sign(&key, &outsider, &hash)).unwrap())).await;
    assert_eq!(status, StatusCode::OK, "{done}");
    assert_ne!(state(&done), "pending_approvals", "both quorums met: {done}");
}

/// Codex finding on PR #113: administrators can raise the roster quorum
/// from two to three through the API. They first re-sign the enrollment in
/// force with all three (`POST /v1/material-enrollment/proposals`), which
/// stays pending until the third signature, then propose the higher quorum.
///
/// Verify: `cargo test -p oic-service-api --test governance enrollment_resign`
#[tokio::test]
async fn enrollment_resign_prepares_a_higher_quorum() {
    let (world, evm, _dir, api, app) = setup(0);
    let c = &evm.chain;
    let two_signed = oic_policy_kernel::sign_material_enrollment(
        oic_policy_kernel::material_enrollment(inst(), env_id(), Epoch(1), [&c.asset], [&c.wallet], [&vault()], [&c.key], [&c.destination]).unwrap(),
        &world.admins[..2],
    )
    .unwrap();
    api.install_material_enrollment(&two_signed).unwrap();
    let mut higher = world.authority.admin_roster().unwrap().successor().unwrap();
    higher.admin_quorum = 3;
    let (status, refused) = propose_roster(&app, &higher).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "the enrollment carries only two: {refused}");

    assert_eq!(call(&app, "POST", "/v1/material-enrollment/proposals", "admin", Some(json!({ "min_signatures": 0 }))).await.0, StatusCode::BAD_REQUEST);
    // CodeRabbit finding on PR #113: a request for two, then for three,
    // over the same content are two proposals; a repeat returns the first.
    let (status, lower) = call(&app, "POST", "/v1/material-enrollment/proposals", "admin", Some(json!({ "min_signatures": 2 }))).await;
    assert_eq!(status, StatusCode::OK, "{lower}");
    let (status, resign) = call(&app, "POST", "/v1/material-enrollment/proposals", "admin", Some(json!({ "min_signatures": 3 }))).await;
    assert_eq!(status, StatusCode::OK, "{resign}");
    assert_eq!(resign["signed_hash"], lower["signed_hash"]);
    assert_ne!(resign["proposal_id"], lower["proposal_id"]);
    let (_, repeat) = call(&app, "POST", "/v1/material-enrollment/proposals", "admin", Some(json!({ "min_signatures": 3 }))).await;
    assert_eq!(repeat["proposal_id"], resign["proposal_id"]);
    admin_approves(&app, &world, &resign, 0).await;
    let (_, two) = admin_approves(&app, &world, &resign, 1).await;
    assert_eq!(state(&two), "pending_approvals", "asked for three: {two}");
    let (_, three) = admin_approves(&app, &world, &resign, 2).await;
    assert_eq!(state(&three), "active", "{three}");
    let enrolled = api.store.material_enrollment().unwrap().unwrap();
    assert_eq!((enrolled.enrollment_epoch, enrolled.administrative_signatures.len()), (Epoch(2), 3));
    assert_eq!(enrolled.assets, two_signed.assets, "nothing else changed");

    let (status, proposal) = propose_roster(&app, &higher).await;
    assert_eq!(status, StatusCode::OK, "{proposal}");
}

/// A proposal whose configuration went in force but whose state write was
/// lost completes as active on the next approval, rather than being
/// rejected as out of order.
///
/// Verify: `cargo test -p oic-service-api --test governance signer_trust_installed`
#[tokio::test]
async fn signer_trust_installed_before_its_state_write_completes() {
    let (world, evm, _dir, api, app) = setup(0);
    let genesis = oic_signer::sign_signer_trust_config(world.trust_roots(vec![evm.chain.profile.clone()]).trust_config, &world.admins[..2]).unwrap();
    api.install_signer_trust(&genesis).unwrap();
    let mut narrower = genesis.successor().unwrap();
    narrower.governance.approvers.pop();
    let (_, proposal) = call(&app, "POST", "/v1/signer-trust/proposals", "admin", Some(serde_json::to_value(&narrower).unwrap())).await;
    admin_approves(&app, &world, &proposal, 0).await;
    // The configuration went in force, then the process stopped.
    api.install_signer_trust(&oic_signer::sign_signer_trust_config(narrower, &world.admins[..2]).unwrap()).unwrap();
    let (status, done) = admin_approves(&app, &world, &proposal, 1).await;
    assert_eq!((status, state(&done)), (StatusCode::OK, "active".into()), "{done}");
}

/// Once a scheduled signer trust configuration is due, the deployment puts
/// it in force in the API before handing configurations to signers, so a
/// competing configuration at the same epoch is refused rather than
/// replacing what the signers already hold.
///
/// Verify: `cargo test -p oic-service-api --test governance signer_trust_due`
#[tokio::test]
async fn signer_trust_due_activation_refuses_a_same_epoch_replacement() {
    let (world, evm, _dir, api, app) = setup(0);
    let mut genesis = world.trust_roots(vec![evm.chain.profile.clone()]).trust_config;
    genesis.privilege_expansion_delay_seconds = DELAY;
    let genesis = oic_signer::sign_signer_trust_config(genesis, &world.admins[..2]).unwrap();
    api.install_signer_trust(&genesis).unwrap();
    let wider = |seed: u8| {
        let mut c = genesis.successor().unwrap();
        c.governance.approvers.push(oic_approval_verifier::ApproverCredential {
            credential_id: CredentialId::unchecked(format!("approver-{seed}")),
            person_id: CredentialId::unchecked(format!("approver-{seed}")),
            verifying_key: SigningKey::from_bytes(&[seed; 32]).verifying_key().into(),
            role: ApprovalRole::TreasuryApprover,
        });
        serde_json::to_value(c).unwrap()
    };
    let (_, a) = call(&app, "POST", "/v1/signer-trust/proposals", "admin", Some(wider(61))).await;
    admin_approves(&app, &world, &a, 0).await;
    let (_, a) = admin_approves(&app, &world, &a, 1).await;
    assert_eq!(state(&a), "scheduled", "{a}");
    world.clock.advance(DELAY);
    api.activate_due_signer_trust().unwrap();
    assert_eq!(api.current_signer_trust().unwrap().config_epoch, Epoch(2));
    let (status, refused) = call(&app, "POST", "/v1/signer-trust/proposals", "admin", Some(wider(62))).await;
    assert_eq!(status, StatusCode::CONFLICT, "epoch 2 is taken: {refused}");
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

/// Codex finding on PR #117: a destination scheduled under one roster is
/// checked again when due, so removing one of its signers during the delay
/// rejects it rather than activating it on a quorum the signers refuse.
///
/// Verify: `cargo test -p oic-service-api --test governance scheduled_destination`
#[tokio::test]
async fn scheduled_destination_is_rechecked_against_the_roster_in_force() {
    let (world, evm, _dir, api, app) = setup(DELAY);
    let c = &evm.chain;
    let mut proposed = c.destination.clone();
    proposed.version += 1;
    proposed.administrative_signatures.clear();
    proposed.address = c.wallet.address.clone();
    proposed.address_display = c.wallet.address_display.clone();
    let (_, proposal) = call(&app, "POST", "/v1/destinations/proposals", "admin", Some(serde_json::to_value(&proposed).unwrap())).await;
    admin_approves(&app, &world, &proposal, 0).await;
    let (_, two) = admin_approves(&app, &world, &proposal, 1).await;
    assert!(two["state"]["scheduled"].is_object(), "{two}");

    // Removing admin-2 narrows and applies at once.
    let mut removed = world.authority.admin_roster().unwrap().successor().unwrap();
    removed.admin_keys.retain(|(id, _)| id.as_str() != "admin-2");
    let (_, roster) = propose_roster(&app, &removed).await;
    admin_approves(&app, &world, &roster, 0).await;
    let (_, done) = admin_approves(&app, &world, &roster, 2).await;
    assert_eq!(state(&done), "active", "{done}");

    world.clock.advance(DELAY);
    let activate = format!("/v1/configuration-proposals/{}/activate", proposal["proposal_id"].as_str().unwrap());
    let (status, after) = call(&app, "POST", &activate, "admin", None).await;
    assert_eq!((status, state(&after)), (StatusCode::OK, "rejected".into()), "{after}");
    assert_eq!(api.destination_versions(&c.destination.destination_id).unwrap().len(), 1, "never in force");
}

/// Codex finding on PR #117: signers check the signer trust configuration
/// they hold against a new roster, so a roster under which it lacks a quorum
/// is refused. Raising the quorum from two to three first re-signs it with
/// three (`POST /v1/signer-trust/resign`), alongside the enrollment.
///
/// Verify: `cargo test -p oic-service-api --test governance roster_quorum_rise`
#[tokio::test]
async fn roster_quorum_rise_needs_a_resigned_signer_trust_config_and_policy() {
    let (world, evm, _dir, api, app) = setup_signed(0, 2);
    let c = &evm.chain;
    let genesis = oic_signer::sign_signer_trust_config(world.trust_roots(vec![c.profile.clone()]).trust_config, &world.admins[..2]).unwrap();
    api.install_signer_trust(&genesis).unwrap();
    let enrollment = oic_policy_kernel::sign_material_enrollment(
        oic_policy_kernel::material_enrollment(inst(), env_id(), Epoch(1), [&c.asset], [&c.wallet], [&vault()], [&c.key], [&c.destination]).unwrap(),
        &world.admins,
    )
    .unwrap();
    api.install_material_enrollment(&enrollment).unwrap();
    // A second version of the destination, enrolled with two signatures.
    let mut v2 = c.destination.clone();
    v2.version = c.destination.version + 1;
    v2.display_name = "renamed".into();
    v2.administrative_signatures.clear();
    let (status, d) = call(&app, "POST", "/v1/destinations/proposals", "admin", Some(serde_json::to_value(&v2).unwrap())).await;
    assert_eq!(status, StatusCode::OK, "{d}");
    admin_approves(&app, &world, &d, 0).await;
    assert_eq!(state(&admin_approves(&app, &world, &d, 1).await.1), "active");
    let v2 = api.destination_versions(&c.destination.destination_id).unwrap().into_iter().find(|d| d.version == c.destination.version + 1).unwrap();
    let enrollment = oic_policy_kernel::sign_material_enrollment(
        oic_policy_kernel::material_enrollment(inst(), env_id(), Epoch(2), [&c.asset], [&c.wallet], [&vault()], [&c.key], [&c.destination, &v2]).unwrap(),
        &world.admins,
    )
    .unwrap();
    api.install_material_enrollment(&enrollment).unwrap();
    // A policy two administrators signed goes in force.
    let mut policy = world.authority.active_policy().unwrap().unwrap();
    policy.policy_epoch = Epoch(2);
    policy.administrative_signatures.clear();
    let (_, p) = call(&app, "POST", "/v1/policies/proposals", "admin", Some(serde_json::to_value(&policy).unwrap())).await;
    admin_approves(&app, &world, &p, 0).await;
    assert_eq!(state(&admin_approves(&app, &world, &p, 1).await.1), "active");
    let mut higher = world.authority.admin_roster().unwrap().successor().unwrap();
    higher.admin_quorum = 3;
    let (status, refused) = propose_roster(&app, &higher).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "the configuration carries only two: {refused}");
    assert!(refused["detail"].as_str().unwrap().contains("signer trust configuration"), "{refused}");

    assert_eq!(call(&app, "POST", "/v1/signer-trust/resign", "admin", Some(json!({ "min_signatures": 4 }))).await.0, StatusCode::BAD_REQUEST);
    let (status, resign) = call(&app, "POST", "/v1/signer-trust/resign", "admin", Some(json!({ "min_signatures": 3 }))).await;
    assert_eq!(status, StatusCode::OK, "{resign}");
    assert_eq!(resign["diff"]["direction"], "narrowing");
    admin_approves(&app, &world, &resign, 0).await;
    let (_, two) = admin_approves(&app, &world, &resign, 1).await;
    assert_eq!(state(&two), "pending_approvals", "asked for three: {two}");
    let (_, three) = admin_approves(&app, &world, &resign, 2).await;
    assert_eq!(state(&three), "active", "{three}");
    let installed = api.current_signer_trust().unwrap();
    assert_eq!((installed.config_epoch, installed.administrative_signatures.len()), (Epoch(2), 3));
    assert_eq!(installed.chain_profiles, genesis.chain_profiles, "nothing else changed");

    // Signers verify the policy against the roster too.
    let (status, refused) = propose_roster(&app, &higher).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "the policy carries only two: {refused}");
    assert!(refused["detail"].as_str().unwrap().contains("policy epoch 2"), "{refused}");
    assert_eq!(call(&app, "POST", "/v1/policies/resign", "admin", Some(json!({ "min_signatures": 0 }))).await.0, StatusCode::BAD_REQUEST);
    let (status, resign) = call(&app, "POST", "/v1/policies/resign", "admin", Some(json!({ "min_signatures": 3 }))).await;
    assert_eq!(status, StatusCode::OK, "{resign}");
    admin_approves(&app, &world, &resign, 0).await;
    assert_eq!(state(&admin_approves(&app, &world, &resign, 1).await.1), "pending_approvals", "asked for three");
    assert_eq!(state(&admin_approves(&app, &world, &resign, 2).await.1), "active");
    let active = world.authority.active_policy().unwrap().unwrap();
    assert_eq!((active.policy_epoch, active.administrative_signatures.len(), &active.rules), (Epoch(3), 3, &policy.rules));

    // And every enrolled destination: re-sign the same version.
    let (status, refused) = propose_roster(&app, &higher).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "the destination carries only two: {refused}");
    assert!(refused["detail"].as_str().unwrap().contains("destination"), "{refused}");
    assert_eq!(call(&app, "POST", "/v1/destinations/resign", "admin", Some(json!({ "destination_id": "nope", "min_signatures": 3 }))).await.0, StatusCode::NOT_FOUND);
    let unknown = json!({ "destination_id": c.destination.destination_id, "version": 9, "min_signatures": 3 });
    assert_eq!(call(&app, "POST", "/v1/destinations/resign", "admin", Some(unknown)).await.0, StatusCode::NOT_FOUND);
    async fn resign_to_three(app: &Router, world: &World, body: Value) -> Value {
        let (status, resign) = call(app, "POST", "/v1/destinations/resign", "admin", Some(body)).await;
        assert_eq!(status, StatusCode::OK, "{resign}");
        admin_approves(app, world, &resign, 0).await;
        assert_eq!(state(&admin_approves(app, world, &resign, 1).await.1), "pending_approvals", "asked for three");
        assert_eq!(state(&admin_approves(app, world, &resign, 2).await.1), "active");
        resign
    }
    // Without a version, the newest enrolled one.
    let newest = resign_to_three(&app, &world, json!({ "destination_id": c.destination.destination_id, "min_signatures": 3 })).await;
    assert_eq!(newest["signed_hash"], json!(oic_policy_kernel::destination_hash(&v2).unwrap()), "the enrolled hash stays");
    // Codex finding on PR #117: the older enrolled version still blocks the
    // roster, and is reachable by its version.
    let (status, refused) = propose_roster(&app, &higher).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "the older version carries only two: {refused}");
    let resign = resign_to_three(&app, &world, json!({ "destination_id": c.destination.destination_id, "version": c.destination.version, "min_signatures": 3 })).await;
    assert_eq!(resign["signed_hash"], json!(oic_policy_kernel::destination_hash(&c.destination).unwrap()));
    let versions = api.destination_versions(&c.destination.destination_id).unwrap();
    assert!(versions.iter().all(|d| d.administrative_signatures.len() == 3), "each re-signed copy replaces the earlier one: {versions:?}");
    // Codex finding on PR #117: a later round, with another requirement,
    // gets its own proposal instead of colliding with the first.
    let (status, again) = call(&app, "POST", "/v1/destinations/resign", "admin", Some(json!({ "destination_id": c.destination.destination_id, "min_signatures": 2 }))).await;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_ne!(again["proposal_id"], resign["proposal_id"]);
    assert_eq!(state(&again), "pending_approvals");

    let (status, proposal) = propose_roster(&app, &higher).await;
    assert_eq!(status, StatusCode::OK, "{proposal}");
    for n in 0..3 {
        admin_approves(&app, &world, &proposal, n).await;
    }
    assert_eq!(world.authority.admin_roster().unwrap().admin_quorum, 3);

    // Codex finding on PR #117: a restart supplies the provisioned objects,
    // signed by two; the re-signed ones stored above them stay in force.
    assert_eq!(api.install_signer_trust(&genesis).unwrap(), api.current_signer_trust().unwrap());
    let provisioned = oic_policy_kernel::sign_material_enrollment(
        oic_policy_kernel::material_enrollment(inst(), env_id(), Epoch(1), [&c.asset], [&c.wallet], [&vault()], [&c.key], [&c.destination]).unwrap(),
        &world.admins[..2],
    )
    .unwrap();
    assert_eq!(api.install_material_enrollment(&provisioned).unwrap(), api.material_enrollment().unwrap());
}
