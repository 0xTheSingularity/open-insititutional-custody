//! How pre-sign screening and the automated co-signer callback behave over
//! the real HTTP API, against real loopback HTTP endpoints. Screening runs
//! for EVM (ERC-20) and Solana (SPL); the D1 and kernel checks it relies on
//! are chain-agnostic (see `crates/authorization-state/tests/checks.rs`,
//! which uses a Bitcoin UTXO). Not audited; never use with real funds.
//!
//! Verify: `cargo test -p oic-service-api --test checks`.

#[path = "../../coordinator/tests/common/mod.rs"]
mod common;
use axum::{
    body::{to_bytes, Body},
    http::{Request, StatusCode},
    Router,
};
use common::*;
use ed25519_dalek::{Signer as _, SigningKey};
use oic_authorization_state::{CheckKind, CheckOutcome, CredentialChange, InMemoryAuthorityStore, RecordedCheck};
use oic_canonical_encoding::sha256;
use oic_domain_types::*;
use oic_service_api::*;
use oic_service_broadcaster::*;
use oic_service_coordinator::InMemoryOperationStore;
use oic_service_reconciler::*;
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::TcpListener,
    sync::{
        atomic::{AtomicU8, AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};
use tower::ServiceExt;

const COSIGNER: &str = "risk-engine";

fn cosigner_key() -> SigningKey {
    SigningKey::from_bytes(&[63; 32])
}

/// A world whose approvers include the `Automated` co-signer credential, so
/// the signers' trust roots and the authority's enrollment both know it.
fn world() -> World {
    let mut world = World::new();
    world.approvers.push((CredentialId::unchecked(COSIGNER), cosigner_key(), ApprovalRole::Automated));
    world
}

/// A loopback HTTP endpoint. `handler` gets the request head and body and
/// returns the status, the body and how long to wait before answering.
fn serve(handler: impl Fn(&str, &[u8]) -> (u16, Vec<u8>, Duration) + Send + Sync + 'static) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/check", listener.local_addr().unwrap());
    let handler = Arc::new(handler);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let handler = handler.clone();
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                let head_end = loop {
                    let n = stream.read(&mut chunk).unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break i + 4;
                    }
                };
                let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                let len = head
                    .lines()
                    .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap()))
                    .unwrap_or(0);
                while buf.len() < head_end + len {
                    let n = stream.read(&mut chunk).unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                let (status, body, delay) = handler(&head, &buf[head_end..head_end + len]);
                std::thread::sleep(delay);
                let _ = write!(stream, "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", body.len());
                let _ = stream.write_all(&body);
            });
        }
    });
    url
}

fn json(v: serde_json::Value) -> Vec<u8> {
    serde_json::to_vec(&v).unwrap()
}

fn api(world: &World, c: &Chain, client: Arc<dyn ChainClient>, path: &std::path::Path, checks: PreSignChecks) -> Arc<Api<InMemoryAuthorityStore>> {
    let mut catalog = Catalog::default();
    catalog.vaults.insert(vault_id(), vault());
    catalog.wallets.insert(c.wallet.chain_wallet_id.clone(), c.wallet.clone());
    catalog.keys.insert(c.key.key_id.clone(), c.key.clone());
    catalog.assets.insert(c.asset.asset_id.clone(), c.asset.clone());
    catalog.destinations.insert((c.destination.destination_id.clone(), c.destination.version), c.destination.clone());
    catalog.profiles.insert(c.profile.chain_profile_id.clone(), c.profile.clone());
    catalog.adapters.insert(c.profile.adapter_id.clone(), c.adapter.clone());
    catalog.evidence.insert(c.profile.chain_profile_id.clone(), c.source.clone());
    catalog.participants.insert(c.key.key_id.clone(), c.nodes.iter().take(c.key.threshold as usize).map(|n| n.id.clone()).collect());
    let mut broadcaster = Broadcaster::new(world.authority.clone(), Arc::new(MemorySubmissionStore::new()), world.clock.clone());
    broadcaster.register_network(c.profile.clone(), c.adapter.clone(), client).unwrap();
    let credentials = [("proposer", "proposer-1", vec![Scope::Read, Scope::Propose, Scope::Submit]), ("approver", "approver-1", vec![Scope::Read, Scope::Approve])]
        .into_iter()
        .map(|(token, id, scopes)| ApiCredential { token_hash: sha256(token.as_bytes()), credential_id: CredentialId::unchecked(id), vaults: vec![vault_id()], scopes })
        .collect();
    Arc::new(Api {
        store: Arc::new(ApiStore::open(path, inst(), env_id()).unwrap()),
        coordinator: Arc::new(coordinator(world, c, in_process(&c.nodes), Arc::new(InMemoryOperationStore::new()))),
        broadcaster: Arc::new(broadcaster),
        reconciler: Arc::new(Reconciler::open(Arc::new(OperationsStore::memory()), inst(), env_id(), KeyId::unchecked("events"), SigningKey::from_bytes(&[44; 32])).unwrap()),
        catalog,
        credentials,
        approvers: world.approver_credentials(),
        clock: world.clock.clone(),
        users: None,
        tokens: Default::default(),
        checks,
        ceremonies: None,
        signer_domains: None,
        scan_movers: Default::default(),
        wallet_locks: Default::default(),
    })
}

fn enroll_approvers(world: &World) {
    for credential in world.approver_credentials() {
        let proposal = CredentialChange {
            institution_id: inst(),
            environment_id: env_id(),
            credential_id: credential.credential_id.clone(),
            previous_change: 0,
            credential: Some(credential),
        };
        let hash = proposal.hash().unwrap();
        let signatures = world.admins[..2]
            .iter()
            .map(|(id, key)| CredentialSignature { credential_id: id.clone(), signature: SignatureBytes { scheme: SchemeId::Ed25519Pure, bytes: Bytes(key.sign(&hash.0).to_bytes().to_vec()) } })
            .collect();
        world.authority.change_credential(proposal, signatures).unwrap();
    }
}

async fn call(app: &Router, method: &str, path: &str, token: &str, body: Option<serde_json::Value>) -> (StatusCode, serde_json::Value) {
    let req = Request::builder()
        .method(method)
        .uri(path)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .header("idempotency-key", "checks-payment-1")
        .body(Body::from(body.map(|v| v.to_string()).unwrap_or_default()))
        .unwrap();
    let response = app.clone().oneshot(req).await.unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 4_194_304).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null))
}

/// EVM (ERC-20) or Solana (SPL) test chain with its simulator client.
fn chain(world: &World, kind: &str) -> (Chain, Arc<dyn ChainClient>) {
    match kind {
        "evm" => {
            let e = evm_chain(world);
            let client: Arc<dyn ChainClient> = Arc::new(EvmSimulatorClient::new(e.sim.clone()));
            (e.chain, client)
        }
        _ => {
            let s = sol_chain(world, true);
            let client: Arc<dyn ChainClient> = Arc::new(SolanaSimulatorClient::new(s.sim.clone()));
            (s.chain, client)
        }
    }
}

struct Case {
    world: World,
    c: Chain,
    api: Arc<Api<InMemoryAuthorityStore>>,
    app: Router,
    _dir: tempfile::TempDir,
}

/// One chain, one policy (with `screening` and the rule's `cosigner`
/// applied), enrolled approvers, and an API with `checks`.
fn case(kind: &str, screening: Option<VaultScreening>, cosigner: bool, checks: PreSignChecks) -> Case {
    let world = world();
    enroll_approvers(&world);
    let (c, client) = chain(&world, kind);
    let mut r = rule(&c.asset.asset_id, 1, 10_000_000);
    r.cosigner = cosigner.then(|| CredentialId::unchecked(COSIGNER));
    let mut p = policy(1, vec![r]);
    p.screening = screening.into_iter().collect();
    world.authority.set_policy(&world.sign_policy(p)).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let api = api(&world, &c, client, &dir.path().join("api.sqlite"), checks);
    let app = router(api.clone());
    Case { world, c, api, app, _dir: dir }
}

impl Case {
    fn intent_json(&self) -> serde_json::Value {
        serde_json::to_value(self.c.intent("checks-1", 123_456, 10_000_000_000_000_000, ApprovalMode::ExactCandidate)).unwrap()
    }

    async fn create(&self) -> (StatusCode, serde_json::Value) {
        call(&self.app, "POST", "/v1/intents", "proposer", Some(self.intent_json())).await
    }

    async fn approve(&self) -> (StatusCode, serde_json::Value) {
        let record = self.api.store.get(&IntentId::unchecked("checks-1")).unwrap();
        let grant = serde_json::to_value(self.world.exact_grant(&record.built, 0)).unwrap();
        call(&self.app, "POST", "/v1/intents/checks-1/approvals", "approver", Some(grant)).await
    }

    async fn submit(&self) -> (StatusCode, serde_json::Value) {
        call(&self.app, "POST", "/v1/intents/checks-1/submit", "proposer", None).await
    }

    async fn checks(&self) -> Vec<(CheckKind, CheckOutcome)> {
        let (status, body) = call(&self.app, "GET", "/v1/intents/checks-1/checks", "proposer", None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        serde_json::from_value::<Vec<RecordedCheck>>(body).unwrap().into_iter().map(|c| (c.verdict.kind, c.verdict.outcome)).collect()
    }

    fn not_signed(&self) {
        let record = self.api.store.get(&IntentId::unchecked("checks-1")).unwrap();
        assert!(record.issuance.is_none(), "nothing may be signed");
    }
}

fn screened(providers: &[&str], denied: Vec<ScreenedAddress>) -> VaultScreening {
    VaultScreening { vault_id: vault_id(), denied_addresses: denied, providers: providers.iter().map(|p| p.to_string()).collect() }
}

fn provider(url: String, token: Option<&str>) -> PreSignChecks {
    let mut checks = PreSignChecks::default();
    checks.screening.insert("sanctions".into(), CheckEndpoint { url, token: token.map(String::from) });
    checks
}

/// A provider `deny` and a deny-list hit both refuse the intent at create,
/// refuse every approval and the submit, and are recorded as a final
/// screening `Fail`, on EVM and Solana alike. The provider receives the
/// configured bearer token and the chain-native destination.
#[tokio::test(flavor = "multi_thread")]
async fn http_screening_deny_refuses() {
    for kind in ["evm", "sol"] {
        let url = serve(|head, body| {
            assert!(head.to_ascii_lowercase().contains("authorization: bearer provider-token"), "{head}");
            let req: ScreeningRequest = serde_json::from_slice(body).unwrap();
            assert_eq!(req.vault_id, vault_id());
            (200, json(serde_json::json!({"decision": "deny", "reason": "sanctioned counterparty"})), Duration::ZERO)
        });
        let t = case(kind, Some(screened(&["sanctions"], vec![])), false, provider(url, Some("provider-token")));
        let (status, error) = t.create().await;
        assert_eq!(status, StatusCode::CONFLICT, "{kind}: {error}");
        assert_eq!(error["code"], "POLICY_DENIED");
        assert!(error["detail"].as_str().unwrap().contains("sanctioned counterparty"), "{error}");
        let (status, replay) = t.create().await;
        assert_eq!((status, &replay["code"]), (StatusCode::CONFLICT, &serde_json::json!("POLICY_DENIED")), "{kind}: an idempotent replay reports the refusal too");
        assert_eq!(t.approve().await.0, StatusCode::CONFLICT, "{kind}: approvals must not count");
        assert_eq!(t.submit().await.0, StatusCode::CONFLICT);
        assert_eq!(call(&t.app, "POST", "/v1/intents/checks-1/screening", "proposer", None).await.0, StatusCode::CONFLICT, "a failed screening is final");
        assert_eq!(t.checks().await, vec![(CheckKind::Screening, CheckOutcome::Fail)]);
        t.not_signed();

        // The local deny-list refuses without asking any provider: a narrower
        // policy lists this chain's destination bytes on its network.
        let t = case(kind, None, false, PreSignChecks::default());
        let denied = ScreenedAddress { network_id: t.c.destination.network_id.clone(), address: t.c.destination.address.clone() };
        let mut p = t.world.authority.active_policy().unwrap().unwrap();
        p.policy_epoch = Epoch(2);
        p.activation_epoch = Epoch(2);
        p.screening = vec![screened(&[], vec![denied])];
        t.world.authority.set_policy(&t.world.sign_policy(p)).unwrap();
        let (status, error) = t.create().await;
        assert_eq!(status, StatusCode::CONFLICT, "{kind}: {error}");
        assert!(error["detail"].as_str().unwrap().contains("deny-list"), "{error}");
        assert_eq!(t.approve().await.0, StatusCode::CONFLICT);
        assert_eq!(t.checks().await, vec![(CheckKind::Screening, CheckOutcome::Fail)]);
        t.not_signed();
    }
}

/// A provider that answers after the timeout, an unconfigured provider and
/// a 5xx all record `Unavailable` and refuse; once the provider answers
/// `allow`, rescreening passes and the transfer signs.
#[tokio::test(flavor = "multi_thread")]
async fn http_provider_timeout_fails_closed() {
    let mode = Arc::new(AtomicU8::new(0));
    let m = mode.clone();
    let url = serve(move |_, _| match m.load(Ordering::SeqCst) {
        0 => (200, json(serde_json::json!({"decision": "allow"})), Duration::from_secs(3)),
        1 => (503, vec![], Duration::ZERO),
        _ => (200, json(serde_json::json!({"decision": "allow"})), Duration::ZERO),
    });
    let mut checks = PreSignChecks::from_vars([
        ("OIC_SCREENING_SANCTIONS_URL".to_string(), url),
        ("OIC_CHECK_TIMEOUT_MS".to_string(), "300".to_string()),
    ])
    .unwrap();
    assert!(checks.screening.contains_key("sanctions"));
    checks.cosigners.clear();
    let t = case("evm", Some(screened(&["sanctions", "unconfigured"], vec![])), false, checks);
    let (status, error) = t.create().await;
    assert_eq!(status, StatusCode::CONFLICT, "{error}");
    let detail = error["detail"].as_str().unwrap();
    assert!(detail.contains("sanctions: unavailable") && detail.contains("unconfigured: unavailable no endpoint configured"), "{detail}");
    assert_eq!(t.approve().await.0, StatusCode::CONFLICT, "no approval counts while screening is unavailable");
    mode.store(1, Ordering::SeqCst);
    let (status, error) = call(&t.app, "POST", "/v1/intents/checks-1/screening", "proposer", None).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(error["detail"].as_str().unwrap().contains("HTTP 503"), "{error}");
    t.not_signed();

    // The unconfigured provider still fails closed; drop it from the policy.
    mode.store(2, Ordering::SeqCst);
    assert_eq!(call(&t.app, "POST", "/v1/intents/checks-1/screening", "proposer", None).await.0, StatusCode::CONFLICT);
    let mut p = t.world.authority.active_policy().unwrap().unwrap();
    p.policy_epoch = Epoch(2);
    p.activation_epoch = Epoch(2);
    p.screening[0].providers = vec!["sanctions".into()];
    t.world.authority.set_policy(&t.world.sign_policy(p)).unwrap();
    let t2_intent = t.c.intent("checks-2", 123_456, 10_000_000_000_000_000, ApprovalMode::ExactCandidate);
    let req = Request::builder()
        .method("POST")
        .uri("/v1/intents")
        .header("authorization", "Bearer proposer")
        .header("content-type", "application/json")
        .header("idempotency-key", "checks-payment-2")
        .body(Body::from(serde_json::to_string(&t2_intent).unwrap()))
        .unwrap();
    let created = t.app.clone().oneshot(req).await.unwrap();
    assert_eq!(created.status(), StatusCode::OK, "screening passes once every provider allows");
    let record = t.api.store.get(&IntentId::unchecked("checks-2")).unwrap();
    let grant = serde_json::to_value(t.world.exact_grant(&record.built, 0)).unwrap();
    assert_eq!(call(&t.app, "POST", "/v1/intents/checks-2/approvals", "approver", Some(grant)).await.0, StatusCode::OK);
    let (status, signed) = call(&t.app, "POST", "/v1/intents/checks-2/submit", "proposer", None).await;
    assert_eq!(status, StatusCode::OK, "{signed}");
    assert!(signed["issuance"].is_object());
}

/// The co-signer's exact-candidate grant for `req`, issued at `issued_at`.
fn cosigner_grant(req: &CosignerRequest, issued_at: u64) -> ApprovalGrant {
    let i = &req.package.intent;
    oic_approval_verifier::sign_grant(
        &cosigner_key(),
        ApprovalGrantBody {
            grant_id: GrantId::unchecked(format!("grant-cosigner-r{}", req.candidate_revision)),
            institution_id: i.institution_id.clone(),
            environment_id: i.environment_id.clone(),
            vault_id: i.vault_id.clone(),
            intent_id: i.intent_id.clone(),
            intent_hash: req.intent_hash,
            policy_id: req.package.policy.policy_id.clone(),
            policy_epoch: req.package.policy.policy_epoch,
            scope: GrantScope::ExactCandidate { candidate_id: req.candidate_id.clone(), candidate_revision: req.candidate_revision, preview_hash: req.preview_hash },
            approver_credential_id: req.cosigner.clone(),
            approver_role: ApprovalRole::Automated,
            issued_at: UnixSeconds(issued_at),
            expires_at: UnixSeconds(NOW + 3600),
        },
    )
    .unwrap()
}

/// A co-signer that answers `approve` with a grant signed by its enrolled
/// key lets the submit sign; the grant is recorded beside the human one.
#[tokio::test(flavor = "multi_thread")]
async fn http_cosigner_approve_lets_submit_sign() {
    let url = serve(|_, body| {
        let req: CosignerRequest = serde_json::from_slice(body).unwrap();
        (200, json(serde_json::json!({"decision": "approve", "grant": cosigner_grant(&req, T0)})), Duration::ZERO)
    });
    let mut checks = PreSignChecks::default();
    checks.cosigners.insert(CredentialId::unchecked(COSIGNER), CheckEndpoint { url, token: None });
    let t = case("evm", None, true, checks);
    assert_eq!(t.create().await.0, StatusCode::OK);
    assert_eq!(t.approve().await.0, StatusCode::OK);
    let (status, signed) = t.submit().await;
    assert_eq!(status, StatusCode::OK, "{signed}");
    let record: IntentRecord = serde_json::from_value(signed).unwrap();
    assert!(record.issuance.is_some());
    let approvers: Vec<_> = record.approvals.iter().map(|g| g.body.approver_credential_id.as_str()).collect();
    assert_eq!(approvers, vec!["approver-1", COSIGNER]);
}

/// Codex and CodeRabbit findings on PR #101: after a fee replacement the
/// co-signer's recorded grant names revision 1, so the submit asks the
/// callback again for revision 2 instead of restoring the old grant.
#[tokio::test(flavor = "multi_thread")]
async fn http_cosigner_is_asked_again_for_a_replacement() {
    let revisions = Arc::new(std::sync::Mutex::new(vec![]));
    let seen = revisions.clone();
    let url = serve(move |_, body| {
        let req: CosignerRequest = serde_json::from_slice(body).unwrap();
        seen.lock().unwrap().push(req.candidate_revision);
        (200, json(serde_json::json!({"decision": "approve", "grant": cosigner_grant(&req, T0)})), Duration::ZERO)
    });
    let mut checks = PreSignChecks::default();
    checks.cosigners.insert(CredentialId::unchecked(COSIGNER), CheckEndpoint { url, token: None });
    let t = case("evm", None, true, checks);
    assert_eq!(t.create().await.0, StatusCode::OK);
    assert_eq!(t.approve().await.0, StatusCode::OK);
    assert_eq!(t.submit().await.0, StatusCode::OK);
    let (status, body) = call(&t.app, "POST", "/v1/intents/checks-1/replacement", "proposer", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(t.approve().await.0, StatusCode::OK);
    let (status, signed) = t.submit().await;
    assert_eq!(status, StatusCode::OK, "{signed}");
    let record: IntentRecord = serde_json::from_value(signed).unwrap();
    assert_eq!(record.issuance.unwrap().signed.signed.candidate_revision, 2);
    assert_eq!(*revisions.lock().unwrap(), vec![1, 2]);
    let cosigned: Vec<_> = record.approvals.iter().filter(|g| g.body.approver_credential_id.as_str() == COSIGNER).map(|g| g.body.grant_id.as_str().to_owned()).collect();
    assert_eq!(cosigned, vec!["grant-cosigner-r2"]);
}

/// D1 holds the co-signer's grant but the API store lost its write (a crash
/// after `approve`): the submit recovers the recorded grant and signs
/// without asking the callback, whose fresh answer would conflict.
#[tokio::test(flavor = "multi_thread")]
async fn http_cosigner_grant_recorded_at_d1_is_recovered() {
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = calls.clone();
    let url = serve(move |_, body| {
        seen.fetch_add(1, Ordering::SeqCst);
        let req: CosignerRequest = serde_json::from_slice(body).unwrap();
        (200, json(serde_json::json!({"decision": "approve", "grant": cosigner_grant(&req, T0 + 1)})), Duration::ZERO)
    });
    let mut checks = PreSignChecks::default();
    checks.cosigners.insert(CredentialId::unchecked(COSIGNER), CheckEndpoint { url, token: None });
    let t = case("evm", None, true, checks);
    let (status, created) = t.create().await;
    assert_eq!(status, StatusCode::OK, "{created}");
    let record: IntentRecord = serde_json::from_value(created).unwrap();
    assert_eq!(t.approve().await.0, StatusCode::OK);
    let request = CosignerRequest {
        cosigner: CredentialId::unchecked(COSIGNER),
        rule_id: String::new(),
        intent_hash: oic_policy_kernel::intent_hash(&record.intent).unwrap(),
        candidate_id: record.built.candidate.candidate_id.clone(),
        candidate_revision: record.built.candidate.candidate_revision,
        preview_hash: record.built.preview_hash,
        package: record.built.package.clone(),
        template: None,
    };
    let ordered = cosigner_grant(&request, T0);
    t.world.authority.approve(&record.intent, ordered.clone()).unwrap();
    let (status, signed) = t.submit().await;
    assert_eq!(status, StatusCode::OK, "{signed}");
    let signed: IntentRecord = serde_json::from_value(signed).unwrap();
    assert!(signed.issuance.is_some());
    assert!(signed.approvals.contains(&ordered));
    assert_eq!(calls.load(Ordering::SeqCst), 0, "the callback was not asked again");
}

/// A reject whose signature does not verify fails closed but is not final;
/// a reject signed by the enrolled co-signer key is a final `Fail`,
/// recorded in the audit log, and the callback is not asked again.
#[tokio::test(flavor = "multi_thread")]
async fn http_cosigner_reject_refuses() {
    let calls = Arc::new(AtomicU8::new(0));
    let n = calls.clone();
    let url = serve(move |_, body| {
        let req: CosignerRequest = serde_json::from_slice(body).unwrap();
        let reason = "velocity limit";
        let hash = cosigner_reject_hash(&req.cosigner, &req.package.intent.intent_id, &req.intent_hash, reason).unwrap();
        let key = if n.fetch_add(1, Ordering::SeqCst) == 0 { SigningKey::from_bytes(&[9; 32]) } else { cosigner_key() };
        let signature = Bytes(key.sign(&hash.0).to_bytes().to_vec());
        (200, json(serde_json::json!({"decision": "reject", "reason": reason, "signature": signature})), Duration::ZERO)
    });
    let mut checks = PreSignChecks::default();
    checks.cosigners.insert(CredentialId::unchecked(COSIGNER), CheckEndpoint { url, token: None });
    let t = case("sol", None, true, checks);
    assert_eq!(t.create().await.0, StatusCode::OK);
    assert_eq!(t.approve().await.0, StatusCode::OK);
    let (status, error) = t.submit().await;
    assert_eq!((status, error["code"].as_str()), (StatusCode::CONFLICT, Some("APPROVAL_REQUIRED")), "{error}");
    assert!(error["detail"].as_str().unwrap().contains("does not verify"), "{error}");
    let (status, error) = t.submit().await;
    assert_eq!((status, error["code"].as_str()), (StatusCode::CONFLICT, Some("POLICY_DENIED")), "{error}");
    assert!(error["detail"].as_str().unwrap().contains("velocity limit"), "{error}");
    assert_eq!(t.submit().await.1["code"], "POLICY_DENIED");
    assert_eq!(calls.load(Ordering::SeqCst), 2, "a final reject is not asked again");
    assert_eq!(t.checks().await, vec![(CheckKind::Cosigner, CheckOutcome::Fail)]);
    t.not_signed();
}

/// Without the co-signer's valid grant nothing is signed: no callback, a
/// callback slower than the timeout, and a grant signed by another key all
/// refuse with `APPROVAL_REQUIRED` and leave the intent ready.
#[tokio::test(flavor = "multi_thread")]
async fn http_missing_cosigner_signature_refuses() {
    let t = case("evm", None, true, PreSignChecks::default());
    assert_eq!(t.create().await.0, StatusCode::OK);
    assert_eq!(t.approve().await.0, StatusCode::OK);
    let (status, error) = t.submit().await;
    assert_eq!((status, error["code"].as_str()), (StatusCode::CONFLICT, Some("APPROVAL_REQUIRED")), "{error}");
    assert!(error["detail"].as_str().unwrap().contains("no callback configured"), "{error}");

    let slow = serve(|_, _| (200, json(serde_json::json!({"decision": "reject", "reason": "", "signature": "0x"})), Duration::from_secs(3)));
    let mut checks = PreSignChecks::from_vars([
        ("OIC_COSIGNER_RISK_ENGINE_URL".to_string(), slow),
        ("OIC_CHECK_TIMEOUT_MS".to_string(), "300".to_string()),
    ])
    .unwrap();
    checks.screening.clear();
    let t = case("evm", None, true, checks);
    assert_eq!(t.create().await.0, StatusCode::OK);
    assert_eq!(t.approve().await.0, StatusCode::OK);
    let (status, error) = t.submit().await;
    assert_eq!((status, error["code"].as_str()), (StatusCode::CONFLICT, Some("APPROVAL_REQUIRED")), "timeout: {error}");

    let forged = serve(|_, body| {
        let req: CosignerRequest = serde_json::from_slice(body).unwrap();
        let i = &req.package.intent;
        let grant = oic_approval_verifier::sign_grant(
            &SigningKey::from_bytes(&[9; 32]),
            ApprovalGrantBody {
                grant_id: GrantId::unchecked("grant-forged"),
                institution_id: i.institution_id.clone(),
                environment_id: i.environment_id.clone(),
                vault_id: i.vault_id.clone(),
                intent_id: i.intent_id.clone(),
                intent_hash: req.intent_hash,
                policy_id: req.package.policy.policy_id.clone(),
                policy_epoch: req.package.policy.policy_epoch,
                scope: GrantScope::ExactCandidate { candidate_id: req.candidate_id, candidate_revision: req.candidate_revision, preview_hash: req.preview_hash },
                approver_credential_id: req.cosigner,
                approver_role: ApprovalRole::Automated,
                issued_at: UnixSeconds(T0),
                expires_at: UnixSeconds(NOW + 3600),
            },
        )
        .unwrap();
        (200, json(serde_json::json!({"decision": "approve", "grant": grant})), Duration::ZERO)
    });
    let mut checks = PreSignChecks::default();
    checks.cosigners.insert(CredentialId::unchecked(COSIGNER), CheckEndpoint { url: forged, token: None });
    let t = case("evm", None, true, checks);
    assert_eq!(t.create().await.0, StatusCode::OK);
    assert_eq!(t.approve().await.0, StatusCode::OK);
    let (status, error) = t.submit().await;
    assert_eq!((status, error["code"].as_str()), (StatusCode::CONFLICT, Some("APPROVAL_REQUIRED")), "forged: {error}");
    assert!(error["detail"].as_str().unwrap().contains("grant refused"), "{error}");
    t.not_signed();
    assert_eq!(t.api.store.get(&IntentId::unchecked("checks-1")).unwrap().dispatch, DispatchState::Ready);
    assert_eq!(t.checks().await, vec![(CheckKind::Cosigner, CheckOutcome::Unavailable)]);

    // A grant from the enrolled key for another preview is refused before
    // D1 records it, so a corrected answer can still be recorded later.
    let wrong_scope = serve(|_, body| {
        let mut req: CosignerRequest = serde_json::from_slice(body).unwrap();
        req.preview_hash = Hash32([0xee; 32]);
        (200, json(serde_json::json!({"decision": "approve", "grant": cosigner_grant(&req, T0)})), Duration::ZERO)
    });
    let mut checks = PreSignChecks::default();
    checks.cosigners.insert(CredentialId::unchecked(COSIGNER), CheckEndpoint { url: wrong_scope, token: None });
    let t = case("evm", None, true, checks);
    assert_eq!(t.create().await.0, StatusCode::OK);
    assert_eq!(t.approve().await.0, StatusCode::OK);
    let (status, error) = t.submit().await;
    assert_eq!((status, error["code"].as_str()), (StatusCode::CONFLICT, Some("APPROVAL_REQUIRED")), "wrong scope: {error}");
    assert!(error["detail"].as_str().unwrap().contains("not scoped to this candidate"), "{error}");
    let recorded = t.world.authority.recorded_approvals(&IntentId::unchecked("checks-1")).unwrap();
    assert!(recorded.iter().all(|r| r.grant.body.approver_credential_id.as_str() != COSIGNER), "not recorded at D1");
    t.not_signed();
}

/// Endpoints come only from environment variables; a non-loopback `http`
/// URL is refused.
#[test]
fn endpoints_come_from_environment_variables() {
    let vars = |pairs: &[(&str, &str)]| pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect::<Vec<_>>();
    let checks = PreSignChecks::from_vars(vars(&[
        ("OIC_SCREENING_CHAIN_SCREEN_URL", "https://screen.example/v1"),
        ("OIC_SCREENING_CHAIN_SCREEN_TOKEN", "t"),
        ("OIC_COSIGNER_RISK_ENGINE_URL", "http://127.0.0.1:9000/cosign"),
        ("PATH", "/usr/bin"),
    ]))
    .unwrap();
    assert_eq!(checks.screening["chain-screen"], CheckEndpoint { url: "https://screen.example/v1".into(), token: Some("t".into()) });
    assert_eq!(checks.cosigners[&CredentialId::unchecked("risk-engine")].token, None);
    assert_eq!(BTreeMap::from_iter(checks.screening.keys().map(|k| (k.clone(), ()))).len(), 1);
    for remote in ["http://screen.example/", "http://localhost:pw@screen.example/check", "http://127.0.0.1.screen.example/", "https://user@screen.example/"] {
        let refused = PreSignChecks::from_vars(vars(&[("OIC_SCREENING_X_URL", remote)])).err().unwrap_or_else(|| panic!("{remote} accepted"));
        assert_eq!(refused.code, ErrorCode::InvalidRequest);
    }
}
