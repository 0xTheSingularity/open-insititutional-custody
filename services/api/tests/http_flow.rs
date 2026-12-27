#[path = "../../coordinator/tests/common/mod.rs"]
mod common;
use axum::{
    body::{to_bytes, Body},
    http::{Request, StatusCode},
    Router,
};
use common::*;
use ed25519_dalek::{Signer as _, SigningKey};
use oic_adapter_api::SignedTransaction;
use oic_authorization_state::{BudgetKey, CredentialChange, InMemoryAuthorityStore};
use oic_canonical_encoding::{domain_hash, sha256};
use oic_domain_types::*;
use oic_service_api::*;
use oic_service_broadcaster::*;
use oic_service_coordinator::InMemoryOperationStore;
use oic_service_reconciler::*;
use std::{collections::BTreeMap, sync::Arc};
use tower::ServiceExt;

fn api(
    world: &World,
    c: &Chain,
    client: Arc<dyn ChainClient>,
    path: &std::path::Path,
) -> Arc<Api<InMemoryAuthorityStore>> {
    let mut catalog = Catalog::default();
    catalog.vaults.insert(vault_id(), vault());
    catalog
        .wallets
        .insert(c.wallet.chain_wallet_id.clone(), c.wallet.clone());
    catalog.keys.insert(c.key.key_id.clone(), c.key.clone());
    catalog
        .assets
        .insert(c.asset.asset_id.clone(), c.asset.clone());
    catalog.destinations.insert(
        (c.destination.destination_id.clone(), c.destination.version),
        c.destination.clone(),
    );
    // An older enrolled version of the same destination: create must refuse
    // intents that name it once the newer version above is enrolled.
    let mut superseded = c.destination.clone();
    superseded.version = superseded.version.saturating_sub(1);
    catalog.destinations.insert(
        (superseded.destination_id.clone(), superseded.version),
        superseded,
    );
    catalog
        .profiles
        .insert(c.profile.chain_profile_id.clone(), c.profile.clone());
    catalog
        .adapters
        .insert(c.profile.adapter_id.clone(), c.adapter.clone());
    catalog
        .evidence
        .insert(c.profile.chain_profile_id.clone(), c.source.clone());
    catalog.participants.insert(
        c.key.key_id.clone(),
        c.nodes
            .iter()
            .take(c.key.threshold as usize)
            .map(|n| n.id.clone())
            .collect(),
    );
    let mut broadcaster = Broadcaster::new(
        world.authority.clone(),
        Arc::new(MemorySubmissionStore::new()),
        world.clock.clone(),
    );
    broadcaster
        .register_network(c.profile.clone(), c.adapter.clone(), client)
        .unwrap();
    let credentials = [
        (
            "proposer",
            "proposer-1",
            vec![Scope::Read, Scope::Propose, Scope::Submit],
        ),
        ("approver", "approver-1", vec![Scope::Read, Scope::Approve]),
        ("reader", "observer", vec![Scope::Read]),
        (
            "console",
            "console-gateway",
            vec![Scope::Read, Scope::Propose, Scope::ProposeForMembers],
        ),
    ]
    .into_iter()
    .map(|(token, id, scopes)| ApiCredential {
        token_hash: sha256(token.as_bytes()),
        credential_id: CredentialId::unchecked(id),
        vaults: vec![vault_id()],
        scopes,
    })
    .collect();
    Arc::new(Api {
        store: Arc::new(ApiStore::open(path, inst(), env_id()).unwrap()),
        coordinator: Arc::new(coordinator(
            world,
            c,
            in_process(&c.nodes),
            Arc::new(InMemoryOperationStore::new()),
        )),
        broadcaster: Arc::new(broadcaster),
        reconciler: Arc::new(
            Reconciler::open(
                Arc::new(OperationsStore::memory()),
                inst(),
                env_id(),
                KeyId::unchecked("events"),
                SigningKey::from_bytes(&[44; 32]),
            )
            .unwrap(),
        ),
        catalog,
        credentials,
        approvers: world.approver_credentials(),
        clock: world.clock.clone(),
        users: None,
        tokens: Default::default(),
        checks: PreSignChecks::default(),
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
            .map(|(id, key)| CredentialSignature {
                credential_id: id.clone(),
                signature: SignatureBytes {
                    scheme: SchemeId::Ed25519Pure,
                    bytes: Bytes(key.sign(&hash.0).to_bytes().to_vec()),
                },
            })
            .collect();
        world
            .authority
            .change_credential(proposal, signatures)
            .unwrap();
    }
}

async fn call(
    app: &Router,
    method: &str,
    path: &str,
    token: &str,
    body: Option<serde_json::Value>,
) -> (StatusCode, serde_json::Value) {
    let req = Request::builder()
        .method(method)
        .uri(path)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .header("idempotency-key", "external-payment-123")
        .body(Body::from(body.map(|v| v.to_string()).unwrap_or_default()))
        .unwrap();
    let response = app.clone().oneshot(req).await.unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1_048_576).await.unwrap();
    let value = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| serde_json::json!({ "raw": String::from_utf8_lossy(&bytes) }));
    (status, value)
}

async fn transfer(
    world: &World,
    c: &Chain,
    api: &Arc<Api<InMemoryAuthorityStore>>,
) -> IntentRecord {
    let app = router(api.clone());
    let intent = c.intent(
        "http-money-loop",
        123_456,
        10_000_000_000_000_000,
        ApprovalMode::ExactCandidate,
    );
    let body = serde_json::to_value(&intent).unwrap();
    assert_eq!(
        call(&app, "POST", "/v1/intents", "reader", Some(body.clone()))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(&app, "POST", "/v1/intents", "wrong", Some(body.clone()))
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    // Issue #25: an under-scoped caller gets 403 before the body is parsed,
    // so a malformed body is indistinguishable from a valid one.
    assert_eq!(
        call(
            &app,
            "POST",
            "/v1/intents",
            "reader",
            Some(serde_json::json!("not an intent"))
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(
            &app,
            "POST",
            "/v1/intents/some-id/approvals",
            "reader",
            Some(serde_json::json!("not a grant"))
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    // RFC-0001 §4.2: a superseded destination version is refused at create.
    let mut superseded = intent.clone();
    {
        let IntentOperation::AssetTransfer {
            ref mut destination_version,
            ..
        } = superseded.operation;
        *destination_version -= 1;
    }
    let (status, error) = call(
        &app,
        "POST",
        "/v1/intents",
        "proposer",
        Some(serde_json::to_value(&superseded).unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{error}");
    assert!(
        error["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("superseded"),
        "{error}"
    );
    // Issue #26: an unknown top-level field is rejected, not silently dropped.
    let mut extra = body.clone();
    extra["evil"] = serde_json::json!("x");
    let (status, error) = call(&app, "POST", "/v1/intents", "proposer", Some(extra)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
    assert!(
        error["detail"].as_str().unwrap_or_default().contains("evil"),
        "rejection names the unknown field: {error}"
    );
    let (status, created) = call(&app, "POST", "/v1/intents", "proposer", Some(body.clone())).await;
    assert_eq!(status, StatusCode::OK, "{created}");
    let record: IntentRecord = serde_json::from_value(created.clone()).unwrap();
    assert_eq!(
        call(&app, "POST", "/v1/intents", "proposer", Some(body.clone()))
            .await
            .1,
        created,
        "same idempotency key returns the same candidate, not new evidence/nonces"
    );
    let mut changed = intent.clone();
    let IntentOperation::AssetTransfer {
        ref mut amount_base_units,
        ..
    } = changed.operation;
    *amount_base_units = Amount(123_457);
    assert_eq!(
        call(
            &app,
            "POST",
            "/v1/intents",
            "proposer",
            Some(serde_json::to_value(changed).unwrap())
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    let submit = "/v1/intents/http-money-loop/submit";
    let (status, error) = call(&app, "POST", submit, "proposer", None).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(error["code"], "APPROVAL_REQUIRED");
    assert_eq!(
        api.store.get(&intent.intent_id).unwrap().dispatch,
        DispatchState::Ready,
        "missing approval must not poison the dispatch marker"
    );
    let grant = world.exact_grant(&record.built, 0);
    let grant_json = serde_json::to_value(grant).unwrap();
    let approvals = "/v1/intents/http-money-loop/approvals";
    let (status, approved) = call(
        &app,
        "POST",
        approvals,
        "approver",
        Some(grant_json.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{approved}");
    assert_eq!(
        call(&app, "POST", approvals, "approver", Some(grant_json))
            .await
            .1,
        approved
    );
    let (status, signed) = call(&app, "POST", submit, "proposer", None).await;
    assert_eq!(status, StatusCode::OK, "{signed}");
    assert_eq!(
        call(&app, "POST", submit, "proposer", None).await.1,
        signed,
        "lost acknowledgement must reuse exactly the signed transaction"
    );
    assert_eq!(
        call(
            &app,
            "POST",
            "/v1/intents/http-money-loop/cancel",
            "proposer",
            None
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    // After a signature exists the cancel is recorded as a request only.
    let family = signed["built"]["candidate"]["operation_family_id"].as_str().unwrap().to_owned();
    let (_, operation) = call(&app, "GET", &format!("/v1/operations/{family}"), "proposer", None).await;
    assert!(operation["submission"]["cancel_requested_at"].is_number(), "{operation}");
    // The record is now cancelled, with its issuance kept.
    let signed: IntentRecord = serde_json::from_value(signed).unwrap();
    let stored = api.store.get(&signed.intent.intent_id).unwrap();
    assert_eq!(stored, IntentRecord { dispatch: DispatchState::Cancelled, ..signed });
    stored
}

#[tokio::test]
async fn evm_http_approval_native_signature_execution_and_restart() {
    let world = World::new();
    enroll_approvers(&world);
    let evm = evm_chain(&world);
    let c = &evm.chain;
    world
        .authority
        .set_policy(&world.sign_policy(policy(1, vec![rule(&c.asset.asset_id, 1, 10_000_000)])))
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("api.sqlite");
    let api = api(
        &world,
        c,
        Arc::new(EvmSimulatorClient::new(evm.sim.clone())),
        &path,
    );
    let signed = transfer(&world, c, &api).await;
    // The approver client's package URL: the stored ApprovalPackage, read scope.
    let preview = format!("/v1/intents/{}/preview", signed.intent.intent_id);
    let (status, package) = call(&router(api.clone()), "GET", &preview, "reader", None).await;
    assert_eq!(status, StatusCode::OK, "{package}");
    assert_eq!(package, serde_json::to_value(&signed.built.package).unwrap());
    let (status, _) = call(&router(api.clone()), "GET", &preview, "unknown-token", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let unknown = "/v1/intents/intent-unknown/preview";
    let (status, _) = call(&router(api.clone()), "GET", unknown, "reader", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let approvals = world
        .authority
        .recorded_approvals(&signed.intent.intent_id)
        .unwrap();
    assert_eq!(approvals.len(), 1);
    assert_eq!(approvals[0].grant, signed.approvals[0]);
    assert!(
        approvals[0].commit_sequence
            < signed
                .issuance
                .as_ref()
                .unwrap()
                .issuance_record
                .commit_sequence
    );
    evm.sim.mine_blocks(4).unwrap();
    let family = signed.built.candidate.operation_family_id.to_string();
    let (status, state) = call(
        &router(api.clone()),
        "POST",
        &format!("/v1/operations/{family}/refresh"),
        "proposer",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{state}");
    assert_eq!(
        serde_json::from_value::<LifecycleState>(state).unwrap(),
        LifecycleState::FinalizedSuccess
    );
    assert_eq!(
        evm.sim
            .erc20_balance(
                &evm.token,
                &c.destination.address.as_slice().try_into().unwrap()
            )
            .unwrap(),
        123_456
    );
    let reopened = ApiStore::open(&path, inst(), env_id()).unwrap();
    assert_eq!(reopened.get(&signed.intent.intent_id).unwrap(), signed);
    assert!(ApiStore::open(&path, inst(), EnvironmentId::unchecked("mainnet")).is_err());
    let issuance = signed.issuance.as_ref().unwrap();
    oic_authorization_state::verify_receipt(
        &issuance.release_receipt,
        &world.authority.verifying_key(),
        &oic_authorization_state::ReceiptExpectation {
            kind: ReceiptKind::Release,
            envelope_body_hash: oic_signer::envelope_body_hash(&issuance.envelope.body).unwrap(),
            signer_session_id: issuance.envelope.body.signer_session_id.clone(),
            candidate_id: signed.built.candidate.candidate_id.clone(),
            candidate_revision: signed.built.candidate.candidate_revision,
            now: issuance.release_receipt.body.issued_at,
            policy_epoch: signed.built.package.policy.policy_epoch,
        },
    )
    .unwrap();
    let app = router(api.clone());
    let mut replayed = vec![];
    loop {
        let after = replayed
            .last()
            .map(|e: &LifecycleEvent| e.body.sequence)
            .unwrap_or(0);
        let (status, page) = call(
            &app,
            "GET",
            &format!("/v1/events?after={after}&limit=1"),
            "reader",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let page: Vec<LifecycleEvent> = serde_json::from_value(page).unwrap();
        if page.is_empty() {
            break;
        }
        assert_eq!(page[0].body.sequence, after + 1);
        verify_signature(
            &SigningKey::from_bytes(&[44; 32]).verifying_key(),
            domain_hash(domains::WEBHOOK, &page[0].body).unwrap(),
            &page[0].signature,
        )
        .unwrap();
        replayed.extend(page);
    }
    assert_eq!(replayed, api.reconciler.events_since(0, 1000).unwrap());
    let observed_states: Vec<_> = replayed
        .iter()
        .filter_map(|e| match e.body.kind {
            LifecycleEventKind::OperationStateChanged { to, .. } => Some(to),
            _ => None,
        })
        .collect();
    assert_eq!(
        observed_states,
        vec![
            LifecycleState::Draft,
            LifecycleState::Submitted,
            LifecycleState::FinalizedSuccess
        ]
    );
    let (status, error) = call(&app, "GET", "/v1/events?after=garbage", "reader", None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(error["code"], "INVALID_REQUEST");
    let (_, evidence) = call(
        &router(api),
        "GET",
        &format!("/v1/operations/{family}/evidence"),
        "reader",
        None,
    )
    .await;
    assert_eq!(
        serde_json::from_value::<IntentRecord>(evidence).unwrap(),
        signed
    );
}

/// Exercise real RPC acceptance followed by a lost acknowledgement, not a
/// fabricated signature or mocked accounting result.
struct LostAck(EvmSimulatorClient);
impl ChainClient for LostAck {
    fn network_id(&self) -> NetworkId {
        self.0.network_id()
    }
    fn sources(&self) -> Vec<EvidenceSourceId> {
        self.0.sources()
    }
    fn submit(&self, signed: &SignedTransaction) -> OicResult<ChainTxId> {
        self.0.submit(signed)?;
        Err(OicError::new(
            ErrorCode::AuthorityUnavailable,
            "lost RPC acknowledgement",
        ))
    }
    fn evidence_for_tx(
        &self,
        source: &EvidenceSourceId,
        id: &ChainTxId,
        commitment: Commitment,
    ) -> OicResult<EvidenceBundle> {
        self.0.evidence_for_tx(source, id, commitment)
    }
    fn evidence_for_candidates(
        &self,
        source: &EvidenceSourceId,
        candidates: &[PossiblyIssued],
        commitment: Commitment,
    ) -> OicResult<EvidenceBundle> {
        self.0
            .evidence_for_candidates(source, candidates, commitment)
    }
    fn head(&self) -> StateReference {
        self.0.head()
    }
    fn finalized(&self) -> StateReference {
        self.0.finalized()
    }
}

/// Drops the first submission before it reaches the chain (lost in transit),
/// then forwards every later one.
struct DropFirst(EvmSimulatorClient, std::sync::atomic::AtomicBool);
impl ChainClient for DropFirst {
    fn network_id(&self) -> NetworkId {
        self.0.network_id()
    }
    fn sources(&self) -> Vec<EvidenceSourceId> {
        self.0.sources()
    }
    fn submit(&self, signed: &SignedTransaction) -> OicResult<ChainTxId> {
        if !self.1.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return Err(OicError::new(ErrorCode::AuthorityUnavailable, "RPC timed out"));
        }
        self.0.submit(signed)
    }
    fn evidence_for_tx(&self, source: &EvidenceSourceId, id: &ChainTxId, commitment: Commitment) -> OicResult<EvidenceBundle> {
        self.0.evidence_for_tx(source, id, commitment)
    }
    fn evidence_for_candidates(&self, source: &EvidenceSourceId, candidates: &[PossiblyIssued], commitment: Commitment) -> OicResult<EvidenceBundle> {
        self.0.evidence_for_candidates(source, candidates, commitment)
    }
    fn head(&self) -> StateReference {
        self.0.head()
    }
    fn finalized(&self) -> StateReference {
        self.0.finalized()
    }
}

/// RFC 004 F6: an uncertain submission is resolved by handing the same
/// signed bytes to the chain again, and an investigator compares what each
/// evidence source reports without that read quarantining anything.
#[tokio::test]
async fn uncertain_submission_rebroadcasts_identical_bytes_and_sources_are_compared() {
    use oic_adapter_evm::evidence::TxObservation;
    let world = World::new();
    let evm = evm_chain(&world);
    let c = &evm.chain;
    world.authority.set_policy(&world.sign_policy(policy(1, vec![rule(&c.asset.asset_id, 0, 10_000_000)]))).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let honest = EvidenceSourceId::unchecked(oic_chain_simulator::evm::SOURCE_ID);
    let witness = EvidenceSourceId::unchecked("devsim-evm-witness");
    let client = EvmSimulatorClient::with_sources(evm.sim.clone(), vec![honest.clone(), witness.clone()]).unwrap();
    let api = api(&world, c, Arc::new(DropFirst(client, false.into())), &dir.path().join("api.sqlite"));
    let app = router(api.clone());
    let intent = c.intent("in-transit", 123_457, 10u128.pow(16), ApprovalMode::ExactCandidate);
    assert_eq!(call(&app, "POST", "/v1/intents", "proposer", Some(serde_json::to_value(&intent).unwrap())).await.0, StatusCode::OK);
    assert_eq!(call(&app, "POST", "/v1/intents/in-transit/submit", "proposer", None).await.0, StatusCode::OK);
    let family = api.store.get(&intent.intent_id).unwrap().built.candidate.operation_family_id;
    let (_, before) = call(&app, "GET", &format!("/v1/operations/{family}"), "reader", None).await;
    assert_eq!(before["lifecycle"], serde_json::to_value(LifecycleState::SubmissionUnknown).unwrap());

    // Nothing reached the chain: both sources agree it is not visible.
    let sources = format!("/v1/operations/{family}/sources");
    let (status, report) = call(&app, "GET", &sources, "reader", None).await;
    assert_eq!(status, StatusCode::OK, "{report}");
    assert_eq!((report["agree"].clone(), report["sources"][1]["observed"]["status"].clone()), (serde_json::json!(true), serde_json::json!("not_visible")));

    // Only a broadcast (or submit) credential rebroadcasts, and only the same bytes.
    let rebroadcast = format!("/v1/operations/{family}/rebroadcast");
    assert_eq!(call(&app, "POST", &rebroadcast, "reader", None).await.0, StatusCode::FORBIDDEN);
    assert_eq!(call(&app, "POST", "/v1/operations/unknown/rebroadcast", "reader", None).await.0, StatusCode::FORBIDDEN, "no existence oracle");
    let (status, record) = call(&app, "POST", &rebroadcast, "proposer", None).await;
    assert_eq!(status, StatusCode::OK, "{record}");
    assert_eq!(record["signed"], before["submission"]["signed"], "identical signed transaction");
    assert_eq!(record["attempts"].as_array().unwrap().len(), 2);
    assert!(record["attempts"][1]["outcome"]["acknowledged"].is_object(), "{record}");
    assert_eq!(record["lifecycle"], serde_json::to_value(LifecycleState::Submitted).unwrap());
    assert_eq!(world.authority.store().snapshot().issuance.len(), 1, "no new signature");

    // Included on chain; a witness source claims it is not: the read shows
    // the disagreement and quarantines nothing.
    evm.sim.mine_blocks(1).unwrap();
    let hash = oic_chain_simulator::evm::parse_tx_id(&ChainTxId::unchecked(record["signed"]["chain_tx_id"].as_str().unwrap())).unwrap();
    let missing = TxObservation { included: false, block_height: 0, block_hash: Bytes(vec![]), success: false, gas_used: 0, effective_gas_price: Amount::ZERO, l1_fee: Amount::ZERO, operator_fee: Amount::ZERO, confirmations: 0, nonce_consumed_by: None };
    evm.sim.set_lie(&witness, hash, missing).unwrap();
    let (_, report) = call(&app, "GET", &sources, "reader", None).await;
    assert_eq!(report["agree"], serde_json::json!(false), "{report}");
    assert_eq!((report["sources"][0]["observed"]["status"].as_str(), report["sources"][1]["observed"]["status"].as_str()), (Some("included"), Some("not_visible")));
    assert!(!world.authority.family(&family).unwrap().quarantined);

    // Polling acts on the disagreement: quarantine, then no rebroadcast.
    call(&app, "POST", &format!("/v1/operations/{family}/refresh"), "proposer", None).await;
    assert!(world.authority.family(&family).unwrap().quarantined);
    let (status, refused) = call(&app, "POST", &rebroadcast, "proposer", None).await;
    assert_eq!((status, refused["code"].as_str()), (StatusCode::CONFLICT, Some("ISSUANCE_UNCERTAIN")));
}

#[tokio::test]
async fn lost_rpc_ack_then_api_restart_reuses_signed_bytes_and_release_evidence() {
    let world = World::new();
    let evm = evm_chain(&world);
    let c = &evm.chain;
    world
        .authority
        .set_policy(&world.sign_policy(policy(1, vec![rule(&c.asset.asset_id, 0, 10_000_000)])))
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("api.sqlite");
    let first = api(
        &world,
        c,
        Arc::new(LostAck(EvmSimulatorClient::new(evm.sim.clone()))),
        &path,
    );
    let app = router(first.clone());
    let intent = c.intent(
        "lost-ack",
        765_432,
        10u128.pow(16),
        ApprovalMode::ExactCandidate,
    );
    assert_eq!(
        call(
            &app,
            "POST",
            "/v1/intents",
            "proposer",
            Some(serde_json::to_value(&intent).unwrap())
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        call(
            &app,
            "POST",
            "/v1/intents/lost-ack/submit",
            "proposer",
            None
        )
        .await
        .0,
        StatusCode::OK
    );
    let before = first.store.get(&intent.intent_id).unwrap();
    assert_eq!(before.dispatch, DispatchState::Signed);
    assert!(before.issuance.is_some());
    assert_eq!(world.authority.store().snapshot().issuance.len(), 1);
    let family = &before.built.candidate.operation_family_id;
    let (status, operation) = call(
        &app,
        "GET",
        &format!("/v1/operations/{family}"),
        "reader",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        operation["lifecycle"],
        serde_json::to_value(LifecycleState::SubmissionUnknown).unwrap(),
        "HTTP success promises durable signed evidence, not RPC acknowledgement or finality"
    );
    assert!(matches!(
        first
            .reconciler
            .events_since(0, 100)
            .unwrap()
            .last()
            .unwrap()
            .body
            .kind,
        LifecycleEventKind::OperationStateChanged {
            to: LifecycleState::SubmissionUnknown,
            ..
        }
    ));
    drop(app);
    drop(first);
    let reopened = api(
        &world,
        c,
        Arc::new(EvmSimulatorClient::new(evm.sim.clone())),
        &path,
    );
    let (status, retried) = call(
        &router(reopened),
        "POST",
        "/v1/intents/lost-ack/submit",
        "proposer",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{retried}");
    assert_eq!(
        serde_json::from_value::<IntentRecord>(retried).unwrap(),
        before
    );
    assert_eq!(world.authority.store().snapshot().issuance.len(), 1);
    evm.sim.mine_blocks(4).unwrap();
    assert_eq!(
        evm.sim
            .erc20_balance(
                &evm.token,
                &c.destination.address.as_slice().try_into().unwrap()
            )
            .unwrap(),
        765_432
    );
}

#[tokio::test]
async fn independent_api_connections_racing_dispatch_and_cancel_do_not_overwrite_the_winner() {
    for race_cancel in [false, true] {
        let world = World::new();
        let evm = evm_chain(&world);
        let c = &evm.chain;
        world
            .authority
            .set_policy(&world.sign_policy(policy(1, vec![rule(&c.asset.asset_id, 0, 10_000_000)])))
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("api.sqlite");
        let first = api(
            &world,
            c,
            Arc::new(EvmSimulatorClient::new(evm.sim.clone())),
            &path,
        );
        let second = api(
            &world,
            c,
            Arc::new(EvmSimulatorClient::new(evm.sim.clone())),
            &path,
        );
        let a = router(first.clone());
        let b = router(second);
        let intent = c.intent(
            "race",
            456_789,
            10u128.pow(16),
            ApprovalMode::ExactCandidate,
        );
        assert_eq!(
            call(
                &a,
                "POST",
                "/v1/intents",
                "proposer",
                Some(serde_json::to_value(&intent).unwrap())
            )
            .await
            .0,
            StatusCode::OK
        );
        let other = if race_cancel {
            "/v1/intents/race/cancel"
        } else {
            "/v1/intents/race/submit"
        };
        let (x, y) = tokio::join!(
            call(&a, "POST", "/v1/intents/race/submit", "proposer", None),
            call(&b, "POST", other, "proposer", None)
        );
        assert!(
            x.0 == StatusCode::OK || y.0 == StatusCode::OK,
            "{x:?} {y:?}"
        );
        assert!(
            [StatusCode::OK, StatusCode::CONFLICT].contains(&x.0),
            "{x:?}"
        );
        assert!(
            [StatusCode::OK, StatusCode::CONFLICT].contains(&y.0),
            "{y:?}"
        );
        let stored = first.store.get(&intent.intent_id).unwrap();
        let issuance_count = world.authority.store().snapshot().issuance.len();
        if stored.dispatch == DispatchState::Cancelled {
            assert!(race_cancel);
            assert_eq!(issuance_count, 0);
            assert!(stored.issuance.is_none());
        } else {
            assert_eq!(stored.dispatch, DispatchState::Signed);
            assert_eq!(issuance_count, 1);
            assert!(stored.issuance.is_some());
        }
    }
}

#[tokio::test]
async fn solana_http_approval_frost_execution_and_rent_budget() {
    let world = World::new();
    let sol = sol_chain(&world, true);
    let c = &sol.chain;
    world
        .authority
        .set_policy(&world.sign_policy(policy(1, vec![rule(&c.asset.asset_id, 1, 10_000_000)])))
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let api = api(
        &world,
        c,
        Arc::new(SolanaSimulatorClient::new(sol.sim.clone())),
        &dir.path().join("api.sqlite"),
    );
    let signed = transfer(&world, c, &api).await;
    sol.sim.advance_slots(7).unwrap();
    assert_eq!(
        api.broadcaster
            .poll(&signed.built.candidate.operation_family_id)
            .unwrap(),
        LifecycleState::FinalizedSuccess
    );
    assert_eq!(
        world
            .authority
            .exposure(
                &vault_id(),
                &BudgetKey::NativeFee {
                    network_id: c.profile.network_id.clone()
                },
                DAY
            )
            .unwrap(),
        Amount(5_200 + oic_chain_simulator::solana::RENT_EXEMPT_TOKEN_ACCOUNT as u128)
    );
    let owner = c.destination.address.as_slice().try_into().unwrap();
    let ata = oic_adapter_solana::address::associated_token_address(
        &owner,
        &sol.mint.unwrap(),
        &oic_adapter_solana::address::TOKEN_PROGRAM_ID,
    )
    .unwrap();
    assert_eq!(sol.sim.token_balance(&ata), Some(123_456));
    assert!(
        api.reconciler
            .reconcile(&SolanaBlocks(sol.sim.clone()), &BTreeMap::new())
            .is_err(),
        "API never invents monitoring activation or a reconciliation checkpoint"
    );
}

#[tokio::test]
async fn institution_exports_require_access_to_vaults_missing_from_the_catalog() {
    let world = World::new();
    let evm = evm_chain(&world);
    let c = &evm.chain;
    let dir = tempfile::tempdir().unwrap();
    let api = api(
        &world,
        c,
        Arc::new(EvmSimulatorClient::new(evm.sim.clone())),
        &dir.path().join("api.json"),
    );
    let app = router(api.clone());
    // The reader credential covers every catalog vault, so institution-wide
    // replay and export work.
    assert_eq!(
        call(&app, "GET", "/v1/events?after=0&limit=10", "reader", None)
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        call(&app, "GET", "/v1/export", "reader", None).await.0,
        StatusCode::OK
    );
    // The reconciler store now retains records for a vault the catalog omits.
    // Institution-wide responses include that vault's data, so a credential
    // scoped only to the catalog vaults must be refused.
    api.reconciler
        .enroll(
            DepositAddress {
                deposit_address_id: DepositAddressId::unchecked("omitted-vault-deposit"),
                institution_id: inst(),
                environment_id: env_id(),
                vault_id: VaultId::unchecked("vault-omitted"),
                chain_wallet_id: None,
                chain_profile_id: c.profile.chain_profile_id.clone(),
                network_id: c.profile.network_id.clone(),
                address: Bytes(vec![0xee; 20]),
                address_display: "0xee..".into(),
                custody: AddressCustody::WatchOnly,
                supported_assets: vec![c.asset.asset_id.clone()],
                routing_reference: None,
                state: DepositAddressState::Active,
                created_at: now(),
                retired_at: None,
            },
            std::slice::from_ref(&c.asset),
            Amount(0),
        )
        .unwrap();
    assert_eq!(
        call(&app, "GET", "/v1/events?after=0&limit=10", "reader", None)
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(&app, "GET", "/v1/export", "reader", None).await.0,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn approval_http_recovers_a_committed_authority_result_without_replaying_it() {
    let world = World::new();
    enroll_approvers(&world);
    let evm = evm_chain(&world);
    let c = &evm.chain;
    world
        .authority
        .set_policy(&world.sign_policy(policy(1, vec![rule(&c.asset.asset_id, 1, 10_000_000)])))
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let api = api(
        &world,
        c,
        Arc::new(EvmSimulatorClient::new(evm.sim.clone())),
        &dir.path().join("api.sqlite"),
    );
    let intent = c.intent(
        "approval-recovery",
        314_159,
        10_000_000_000_000_000,
        ApprovalMode::ExactCandidate,
    );
    let record = api
        .create(
            &api.authenticate("proposer").unwrap(),
            intent.clone(),
            "approval-recovery",
        )
        .unwrap();
    let grant = world.exact_grant(&record.built, 0);
    // The authority committed, but the API database did not receive the result.
    let sequence = world.authority.approve(&intent, grant.clone()).unwrap();
    assert!(api
        .store
        .get(&intent.intent_id)
        .unwrap()
        .approvals
        .is_empty());
    let (status, response) = call(
        &router(api.clone()),
        "POST",
        "/v1/intents/approval-recovery/approvals",
        "approver",
        Some(serde_json::to_value(&grant).unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{response}");
    let recovered: IntentRecord = serde_json::from_value(response).unwrap();
    assert_eq!(recovered.approvals, vec![grant]);
    assert_eq!(
        world.authority.store().snapshot().commit_sequence,
        sequence,
        "recovery must read the ordered result, not replay Approve"
    );
    assert_eq!(
        world
            .authority
            .recorded_approvals(&intent.intent_id)
            .unwrap()
            .len(),
        1
    );
    assert_eq!(api.store.get(&intent.intent_id).unwrap(), recovered);
}

/// A Solana wallet at a super wallet user key `X_u` over the fixture's FROST
/// 2-of-3 network key, with every validator's `Signer` holding the network
/// share and the user key (not audited; never use with real funds).
fn user_sol_chain(world: &World) -> SolChain {
    use oic_crypto_provider::{user_key_descriptor, RootId, ShareSecret, UserKeyId};
    use oic_crypto_provider_frost_ed25519::{user_share::UserShareKey, FrostEd25519Provider};
    let (mut sol, sealed) = sol_chain_with_sealed_shares(world, false);
    let network = sol.chain.key.clone();
    let root = RootId::from_canonical_address("0x1111111111111111111111111111111111111111").unwrap();
    let share = UserShareKey::derive(&root, &ShareSecret::from_prf_output([9; 32])).unwrap();
    let registration = share.register(&root, &mut <rand::rngs::StdRng as rand::SeedableRng>::seed_from_u64(7)).unwrap();
    let mut nodes = Vec::new();
    let mut key = None;
    for (i, (p, sealed)) in sealed.iter().enumerate() {
        let provider = Arc::new(FrostEd25519Provider::with_os_rng(p.clone(), [0x50 + i as u8; 32]).unwrap());
        let node = open_node(p, world.trust_roots(vec![sol.chain.profile.clone()]), sol.chain.adapter.clone(), provider.clone());
        node.signer.load_key(&network, sealed).unwrap();
        let view = provider.register_user(&network.key_id, &registration).unwrap();
        let user = UserKeyId::new(root, SchemeId::Ed25519Pure);
        assert_eq!(node.signer.load_user_key(&network.key_id, &user).unwrap(), user_key_descriptor(&network, &user, view.address_public_key()).unwrap());
        key = Some(node.signer.load_user_key(&network.key_id, &user).unwrap());
        nodes.push(node);
    }
    let key = key.unwrap();
    sol.chain.wallet = wallet_for(sol.chain.adapter.as_ref(), &sol.chain.profile, &key, "wallet-sol-user");
    let address: [u8; 32] = sol.chain.wallet.address.as_slice().try_into().unwrap();
    sol.sim.airdrop(&address, 10 * SOL).unwrap();
    sol.sim.advance_slot().unwrap();
    sol.chain.key = key;
    sol.chain.nodes = nodes;
    sol
}

/// AC5 (services/api route): `POST /v1/intents/{id}/submit` is the only API
/// route that reaches signing. For a super wallet user key it is refused
/// whichever participants the API is configured with: without the user
/// party the coordinator's user driver refuses (`SCOPE_MISMATCH`), and with
/// it the API process has no user endpoint and so no passkey approval
/// (`NOT_FOUND`). Neither attempt reserves exposure or opens a validator
/// session; the approvals route only records the grant.
#[tokio::test]
async fn ac05_api_submit_never_signs_a_user_key_without_the_user_side() {
    use oic_crypto_provider::{user_participant_id, UserKeyId};
    let root = oic_crypto_provider::RootId::from_canonical_address("0x1111111111111111111111111111111111111111").unwrap();
    let user = user_participant_id(&root);
    let configurations = [(vec![pid(1), pid(2)], "SCOPE_MISMATCH"), (vec![pid(1), pid(2), user], "NOT_FOUND")];
    for (n, (participants, code)) in configurations.into_iter().enumerate() {
        let world = World::new();
        enroll_approvers(&world);
        let sol = user_sol_chain(&world);
        let c = &sol.chain;
        assert_eq!(UserKeyId::parse(&c.key.key_id).unwrap().root_id, root);
        world.authority.set_policy(&world.sign_policy(policy(1, vec![rule(&c.asset.asset_id, 1, 100 * SOL as u128)]))).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let mut api = api(&world, c, Arc::new(SolanaSimulatorClient::new(sol.sim.clone())), &dir.path().join("api.sqlite"));
        Arc::get_mut(&mut api).unwrap().catalog.participants.insert(c.key.key_id.clone(), participants);
        let app = router(api.clone());
        let id = format!("user-key-{n}");
        let intent = c.intent(&id, (SOL / 10).into(), 10_000, ApprovalMode::ExactCandidate);
        let (status, created) = call(&app, "POST", "/v1/intents", "proposer", Some(serde_json::to_value(&intent).unwrap())).await;
        assert_eq!(status, StatusCode::OK, "{created}");
        let record: IntentRecord = serde_json::from_value(created).unwrap();
        let grant = serde_json::to_value(world.exact_grant(&record.built, 0)).unwrap();
        let (status, approved) = call(&app, "POST", &format!("/v1/intents/{id}/approvals"), "approver", Some(grant)).await;
        assert_eq!(status, StatusCode::OK, "{approved}");
        let (status, error) = call(&app, "POST", &format!("/v1/intents/{id}/submit"), "proposer", None).await;
        assert_ne!(status, StatusCode::OK, "{error}");
        assert_eq!(error["code"], code, "{error}");
        assert!(api.store.get(&intent.intent_id).unwrap().issuance.is_none());
        assert_eq!(outstanding(&world, &c.asset.asset_id), Amount::ZERO);
        assert!(c.nodes.iter().all(|n| n.events().iter().all(|e| !matches!(e, oic_signer::SignerEvent::SessionOpened { .. }))));
    }
}

/// A viewer's read-only credential is refused before the intent is parsed;
/// the same intent from a proposing credential is accepted.
/// Verify: `cargo test -p oic-service-api --test http_flow viewer_cannot_propose`.
#[tokio::test]
async fn viewer_cannot_propose() {
    let world = World::new();
    let evm = evm_chain(&world);
    let c = &evm.chain;
    world
        .authority
        .set_policy(&world.sign_policy(policy(1, vec![rule(&c.asset.asset_id, 1, 10_000_000)])))
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let api = api(&world, c, Arc::new(EvmSimulatorClient::new(evm.sim.clone())), &dir.path().join("api.sqlite"));
    let app = router(api);
    let intent = c.intent("viewer-proposal", 1_000, 10_000_000_000_000_000, ApprovalMode::ExactCandidate);
    let body = serde_json::to_value(&intent).unwrap();
    let (status, error) = call(&app, "POST", "/v1/intents", "reader", Some(body.clone())).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{error}");
    let (status, error) = call(&app, "POST", "/v1/intents", "proposer", Some(body)).await;
    assert!(status.is_success(), "{status} {error}");
}

/// A proposing credential may only name itself as proposer. The console's
/// member gateway (`propose_for_members`) may name the signed-in member, so
/// the authority can refuse that member's own approval by person id.
/// Verify: `cargo test -p oic-service-api --test http_flow proposer_is_the_credential_unless_it_proposes_for_members`.
#[tokio::test]
async fn proposer_is_the_credential_unless_it_proposes_for_members() {
    let world = World::new();
    let evm = evm_chain(&world);
    let c = &evm.chain;
    world
        .authority
        .set_policy(&world.sign_policy(policy(1, vec![rule(&c.asset.asset_id, 1, 10_000_000)])))
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let api = api(&world, c, Arc::new(EvmSimulatorClient::new(evm.sim.clone())), &dir.path().join("api.sqlite"));
    let app = router(api.clone());
    let mut intent = c.intent("member-proposal", 1_000, 10_000_000_000_000_000, ApprovalMode::ExactCandidate);
    intent.proposer_credential_id = CredentialId::unchecked("user-alice");
    let body = serde_json::to_value(&intent).unwrap();
    let (status, error) = call(&app, "POST", "/v1/intents", "proposer", Some(body.clone())).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
    let (status, error) = call(&app, "POST", "/v1/intents", "console", Some(body)).await;
    assert!(status.is_success(), "{status} {error}");
    assert_eq!(error["intent"]["proposer_credential_id"], "user-alice", "{error}");

    // A retained principal that claims the scope, while the active roster
    // entry lacks it, still may not name another proposer.
    let mut retained = api.credentials.iter().find(|c| c.credential_id.as_str() == "proposer-1").unwrap().clone();
    retained.scopes.push(Scope::ProposeForMembers);
    let mut other = c.intent("member-proposal-2", 1_000, 10_000_000_000_000_000, ApprovalMode::ExactCandidate);
    other.proposer_credential_id = CredentialId::unchecked("user-alice");
    let error = api.create(&retained, other, "member-proposal-2").unwrap_err();
    assert_eq!(error.code, ErrorCode::InvalidRequest, "{error:?}");
}

// ---------------------------------------------------------------------------
// Super wallet users over HTTP (FROST Ed25519). Not audited; never use with
// real funds.
// ---------------------------------------------------------------------------

const PASSKEY_RP: &str = "wallet.singularity.example";
const PASSKEY_ORIGIN: &str = "https://wallet.singularity.example";

/// Forwards a registration to the in-process validators: each provider
/// registers the user and each signer loads the user key.
struct TestRegistry {
    validators: Vec<(Arc<oic_crypto_provider_frost_ed25519::FrostEd25519Provider>, Arc<oic_signer::Signer>)>,
}

impl UserRegistry for TestRegistry {
    fn register(
        &self,
        network_key_id: &KeyId,
        registration: &oic_crypto_provider_frost_ed25519::user_share::UserRegistration,
    ) -> OicResult<Vec<oic_crypto_provider_frost_ed25519::user_share::UserKeyView>> {
        self.validators
            .iter()
            .map(|(provider, signer)| {
                let view = provider.register_user(network_key_id, registration)?;
                signer.load_user_key(network_key_id, &view.user_key_id())?;
                Ok(view)
            })
            .collect()
    }

    fn call(&self, network_key_id: &KeyId, call: &UserCall) -> OicResult<Vec<oic_crypto_provider_frost_ed25519::user_share::UserKeyView>> {
        self.validators
            .iter()
            .map(|(provider, signer)| {
                let view = call.apply(provider, network_key_id)?;
                if matches!(call, UserCall::Register { .. }) {
                    signer.load_user_key(network_key_id, &view.user_key_id())?;
                }
                Ok(view)
            })
            .collect()
    }

    fn validator_identities(&self, _network_key_id: &KeyId) -> OicResult<BTreeMap<ParticipantId, [u8; 32]>> {
        self.validators.iter().map(|(provider, _)| Ok((provider.participant().clone(), provider.identity_public_key()?))).collect()
    }
}

/// A Solana wallet at a super wallet user's `X_u` over a FROST 2-of-3
/// network key whose validators have not registered the user yet. `X_u` is
/// computed offline, so the catalog can name the wallet before
/// `POST /v1/users` registers the user with the validators.
struct UserApiChain {
    sol: SolChain,
    network: KeyDescriptor,
    registration: oic_crypto_provider_frost_ed25519::user_share::UserRegistration,
    registry: Arc<TestRegistry>,
}

fn user_share() -> oic_crypto_provider_frost_ed25519::user_share::UserShareKey {
    let root = oic_crypto_provider::RootId::from_canonical_address("0x1111111111111111111111111111111111111111").unwrap();
    oic_crypto_provider_frost_ed25519::user_share::UserShareKey::derive(&root, &oic_crypto_provider::ShareSecret::from_prf_output([9; 32])).unwrap()
}

/// Trust roots whose admin material enrollment names the user's wallet and key.
fn user_roots(world: &World, chain: &Chain, key: &KeyDescriptor) -> oic_signer::TrustRoots {
    let mut roots = world.trust_roots(vec![chain.profile.clone()]);
    roots.enrolled_materials = Some(world.enroll(&chain.asset, &chain.wallet, key, &chain.destination));
    roots
}

fn user_api_chain(world: &World) -> UserApiChain {
    use oic_crypto_provider::{user_key_descriptor, CryptoProvider as _, UserKeyId};
    use oic_crypto_provider_frost_ed25519::FrostEd25519Provider;
    let (mut sol, sealed) = sol_chain_with_sealed_shares(world, false);
    let network = sol.chain.key.clone();
    let root = oic_crypto_provider::RootId::from_canonical_address("0x1111111111111111111111111111111111111111").unwrap();
    let registration = user_share().register(&root, &mut <rand::rngs::StdRng as rand::SeedableRng>::seed_from_u64(7)).unwrap();
    let view = {
        let offline = FrostEd25519Provider::with_os_rng(pid(1), [0x50; 32]).unwrap();
        offline.load_share(&network, &pid(1), &sealed[0].1).unwrap();
        offline.register_user(&network.key_id, &registration).unwrap()
    };
    let key = user_key_descriptor(&network, &UserKeyId::new(root, SchemeId::Ed25519Pure), view.address_public_key()).unwrap();
    let providers: Vec<Arc<FrostEd25519Provider>> = sealed
        .iter()
        .enumerate()
        .map(|(i, (p, _))| {
            let provider = FrostEd25519Provider::with_os_rng(p.clone(), [0x50 + i as u8; 32]).unwrap();
            provider.set_identity_key([0x70 + i as u8; 32]);
            Arc::new(provider)
        })
        .collect();
    for a in &providers {
        for b in &providers {
            if a.participant() != b.participant() {
                a.set_peer_identity(b.participant(), b.identity_public_key().unwrap()).unwrap();
            }
        }
    }
    sol.chain.wallet = wallet_for(sol.chain.adapter.as_ref(), &sol.chain.profile, &key, "wallet-sol-user");
    let roots = user_roots(world, &sol.chain, &key);
    let nodes: Vec<Node> = sealed
        .iter()
        .zip(&providers)
        .map(|((p, share), provider)| {
            let node = open_node(p, roots.clone(), sol.chain.adapter.clone(), provider.clone());
            node.signer.load_key(&network, share).unwrap();
            node
        })
        .collect();
    for a in &nodes {
        for b in &nodes {
            if a.id != b.id {
                a.signer.set_peer_generation(&b.id, b.signer.generation()).unwrap();
            }
        }
    }
    let address: [u8; 32] = sol.chain.wallet.address.as_slice().try_into().unwrap();
    sol.sim.airdrop(&address, 10 * SOL).unwrap();
    sol.sim.advance_slot().unwrap();
    sol.chain.key = key;
    let registry = Arc::new(TestRegistry { validators: providers.into_iter().zip(nodes.iter().map(|n| n.signer.clone())).collect() });
    sol.chain.nodes = nodes;
    UserApiChain { sol, network, registration, registry }
}

/// The API over [`user_api_chain`] with a user desk on the test registry,
/// the network key in the catalog, no catalog participant set for the user
/// key (the API picks `t` validators and then the user party), and an
/// `admin` bearer with read and administer.
fn user_api(world: &World, u: &UserApiChain, path: &std::path::Path) -> Arc<Api<InMemoryAuthorityStore>> {
    let c = &u.sol.chain;
    let mut api = api(world, c, Arc::new(SolanaSimulatorClient::new(u.sol.sim.clone())), path);
    let a = Arc::get_mut(&mut api).unwrap();
    let desk = Arc::new(UserDesk::new(a.store.clone(), u.registry.clone(), std::time::Duration::from_secs(30)));
    a.coordinator = Arc::new(coordinator(world, c, in_process(&c.nodes), Arc::new(InMemoryOperationStore::new())).with_user_endpoints(desk.clone()));
    a.users = Some(desk);
    a.catalog.keys.insert(u.network.key_id.clone(), u.network.clone());
    a.catalog.participants.remove(&c.key.key_id);
    a.credentials.push(ApiCredential {
        token_hash: sha256(b"admin"),
        credential_id: CredentialId::unchecked("admin-1"),
        vaults: vec![vault_id()],
        scopes: vec![Scope::Read, Scope::Administer],
    });
    api
}

/// How the test device answers the passkey part of an `open` step.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Approval {
    /// An assertion over the step's statement.
    Valid,
    /// No assertion at all.
    Missing,
    /// An assertion over another statement (a replayed approval).
    OtherStatement,
}

fn passkey() -> p256::ecdsa::SigningKey {
    p256::ecdsa::SigningKey::from_slice(&[7; 32]).unwrap()
}

fn passkey_assertion(statement: &Hash32) -> Bytes {
    use base64::Engine as _;
    use p256::ecdsa::signature::Signer as _;
    use sha2::Digest as _;
    let mut auth = sha2::Sha256::digest(PASSKEY_RP.as_bytes()).to_vec();
    auth.push(0x05); // UP + UV
    auth.extend_from_slice(&1u32.to_be_bytes());
    let client = serde_json::to_vec(&serde_json::json!({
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
    let assertion = oic_webauthn::Assertion { authenticator_data: &auth, client_data_json: &client, signature: der.as_bytes() };
    Bytes(oic_webauthn::encode_assertion(assertion).unwrap())
}

/// The user's device: polls `GET /v1/users/{root}/sessions` and answers each
/// step with its own `UserSignerEndpoint` (it holds `a_u`; the API never
/// does) until `stop` is set.
fn spawn_device(
    app: Router,
    root: String,
    endpoint: Arc<oic_service_coordinator::UserSignerEndpoint>,
    approval: Arc<std::sync::Mutex<Approval>>,
    stop: Arc<std::sync::atomic::AtomicBool>,
) -> tokio::task::JoinHandle<()> {
    use oic_service_coordinator::SignerEndpoint as _;
    tokio::spawn(async move {
        // An answered `open` must never be listed again, even while the
        // coordinator works on before installing the `release` step.
        let mut opened = std::collections::BTreeSet::new();
        while !stop.load(std::sync::atomic::Ordering::Acquire) {
            let (status, pending) = call(&app, "GET", &format!("/v1/users/{root}/sessions"), "proposer", None).await;
            assert_eq!(status, StatusCode::OK, "{pending}");
            for p in serde_json::from_value::<Vec<PendingUserStep>>(pending).unwrap() {
                let reply = match p.step {
                    UserStep::Open { envelope, materials, now, statement } => match {
                        assert!(opened.insert(p.session_id.clone()), "the answered open step of {} was listed again", p.session_id);
                        endpoint.open_session(&envelope, &materials, now)
                    } {
                        Ok(oic_crypto_provider::ProtocolStep::Send(messages)) if messages.len() == 1 => {
                            let assertion = match *approval.lock().unwrap() {
                                Approval::Valid => Some(passkey_assertion(&statement)),
                                Approval::Missing => None,
                                Approval::OtherStatement => Some(passkey_assertion(&Hash32([0xab; 32]))),
                            };
                            UserReply::Opened { round1: (&messages[0]).into(), assertion }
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
                let path = format!("/v1/users/{root}/sessions/{}", p.session_id);
                let (status, body) = call(&app, "POST", &path, "proposer", Some(serde_json::to_value(&reply).unwrap())).await;
                assert_eq!(status, StatusCode::OK, "{body}");
            }
            tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        }
    })
}

/// `POST /v1/users`, `POST /v1/users/{root}/passkeys`, and a user-key submit
/// whose user side runs on the user's device over
/// `/v1/users/{root}/sessions` (not audited; never use with real funds).
///
/// Shows: a registration whose proof of knowledge does not verify, or a
/// rogue point under a copied proof, is refused (403) before any validator
/// registers anything; an invalid passkey is refused (400); a submit whose
/// device sends no passkey assertion, or one over another statement, is
/// refused (403 `INVALID_SIGNATURE`) with nothing issued, no exposure left
/// reserved and no validator share produced; with a valid assertion the
/// user plus two validators sign, `verify_strict` accepts the signature
/// under `X_u` (not `X_net`), and the simulator executes the transfer.
///
/// Verify: `cargo test -p oic-service-api --test http_flow user_key`
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn user_key_enrollment_passkey_and_device_signing_over_http() {
    use oic_crypto_provider::user_participant_id;
    let world = World::new();
    enroll_approvers(&world);
    let u = user_api_chain(&world);
    let c = &u.sol.chain;
    world.authority.set_policy(&world.sign_policy(policy(1, vec![rule(&c.asset.asset_id, 1, 100 * SOL as u128)]))).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let api = user_api(&world, &u, &dir.path().join("api.sqlite"));
    let root = u.registration.root_id;
    let user_pid = user_participant_id(&root);
    let app = router(api.clone());
    let enroll = |registration| serde_json::to_value(UserEnrollmentRequest { network_key_id: u.network.key_id.clone(), registration, backup: None, escrow: None }).unwrap();

    // Registration: a forged proof, and a rogue point under a copied proof,
    // are refused before any validator registers anything.
    let mut forged = u.registration.clone();
    forged.proof.0[0] ^= 1;
    let mut rogue = u.registration.clone();
    rogue.user_point = Bytes(ed25519_dalek::SigningKey::from_bytes(&[5; 32]).verifying_key().to_bytes().to_vec());
    for bad in [forged, rogue] {
        let (status, error) = call(&app, "POST", "/v1/users", "admin", Some(enroll(bad))).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{error}");
        assert_eq!(error["code"], "INVALID_SIGNATURE", "{error}");
    }
    assert!(u.registry.validators.iter().all(|(p, _)| p.user_view(&u.network.key_id, &root).is_err()));
    let (status, error) = call(&app, "POST", "/v1/users", "proposer", Some(enroll(u.registration.clone()))).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "only manage_users or administer enrolls users: {error}");
    let (status, enrolled) = call(&app, "POST", "/v1/users", "admin", Some(enroll(u.registration.clone()))).await;
    assert_eq!(status, StatusCode::OK, "{enrolled}");
    let enrolled: EnrolledUser = serde_json::from_value(enrolled).unwrap();
    assert_eq!(enrolled.key, c.key, "the enrolled descriptor is the wallet's key at X_u");
    assert_eq!(enrolled.participant_id, user_pid);
    assert!(u.registry.validators.iter().all(|(_, s)| s.loaded_key(&c.key.key_id) == Some(c.key.clone())));

    // Passkey: an invalid key is refused, a P-256 key with exact origins is stored.
    let registration = |key: Vec<u8>| {
        serde_json::to_value(PasskeyRegistration { public_key_sec1: Bytes(key), rp_id: PASSKEY_RP.into(), allowed_origins: vec![PASSKEY_ORIGIN.into()], signature: None }).unwrap()
    };
    let path = format!("/v1/users/{root}/passkeys");
    let (status, error) = call(&app, "POST", &path, "admin", Some(registration(vec![4; 65]))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
    let sec1 = passkey().verifying_key().to_encoded_point(true).as_bytes().to_vec();
    let (status, stored) = call(&app, "POST", &path, "admin", Some(registration(sec1))).await;
    assert_eq!(status, StatusCode::OK, "{stored}");

    // The device holds a_u and runs the user side; the API relays it.
    let view = serde_json::from_value::<EnrolledUser>(stored).unwrap().view;
    let signer = oic_crypto_provider_frost_ed25519::user_share::FrostEd25519UserSigner::new(user_share(), view, Box::new(<rand::rngs::StdRng as rand::SeedableRng>::seed_from_u64(11))).unwrap();
    let adapters = BTreeMap::from([(c.adapter.manifest().adapter_id, c.adapter.clone())]);
    let verifier = oic_signer::PolicyVerifier::new(inst(), env_id(), user_roots(&world, c, &c.key), adapters).unwrap();
    let endpoint = Arc::new(oic_service_coordinator::UserSignerEndpoint::new(signer, verifier, Arc::new(oic_one_time_state_ledger::InMemoryLedger::new()), None));
    let approval = Arc::new(std::sync::Mutex::new(Approval::Missing));
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let device = spawn_device(app.clone(), root.to_hex(), endpoint, approval.clone(), stop.clone());

    let approved = |id: &'static str| {
        let app = app.clone();
        let intent = c.intent(id, (SOL / 10).into(), 10_000, ApprovalMode::ExactCandidate);
        let world = &world;
        async move {
            // One idempotency key per intent (`call` reuses one for every request).
            let req = Request::builder()
                .method("POST")
                .uri("/v1/intents")
                .header("authorization", "Bearer proposer")
                .header("content-type", "application/json")
                .header("idempotency-key", id)
                .body(Body::from(serde_json::to_string(&intent).unwrap()))
                .unwrap();
            let response = app.clone().oneshot(req).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let record: IntentRecord = serde_json::from_slice(&to_bytes(response.into_body(), 1_048_576).await.unwrap()).unwrap();
            let grant = serde_json::to_value(world.exact_grant(&record.built, 0)).unwrap();
            let (status, body) = call(&app, "POST", &format!("/v1/intents/{id}/approvals"), "approver", Some(grant)).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            intent
        }
    };

    // No passkey approval, then an approval of another statement: refused
    // before release, nothing issued, nothing left reserved.
    for (id, mode) in [("user-key-no-approval", Approval::Missing), ("user-key-replayed-approval", Approval::OtherStatement)] {
        *approval.lock().unwrap() = mode;
        let intent = approved(id).await;
        let (status, error) = call(&app, "POST", &format!("/v1/intents/{id}/submit"), "proposer", None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{error}");
        assert_eq!(error["code"], "INVALID_SIGNATURE", "{error}");
        assert!(api.store.get(&intent.intent_id).unwrap().issuance.is_none());
        assert_eq!(outstanding(&world, &c.asset.asset_id), Amount::ZERO);
    }
    assert!(c.nodes.iter().all(|n| n.events().iter().all(|e| !matches!(e, oic_signer::SignerEvent::ShareProduced { .. }))));

    // With the passkey approval of exactly this session: user + 2-of-3 sign.
    *approval.lock().unwrap() = Approval::Valid;
    approved("user-key-approved").await;
    let (status, signed) = call(&app, "POST", "/v1/intents/user-key-approved/submit", "proposer", None).await;
    assert_eq!(status, StatusCode::OK, "{signed}");
    stop.store(true, std::sync::atomic::Ordering::Release);
    device.await.unwrap();
    let record: IntentRecord = serde_json::from_value(signed).unwrap();
    let issuance = record.issuance.expect("issuance");
    let message = issuance.envelope.body.native_signing_payloads[0].message_or_digest.clone();
    let signature = ed25519_dalek::Signature::from_slice(&issuance.signed.signed.signed_bytes.as_slice()[1..65]).unwrap();
    let x_u = ed25519_dalek::VerifyingKey::from_bytes(c.wallet.address.as_slice().try_into().unwrap()).unwrap();
    x_u.verify_strict(message.as_slice(), &signature).unwrap();
    let x_net = ed25519_dalek::VerifyingKey::from_bytes(u.network.public_key.bytes.as_slice().try_into().unwrap()).unwrap();
    assert!(x_net.verify_strict(message.as_slice(), &signature).is_err());
    assert!(matches!(&issuance.co_sign, Some(oic_service_coordinator::UserCoSign::Ed25519 { record, .. }) if record.entries.len() == 2), "{:?}", issuance.co_sign);
    u.sol.sim.advance_slot().unwrap();
    assert_eq!(u.sol.sim.lamports(&sol_dest_owner()), SOL / 10);
}

/// The user side of [`user_api_chain`]'s wallet as a device endpoint: `key`
/// with `view`, its own envelope verifier and a fresh one-time ledger.
fn user_device(
    world: &World,
    c: &Chain,
    key: oic_crypto_provider_frost_ed25519::user_share::UserShareKey,
    view: oic_crypto_provider_frost_ed25519::user_share::UserKeyView,
    seed: u64,
) -> OicResult<Arc<oic_service_coordinator::UserSignerEndpoint>> {
    let signer = oic_crypto_provider_frost_ed25519::user_share::FrostEd25519UserSigner::new(key, view, Box::new(<rand::rngs::StdRng as rand::SeedableRng>::seed_from_u64(seed)))?;
    let adapters = BTreeMap::from([(c.adapter.manifest().adapter_id, c.adapter.clone())]);
    let verifier = oic_signer::PolicyVerifier::new(inst(), env_id(), user_roots(world, c, &c.key), adapters)?;
    Ok(Arc::new(oic_service_coordinator::UserSignerEndpoint::new(signer, verifier, Arc::new(oic_one_time_state_ledger::InMemoryLedger::new()), None)))
}

/// Create intent `id` (0.1 SOL from the user's wallet) with its own
/// idempotency key and record the approver's exact grant.
async fn approved_user_intent(app: &Router, world: &World, c: &Chain, id: &str) {
    let intent = c.intent(id, (SOL / 10).into(), 10_000, ApprovalMode::ExactCandidate);
    let req = Request::builder()
        .method("POST")
        .uri("/v1/intents")
        .header("authorization", "Bearer proposer")
        .header("content-type", "application/json")
        .header("idempotency-key", id)
        .body(Body::from(serde_json::to_string(&intent).unwrap()))
        .unwrap();
    let response = app.clone().oneshot(req).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let record: IntentRecord = serde_json::from_slice(&to_bytes(response.into_body(), 1_048_576).await.unwrap()).unwrap();
    let grant = serde_json::to_value(world.exact_grant(&record.built, 0)).unwrap();
    let (status, body) = call(app, "POST", &format!("/v1/intents/{id}/approvals"), "approver", Some(grant)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// Submit intent `id` while a device holding `endpoint` answers the user
/// side; returns the submit status and body.
async fn submit_with_device(app: &Router, root: &oic_crypto_provider::RootId, endpoint: Arc<oic_service_coordinator::UserSignerEndpoint>, id: &str) -> (StatusCode, serde_json::Value) {
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let device = spawn_device(app.clone(), root.to_hex(), endpoint, Arc::new(std::sync::Mutex::new(Approval::Valid)), stop.clone());
    let out = call(app, "POST", &format!("/v1/intents/{id}/submit"), "proposer", None).await;
    stop.store(true, std::sync::atomic::Ordering::Release);
    device.await.unwrap();
    out
}

/// The signed `user.*` delay events on `GET /v1/events`, as
/// `(kind, attempt, ready_at)`, after checking each event's signature
/// covers its body (`event_kind_name` gives the kind).
async fn user_events(app: &Router) -> Vec<(String, Option<u64>, u64)> {
    let (status, events) = call(app, "GET", "/v1/events?after=0&limit=1000", "reader", None).await;
    assert_eq!(status, StatusCode::OK, "{events}");
    let reconciler_key = SigningKey::from_bytes(&[44; 32]).verifying_key();
    serde_json::from_value::<Vec<LifecycleEvent>>(events)
        .unwrap()
        .into_iter()
        .filter(|e| e.body.kind.is_user_delay())
        .map(|e| {
            let hash = domain_hash(domains::WEBHOOK, &e.body).unwrap();
            reconciler_key.verify_strict(&hash.0, &ed25519_dalek::Signature::from_slice(e.signature.bytes.as_slice()).unwrap()).unwrap();
            let d = match &e.body.kind {
                LifecycleEventKind::UserRotationPending(d)
                | LifecycleEventKind::UserRotationCancelled(d)
                | LifecycleEventKind::UserRotationCompleted(d)
                | LifecycleEventKind::UserBackupRecoveryRequested(d)
                | LifecycleEventKind::UserBackupRecoveryCancelled(d)
                | LifecycleEventKind::UserBackupRecoveryCompleted(d)
                | LifecycleEventKind::UserEscrowRecoveryRequested(d)
                | LifecycleEventKind::UserEscrowRecoveryCancelled(d)
                | LifecycleEventKind::UserEscrowRecoveryCompleted(d) => d.clone(),
                _ => unreachable!(),
            };
            (event_kind_name(&e.body.kind), d.attempt, d.ready_at.0)
        })
        .collect()
}

fn identity_keys(user: &EnrolledUser) -> BTreeMap<ParticipantId, [u8; 32]> {
    user.validator_identities.iter().map(|(p, k)| (p.clone(), k.as_slice().try_into().unwrap())).collect()
}

/// How to manage super wallet users without an administrator token: give
/// the bearer `manage_users` on every vault.
///
/// Shows: a `read`+`propose`+`submit` bearer gets 403 on `POST /v1/users`,
/// on `POST /v1/users/{root}/passkeys` and on a lifecycle write, and the
/// validators register nothing; a `read`+`manage_users` bearer enrolls the
/// user, registers the passkey and reads `GET /v1/user-networks/{key}`.
///
/// Verify: `cargo test -p oic-service-api --test http_flow manage_users`
#[tokio::test]
async fn user_routes_need_manage_users_not_submit() {
    let world = World::new();
    enroll_approvers(&world);
    let u = user_api_chain(&world);
    let dir = tempfile::tempdir().unwrap();
    let mut api = user_api(&world, &u, &dir.path().join("api.sqlite"));
    Arc::get_mut(&mut api).unwrap().credentials.push(ApiCredential {
        token_hash: sha256(b"users"),
        credential_id: CredentialId::unchecked("users-1"),
        vaults: vec![vault_id()],
        scopes: vec![Scope::Read, Scope::ManageUsers],
    });
    let app = router(api.clone());
    let root = u.registration.root_id;
    let body = serde_json::to_value(UserEnrollmentRequest { network_key_id: u.network.key_id.clone(), registration: u.registration.clone(), backup: None, escrow: None }).unwrap();
    let sec1 = passkey().verifying_key().to_encoded_point(true).as_bytes().to_vec();
    let passkey = serde_json::to_value(PasskeyRegistration { public_key_sec1: Bytes(sec1), rp_id: PASSKEY_RP.into(), allowed_origins: vec![PASSKEY_ORIGIN.into()], signature: None }).unwrap();
    let passkeys = format!("/v1/users/{root}/passkeys");
    let complete = format!("/v1/users/{root}/rotations/complete");

    let (status, error) = call(&app, "POST", "/v1/users", "proposer", Some(body.clone())).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{error}");
    assert!(u.registry.validators.iter().all(|(p, _)| p.user_view(&u.network.key_id, &root).is_err()));
    let (status, enrolled) = call(&app, "POST", "/v1/users", "users", Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{enrolled}");
    for (path, body) in [(&passkeys, Some(passkey.clone())), (&complete, Some(serde_json::json!({})))] {
        let (status, error) = call(&app, "POST", path, "proposer", body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}: {error}");
    }
    let (status, stored) = call(&app, "POST", &passkeys, "users", Some(passkey)).await;
    assert_eq!(status, StatusCode::OK, "{stored}");
    let (status, network) = call(&app, "GET", &format!("/v1/user-networks/{}", u.network.key_id), "users", None).await;
    assert_eq!(status, StatusCode::OK, "{network}");
}

/// `POST /v1/users/{root}/rotations` with a rotation deal sealed to the
/// validator identities of `GET /v1/users/{root}` (not audited; never use
/// with real funds).
///
/// Shows: an enrollment body without `backup` or `escrow` still parses; the
/// GET lists every validator's identity key; a network delegation deal on
/// the rotation route (400) and a non-admin caller (403) change nothing;
/// the rotation keeps `X_u`; the device with the new share signs a transfer
/// that `verify_strict` accepts under `X_u` and the simulator executes; the
/// device with the old share is refused.
///
/// Verify: `cargo test -p oic-service-api --test http_flow user_key`
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn user_key_rotation_delivered_sealed_signs_with_the_new_share_only() {
    use oic_crypto_provider_frost_ed25519::user_share::{UserKeyView, UserShareKey};
    let world = World::new();
    enroll_approvers(&world);
    let u = user_api_chain(&world);
    let c = &u.sol.chain;
    world.authority.set_policy(&world.sign_policy(policy(1, vec![rule(&c.asset.asset_id, 1, 100 * SOL as u128)]))).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let api = user_api(&world, &u, &dir.path().join("api.sqlite"));
    let app = router(api.clone());
    let root = u.registration.root_id;
    let base = format!("/v1/users/{root}");

    // A body from before backup and escrow existed.
    let body = serde_json::json!({ "network_key_id": u.network.key_id, "registration": u.registration });
    let (status, enrolled) = call(&app, "POST", "/v1/users", "admin", Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{enrolled}");
    let sec1 = passkey().verifying_key().to_encoded_point(true).as_bytes().to_vec();
    let passkey = PasskeyRegistration { public_key_sec1: Bytes(sec1), rp_id: PASSKEY_RP.into(), allowed_origins: vec![PASSKEY_ORIGIN.into()], signature: None };
    let (status, body) = call(&app, "POST", &format!("{base}/passkeys"), "admin", Some(serde_json::to_value(passkey).unwrap())).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, user) = call(&app, "GET", &base, "reader", None).await;
    assert_eq!(status, StatusCode::OK, "{user}");
    let user: EnrolledUser = serde_json::from_value(user).unwrap();
    let ids = identity_keys(&user);
    let expected: BTreeMap<ParticipantId, [u8; 32]> = u.registry.validators.iter().map(|(p, _)| (p.participant().clone(), p.identity_public_key().unwrap())).collect();
    assert_eq!(ids, expected, "GET lists each validator's identity key");
    let old_view = user.view.clone();

    let new_key = || UserShareKey::derive(&root, &oic_crypto_provider::ShareSecret::from_prf_output([10; 32])).unwrap();
    let mut rng = <rand::rngs::StdRng as rand::SeedableRng>::seed_from_u64(21);
    let delegation = user_share().network_delegation_deal(&old_view, &mut rng).unwrap().seal(&ids, &mut rng).unwrap();
    let rotation = user_share().rotation_deal(&new_key(), &old_view, &mut rng).unwrap().seal(&ids, &mut rng).unwrap();
    let path = format!("{base}/rotations");
    let (status, error) = call(&app, "POST", &path, "admin", Some(serde_json::json!({ "deal": delegation }))).await;
    assert_eq!((status, &error["code"]), (StatusCode::BAD_REQUEST, &serde_json::json!("INVALID_REQUEST")), "{error}");
    let (status, error) = call(&app, "POST", &path, "proposer", Some(serde_json::json!({ "deal": rotation }))).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "only administer rotates: {error}");
    // Network delegation stays refused until validator-only signing is wired:
    // a delegated user could not spend through the API.
    let (status, error) = call(&app, "POST", &format!("{base}/network-delegation"), "admin", Some(serde_json::json!({ "deal": delegation }))).await;
    assert_eq!((status, &error["code"]), (StatusCode::BAD_REQUEST, &serde_json::json!("UNSUPPORTED_CAPABILITY")), "{error}");
    // The approval passkey cannot be replaced while the share is unchanged,
    // even with the current share's signature.
    let second = p256::ecdsa::SigningKey::from_slice(&[8; 32]).unwrap().verifying_key().to_encoded_point(true).as_bytes().to_vec();
    let replace = |signature: Option<Bytes>| {
        serde_json::to_value(PasskeyRegistration { public_key_sec1: Bytes(second.clone()), rp_id: PASSKEY_RP.into(), allowed_origins: vec![PASSKEY_ORIGIN.into()], signature }).unwrap()
    };
    let early = user_share().sign_approval_passkey(&old_view, &second, &mut rng).unwrap();
    let (status, error) = call(&app, "POST", &format!("{base}/passkeys"), "admin", Some(replace(Some(early)))).await;
    assert_eq!((status, &error["code"]), (StatusCode::CONFLICT, &serde_json::json!("POLICY_DENIED")), "{error}");
    assert!(u.registry.validators.iter().all(|(p, _)| p.user_view(&u.network.key_id, &root).unwrap() == old_view), "no refusal changed a validator");

    let (status, rotated) = call(&app, "POST", &path, "admin", Some(serde_json::json!({ "deal": rotation }))).await;
    assert_eq!(status, StatusCode::OK, "{rotated}");
    let rotated: UserKeyView = serde_json::from_value(rotated).unwrap();
    assert_eq!(rotated.user_point.as_slice(), new_key().user_point().as_slice());
    assert_eq!(rotated.address_key, old_view.address_key, "the address does not change");
    let (_, live) = call(&app, "GET", &base, "reader", None).await;
    assert_eq!(serde_json::from_value::<EnrolledUser>(live).unwrap().view, rotated);
    let (status, error) = call(&app, "POST", &format!("{path}/complete"), "admin", Some(serde_json::json!({}))).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "no rotation is held: {error}");
    assert_eq!(user_events(&app).await, vec![], "a rotation that applies at once leaves nothing to cancel");

    // The new share signs for the same X_u.
    approved_user_intent(&app, &world, c, "user-key-rotated").await;
    let (status, signed) = submit_with_device(&app, &root, user_device(&world, c, new_key(), rotated.clone(), 31).unwrap(), "user-key-rotated").await;
    assert_eq!(status, StatusCode::OK, "{signed}");
    let issuance = serde_json::from_value::<IntentRecord>(signed).unwrap().issuance.expect("issuance");
    let message = issuance.envelope.body.native_signing_payloads[0].message_or_digest.clone();
    let signature = ed25519_dalek::Signature::from_slice(&issuance.signed.signed.signed_bytes.as_slice()[1..65]).unwrap();
    let x_u = ed25519_dalek::VerifyingKey::from_bytes(rotated.address_key.as_slice().try_into().unwrap()).unwrap();
    x_u.verify_strict(message.as_slice(), &signature).unwrap();
    assert_eq!(x_u.to_bytes().as_slice(), c.wallet.address.as_slice());
    u.sol.sim.advance_slot().unwrap();
    assert_eq!(u.sol.sim.lamports(&sol_dest_owner()), SOL / 10);

    // The old share cannot pair with the live view, and with its stale view it is refused.
    assert_eq!(user_device(&world, c, user_share(), rotated, 32).err().unwrap().code, ErrorCode::ScopeMismatch);
    approved_user_intent(&app, &world, c, "user-key-old-share").await;
    let (status, error) = submit_with_device(&app, &root, user_device(&world, c, user_share(), old_view, 33).unwrap(), "user-key-old-share").await;
    // Released, then the validators' aggregation names the user's share as
    // invalid: no signature exists, so the coordinator reports the
    // reservation as uncertain, naming the user.
    assert_ne!(status, StatusCode::OK, "{error}");
    assert_eq!(error["code"], "ISSUANCE_UNCERTAIN", "{error}");
    assert_eq!(error["culprits"], serde_json::json!([oic_crypto_provider::user_participant_id(&root)]), "{error}");
    u.sol.sim.advance_slot().unwrap();
    assert_eq!(u.sol.sim.lamports(&sol_dest_owner()), SOL / 10, "nothing more was paid");

    // After the rotation the new share, and only it, replaces the approval passkey.
    let (_, live) = call(&app, "GET", &base, "reader", None).await;
    let live = serde_json::from_value::<EnrolledUser>(live).unwrap().view;
    let path = format!("{base}/passkeys");
    let (status, error) = call(&app, "POST", &path, "admin", Some(replace(None))).await;
    assert_eq!((status, &error["code"]), (StatusCode::CONFLICT, &serde_json::json!("CONFLICT")), "{error}");
    let stale = user_share().sign_approval_passkey(&live, &second, &mut rng).unwrap();
    let (status, error) = call(&app, "POST", &path, "admin", Some(replace(Some(stale)))).await;
    assert_eq!((status, &error["code"]), (StatusCode::FORBIDDEN, &serde_json::json!("INVALID_SIGNATURE")), "{error}");
    let current = new_key().sign_approval_passkey(&live, &second, &mut rng).unwrap();
    let (status, replaced) = call(&app, "POST", &path, "admin", Some(replace(Some(current)))).await;
    assert_eq!(status, StatusCode::OK, "{replaced}");
    let replaced: EnrolledUser = serde_json::from_value(replaced).unwrap();
    assert_eq!(replaced.passkey.map(|p| (p.public_key_sec1, p.signature)), Some((Bytes(second.clone()), None)), "the signature is not stored");
    assert_eq!(replaced.passkey_user_point, Some(live.user_point));
}

/// Backup and escrow enrolled at `POST /v1/users` as sealed deals, then the
/// whole lifecycle over HTTP (not audited; never use with real funds): a
/// held rotation cancelled by the current share, a second one completed
/// after the primary delay; an escrow request cancelled by the
/// current share, then the consent withdrawn; an agent grant revoked with
/// the backup factor; a backup recovery cancelled by the primary, requested
/// again and completed after the backup delay (the API clock advances).
/// Forged cancellations (403) and a non-admin caller (403) are refused.
/// Each delay and its end is a signed `user.*` event on `GET /v1/events`.
///
/// Verify: `cargo test -p oic-service-api --test http_flow user_key`
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn user_key_backup_escrow_and_agent_lifecycle_over_http() {
    use oic_crypto_provider::{AgentCapability, AgentCapabilityChange, EscrowConsent, ExitAuthority, RecoveryFactor, ShareSecret};
    use oic_authorization_state::Clock as _;
    use oic_crypto_provider_frost_ed25519::user_share::{AgentView, UserKeyView, UserShareKey};
    const DAY: u64 = 86_400;
    let world = World::new();
    enroll_approvers(&world);
    let u = user_api_chain(&world);
    let c = &u.sol.chain;
    let dir = tempfile::tempdir().unwrap();
    let api = user_api(&world, &u, &dir.path().join("api.sqlite"));
    let app = router(api.clone());
    let root = u.registration.root_id;
    let base = format!("/v1/users/{root}");
    let mut rng = <rand::rngs::StdRng as rand::SeedableRng>::seed_from_u64(41);
    let post = |path: String, token: &'static str, body: serde_json::Value| {
        let app = app.clone();
        async move { call(&app, "POST", &path, token, Some(body)).await }
    };
    let ok = |path: String, body: serde_json::Value| {
        let post = post.clone();
        async move {
            let (status, view) = post(path.clone(), "admin", body).await;
            assert_eq!(status, StatusCode::OK, "{path}: {view}");
            serde_json::from_value::<UserKeyView>(view).unwrap()
        }
    };
    let refused = |path: String, token: &'static str, body: serde_json::Value, want: StatusCode, code: &'static str| {
        let post = post.clone();
        async move {
            let (status, error) = post(path.clone(), token, body).await;
            assert_eq!(status, want, "{path}: {error}");
            assert_eq!(error["code"], code, "{path}: {error}");
        }
    };

    // Deal before enrollment from GET /v1/user-networks/{key}.
    let (status, network) = call(&app, "GET", &format!("/v1/user-networks/{}", u.network.key_id), "reader", None).await;
    assert_eq!(status, StatusCode::OK, "{network}");
    let network: UserNetwork = serde_json::from_value(network).unwrap();
    assert_eq!((network.committee.clone(), network.threshold), (u.network.participants.clone(), u.network.threshold));
    let ids: BTreeMap<ParticipantId, [u8; 32]> = network.validator_identities.iter().map(|(p, k)| (p.clone(), k.as_slice().try_into().unwrap())).collect();
    let backup = || UserShareKey::derive(&root, &ShareSecret::from_prf_output([20; 32])).unwrap();
    let holder = UserShareKey::generate(&mut rng);
    let exit = ExitAuthority { primary_delay_seconds: DAY, backup_delay_seconds: 7 * DAY };
    let consent = EscrowConsent { holder: "Singularity Custody Ltd".into(), delay_seconds: 3 * DAY };
    let backup_deal = user_share().backup_deal(&backup(), RecoveryFactor::PasskeyPrf, &exit, &root, &network.committee, network.threshold, &mut rng).unwrap();
    let escrow_deal = user_share().escrow_deal(&holder, &root, &consent, &network.committee, network.threshold, &mut rng).unwrap();
    let request = UserEnrollmentRequest {
        network_key_id: u.network.key_id.clone(),
        registration: u.registration.clone(),
        backup: Some(backup_deal.seal(&ids, &mut rng).unwrap()),
        escrow: Some(escrow_deal.seal(&ids, &mut rng).unwrap()),
    };
    let (status, enrolled) = call(&app, "POST", "/v1/users", "admin", Some(serde_json::to_value(&request).unwrap())).await;
    assert_eq!(status, StatusCode::OK, "{enrolled}");
    let view = serde_json::from_value::<EnrolledUser>(enrolled).unwrap().view;
    assert!(view.backup.is_some() && view.escrow.is_some(), "{view:?}");
    assert!(u.registry.validators.iter().all(|(_, s)| s.loaded_key(&c.key.key_id) == Some(c.key.clone())), "every signer loaded the user key");

    // A rotation waits for the primary delay of the exit authority; the
    // current share cancels it (the share it moves to cannot), and a second
    // one completes after the delay.
    let t0 = world.clock.now().0;
    let primary = || UserShareKey::derive(&root, &ShareSecret::from_prf_output([21; 32])).unwrap();
    let rotation = user_share().rotation_deal(&primary(), &view, &mut rng).unwrap().seal(&ids, &mut rng).unwrap();
    let held = ok(format!("{base}/rotations"), serde_json::json!({ "deal": rotation })).await;
    assert_eq!(held.pending_rotation.as_ref().map(|p| p.new_user_point.clone()), Some(Bytes(primary().user_point().to_vec())));
    let by_new = primary().sign_rotation_cancel(&held, &mut rng).unwrap();
    refused(format!("{base}/rotations/cancel"), "admin", serde_json::json!({ "signature": by_new }), StatusCode::FORBIDDEN, "INVALID_SIGNATURE").await;
    let signature = user_share().sign_rotation_cancel(&held, &mut rng).unwrap();
    refused(format!("{base}/rotations/cancel"), "proposer", serde_json::json!({ "signature": signature }), StatusCode::FORBIDDEN, "SCOPE_MISMATCH").await;
    let view = ok(format!("{base}/rotations/cancel"), serde_json::json!({ "signature": signature })).await;
    assert_eq!((view.pending_rotation.clone(), view.user_point.clone()), (None, u.registration.user_point.clone()));
    refused(format!("{base}/rotations/complete"), "admin", serde_json::json!({}), StatusCode::NOT_FOUND, "NOT_FOUND").await;
    world.clock.advance(10);
    let rotation = user_share().rotation_deal(&primary(), &view, &mut rng).unwrap().seal(&ids, &mut rng).unwrap();
    ok(format!("{base}/rotations"), serde_json::json!({ "deal": rotation })).await;
    refused(format!("{base}/rotations/complete"), "admin", serde_json::json!({}), StatusCode::CONFLICT, "POLICY_DENIED").await;
    world.clock.advance(DAY);
    let view = ok(format!("{base}/rotations/complete"), serde_json::json!({})).await;
    assert_eq!((view.user_point.as_slice(), view.pending_rotation.is_none()), (primary().user_point().as_slice(), true));
    let rotated_at = t0 + 10 + DAY;

    // (c) Escrow: the holder requests; the holder cannot cancel; the user does; then withdraws.
    let escrow_at = world.clock.now().0;
    let signature = holder.sign_escrow_request(&view, &mut rng).unwrap();
    let view = ok(format!("{base}/escrow/requests"), serde_json::json!({ "signature": signature })).await;
    assert!(view.escrow.as_ref().unwrap().pending.is_some());
    let forged = holder.sign_escrow_cancel(&view, &mut rng).unwrap();
    refused(format!("{base}/escrow/requests/cancel"), "admin", serde_json::json!({ "signature": forged }), StatusCode::FORBIDDEN, "INVALID_SIGNATURE").await;
    let signature = primary().sign_escrow_cancel(&view, &mut rng).unwrap();
    let view = ok(format!("{base}/escrow/requests/cancel"), serde_json::json!({ "signature": signature })).await;
    assert_eq!(view.escrow.as_ref().unwrap().pending, None);
    refused(format!("{base}/escrow/requests/complete"), "admin", serde_json::json!({}), StatusCode::NOT_FOUND, "NOT_FOUND").await;
    let signature = primary().sign_escrow_withdrawal(&view, &mut rng).unwrap();
    let view = ok(format!("{base}/escrow/withdraw"), serde_json::json!({ "signature": signature })).await;
    assert_eq!(view.escrow, None);

    // (d) Agent: granted by the current share, revoked by the backup factor only.
    let capability = AgentCapability { networks: vec![c.wallet.network_id.clone()], max_sessions: 5 };
    let signature = primary().sign_agent_capability(&root, &capability, &mut rng).unwrap();
    let view = ok(format!("{base}/agent"), serde_json::json!({ "capability": capability, "signature": signature })).await;
    assert_eq!(view.agent, Some(AgentView { capability: capability.clone(), revoked: false }));
    let change = AgentCapabilityChange::Revoke;
    let by_agent = primary().sign_agent_change(&view, &change, &mut rng).unwrap();
    refused(format!("{base}/agent/change"), "admin", serde_json::json!({ "change": change, "signature": by_agent }), StatusCode::FORBIDDEN, "INVALID_SIGNATURE").await;
    let signature = backup().sign_agent_change(&view, &change, &mut rng).unwrap();
    let view = ok(format!("{base}/agent/change"), serde_json::json!({ "change": change, "signature": signature })).await;
    assert_eq!(view.agent, Some(AgentView { capability, revoked: true }));

    // (b) Backup recovery: requested, a forged cancel and a non-admin caller
    // are refused, the primary cancels, a second request completes after the delay.
    let backup_at = world.clock.now().0;
    let proof = backup().sign_backup_request(&view, &mut rng).unwrap();
    let view = ok(format!("{base}/recoveries"), serde_json::json!({ "proof": proof })).await;
    assert_eq!(view.backup.as_ref().unwrap().pending.map(|p| p.attempt), Some(0));
    let forged = backup().sign_backup_cancel(&view, &mut rng).unwrap();
    refused(format!("{base}/recoveries/cancel"), "admin", serde_json::json!({ "signature": forged }), StatusCode::FORBIDDEN, "INVALID_SIGNATURE").await;
    let signature = primary().sign_backup_cancel(&view, &mut rng).unwrap();
    refused(format!("{base}/recoveries/cancel"), "proposer", serde_json::json!({ "signature": signature }), StatusCode::FORBIDDEN, "SCOPE_MISMATCH").await;
    let view = ok(format!("{base}/recoveries/cancel"), serde_json::json!({ "signature": signature })).await;
    assert_eq!(view.backup.as_ref().unwrap().pending, None);
    let proof = backup().sign_backup_request(&view, &mut rng).unwrap();
    let view = ok(format!("{base}/recoveries"), serde_json::json!({ "proof": proof })).await;
    assert_eq!(view.backup.as_ref().unwrap().pending.map(|p| p.attempt), Some(1));
    let mask = Bytes(backup().backup_unseal_mask(&view).unwrap().to_vec());
    refused(format!("{base}/recoveries/complete"), "admin", serde_json::json!({ "mask": mask }), StatusCode::CONFLICT, "POLICY_DENIED").await;
    world.clock.advance(7 * DAY);
    let recovered = ok(format!("{base}/recoveries/complete"), serde_json::json!({ "mask": mask })).await;
    assert_eq!(recovered.user_point.as_slice(), backup().user_point().as_slice());
    assert_eq!((recovered.backup.clone(), recovered.agent.clone()), (None, None), "the backup is used up and the agent ends");
    assert_eq!(recovered.address_key.as_slice(), c.wallet.address.as_slice(), "the address does not change");
    let (_, live) = call(&app, "GET", &base, "reader", None).await;
    assert_eq!(serde_json::from_value::<EnrolledUser>(live).unwrap().view, recovered);
    // The stored record moved to the recovered point: the enrollment-time
    // registration no longer matches it.
    let (status, error) = call(&app, "POST", "/v1/users", "admin", Some(serde_json::to_value(&request).unwrap())).await;
    assert_eq!(status, StatusCode::CONFLICT, "{error}");
    // The recovered backup factor builds a user signer against the live view.
    assert!(user_device(&world, c, backup(), recovered, 51).is_ok());

    // Every delay the user could cancel, and how it ended, is a signed
    // `user.*` event with its attempt and ready_at, in order.
    let (escrow_ready, backup_ready) = (escrow_at + 3 * DAY, backup_at + 7 * DAY);
    let s = |k: &str| k.to_string();
    assert_eq!(
        user_events(&app).await,
        vec![
            (s("user.rotation_pending"), None, t0 + DAY),
            (s("user.rotation_cancelled"), None, t0 + DAY),
            (s("user.rotation_pending"), None, rotated_at),
            (s("user.rotation_completed"), None, rotated_at),
            (s("user.escrow_recovery_requested"), Some(0), escrow_ready),
            (s("user.escrow_recovery_cancelled"), Some(0), escrow_ready),
            (s("user.backup_recovery_requested"), Some(0), backup_ready),
            (s("user.backup_recovery_cancelled"), Some(0), backup_ready),
            (s("user.backup_recovery_requested"), Some(1), backup_ready),
            (s("user.backup_recovery_completed"), Some(1), backup_ready),
        ]
    );
}

/// Create, approve and sign one EVM intent over HTTP; returns the router and
/// the signed record.
async fn signed_evm_intent(world: &World, c: &Chain, api: &Arc<Api<InMemoryAuthorityStore>>, id: &str) -> (Router, IntentRecord) {
    let app = router(api.clone());
    let intent = c.intent(id, 123_456, 10_000_000_000_000_000, ApprovalMode::ExactCandidate);
    let (status, created) = call(&app, "POST", "/v1/intents", "proposer", Some(serde_json::to_value(&intent).unwrap())).await;
    assert_eq!(status, StatusCode::OK, "{created}");
    let record: IntentRecord = serde_json::from_value(created).unwrap();
    // Nothing is signed yet, so there is nothing to replace.
    let (_, error) = call(&app, "POST", &format!("/v1/intents/{id}/replacement"), "proposer", None).await;
    assert_eq!(error["code"], "RESOURCE_CONFLICT", "{error}");
    let grant = serde_json::to_value(world.exact_grant(&record.built, 0)).unwrap();
    let (status, body) = call(&app, "POST", &format!("/v1/intents/{id}/approvals"), "approver", Some(grant)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, signed) = call(&app, "POST", &format!("/v1/intents/{id}/submit"), "proposer", None).await;
    assert_eq!(status, StatusCode::OK, "{signed}");
    (app, serde_json::from_value(signed).unwrap())
}

fn evm_api(world: &World, evm: &EvmChain, path: &std::path::Path) -> Arc<Api<InMemoryAuthorityStore>> {
    enroll_approvers(world);
    let c = &evm.chain;
    world.authority.set_policy(&world.sign_policy(policy(1, vec![rule(&c.asset.asset_id, 1, 10_000_000)]))).unwrap();
    api(world, c, Arc::new(EvmSimulatorClient::new(evm.sim.clone())), path)
}

#[tokio::test]
async fn evm_http_fee_replacement_needs_fresh_approval_and_pays_once() {
    let world = World::new();
    let evm = evm_chain(&world);
    let c = &evm.chain;
    let dir = tempfile::tempdir().unwrap();
    let api = evm_api(&world, &evm, &dir.path().join("api.sqlite"));
    let (app, signed) = signed_evm_intent(&world, c, &api, "http-fee-bump").await;
    let replacement = "/v1/intents/http-fee-bump/replacement";
    assert_eq!(call(&app, "POST", replacement, "reader", None).await.0, StatusCode::FORBIDDEN);
    let (status, body) = call(&app, "POST", replacement, "proposer", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let replaced: IntentRecord = serde_json::from_value(body.clone()).unwrap();
    assert_eq!(replaced.built.candidate.candidate_revision, 2);
    assert_ne!(replaced.built.candidate.candidate_id, signed.built.candidate.candidate_id);
    assert_eq!(replaced.built.verified.claims.resources, signed.built.verified.claims.resources, "same sender and nonce");
    assert!(replaced.built.verified.claims.native_fees[0].amount_base_units > signed.built.verified.claims.native_fees[0].amount_base_units);
    assert_eq!((replaced.dispatch.clone(), replaced.issuance.is_none(), replaced.approvals.len()), (DispatchState::Ready, true, 0));
    assert_eq!(replaced.superseded.len(), 1);
    assert_eq!(replaced.superseded[0].issuance, signed.issuance.clone().unwrap());
    assert_eq!(call(&app, "POST", replacement, "proposer", None).await.1, body, "a repeat returns the waiting replacement");

    // The earlier exact grant does not cover revision 2: fresh approval first.
    let submit = "/v1/intents/http-fee-bump/submit";
    let (status, error) = call(&app, "POST", submit, "proposer", None).await;
    assert_eq!((status, error["code"].as_str()), (StatusCode::CONFLICT, Some("APPROVAL_REQUIRED")), "{error}");
    let grant = serde_json::to_value(world.exact_grant(&replaced.built, 0)).unwrap();
    let (status, body) = call(&app, "POST", "/v1/intents/http-fee-bump/approvals", "approver", Some(grant)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = call(&app, "POST", submit, "proposer", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let bumped: IntentRecord = serde_json::from_value(body).unwrap();
    assert_eq!(bumped.issuance.as_ref().unwrap().signed.signed.candidate_revision, 2);

    // Both signed candidates may execute until the nonce is used: the family
    // is charged once, and the broadcaster watches both.
    let family = signed.built.candidate.operation_family_id.clone();
    let outstanding = || world.authority.exposure(&vault_id(), &BudgetKey::Asset { asset_id: c.asset.asset_id.clone() }, 86_400).unwrap();
    assert_eq!(outstanding(), Amount(123_456));
    assert_eq!(api.broadcaster.record(&family).unwrap().unwrap().possibly_issued().len(), 2);

    evm.sim.mine_blocks(4).unwrap();
    let (status, state) = call(&app, "POST", &format!("/v1/operations/{family}/refresh"), "proposer", None).await;
    assert_eq!(status, StatusCode::OK, "{state}");
    assert_eq!(serde_json::from_value::<LifecycleState>(state).unwrap(), LifecycleState::FinalizedSuccess);
    let paid = evm.sim.erc20_balance(&evm.token, &c.destination.address.as_slice().try_into().unwrap()).unwrap();
    assert_eq!(paid, 123_456, "paid exactly once");
    assert_eq!(outstanding(), Amount(123_456), "the settled payment, nothing outstanding beside it");
    let rec = api.broadcaster.record(&family).unwrap().unwrap();
    assert_eq!(rec.candidate.candidate_revision, 2, "the included bump is the current candidate");
    // The event stream names the candidate that settled.
    let settled = api.reconciler.events_since(0, 1000).unwrap().into_iter().rev().find_map(|e| match e.body.kind {
        LifecycleEventKind::OperationStateChanged { to: LifecycleState::FinalizedSuccess, candidate_revision, .. } => candidate_revision,
        _ => None,
    });
    assert_eq!(settled, Some(2));
    let (status, error) = call(&app, "POST", replacement, "proposer", None).await;
    assert_eq!(status, StatusCode::CONFLICT, "{error}");
}

#[tokio::test]
async fn cancel_after_a_replacement_is_a_request_and_stops_the_replacement() {
    let world = World::new();
    let evm = evm_chain(&world);
    let c = &evm.chain;
    let dir = tempfile::tempdir().unwrap();
    let api = evm_api(&world, &evm, &dir.path().join("api.sqlite"));
    let (app, signed) = signed_evm_intent(&world, c, &api, "http-bump-cancel").await;
    let (status, body) = call(&app, "POST", "/v1/intents/http-bump-cancel/replacement", "proposer", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let replaced: IntentRecord = serde_json::from_value(body).unwrap();
    let grant = serde_json::to_value(world.exact_grant(&replaced.built, 0)).unwrap();
    assert_eq!(call(&app, "POST", "/v1/intents/http-bump-cancel/approvals", "approver", Some(grant)).await.0, StatusCode::OK);
    // The replacement awaits submit, but revision 1 is signed: cancel is only a request.
    let (status, error) = call(&app, "POST", "/v1/intents/http-bump-cancel/cancel", "proposer", None).await;
    assert_eq!((status, error["code"].as_str()), (StatusCode::CONFLICT, Some("ISSUANCE_UNCERTAIN")), "{error}");
    // The record leaves Ready, so the approved replacement can never be dispatched.
    assert_eq!(api.store.get(&IntentId::unchecked("http-bump-cancel")).unwrap().dispatch, DispatchState::Cancelled);
    let (status, error) = call(&app, "POST", "/v1/intents/http-bump-cancel/cancel", "proposer", None).await;
    assert_eq!((status, error["code"].as_str()), (StatusCode::CONFLICT, Some("ISSUANCE_UNCERTAIN")), "a repeat answers the same: {error}");
    // No replacement is signed after the request; nothing was reserved for it.
    let (status, error) = call(&app, "POST", "/v1/intents/http-bump-cancel/submit", "proposer", None).await;
    assert_eq!((status, error["code"].as_str()), (StatusCode::CONFLICT, Some("CONFLICT")), "{error}");
    let family = signed.built.candidate.operation_family_id.clone();
    assert_eq!(world.authority.family(&family).unwrap().candidates.len(), 1);
    // The signed original still lands and is reported.
    evm.sim.mine_blocks(4).unwrap();
    let (_, state) = call(&app, "POST", &format!("/v1/operations/{family}/refresh"), "proposer", None).await;
    assert_eq!(serde_json::from_value::<LifecycleState>(state).unwrap(), LifecycleState::FinalizedSuccess);
}

/// A clock that, once armed, runs `cancel` on the same API the first time
/// it is read: inside `submit`, after `check_replaceable` passed and before
/// the dispatch compare-and-swap (the exposure view is the first read).
struct CancelInsideSubmit {
    clock: Arc<dyn oic_authorization_state::Clock>,
    api: std::sync::OnceLock<Arc<Api<InMemoryAuthorityStore>>>,
    armed: std::sync::atomic::AtomicBool,
    outcome: std::sync::Mutex<Option<OicResult<IntentRecord>>>,
}

impl oic_authorization_state::Clock for CancelInsideSubmit {
    fn now(&self) -> UnixSeconds {
        if self.armed.swap(false, std::sync::atomic::Ordering::SeqCst) {
            let api = self.api.get().unwrap();
            let proposer = api.credentials[0].clone();
            *self.outcome.lock().unwrap() = Some(api.cancel(&proposer, &IntentId::unchecked("http-cancel-race")));
        }
        self.clock.now()
    }
}

/// CodeRabbit finding on PR #101: a cancel accepted between the replacement
/// check and signing must make the replacement submit sign nothing.
#[tokio::test]
async fn cancel_during_replacement_submit_signs_nothing() {
    let world = World::new();
    let evm = evm_chain(&world);
    let c = &evm.chain;
    let dir = tempfile::tempdir().unwrap();
    let mut inner = Arc::try_unwrap(evm_api(&world, &evm, &dir.path().join("api.sqlite"))).ok().unwrap();
    let hook = Arc::new(CancelInsideSubmit {
        clock: world.clock.clone(),
        api: Default::default(),
        armed: Default::default(),
        outcome: Default::default(),
    });
    inner.clock = hook.clone();
    let api = Arc::new(inner);
    assert!(hook.api.set(api.clone()).is_ok());
    let (app, signed) = signed_evm_intent(&world, c, &api, "http-cancel-race").await;
    let (status, body) = call(&app, "POST", "/v1/intents/http-cancel-race/replacement", "proposer", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let replaced: IntentRecord = serde_json::from_value(body).unwrap();
    let grant = serde_json::to_value(world.exact_grant(&replaced.built, 0)).unwrap();
    assert_eq!(call(&app, "POST", "/v1/intents/http-cancel-race/approvals", "approver", Some(grant)).await.0, StatusCode::OK);

    hook.armed.store(true, std::sync::atomic::Ordering::SeqCst);
    let (status, error) = call(&app, "POST", "/v1/intents/http-cancel-race/submit", "proposer", None).await;
    assert_ne!(status, StatusCode::OK, "{error}");
    let cancelled = hook.outcome.lock().unwrap().take().expect("cancel ran inside submit");
    assert_eq!(cancelled.unwrap_err().code, ErrorCode::IssuanceUncertain, "cancel after a signature is a request");
    let family = signed.built.candidate.operation_family_id.clone();
    assert_eq!(world.authority.family(&family).unwrap().candidates.len(), 1, "the replacement was never reserved or signed");
    let stored = api.store.get(&IntentId::unchecked("http-cancel-race")).unwrap();
    assert_eq!((stored.dispatch, stored.issuance.is_none()), (DispatchState::Cancelled, true));
    assert!(api.broadcaster.record(&family).unwrap().unwrap().cancel_requested_at.is_some());
    // Nothing more is signed or built for it.
    let (status, error) = call(&app, "POST", "/v1/intents/http-cancel-race/submit", "proposer", None).await;
    assert_eq!((status, error["code"].as_str()), (StatusCode::CONFLICT, Some("CONFLICT")), "{error}");
    let (status, error) = call(&app, "POST", "/v1/intents/http-cancel-race/replacement", "proposer", None).await;
    assert_eq!((status, error["code"].as_str()), (StatusCode::CONFLICT, Some("CONFLICT")), "{error}");
    // The signed original still lands and is reported.
    evm.sim.mine_blocks(4).unwrap();
    let (_, state) = call(&app, "POST", &format!("/v1/operations/{family}/refresh"), "proposer", None).await;
    assert_eq!(serde_json::from_value::<LifecycleState>(state).unwrap(), LifecycleState::FinalizedSuccess);
}

/// CodeRabbit finding on PR #101: a waiting replacement whose evidence
/// became too old for policy can never be submitted, so a repeat rebuilds it
/// at the next revision from fresh evidence, still replacing the signed
/// candidate, and that revision can be approved, submitted and paid once.
#[tokio::test]
async fn evm_http_stale_replacement_is_rebuilt() {
    let world = World::new();
    let evm = evm_chain(&world);
    let c = &evm.chain;
    let dir = tempfile::tempdir().unwrap();
    let api = evm_api(&world, &evm, &dir.path().join("api.sqlite"));
    let (app, signed) = signed_evm_intent(&world, c, &api, "http-bump-stale").await;
    let replacement = "/v1/intents/http-bump-stale/replacement";
    let (status, first) = call(&app, "POST", replacement, "proposer", None).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_eq!(call(&app, "POST", replacement, "proposer", None).await.1, first, "a fresh replacement is returned as is");
    let first: IntentRecord = serde_json::from_value(first).unwrap();
    // Past the 60 s evidence staleness, well inside the grants' expiry.
    world.clock.advance(61);
    evm.sim.clock().advance(61).unwrap();
    let (status, body) = call(&app, "POST", replacement, "proposer", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let rebuilt: IntentRecord = serde_json::from_value(body).unwrap();
    assert_eq!((rebuilt.built.candidate.candidate_revision, rebuilt.superseded.len()), (3, 1));
    assert_eq!(rebuilt.superseded[0].built.candidate, signed.built.candidate, "the signed transfer, not the stale replacement");
    assert!(rebuilt.built.package.evidence.observed_at.0 > first.built.package.evidence.observed_at.0);
    let grant = serde_json::to_value(world.exact_grant(&rebuilt.built, 0)).unwrap();
    let (status, body) = call(&app, "POST", "/v1/intents/http-bump-stale/approvals", "approver", Some(grant)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = call(&app, "POST", "/v1/intents/http-bump-stale/submit", "proposer", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let bumped: IntentRecord = serde_json::from_value(body).unwrap();
    assert_eq!(bumped.issuance.as_ref().unwrap().signed.signed.candidate_revision, 3);
    evm.sim.mine_blocks(4).unwrap();
    let family = signed.built.candidate.operation_family_id.clone();
    let (_, state) = call(&app, "POST", &format!("/v1/operations/{family}/refresh"), "proposer", None).await;
    assert_eq!(serde_json::from_value::<LifecycleState>(state).unwrap(), LifecycleState::FinalizedSuccess);
    assert_eq!(evm.sim.erc20_balance(&evm.token, &c.destination.address.as_slice().try_into().unwrap()).unwrap(), 123_456, "paid exactly once");
}

/// CodeRabbit finding on PR #101: for a bounded-direct-transfer intent the
/// replacement fills the same template, so the approver's bounded grant
/// covers it again, while an exact grant for the new candidate is refused.
#[tokio::test]
async fn evm_http_bounded_replacement_reuses_the_template_grant() {
    let world = World::new();
    let evm = evm_chain(&world);
    let c = &evm.chain;
    let dir = tempfile::tempdir().unwrap();
    let api = evm_api(&world, &evm, &dir.path().join("api.sqlite"));
    let app = router(api.clone());
    let intent = c.intent("http-bump-bounded", 123_456, 10_000_000_000_000_000, ApprovalMode::BoundedDirectTransfer);
    let (status, created) = call(&app, "POST", "/v1/intents", "proposer", Some(serde_json::to_value(&intent).unwrap())).await;
    assert_eq!(status, StatusCode::OK, "{created}");
    let record: IntentRecord = serde_json::from_value(created).unwrap();
    let template = record.built.template.clone().expect("bounded template");
    let grant = serde_json::to_value(world.bounded_grant(&record.built, template.clone(), 0)).unwrap();
    let approvals = "/v1/intents/http-bump-bounded/approvals";
    assert_eq!(call(&app, "POST", approvals, "approver", Some(grant.clone())).await.0, StatusCode::OK);
    let submit = "/v1/intents/http-bump-bounded/submit";
    let (status, body) = call(&app, "POST", submit, "proposer", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let (status, body) = call(&app, "POST", "/v1/intents/http-bump-bounded/replacement", "proposer", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let replaced: IntentRecord = serde_json::from_value(body).unwrap();
    assert_eq!(replaced.built.template.as_ref(), Some(&template), "the replacement fills the same template");
    // Approvals are cleared with the candidate: submit waits for them again.
    let (status, error) = call(&app, "POST", submit, "proposer", None).await;
    assert_eq!((status, error["code"].as_str()), (StatusCode::CONFLICT, Some("APPROVAL_REQUIRED")), "{error}");
    let exact = serde_json::to_value(world.exact_grant(&replaced.built, 1)).unwrap();
    let (status, error) = call(&app, "POST", approvals, "approver", Some(exact)).await;
    assert_ne!(status, StatusCode::OK, "an exact grant is refused in bounded mode: {error}");
    assert_eq!(call(&app, "POST", approvals, "approver", Some(grant)).await.0, StatusCode::OK, "the same bounded grant is accepted again");
    let (status, body) = call(&app, "POST", submit, "proposer", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let bumped: IntentRecord = serde_json::from_value(body).unwrap();
    assert_eq!(bumped.issuance.unwrap().signed.signed.candidate_revision, 2);
}

/// A bounded transfer is approved once and stays payable for a day: when its
/// transaction ages, preview and submit rebuild it from fresh evidence and
/// the approval still counts. After 24 hours it can be neither approved nor
/// submitted, and an exact-candidate intent is never rebuilt.
#[tokio::test]
async fn bounded_transfer_stays_payable_for_a_day_and_then_expires() {
    let world = World::new();
    let sol = sol_chain(&world, true);
    let c = &sol.chain;
    let mut day = policy(1, vec![rule(&c.asset.asset_id, 1, 10_000_000)]);
    day.max_evidence_age_seconds = 60;
    world.authority.set_policy(&world.sign_policy(day)).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let api = api(&world, c, Arc::new(SolanaSimulatorClient::new(sol.sim.clone())), &dir.path().join("api.sqlite"));
    let app = router(api.clone());
    let pass = |seconds: u64| {
        world.clock.advance(seconds);
        sol.sim.clock().advance(seconds).unwrap();
    };
    let mut ids = vec![];
    for (id, mode) in [
        ("day-paid", ApprovalMode::BoundedDirectTransfer),
        ("day-late", ApprovalMode::BoundedDirectTransfer),
        ("day-exact", ApprovalMode::ExactCandidate),
    ] {
        let intent = c.intent(id, 1_000, 10_000_000, mode);
        // `call` sends one fixed idempotency key, so create these directly.
        ids.push(api.create(&api.authenticate("proposer").unwrap(), intent, id).unwrap());
    }
    let (paid, late, exact) = (&ids[0], &ids[1], &ids[2]);
    let grant = |r: &IntentRecord, scope: GrantScope, expires: u64| serde_json::to_value(world.grant(&r.built, 0, scope, expires)).unwrap();
    let bounded = |r: &IntentRecord| GrantScope::BoundedDirectTransfer { template: r.built.template.clone().unwrap() };
    let approve = grant(paid, bounded(paid), NOW + 2 * BOUNDED_INTENT_SECONDS);
    assert_eq!(call(&app, "POST", "/v1/intents/day-paid/approvals", "approver", Some(approve)).await.0, StatusCode::OK);

    pass(23 * 60 * 60);
    let (status, package) = call(&app, "GET", "/v1/intents/day-paid/preview", "approver", None).await;
    assert_eq!(status, StatusCode::OK, "{package}");
    let package: ApprovalPackage = serde_json::from_value(package).unwrap();
    assert_eq!(package.candidate.candidate_revision, 2, "an old transaction is rebuilt for review");
    assert_eq!(package.intent, paid.intent, "the payment itself never changes");
    let again = call(&app, "GET", "/v1/intents/day-paid/preview", "approver", None).await.1;
    assert_eq!(serde_json::from_value::<ApprovalPackage>(again).unwrap(), package, "a fresh one is returned as is");
    let (_, package) = call(&app, "GET", "/v1/intents/day-exact/preview", "approver", None).await;
    assert_eq!(serde_json::from_value::<ApprovalPackage>(package).unwrap(), exact.built.package, "exact mode is never rebuilt");
    pass(61);
    let (status, body) = call(&app, "POST", "/v1/intents/day-paid/submit", "proposer", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let sent: IntentRecord = serde_json::from_value(body).unwrap();
    assert_eq!(sent.issuance.unwrap().signed.signed.candidate_revision, 3);
    let (status, body) = call(&app, "POST", "/v1/intents/day-paid/submit", "proposer", None).await;
    assert_eq!(status, StatusCode::OK, "resubmitting sends the same signed bytes: {body}");
    assert_eq!(serde_json::from_value::<IntentRecord>(body).unwrap().issuance.unwrap().signed.signed.candidate_revision, 3);

    pass(60 * 60);
    let approve = grant(late, bounded(late), NOW + 2 * BOUNDED_INTENT_SECONDS);
    for (path, who, body) in [("approvals", "approver", Some(approve)), ("submit", "proposer", None)] {
        let (_, error) = call(&app, "POST", &format!("/v1/intents/day-late/{path}"), who, body).await;
        assert_eq!(error["code"].as_str(), Some("POLICY_DENIED"), "{path}: {error}");
        assert!(error.to_string().contains("24 hours"), "{path}: {error}");
    }

    let mut postdated = c.intent("day-postdated", 1_000, 10_000_000, ApprovalMode::BoundedDirectTransfer);
    postdated.created_at = UnixSeconds(oic_authorization_state::Clock::now(world.clock.as_ref()).0 + 3_600);
    let error = api.create(&api.authenticate("proposer").unwrap(), postdated, "day-postdated").unwrap_err();
    assert_eq!(error.code, ErrorCode::InvalidRequest, "{error}");
}

/// CodeRabbit finding on PR #101: an approver that replays its unexpired
/// revision-1 grant after a replacement, then approves revision 2 under a
/// new grant id, leaves only the revision-2 grant, so submit signs.
#[tokio::test]
async fn a_replayed_earlier_grant_is_replaced_by_the_same_approvers_new_grant() {
    let world = World::new();
    let evm = evm_chain(&world);
    let c = &evm.chain;
    let dir = tempfile::tempdir().unwrap();
    let api = evm_api(&world, &evm, &dir.path().join("api.sqlite"));
    let (app, signed) = signed_evm_intent(&world, c, &api, "http-bump-replay").await;
    let (status, body) = call(&app, "POST", "/v1/intents/http-bump-replay/replacement", "proposer", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let replaced: IntentRecord = serde_json::from_value(body).unwrap();
    let approvals = "/v1/intents/http-bump-replay/approvals";
    let old = serde_json::to_value(world.exact_grant(&signed.built, 0)).unwrap();
    let (status, body) = call(&app, "POST", approvals, "approver", Some(old)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let mut fresh = world.exact_grant(&replaced.built, 0).body;
    fresh.grant_id = GrantId::unchecked("grant-http-bump-replay-r2");
    let fresh = oic_approval_verifier::sign_grant(&world.approvers[0].1, fresh).unwrap();
    let (status, body) = call(&app, "POST", approvals, "approver", Some(serde_json::to_value(&fresh).unwrap())).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let record: IntentRecord = serde_json::from_value(body).unwrap();
    assert_eq!(record.approvals, vec![fresh]);
    let (status, body) = call(&app, "POST", "/v1/intents/http-bump-replay/submit", "proposer", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// CodeRabbit finding on PR #101: a signed candidate the broadcaster never
/// received (submit stopped after saving the issuance) is not superseded;
/// replace asks for a submit retry, which hands it over, and then works.
#[tokio::test]
async fn replace_waits_until_the_broadcaster_adopted_the_signed_candidate() {
    let world = World::new();
    let evm = evm_chain(&world);
    let c = &evm.chain;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("api.sqlite");
    let first = evm_api(&world, &evm, &path);
    signed_evm_intent(&world, c, &first, "http-bump-adopt").await;
    // A restarted API whose broadcaster never saw the signed candidate.
    let restarted = api(&world, c, Arc::new(EvmSimulatorClient::new(evm.sim.clone())), &path);
    let app = router(restarted.clone());
    let replacement = "/v1/intents/http-bump-adopt/replacement";
    let (status, error) = call(&app, "POST", replacement, "proposer", None).await;
    assert_eq!((status, error["code"].as_str()), (StatusCode::CONFLICT, Some("ISSUANCE_UNCERTAIN")), "{error}");
    assert!(restarted.store.get(&IntentId::unchecked("http-bump-adopt")).unwrap().superseded.is_empty());
    let (status, body) = call(&app, "POST", "/v1/intents/http-bump-adopt/submit", "proposer", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = call(&app, "POST", replacement, "proposer", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// A ceremony runner whose every ceremony completed at `produced`.
struct CompletedCeremonies {
    produced: KeyDescriptor,
}

impl CeremonyRunner for CompletedCeremonies {
    fn open(&self, _: oic_peer_wire::CeremonyOpen) -> OicResult<()> {
        Ok(())
    }

    fn completed(&self, _: &SigningSessionId) -> OicResult<Option<KeyDescriptor>> {
        Ok(Some(self.produced.clone()))
    }
}

/// A user registered before a refresh of the network key, who enrolls no
/// wallet until after it, is handed the user key at the refreshed epoch
/// (the validators moved the user's record with the network share), so a
/// wallet enrolled with the returned descriptor matches what the signers
/// load. Not audited; never use with real funds.
///
/// Verify: `cargo test -p oic-service-api --test http_flow user_without_a_wallet`
#[tokio::test]
async fn user_without_a_wallet_follows_a_network_key_refresh() {
    use oic_crypto_provider::{user_key_descriptor, RootId, ShareSecret, UserKeyId};
    let world = World::new();
    let u = user_api_chain(&world);
    let c = &u.sol.chain;
    world.authority.set_policy(&world.sign_policy(policy(1, vec![rule(&c.asset.asset_id, 1, 100 * SOL as u128)]))).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut api = user_api(&world, &u, &dir.path().join("api.sqlite"));
    let refreshed = KeyDescriptor { key_epoch: Epoch(u.network.key_epoch.0 + 1), ..u.network.clone() };
    {
        let a = Arc::get_mut(&mut api).unwrap();
        a.ceremonies = Some(Arc::new(CompletedCeremonies { produced: refreshed.clone() }));
        a.credentials.push(ApiCredential {
            token_hash: sha256(b"recover"),
            credential_id: CredentialId::unchecked("recover-1"),
            vaults: vec![vault_id()],
            scopes: vec![Scope::Read, Scope::Recover],
        });
    }
    api.install_material_enrollment(&world.enroll(&c.asset, &c.wallet, &c.key, &c.destination)).unwrap();
    let app = router(api.clone());

    // The user registers at epoch 1 and enrolls no wallet.
    let root = RootId::from_canonical_address("0x2222222222222222222222222222222222222222").unwrap();
    let registration = oic_crypto_provider_frost_ed25519::user_share::UserShareKey::derive(&root, &ShareSecret::from_prf_output([10; 32]))
        .unwrap()
        .register(&root, &mut <rand::rngs::StdRng as rand::SeedableRng>::seed_from_u64(8))
        .unwrap();
    let request = serde_json::to_value(UserEnrollmentRequest { network_key_id: u.network.key_id.clone(), registration, backup: None, escrow: None }).unwrap();
    let (status, enrolled) = call(&app, "POST", "/v1/users", "admin", Some(request.clone())).await;
    assert_eq!(status, StatusCode::OK, "{enrolled}");
    let enrolled: EnrolledUser = serde_json::from_value(enrolled).unwrap();
    assert_eq!(enrolled.key.key_epoch, u.network.key_epoch);

    // A rotation of the network key, its ceremony and its enrollment, each
    // at the admin quorum.
    let admins_sign = |proposal: serde_json::Value| {
        let app = app.clone();
        let world = &world;
        async move {
            let hash: Hash32 = serde_json::from_value(proposal["signed_hash"].clone()).unwrap();
            let path = format!("/v1/configuration-proposals/{}/approvals", proposal["proposal_id"].as_str().unwrap());
            let mut last = serde_json::Value::Null;
            for (id, key) in &world.admins[..2] {
                let signature = CredentialSignature { credential_id: id.clone(), signature: SignatureBytes { scheme: SchemeId::Ed25519Pure, bytes: Bytes(key.sign(&hash.0).to_bytes().to_vec()) } };
                let (status, done) = call(&app, "POST", &path, "admin", Some(serde_json::to_value(signature).unwrap())).await;
                assert_eq!(status, StatusCode::OK, "{done}");
                last = done;
            }
            assert!(last["state"].get("active").is_some(), "{last}");
        }
    };
    let rotation = serde_json::json!({
        "key_id": u.network.key_id,
        "kind": "rotation",
        "new_participants": u.network.participants,
        "new_threshold": u.network.threshold,
        "recovery_profile": u.network.recovery_profile,
        "reason": "scheduled rotation",
    });
    let (status, proposal) = call(&app, "POST", "/v1/recovery-ceremonies/proposals", "recover", Some(rotation)).await;
    assert_eq!(status, StatusCode::OK, "{proposal}");
    admins_sign(proposal.clone()).await;
    let path = format!("/v1/recovery-ceremonies/{}/enrollment", proposal["proposal_id"].as_str().unwrap());
    let (status, enrollment) = call(&app, "POST", &path, "recover", None).await;
    assert_eq!(status, StatusCode::OK, "{enrollment}");
    admins_sign(enrollment).await;

    // Every read of the user, and a repeated registration, now returns the
    // user key at the refreshed epoch.
    let moved = user_key_descriptor(&refreshed, &UserKeyId::new(root, SchemeId::Ed25519Pure), enrolled.key.public_key.clone()).unwrap();
    let (status, read) = call(&app, "GET", &format!("/v1/users/{root}"), "admin", None).await;
    assert_eq!(status, StatusCode::OK, "{read}");
    assert_eq!(serde_json::from_value::<EnrolledUser>(read).unwrap().key, moved);
    let (status, again) = call(&app, "POST", "/v1/users", "admin", Some(request)).await;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(serde_json::from_value::<EnrolledUser>(again).unwrap().key, moved);
}

/// A signed transfer the broadcaster never received is not superseded by a
/// cancellation either; a submit retry hands it over, then it cancels.
#[tokio::test]
async fn cancellation_waits_until_the_broadcaster_adopted_the_signed_candidate() {
    let world = World::new();
    let evm = evm_chain(&world);
    let c = &evm.chain;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("api.sqlite");
    let first = evm_api(&world, &evm, &path);
    let _ = signed_evm_intent(&world, c, &first, "http-cancel-adopt").await;
    let restarted = api(&world, c, Arc::new(EvmSimulatorClient::new(evm.sim.clone())), &path);
    let app = router(restarted.clone());
    let cancellation = "/v1/intents/http-cancel-adopt/cancellation";
    let (status, error) = call(&app, "POST", cancellation, "proposer", None).await;
    assert_eq!((status, error["code"].as_str()), (StatusCode::CONFLICT, Some("ISSUANCE_UNCERTAIN")), "{error}");
    assert!(restarted.store.get(&IntentId::unchecked("http-cancel-adopt")).unwrap().superseded.is_empty());
    let (status, body) = call(&app, "POST", "/v1/intents/http-cancel-adopt/submit", "proposer", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = call(&app, "POST", cancellation, "proposer", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let cancel: IntentRecord = serde_json::from_value(body).unwrap();
    assert!(cancel.built.decoded.is_cancellation());
}

#[tokio::test]
async fn evm_http_cancellation_invalidates_the_signed_transfer() {
    let world = World::new();
    let evm = evm_chain(&world);
    let c = &evm.chain;
    let dir = tempfile::tempdir().unwrap();
    let api = evm_api(&world, &evm, &dir.path().join("api.sqlite"));
    let (app, signed) = signed_evm_intent(&world, c, &api, "http-cancel-tx").await;
    let cancellation = "/v1/intents/http-cancel-tx/cancellation";
    assert_eq!(call(&app, "POST", cancellation, "reader", None).await.0, StatusCode::FORBIDDEN);
    let (status, body) = call(&app, "POST", cancellation, "proposer", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let cancel: IntentRecord = serde_json::from_value(body.clone()).unwrap();
    assert!(cancel.built.decoded.is_cancellation());
    assert_eq!(cancel.built.candidate.candidate_revision, 2);
    assert_eq!(cancel.built.verified.claims.resources, signed.built.verified.claims.resources, "same sender and nonce");
    assert!(cancel.built.verified.claims.asset_outflows.is_empty(), "a cancellation moves no asset");
    assert_eq!(call(&app, "POST", cancellation, "proposer", None).await.1, body, "a repeat returns the waiting cancellation");
    // The cancel request is recorded at once: the transfer is never broadcast
    // or replaced again.
    let family = signed.built.candidate.operation_family_id.clone();
    assert!(api.broadcaster.record(&family).unwrap().unwrap().cancel_requested_at.is_some());
    let (status, error) = call(&app, "POST", "/v1/intents/http-cancel-tx/replacement", "proposer", None).await;
    assert_eq!((status, error["code"].as_str()), (StatusCode::CONFLICT, Some("CONFLICT")), "{error}");

    // The cancellation is a new candidate: fresh exact approval first.
    let submit = "/v1/intents/http-cancel-tx/submit";
    let (status, error) = call(&app, "POST", submit, "proposer", None).await;
    assert_eq!((status, error["code"].as_str()), (StatusCode::CONFLICT, Some("APPROVAL_REQUIRED")), "{error}");
    let grant = serde_json::to_value(world.exact_grant(&cancel.built, 0)).unwrap();
    let (status, body) = call(&app, "POST", "/v1/intents/http-cancel-tx/approvals", "approver", Some(grant)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = call(&app, "POST", submit, "proposer", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let sent: IntentRecord = serde_json::from_value(body).unwrap();
    assert_eq!(sent.issuance.as_ref().unwrap().signed.signed.candidate_revision, 2);
    let rec = api.broadcaster.record(&family).unwrap().unwrap();
    assert!(rec.current_is_cancellation());
    assert_eq!(rec.possibly_issued().len(), 2, "the transfer stays watched until the nonce is used");
    let outstanding = || world.authority.exposure(&vault_id(), &BudgetKey::Asset { asset_id: c.asset.asset_id.clone() }, 86_400).unwrap();
    assert_eq!(outstanding(), Amount(123_456), "the transfer stays reserved while it may still land");

    evm.sim.mine_blocks(4).unwrap();
    let (status, state) = call(&app, "POST", &format!("/v1/operations/{family}/refresh"), "proposer", None).await;
    assert_eq!(status, StatusCode::OK, "{state}");
    assert_eq!(serde_json::from_value::<LifecycleState>(state).unwrap(), LifecycleState::DefinitivelyInvalidated);
    let paid = evm.sim.erc20_balance(&evm.token, &c.destination.address.as_slice().try_into().unwrap()).unwrap();
    assert_eq!(paid, 0, "the payee was not paid");
    assert_eq!(outstanding(), Amount::ZERO, "the asset reservation is released; only the fee was charged");
    // Resolved: nothing more is built for the family.
    let (status, error) = call(&app, "POST", cancellation, "proposer", None).await;
    assert_eq!(status, StatusCode::CONFLICT, "{error}");
}

/// A fee replacement awaiting approval was never signed: a cancellation
/// drops it and replaces the signed transfer, above every revision used.
#[tokio::test]
async fn evm_http_cancellation_drops_an_unsigned_replacement() {
    let world = World::new();
    let evm = evm_chain(&world);
    let c = &evm.chain;
    let dir = tempfile::tempdir().unwrap();
    let api = evm_api(&world, &evm, &dir.path().join("api.sqlite"));
    let (app, signed) = signed_evm_intent(&world, c, &api, "http-cancel-bump").await;
    let (status, body) = call(&app, "POST", "/v1/intents/http-cancel-bump/replacement", "proposer", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = call(&app, "POST", "/v1/intents/http-cancel-bump/cancellation", "proposer", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let cancel: IntentRecord = serde_json::from_value(body).unwrap();
    assert!(cancel.built.decoded.is_cancellation());
    assert_eq!(cancel.built.candidate.candidate_revision, 3);
    assert_eq!(cancel.superseded.len(), 1, "only the signed transfer is kept");
    assert_eq!(cancel.superseded[0].built.candidate, signed.built.candidate);
    let grant = serde_json::to_value(world.exact_grant(&cancel.built, 0)).unwrap();
    assert_eq!(call(&app, "POST", "/v1/intents/http-cancel-bump/approvals", "approver", Some(grant)).await.0, StatusCode::OK);
    let (status, body) = call(&app, "POST", "/v1/intents/http-cancel-bump/submit", "proposer", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    evm.sim.mine_blocks(4).unwrap();
    let family = signed.built.candidate.operation_family_id.clone();
    let (_, state) = call(&app, "POST", &format!("/v1/operations/{family}/refresh"), "proposer", None).await;
    assert_eq!(serde_json::from_value::<LifecycleState>(state).unwrap(), LifecycleState::DefinitivelyInvalidated);
    assert_eq!(evm.sim.erc20_balance(&evm.token, &c.destination.address.as_slice().try_into().unwrap()).unwrap(), 0);
}

/// A waiting cancellation whose evidence became too old for policy can never
/// be submitted, so a repeat rebuilds it from fresh evidence at a higher
/// revision, still replacing the signed transfer.
#[tokio::test]
async fn evm_http_stale_cancellation_is_rebuilt() {
    let world = World::new();
    let evm = evm_chain(&world);
    let c = &evm.chain;
    let dir = tempfile::tempdir().unwrap();
    let api = evm_api(&world, &evm, &dir.path().join("api.sqlite"));
    let (app, signed) = signed_evm_intent(&world, c, &api, "http-cancel-stale").await;
    let cancellation = "/v1/intents/http-cancel-stale/cancellation";
    let (status, first) = call(&app, "POST", cancellation, "proposer", None).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    world.clock.advance(3_600);
    evm.sim.clock().advance(3_600).unwrap();
    let (status, body) = call(&app, "POST", cancellation, "proposer", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let cancel: IntentRecord = serde_json::from_value(body).unwrap();
    assert!(cancel.built.decoded.is_cancellation());
    assert_eq!((cancel.built.candidate.candidate_revision, cancel.superseded.len()), (3, 1));
    assert_eq!(cancel.superseded[0].built.candidate, signed.built.candidate, "the signed transfer, not the stale cancellation");
}

/// Cancel after signing moves the record to cancelled, which must not stop
/// the stronger remedy: a cancellation transaction can still be built for
/// it, and a cancel while that transaction awaits approval leaves it open.
#[tokio::test]
async fn cancel_request_then_cancellation_transaction() {
    let world = World::new();
    let evm = evm_chain(&world);
    let c = &evm.chain;
    let dir = tempfile::tempdir().unwrap();
    let api = evm_api(&world, &evm, &dir.path().join("api.sqlite"));
    let (app, signed) = signed_evm_intent(&world, c, &api, "http-cancel-then-tx").await;
    let id = IntentId::unchecked("http-cancel-then-tx");
    let cancel = "/v1/intents/http-cancel-then-tx/cancel";
    let (status, error) = call(&app, "POST", cancel, "proposer", None).await;
    assert_eq!((status, error["code"].as_str()), (StatusCode::CONFLICT, Some("ISSUANCE_UNCERTAIN")), "{error}");
    assert_eq!(api.store.get(&id).unwrap().dispatch, DispatchState::Cancelled);

    let (status, body) = call(&app, "POST", "/v1/intents/http-cancel-then-tx/cancellation", "proposer", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let tx: IntentRecord = serde_json::from_value(body).unwrap();
    assert!(tx.built.decoded.is_cancellation());
    assert_eq!((tx.dispatch.clone(), tx.superseded.len()), (DispatchState::Ready, 1));
    assert_eq!(tx.superseded[0].built.candidate, signed.built.candidate);
    // A second cancel keeps the waiting cancellation transaction open.
    let (status, error) = call(&app, "POST", cancel, "proposer", None).await;
    assert_eq!((status, error["code"].as_str()), (StatusCode::CONFLICT, Some("ISSUANCE_UNCERTAIN")), "{error}");
    assert_eq!(api.store.get(&id).unwrap(), tx);

    let grant = serde_json::to_value(world.exact_grant(&tx.built, 0)).unwrap();
    assert_eq!(call(&app, "POST", "/v1/intents/http-cancel-then-tx/approvals", "approver", Some(grant)).await.0, StatusCode::OK);
    let (status, body) = call(&app, "POST", "/v1/intents/http-cancel-then-tx/submit", "proposer", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    evm.sim.mine_blocks(4).unwrap();
    let family = signed.built.candidate.operation_family_id.clone();
    let (_, state) = call(&app, "POST", &format!("/v1/operations/{family}/refresh"), "proposer", None).await;
    assert_eq!(serde_json::from_value::<LifecycleState>(state).unwrap(), LifecycleState::DefinitivelyInvalidated);
    assert_eq!(evm.sim.erc20_balance(&evm.token, &c.destination.address.as_slice().try_into().unwrap()).unwrap(), 0, "the payee was not paid");
}

/// Class C at rest (audit 0001-19): a store written in plaintext holds the
/// candidate's native bytes (the control); `seal_in_place` seals every body,
/// leaves no plaintext in the database or WAL, is idempotent, and the
/// sealed store reads the same records while plain open and a foreign key
/// are refused.
#[tokio::test]
async fn sealed_store_hides_class_c_bodies_and_migrates_in_place() {
    let world = World::new();
    enroll_approvers(&world);
    let evm = evm_chain(&world);
    let c = &evm.chain;
    world.authority.set_policy(&world.sign_policy(policy(1, vec![rule(&c.asset.asset_id, 1, 10_000_000)]))).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("api.sqlite");
    let signed = {
        let api = api(&world, c, Arc::new(EvmSimulatorClient::new(evm.sim.clone())), &path);
        transfer(&world, c, &api).await
    };
    let marker: String = signed.built.candidate.native_unsigned_bytes.0.iter().map(|b| format!("{b:02x}")).collect();
    let files = || {
        ["api.sqlite", "api.sqlite-wal"].iter().filter_map(|f| std::fs::read(dir.path().join(f)).ok()).collect::<Vec<_>>()
    };
    // The candidate bytes, and the intent id, which keys its row.
    let intent_id = signed.intent.intent_id.as_str().to_string();
    let leaks = |files: Vec<Vec<u8>>| {
        files.iter().any(|b| [marker.as_str(), intent_id.as_str()].iter().any(|n| b.windows(n.len()).any(|w| w == n.as_bytes())))
    };
    assert!(files().iter().any(|b| b.windows(intent_id.len()).any(|w| w == intent_id.as_bytes())), "control: the plaintext store holds the intent id");
    assert!(files().iter().any(|b| b.windows(marker.len()).any(|w| w == marker.as_bytes())), "control: the plaintext store holds the candidate");
    let key = || oic_at_rest::AtRestKey::from_bytes([0x47; 32]);
    assert_eq!(ApiStore::open_sealed(&path, inst(), env_id(), key()).err().unwrap().code, ErrorCode::RecoveryRequired);
    assert!(ApiStore::seal_in_place(&path, &key()).unwrap() > 0);
    assert!(!leaks(files()), "plaintext survived the migration");
    assert_eq!(ApiStore::seal_in_place(&path, &key()).unwrap(), 0, "a second run seals nothing");
    let store = ApiStore::open_sealed(&path, inst(), env_id(), key()).unwrap();
    assert_eq!(store.get(&signed.intent.intent_id).unwrap(), signed, "the migration keeps the whole record");
    drop(store);
    assert_eq!(ApiStore::open(&path, inst(), env_id()).err().unwrap().code, ErrorCode::RecoveryRequired);
    // Another key cannot open the row-tag key, so the store refuses at open.
    let foreign = ApiStore::open_sealed(&path, inst(), env_id(), oic_at_rest::AtRestKey::from_bytes([0x48; 32]));
    assert_eq!(foreign.err().unwrap().code, ErrorCode::RecoveryRequired);
    assert_eq!(ApiStore::seal_in_place(&path, &oic_at_rest::AtRestKey::from_bytes([0x48; 32])).unwrap_err().code, ErrorCode::RecoveryRequired);

    // An empty sealed store is still sealed: a plaintext open is refused
    // before it can write a plaintext record.
    let empty = dir.path().join("empty.sqlite");
    drop(ApiStore::open_sealed(&empty, inst(), env_id(), key()).unwrap());
    assert_eq!(ApiStore::open(&empty, inst(), env_id()).err().unwrap().code, ErrorCode::RecoveryRequired);

    // A reader holding a snapshot blocks WAL truncation; the migration must
    // not report success while old frames remain.
    let legacy = dir.path().join("legacy.sqlite");
    drop(ApiStore::open(&legacy, inst(), env_id()).unwrap());
    let reader = rusqlite::Connection::open(&legacy).unwrap();
    reader.execute_batch("BEGIN; SELECT count(*) FROM api_scope;").unwrap();
    assert_eq!(ApiStore::seal_in_place(&legacy, &key()).unwrap_err().code, ErrorCode::AuthorityUnavailable);
    reader.execute_batch("COMMIT;").unwrap();
    drop(reader);
    assert_eq!(ApiStore::seal_in_place(&legacy, &key()).unwrap(), 0, "after the reader leaves it completes");
}
