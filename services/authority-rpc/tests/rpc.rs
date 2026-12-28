use ed25519_dalek::{Signer, SigningKey};
use oic_authorization_state::*;
use oic_canonical_encoding::{canonical_bytes, value, Value};
use oic_domain_types::*;
use oic_membership::*;
use oic_peer_wire::{AuthorityReply, AuthorityRequest, AuthorityResult, FrameKind, PeerFrameV1, RosterState, WireError, HEADER_LEN, MAX_BODY_LEN};
use oic_policy_kernel::{grant_signing_hash, intent_hash, policy_hash, ApproverCredential, ApproverKey, Decision};
use oic_service_authority_rpc::*;
use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
};

const NOW: u64 = 1000;

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn public(seed: u8) -> PublicKey {
    PublicKey { scheme: SchemeId::Ed25519Pure, bytes: key(seed).verifying_key().to_bytes().to_vec().into() }
}

fn credential_signature(hash: Hash32) -> CredentialSignature {
    CredentialSignature { credential_id: CredentialId::unchecked("admin"), signature: signature(hash) }
}

fn signature(hash: Hash32) -> SignatureBytes {
    SignatureBytes { scheme: SchemeId::Ed25519Pure, bytes: key(1).sign(hash.as_ref()).to_bytes().to_vec().into() }
}

fn signed_roster(body: RosterBody) -> SignedRoster {
    let hash = roster_hash(&body).unwrap();
    let signed = SignedRoster { body, signatures: vec![credential_signature(hash)] };
    validate_roster(
        &signed,
        &AdminTrust { threshold: 1, credentials: BTreeMap::from([(CredentialId::unchecked("admin"), public(1))]) },
        &signed.body.institution_id,
        &signed.body.environment_id,
        None,
        UnixSeconds(NOW),
        hash,
    )
    .unwrap();
    signed
}

fn node_id(id: &str) -> NodeId {
    NodeId::unchecked(id)
}

fn roster() -> SignedRoster {
    let nodes = [("gateway", Role::Gateway), ("authority", Role::Authority), ("witness", Role::Witness)]
        .into_iter()
        .enumerate()
        .map(|(i, (id, role))| Node {
            node_id: node_id(id),
            domain_id: TrustDomainId::unchecked(id),
            roles: vec![role],
            transport_key: public(10 + i as u8),
            attestation_key: None,
            consensus_key: None,
            address: format!("127.0.0.1:{}", 9010 + i).parse().unwrap(),
            peer_class: if role == Role::Witness { PeerClass::Secondary } else { PeerClass::Primary },
            participant_keys: BTreeMap::new(),
            required_attestation: None,
            approved_build_hashes: vec![],
            signer_instance_generation: Epoch(0),
        })
        .collect::<Vec<_>>();
    signed_roster(RosterBody {
        institution_id: InstitutionId::unchecked("institution"),
        environment_id: EnvironmentId::unchecked("testnet"),
        roster_epoch: 0,
        previous_roster_hash: Hash32::ZERO,
        genesis_hash: Hash32::ZERO,
        commonware_release: COMMONWARE_RELEASE.into(),
        wire_version: WIRE_VERSION,
        trust_domains: nodes
            .iter()
            .map(|node| TrustDomain {
                domain_id: node.domain_id.clone(),
                administrators: vec![CredentialId::unchecked("domain-owner")],
                failure_domain_notes: "Separate IAM, hardware, image, backup and recovery".into(),
            })
            .collect(),
        nodes,
        committees: vec![Committee {
            committee_id: CommitteeId::unchecked("d1"),
            kind: CommitteeKind::AuthorityD1,
            members: vec![node_id("authority")],
            threshold: 1,
        }],
        channel_acl: vec![ChannelSpec {
            channel: 12,
            sender_roles: vec![Role::Gateway, Role::Authority],
            receiver_roles: vec![Role::Gateway, Role::Authority],
            max_message_size: 8192,
            quota: 10,
        }],
        tolerated_domain_compromises: 1,
        activation: Activation { not_before: UnixSeconds(NOW), authority_commit_reference: None },
    })
}

struct Env {
    authority: Authority<InMemoryAuthorityStore>,
    clock: Arc<ManualClock>,
    store: Arc<InMemoryAuthorityStore>,
    roster: SignedRoster,
}

impl Env {
    fn new() -> Self {
        let roster = roster();
        let clock = Arc::new(ManualClock::new(NOW));
        let store = Arc::new(InMemoryAuthorityStore::new());
        let authority = Authority::open(
            store.clone(),
            0,
            AuthorityConfig {
                institution_id: roster.body.institution_id.clone(),
                environment_id: roster.body.environment_id.clone(),
                authority_key_id: KeyId::unchecked("authority-key"),
                admin_keys: vec![(CredentialId::unchecked("admin"), key(1).verifying_key().into())],
                admin_quorum: 1,
                freeze_responders: vec![(CredentialId::unchecked("admin"), key(1).verifying_key())],
                release_receipt_ttl_seconds: 60,
                max_clock_skew_seconds: 10,
            },
            key(42),
            clock.clone(),
        )
        .unwrap();
        let mut policy = PolicyBundle {
            policy_id: PolicyId::unchecked("policy"),
            policy_epoch: Epoch(3),
            institution_id: roster.body.institution_id.clone(),
            environment_id: roster.body.environment_id.clone(),
            rules: vec![PolicyRule {
                rule_id: "rule".into(),
                vaults: vec![VaultId::unchecked("vault")],
                assets: vec![AssetId::unchecked("asset")],
                destinations: vec![],
                purposes: vec![],
                max_amount_per_operation: Amount(100),
                max_native_fee_per_operation: Amount(10),
                rolling_limits: vec![ExposureLimit { window_seconds: 600, max_outflow_base_units: Amount(200) }],
                required_approvals: 0,
                approval_roles: vec![],
                exclude_proposer: false,
                operating_window: None,
                vault_tiers: vec![],
                rolling_native_fee_limits: vec![],
                allowed_authenticator_aaguids: vec![], approval_tiers: vec![], cosigner: None,
            }],
            denied_destinations: vec![],
            denied_assets: vec![],
            max_evidence_age_seconds: 60,
            allowlist_version: 1,
            activation_epoch: Epoch(3),
            privilege_expansion_delay_seconds: 0,
            screening: vec![],
            administrative_signatures: vec![],
        };
        policy.administrative_signatures = vec![credential_signature(policy_hash(&policy).unwrap())];
        authority.set_policy(&policy).unwrap();
        Self { authority, clock, store, roster }
    }

    fn intent(&self, n: u64) -> Intent {
        Intent {
            schema_version: 1,
            intent_id: IntentId::unchecked(format!("intent-{n}")),
            institution_id: self.roster.body.institution_id.clone(),
            environment_id: self.roster.body.environment_id.clone(),
            vault_id: VaultId::unchecked("vault"),
            chain_wallet_id: ChainWalletId::unchecked("wallet"),
            chain_profile_id: ChainProfileId::unchecked("profile"),
            operation: IntentOperation::AssetTransfer {
                asset_id: AssetId::unchecked("asset"),
                amount_base_units: Amount(60),
                destination_id: DestinationId::unchecked("destination"),
                destination_version: 1,
            },
            constraints: IntentConstraints {
                max_network_fee_base_units: Amount(10),
                approval_mode: ApprovalMode::ExactCandidate,
                maximum_successful_payments: 1,
            },
            purpose: OperationPurpose::Settlement,
            external_reference: format!("reference-{n}"),
            proposer_credential_id: CredentialId::unchecked("proposer"),
            created_at: UnixSeconds(NOW),
        }
    }

    fn credential_change(&self) -> CredentialChange {
        let credential_id = CredentialId::unchecked("approver");
        CredentialChange {
            institution_id: self.roster.body.institution_id.clone(),
            environment_id: self.roster.body.environment_id.clone(),
            credential_id: credential_id.clone(),
            previous_change: 0,
            credential: Some(ApproverCredential {
                credential_id,
                person_id: CredentialId::unchecked("approver-person"),
                verifying_key: ApproverKey::Ed25519(key(2).verifying_key()),
                role: ApprovalRole::TreasuryApprover,
            }),
        }
    }

    fn grant(&self, intent: &Intent) -> ApprovalGrant {
        let body = ApprovalGrantBody {
            grant_id: GrantId::unchecked("grant"),
            institution_id: intent.institution_id.clone(),
            environment_id: intent.environment_id.clone(),
            vault_id: intent.vault_id.clone(),
            intent_id: intent.intent_id.clone(),
            intent_hash: intent_hash(intent).unwrap(),
            policy_id: PolicyId::unchecked("policy"),
            policy_epoch: Epoch(3),
            scope: GrantScope::ExactCandidate {
                candidate_id: CandidateId::unchecked("candidate-1"),
                candidate_revision: 2,
                preview_hash: Hash32([31; 32]),
            },
            approver_credential_id: CredentialId::unchecked("approver"),
            approver_role: ApprovalRole::TreasuryApprover,
            issued_at: UnixSeconds(NOW),
            expires_at: UnixSeconds(NOW + 60),
        };
        let signature = SignatureBytes {
            scheme: SchemeId::Ed25519Pure,
            bytes: key(2).sign(grant_signing_hash(&body).unwrap().as_ref()).to_bytes().to_vec().into(),
        };
        ApprovalGrant { body, signature }
    }

    fn request(&self, n: u64) -> ReserveRequest {
        let intent = self.intent(n);
        let registered = self
            .authority
            .register_intent(
                &intent,
                intent_hash(&intent).unwrap(),
                IdempotencyKey { institution_id: intent.institution_id.clone(), route: "register".into(), key: format!("idempotency-{n}") },
            )
            .unwrap();
        let (policy_epoch, policy_hash) = self.authority.current_policy().unwrap();
        ReserveRequest {
            family_id: registered.operation_family_id,
            candidate_id: CandidateId::unchecked(format!("candidate-{n}")),
            candidate_revision: 2,
            vault_id: intent.vault_id,
            intent_id: intent.intent_id,
            policy_epoch,
            policy_hash,
            claims: ResourceClaims {
                resources: vec![NativeResource::EvmNonce { network_id: NetworkId::unchecked("network"), sender: Bytes(vec![7; 20]), nonce: n }],
                asset_outflows: vec![AssetOutflow { asset_id: AssetId::unchecked("asset"), amount_base_units: Amount(60) }],
                native_fees: vec![],
            },
            grants: vec![],
            envelope_body_hash: Hash32([n as u8; 32]),
            signer_session_id: SigningSessionId::unchecked(format!("session-{n}")),
            issuance_deadline: UnixSeconds(NOW + 300),
            policy_decision: Decision::Allow { rule_id: "rule".into() },
            exposure_limits: vec![(AssetId::unchecked("asset"), ExposureLimit { window_seconds: 600, max_outflow_base_units: Amount(200) })],
        }
    }

    fn release(&self, request: &ReserveRequest) -> ReleaseRequest {
        ReleaseRequest {
            reservation_id: reservation_id_for(&request.family_id, &request.candidate_id, request.candidate_revision).unwrap(),
            reservation_version: 1,
            envelope_body_hash: request.envelope_body_hash,
            signer_session_id: request.signer_session_id.clone(),
            expected_policy_epoch: request.policy_epoch,
            freshness: FreshnessContext { now: self.clock.now() },
        }
    }

    fn server(&self) -> AuthorityRpcServer<'_, InMemoryAuthorityStore> {
        AuthorityRpcServer::new(&self.authority, &self.roster, &node_id("authority")).unwrap()
    }

    fn freeze(&self) {
        let proposal = FreezeProposal::new(
            self.roster.body.institution_id.clone(),
            self.roster.body.environment_id.clone(),
            FreezeScope::Global,
            CredentialId::unchecked("admin"),
            "incident",
        );
        self.authority.freeze(FreezeScope::Global, proposal.by.clone(), "incident", &signature(proposal.hash().unwrap())).unwrap();
    }
}

struct Loopback<'a> {
    server: AuthorityRpcServer<'a, InMemoryAuthorityStore>,
    fault: Option<Fault>,
    sent: Arc<AtomicUsize>,
}

#[derive(Clone, Copy, Debug)]
enum Fault {
    DropAfterCommit,
    WrongId,
    WrongResult,
    Malformed,
    Unavailable,
}

impl AuthorityRpcTransport for Loopback<'_> {
    fn request(&self, authority: &NodeId, request_id: u64, frame: Vec<u8>) -> OicResult<Vec<u8>> {
        assert_eq!(authority, &node_id("authority"));
        self.sent.fetch_add(1, Ordering::SeqCst);
        let request = AuthorityRequest::decode(&frame, 0, MAX_BODY_LEN).unwrap();
        assert_eq!(request.request_id(), request_id);
        let reply = self.server.handle(&node_id("gateway"), &frame)?;
        if matches!(request, AuthorityRequest::Release { .. } | AuthorityRequest::ChangeCredential { .. } | AuthorityRequest::Approve { .. }) {
            match self.fault {
                Some(Fault::DropAfterCommit) => return Err(OicError::new(ErrorCode::AuthorityUnavailable, "timeout after commit")),
                Some(Fault::Malformed) => return Ok(vec![0]),
                Some(fault) => {
                    let mut reply = AuthorityReply::decode(&reply, 0, MAX_BODY_LEN).unwrap();
                    match fault {
                        Fault::WrongId => reply.request_id += 1,
                        Fault::WrongResult => {
                            reply.result = Ok(match request {
                                AuthorityRequest::ChangeCredential { .. } => AuthorityResult::Approved { commit_sequence: 1 },
                                AuthorityRequest::Approve { .. } => AuthorityResult::CredentialChanged { commit_sequence: 1 },
                                _ => AuthorityResult::Aborted { commit_sequence: 1 },
                            })
                        }
                        Fault::Unavailable => reply.result = Err(OicError::new(ErrorCode::AuthorityUnavailable, "backend unavailable")),
                        _ => unreachable!(),
                    }
                    return Ok(reply.encode(0, MAX_BODY_LEN).unwrap());
                }
                None => {}
            }
        }
        Ok(reply)
    }
}

fn client(env: &Env, fault: Option<Fault>, sent: Arc<AtomicUsize>) -> AuthorityRpcClient<Loopback<'_>> {
    AuthorityRpcClient::new(Loopback { server: env.server(), fault, sent }, &env.roster, &node_id("gateway"), &node_id("authority")).unwrap()
}

#[test]
fn rebuilt_clients_sharing_transport_never_reuse_ids_or_accept_a_late_reply() {
    #[derive(Clone, Default)]
    struct SharedTransport(Arc<Mutex<Vec<AuthorityReply>>>);

    impl AuthorityRpcTransport for SharedTransport {
        fn request(&self, _: &NodeId, request_id: u64, frame: Vec<u8>) -> OicResult<Vec<u8>> {
            assert_eq!(AuthorityRequest::decode(&frame, 0, MAX_BODY_LEN).unwrap().request_id(), request_id);
            let mut replies = self.0.lock().unwrap();
            replies.push(AuthorityReply { request_id, result: Ok(AuthorityResult::Aborted { commit_sequence: 77 }) });
            // Deliver the old client's delayed reply to the newly built client.
            let reply = if replies.len() == 2 { &replies[0] } else { replies.last().unwrap() };
            Ok(reply.encode(0, MAX_BODY_LEN).unwrap())
        }
    }

    let roster = roster();
    let transport = SharedTransport::default();
    let first = AuthorityRpcClient::new(transport.clone(), &roster, &node_id("gateway"), &node_id("authority")).unwrap();
    let reservation = ReservationId::unchecked("reservation");
    assert_eq!(first.abort_before_issuance(&reservation).unwrap(), 77);
    drop(first);
    let rebuilt = AuthorityRpcClient::new(transport.clone(), &roster, &node_id("gateway"), &node_id("authority")).unwrap();
    assert_eq!(rebuilt.abort_before_issuance(&reservation).unwrap_err().code, ErrorCode::AuthorityUnavailable);
    assert_eq!(rebuilt.abort_before_issuance(&reservation).unwrap(), 77);
    let replies = transport.0.lock().unwrap();
    assert_eq!(replies.len(), 3);
    assert!(replies.windows(2).all(|pair| pair[0].request_id < pair[1].request_id));
}

#[test]
fn handler_rejects_non_gateways_wrong_epoch_and_denied_reply_acl_before_mutation() {
    let env = Env::new();
    let request = AuthorityRequest::Reserve { request_id: 19, request: env.request(1) };
    let frame = request.encode(0, MAX_BODY_LEN).unwrap();
    let before = env.store.snapshot();
    for sender in ["witness", "authority", "unknown"] {
        assert_eq!(env.server().handle(&node_id(sender), &frame).unwrap_err().code, ErrorCode::PeerNotAdmitted);
    }
    assert_eq!(env.server().handle(&node_id("gateway"), &request.encode(1, MAX_BODY_LEN).unwrap()).unwrap_err().code, ErrorCode::InvalidRequest);
    let mut body = env.roster.body.clone();
    body.channel_acl[0].sender_roles = vec![Role::Gateway]; // request admitted, reply denied
    let roster = signed_roster(body);
    let server = AuthorityRpcServer::new(&env.authority, &roster, &node_id("authority")).unwrap();
    assert_eq!(server.handle(&node_id("gateway"), &frame).unwrap_err().code, ErrorCode::PeerNotAdmitted);
    assert_eq!(env.store.snapshot(), before);
    let mut body = env.roster.body.clone();
    body.environment_id = EnvironmentId::unchecked("production");
    let roster = signed_roster(body);
    assert_eq!(AuthorityRpcServer::new(&env.authority, &roster, &node_id("authority")).err().unwrap().code, ErrorCode::ScopeMismatch);
}

#[test]
fn server_rejects_receipt_key_reuse_for_enrolled_node_or_administrative_purposes() {
    let env = Env::new();
    assert!(AuthorityRpcServer::new(&env.authority, &env.roster, &node_id("authority")).is_ok());
    let receipt_key = PublicKey { scheme: SchemeId::Ed25519Pure, bytes: env.authority.verifying_key().to_bytes().to_vec().into() };
    for purpose in ["transport", "participant", "attestation", "admin", "freeze_responder"] {
        let mut body = env.roster.body.clone();
        let mut config = env.authority.config().clone();
        match purpose {
            "transport" => body.nodes[0].transport_key = receipt_key.clone(),
            "participant" => {
                body.nodes[0].roles.push(Role::Signer);
                body.nodes[0].participant_keys.insert(ParticipantId::unchecked("participant"), receipt_key.clone());
                body.nodes[0].attestation_key = Some(public(20));
                body.nodes[0].approved_build_hashes = vec![Hash32([21; 32])];
            }
            "attestation" => {
                body.nodes[0].roles.push(Role::Verifier);
                body.nodes[0].attestation_key = Some(receipt_key.clone());
                body.nodes[0].approved_build_hashes = vec![Hash32([21; 32])];
            }
            "admin" => config.admin_keys.push((CredentialId::unchecked("other-admin"), env.authority.verifying_key().into())),
            "freeze_responder" => config.freeze_responders.push((CredentialId::unchecked("other-responder"), env.authority.verifying_key())),
            _ => unreachable!(),
        }
        // Each roster still passes its independent membership validation:
        // only the authority knows which key actually signs its receipts.
        let roster = signed_roster(body);
        let store = Arc::new(InMemoryAuthorityStore::new());
        let authority = Authority::open(store.clone(), 0, config, key(42), env.clock.clone()).unwrap();
        let before = store.snapshot();
        let error = AuthorityRpcServer::new(&authority, &roster, &node_id("authority")).err().expect(purpose);
        assert_eq!(error.code, ErrorCode::InvalidRequest, "{purpose}");
        assert_eq!(store.snapshot(), before);
    }
}

#[test]
fn actual_reserve_release_freeze_and_abort_semantics_survive_wire_codec() {
    let env = Env::new();
    let endpoint = client(&env, None, Arc::default());
    let request = env.request(1);
    let (reservation, reserved) = endpoint.reserve(request.clone()).unwrap();
    assert_eq!(reservation.claims, request.claims);
    assert_eq!(reservation.candidate_revision, 2);
    let mut expected = ReceiptExpectation {
        kind: ReceiptKind::Reserved,
        envelope_body_hash: request.envelope_body_hash,
        signer_session_id: request.signer_session_id.clone(),
        candidate_id: request.candidate_id.clone(),
        candidate_revision: 2,
        now: UnixSeconds(NOW),
        policy_epoch: request.policy_epoch,
    };
    verify_receipt(&reserved, &env.authority.verifying_key(), &expected).unwrap();
    let mut release = env.release(&request);
    release.expected_policy_epoch = Epoch(2);
    assert_eq!(endpoint.release(release).unwrap_err().code, ErrorCode::StalePolicy);
    let mut release = env.release(&request);
    release.freshness.now = UnixSeconds(NOW - 11);
    assert_eq!(endpoint.release(release).unwrap_err().code, ErrorCode::StaleEvidence);
    let release = env.release(&request);
    let (receipt, issuance) = endpoint.release(release.clone()).unwrap();
    expected.kind = ReceiptKind::Release;
    verify_receipt(&receipt, &env.authority.verifying_key(), &expected).unwrap();
    assert_eq!(issuance.envelope_hash, request.envelope_body_hash);
    assert_eq!(issuance.signer_session_id, request.signer_session_id);
    assert_eq!(issuance.commit_sequence, receipt.body.commit_sequence);

    let never_released = env.request(2);
    let (pending, _) = endpoint.reserve(never_released.clone()).unwrap();
    env.freeze();
    env.clock.advance(1);
    let before = env.store.snapshot();
    assert_eq!(endpoint.release(env.release(&never_released)).unwrap_err().code, ErrorCode::Frozen);
    assert_eq!(endpoint.reserve(env.request(3)).unwrap_err().code, ErrorCode::Frozen);
    let (fresh_receipt, same_issuance) = endpoint.release(release).unwrap();
    assert_eq!(same_issuance, issuance); // existing release precedes freeze/freshness rechecks
    assert_eq!(fresh_receipt.body.issued_at, UnixSeconds(NOW + 1));
    assert_eq!(env.store.snapshot().issuance, before.issuance);
    assert_eq!(endpoint.abort_before_issuance(&reservation.reservation_id).unwrap_err().code, ErrorCode::IssuanceUncertain);
    let sequence = endpoint.abort_before_issuance(&pending.reservation_id).unwrap();
    assert_eq!(sequence, env.store.snapshot().commit_sequence);
    assert_eq!(env.authority.reservation(&pending.reservation_id).unwrap().state, ReservationState::Aborted { reason: AbortReason::BeforeIssuance });
}

/// RFC 0003 §5 steps 1, 7 and 8 over the channel-12 codec: a gateway
/// registers the intent, records the verified signature and orders chain
/// observations to finality without calling the authority in-process.
#[test]
fn remote_lifecycle_registers_records_signature_and_observes_finality() {
    let env = Env::new();
    let endpoint = client(&env, None, Arc::default());
    let intent = env.intent(1);
    let key = IdempotencyKey { institution_id: intent.institution_id.clone(), route: "register".into(), key: "idempotency-1".into() };
    let registered = endpoint.register_intent(&intent, intent_hash(&intent).unwrap(), key.clone()).unwrap();
    assert!(registered.created);
    // Idempotent repeat; a different body under the same key is refused.
    assert!(!endpoint.register_intent(&intent, intent_hash(&intent).unwrap(), key.clone()).unwrap().created);
    let mut other = intent.clone();
    other.external_reference = "changed".into();
    assert_eq!(endpoint.register_intent(&other, intent_hash(&other).unwrap(), key).unwrap_err().code, ErrorCode::Conflict);
    // The authority recomputes the hash; a caller cannot claim another.
    let wrong = IdempotencyKey { institution_id: intent.institution_id.clone(), route: "register".into(), key: "idempotency-x".into() };
    assert_eq!(endpoint.register_intent(&intent, Hash32::ZERO, wrong).unwrap_err().code, ErrorCode::InvalidRequest);
    let family = registered.operation_family_id;
    assert_eq!(endpoint.family(&family).unwrap(), env.authority.family(&family).unwrap());
    assert_eq!(endpoint.family(&OperationFamilyId::unchecked("absent")).unwrap_err().code, ErrorCode::NotFound);

    let request = env.request(1); // reuses the registration above
    assert_eq!(request.family_id, family);
    let (reservation, _) = endpoint.reserve(request.clone()).unwrap();
    let observation = SignatureObservation {
        envelope_body_hash: request.envelope_body_hash,
        signer_session_id: request.signer_session_id.clone(),
        signed_tx_id: ChainTxId::unchecked("0xsigned"),
        signed_transaction_hash: Hash32([9; 32]),
    };
    // No signature can exist before release.
    assert_eq!(endpoint.record_signature(&reservation.reservation_id, observation.clone()).unwrap_err().code, ErrorCode::Conflict);
    endpoint.release(env.release(&request)).unwrap();
    assert_eq!(endpoint.family(&family).unwrap().lifecycle, LifecycleState::IssuanceCommitted);
    assert_eq!(endpoint.record_signature(&reservation.reservation_id, observation.clone()).unwrap(), LifecycleState::SignatureObserved);
    let committed = env.store.snapshot().commit_sequence;
    assert_eq!(endpoint.record_signature(&reservation.reservation_id, observation.clone()).unwrap(), LifecycleState::SignatureObserved);
    assert_eq!(env.store.snapshot().commit_sequence, committed, "identical repeat commits nothing");
    let mut second = observation;
    second.signed_tx_id = ChainTxId::unchecked("0xother");
    assert_eq!(endpoint.record_signature(&reservation.reservation_id, second).unwrap_err().code, ErrorCode::Conflict);

    let tx_id = ChainTxId::unchecked("0xsigned");
    let state = StateReference { height: 7, hash: Bytes(vec![7; 32]), commitment: "finalized".into() };
    let submitted = ChainObservation::Submitted { tx_id: tx_id.clone(), source: EvidenceSourceId::unchecked("source"), at: UnixSeconds(NOW) };
    assert_eq!(endpoint.record_observation(&family, &request.candidate_id, submitted).unwrap(), LifecycleState::Submitted);
    let finalized = ChainObservation::Finalized { l2_settlement: None, tx_id, state, execution_success: true, fee_paid: Amount(0), effects_hash: Hash32([3; 32]) };
    assert_eq!(endpoint.record_observation(&family, &request.candidate_id, finalized).unwrap(), LifecycleState::FinalizedSuccess);
    assert_eq!(endpoint.family(&family).unwrap().lifecycle, LifecycleState::FinalizedSuccess);
    assert!(matches!(env.authority.reservation(&reservation.reservation_id).unwrap().state, ReservationState::Settled { success: true, .. }));
}

#[test]
fn release_with_lost_invalid_or_uncorrelated_reply_is_uncertain_and_never_retried() {
    for fault in [Fault::DropAfterCommit, Fault::WrongId, Fault::WrongResult, Fault::Malformed, Fault::Unavailable] {
        let env = Env::new();
        let sent = Arc::<AtomicUsize>::default();
        let endpoint = client(&env, Some(fault), sent.clone());
        let request = env.request(1);
        let (reservation, _) = endpoint.reserve(request.clone()).unwrap();
        assert_eq!(endpoint.release(env.release(&request)).unwrap_err().code, ErrorCode::IssuanceUncertain, "{fault:?}");
        assert_eq!(sent.load(Ordering::SeqCst), 2, "reserve and exactly one release: {fault:?}");
        assert_eq!(env.store.snapshot().issuance.len(), 1);
        assert_eq!(endpoint.abort_before_issuance(&reservation.reservation_id).unwrap_err().code, ErrorCode::IssuanceUncertain);
        assert_eq!(env.store.snapshot().issuance.len(), 1);
    }
}

#[test]
fn credential_changes_and_approvals_require_admission_and_authentication_before_ordered_effect() {
    let env = Env::new();
    let endpoint = client(&env, None, Arc::default());
    let proposal = env.credential_change();
    let signatures = vec![credential_signature(proposal.hash().unwrap())];
    let request = AuthorityRequest::ChangeCredential { request_id: 83, proposal: proposal.clone(), signatures: signatures.clone() };
    let before = env.store.snapshot();
    for sender in ["witness", "authority", "unknown"] {
        assert_eq!(env.server().handle(&node_id(sender), &request.encode(0, MAX_BODY_LEN).unwrap()).unwrap_err().code, ErrorCode::PeerNotAdmitted);
    }
    // A gateway is not an administrator: transition verification remains mandatory.
    assert_eq!(endpoint.change_credential(proposal.clone(), vec![]).unwrap_err().code, ErrorCode::InvalidSignature);
    let mut wrong_scope = proposal.clone();
    wrong_scope.environment_id = EnvironmentId::unchecked("production");
    let signed_wrong_scope = vec![credential_signature(wrong_scope.hash().unwrap())];
    assert_eq!(endpoint.change_credential(wrong_scope, signed_wrong_scope).unwrap_err().code, ErrorCode::ScopeMismatch);
    assert_eq!(env.store.snapshot(), before);
    let enrolled = endpoint.change_credential(proposal.clone(), signatures).unwrap();
    assert_eq!(enrolled, before.commit_sequence + 1);
    let state = env.store.snapshot();
    let credential = &state.ordered_approvals.as_ref().unwrap().credentials[&proposal.credential_id];
    assert_eq!(credential.credential, proposal.credential);
    assert_eq!(credential.commit_sequence, enrolled);

    env.request(1); // Registration is local; this extension exposes no registration RPC.
    let intent = env.intent(1);
    let grant = env.grant(&intent);
    let request = AuthorityRequest::Approve { request_id: 84, intent: intent.clone(), grant: grant.clone() };
    let before = env.store.snapshot();
    for sender in ["witness", "authority", "unknown"] {
        assert_eq!(env.server().handle(&node_id(sender), &request.encode(0, MAX_BODY_LEN).unwrap()).unwrap_err().code, ErrorCode::PeerNotAdmitted);
    }
    let mut altered_intent = intent.clone();
    altered_intent.external_reference.push_str("-altered");
    assert_eq!(endpoint.approve(&altered_intent, grant.clone()).unwrap_err().code, ErrorCode::ScopeMismatch);
    assert_eq!(env.store.snapshot(), before);
    let approved = endpoint.approve(&intent, grant.clone()).unwrap();
    assert_eq!(approved, before.commit_sequence + 1);
    assert_eq!(
        env.store.snapshot().ordered_approvals.unwrap().grants[&intent.intent_id][&proposal.credential_id],
        RecordedApproval { grant, credential_commit_sequence: enrolled, commit_sequence: approved }
    );
    let removal = CredentialChange { credential: None, previous_change: enrolled, ..proposal };
    let signatures = vec![credential_signature(removal.hash().unwrap())];
    let removed = endpoint.change_credential(removal.clone(), signatures).unwrap();
    assert_eq!(removed, approved + 1);
    let state = env.store.snapshot();
    let credential = &state.ordered_approvals.as_ref().unwrap().credentials[&removal.credential_id];
    assert!(credential.credential.is_none());
    assert_eq!(credential.commit_sequence, removed);
}

#[test]
fn lost_or_uncorrelated_configuration_and_approval_replies_are_unavailable_without_retry() {
    for approval in [false, true] {
        for fault in [Fault::DropAfterCommit, Fault::WrongId, Fault::WrongResult, Fault::Malformed, Fault::Unavailable] {
            let env = Env::new();
            let proposal = env.credential_change();
            let signatures = vec![credential_signature(proposal.hash().unwrap())];
            if approval {
                client(&env, None, Arc::default()).change_credential(proposal.clone(), signatures.clone()).unwrap();
                env.request(1);
            }
            let intent = env.intent(1);
            let grant = env.grant(&intent);
            let sent = Arc::<AtomicUsize>::default();
            let endpoint = client(&env, Some(fault), sent.clone());
            let before = env.store.snapshot().commit_sequence;
            let outcome = if approval { endpoint.approve(&intent, grant.clone()) } else { endpoint.change_credential(proposal.clone(), signatures) };
            assert_eq!(outcome.unwrap_err().code, ErrorCode::AuthorityUnavailable, "approval={approval}, {fault:?}");
            assert_eq!(sent.load(Ordering::SeqCst), 1, "exactly one mutation: approval={approval}, {fault:?}");
            let state = env.store.snapshot();
            assert_eq!(state.commit_sequence, before + 1, "committed despite unavailable reply");
            let ordered = state.ordered_approvals.unwrap();
            if approval {
                assert_eq!(ordered.grants[&intent.intent_id][&proposal.credential_id].grant, grant);
            } else {
                assert_eq!(ordered.credentials[&proposal.credential_id].credential, proposal.credential);
            }
        }
    }
}

#[test]
fn authority_frames_are_bounded_strictly_typed_and_redacted() {
    let env = Env::new();
    let request = AuthorityRequest::Reserve { request_id: 37, request: env.request(1) };
    let proposal = env.credential_change();
    let requests = [
        request.clone(),
        AuthorityRequest::ChangeCredential { request_id: 38, signatures: vec![credential_signature(proposal.hash().unwrap())], proposal },
        AuthorityRequest::Approve { request_id: 39, intent: env.intent(1), grant: env.grant(&env.intent(1)) },
    ];
    for request in requests {
        let frame = request.encode(0, MAX_BODY_LEN).unwrap();
        assert_eq!(AuthorityRequest::decode(&frame, 0, MAX_BODY_LEN).unwrap(), request);
        assert_eq!(AuthorityRequest::decode(&frame, 1, MAX_BODY_LEN), Err(WireError::UnexpectedEpoch));
        assert_eq!(request.encode(0, frame.len() - HEADER_LEN - 1), Err(WireError::TooLarge));
        assert_eq!(PeerFrameV1::encode_confidential(&request, 0, FrameKind::Content, MAX_BODY_LEN), Err(WireError::WrongCarrier));
        assert_eq!(format!("{request:?}"), "AuthorityRequest([REDACTED])");
    }
    for result in [AuthorityResult::CredentialChanged { commit_sequence: 119 }, AuthorityResult::Approved { commit_sequence: 121 }] {
        assert_eq!(format!("{result:?}"), "AuthorityResult([REDACTED])");
        let reply = AuthorityReply { request_id: 38, result: Ok(result) };
        assert_eq!(AuthorityReply::decode(&reply.encode(0, MAX_BODY_LEN).unwrap(), 0, MAX_BODY_LEN).unwrap(), reply);
    }
    let frame = request.encode(0, MAX_BODY_LEN).unwrap();
    assert_eq!(
        PeerFrameV1::encode_public(&RosterState { roster_epoch: 0, roster_hash: Hash32::ZERO }, 0, FrameKind::AuthorityRpc, MAX_BODY_LEN),
        Err(WireError::WrongCarrier)
    );
    let reply = AuthorityReply { request_id: 37, result: Err(OicError::invalid_request("secret policy contents")) };
    assert_eq!(format!("{request:?}"), "AuthorityRequest([REDACTED])");
    assert_eq!(format!("{reply:?}"), "AuthorityReply([REDACTED])");
    assert_eq!(format!("{:?}", AuthorityResult::Aborted { commit_sequence: 123 }), "AuthorityResult([REDACTED])");

    // Unknown nested request fields cannot be silently dropped by remote serde.
    let Value::Map(mut outer) = value::decode(&canonical_bytes(&request).unwrap()).unwrap() else { panic!("request map") };
    let (_, (_, Value::Map(ref mut fields))) = outer.iter_mut().next().unwrap() else { panic!("variant fields") };
    let (_, (_, Value::Map(ref mut native))) = fields.iter_mut().find(|(_, (k, _))| *k == Value::Text("request".into())).unwrap() else {
        panic!("native fields")
    };
    let unknown = Value::Text("unreviewed".into());
    native.insert(value::encode(&unknown), (unknown, Value::Bool(true)));
    let body = value::encode(&Value::Map(outer));
    let mut invalid = frame[..HEADER_LEN].to_vec();
    invalid[12..16].copy_from_slice(&(body.len() as u32).to_be_bytes());
    invalid.extend_from_slice(&body);
    assert_eq!(AuthorityRequest::decode(&invalid, 0, MAX_BODY_LEN), Err(WireError::InvalidBody));
    let before = env.store.snapshot();
    assert_eq!(env.server().handle(&node_id("gateway"), &invalid).unwrap_err().code, ErrorCode::InvalidRequest);
    assert_eq!(env.store.snapshot(), before);
}
