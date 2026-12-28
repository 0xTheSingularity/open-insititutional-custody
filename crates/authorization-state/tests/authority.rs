//! Acceptance tests for the authorization-state authority (RFC 0001 §5, §16).

use ed25519_dalek::{Signer, SigningKey};
use oic_authorization_state::*;
use oic_domain_types::*;
use oic_policy_kernel::{intent_hash, policy_hash, Decision};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

const T0: u64 = 1_700_000_000;
const DAY: u64 = 86_400;
const LIMIT: u128 = 1000;

fn inst() -> InstitutionId {
    InstitutionId::unchecked("inst-1")
}
fn env() -> EnvironmentId {
    EnvironmentId::unchecked("testnet")
}
fn vault() -> VaultId {
    VaultId::unchecked("vault-ops")
}
fn usdc() -> AssetId {
    AssetId::unchecked("usdc-sepolia")
}
fn net() -> NetworkId {
    NetworkId::unchecked("evm-sepolia")
}

fn admin(n: u8) -> (CredentialId, SigningKey) {
    (CredentialId::unchecked(format!("admin-{n}")), SigningKey::from_bytes(&[n; 32]))
}
fn responder() -> (CredentialId, SigningKey) {
    (CredentialId::unchecked("responder-1"), SigningKey::from_bytes(&[77; 32]))
}
fn authority_key() -> SigningKey {
    SigningKey::from_bytes(&[42; 32])
}

fn config() -> AuthorityConfig {
    AuthorityConfig {
        institution_id: inst(),
        environment_id: env(),
        authority_key_id: KeyId::unchecked("authority-key-1"),
        admin_keys: (1..=3).map(admin).map(|(c, k)| (c, k.verifying_key().into())).collect(),
        admin_quorum: 2,
        freeze_responders: vec![(responder().0, responder().1.verifying_key())],
        release_receipt_ttl_seconds: 60,
        max_clock_skew_seconds: 30,
    }
}

fn sign_cred(who: &(CredentialId, SigningKey), h: &Hash32) -> CredentialSignature {
    CredentialSignature {
        credential_id: who.0.clone(),
        signature: SignatureBytes { scheme: SchemeId::Ed25519Pure, bytes: Bytes(who.1.sign(&h.0).to_bytes().to_vec()) },
    }
}

fn rule() -> PolicyRule {
    PolicyRule {
        rule_id: "r-ops".into(),
        vaults: vec![vault()],
        assets: vec![usdc()],
        destinations: vec![],
        purposes: vec![],
        max_amount_per_operation: Amount(1000),
        max_native_fee_per_operation: Amount(100),
        rolling_limits: vec![ExposureLimit { window_seconds: DAY, max_outflow_base_units: Amount(LIMIT) }],
        required_approvals: 0,
        approval_roles: vec![ApprovalRole::Automated],
        exclude_proposer: true,
        operating_window: None,
        vault_tiers: vec![],
        rolling_native_fee_limits: vec![],
        allowed_authenticator_aaguids: vec![], approval_tiers: vec![], cosigner: None,
    }
}

fn policy(epoch: u64, signers: &[u8]) -> PolicyBundle {
    let mut b = PolicyBundle {
        policy_id: PolicyId::unchecked("pol-1"),
        policy_epoch: Epoch(epoch),
        institution_id: inst(),
        environment_id: env(),
        rules: vec![rule()],
        denied_destinations: vec![],
        denied_assets: vec![],
        max_evidence_age_seconds: 60,
        allowlist_version: 1,
        activation_epoch: Epoch(epoch),
        privilege_expansion_delay_seconds: 0,
        screening: vec![],
        administrative_signatures: vec![],
    };
    let h = policy_hash(&b).unwrap();
    b.administrative_signatures = signers.iter().map(|n| sign_cred(&admin(*n), &h)).collect();
    b
}

fn intent(n: u32) -> Intent {
    Intent {
        schema_version: 1,
        intent_id: IntentId::unchecked(format!("intent-{n}")),
        institution_id: inst(),
        environment_id: env(),
        vault_id: vault(),
        chain_wallet_id: ChainWalletId::unchecked("wallet-1"),
        chain_profile_id: ChainProfileId::unchecked("evm-sepolia-v1"),
        operation: IntentOperation::AssetTransfer {
            asset_id: usdc(),
            amount_base_units: Amount(100),
            destination_id: DestinationId::unchecked("dest-1"),
            destination_version: 1,
        },
        constraints: IntentConstraints { max_network_fee_base_units: Amount(100), approval_mode: ApprovalMode::ExactCandidate, maximum_successful_payments: 1 },
        purpose: OperationPurpose::Settlement,
        external_reference: format!("ref-{n}"),
        proposer_credential_id: CredentialId::unchecked("cred-proposer"),
        created_at: UnixSeconds(T0),
    }
}

fn evm_claims(nonce: u64, amount: u128, fee: u128) -> ResourceClaims {
    ResourceClaims {
        resources: vec![NativeResource::EvmNonce { network_id: net(), sender: Bytes(vec![0xcc; 20]), nonce }],
        asset_outflows: vec![AssetOutflow { asset_id: usdc(), amount_base_units: Amount(amount) }],
        native_fees: vec![NativeFee { network_id: net(), amount_base_units: Amount(fee) }],
    }
}

fn solana_claims(blockhash: u8, amount: u128) -> ResourceClaims {
    let sol = NetworkId::unchecked("solana-devnet");
    ResourceClaims {
        resources: vec![NativeResource::SolanaBlockhash { network_id: sol.clone(), fee_payer: Bytes(vec![1; 32]), blockhash: Bytes(vec![blockhash; 32]) }],
        asset_outflows: vec![AssetOutflow { asset_id: usdc(), amount_base_units: Amount(amount) }],
        native_fees: vec![NativeFee { network_id: sol, amount_base_units: Amount(50) }],
    }
}

struct Env {
    clock: Arc<ManualClock>,
    store: Arc<InMemoryAuthorityStore>,
    auth: Authority<InMemoryAuthorityStore>,
}

fn setup_with(store: InMemoryAuthorityStore) -> Env {
    let clock = Arc::new(ManualClock::new(T0));
    let store = Arc::new(store);
    let auth = Authority::open(store.clone(), 0, config(), authority_key(), clock.clone()).unwrap();
    auth.set_policy(&policy(1, &[1, 2])).unwrap();
    Env { clock, store, auth }
}

fn setup() -> Env {
    setup_with(InMemoryAuthorityStore::new())
}

impl Env {
    fn register(&self, n: u32) -> RegisteredIntent {
        let i = intent(n);
        self.auth
            .register_intent(
                &i,
                intent_hash(&i).unwrap(),
                IdempotencyKey { institution_id: inst(), route: "POST /v1/intents".into(), key: format!("idem-{n}") },
            )
            .unwrap()
    }

    fn request(&self, reg: &RegisteredIntent, cand: &str, rev: u32, claims: ResourceClaims) -> ReserveRequest {
        let (epoch, hash) = self.auth.current_policy().unwrap();
        ReserveRequest {
            family_id: reg.operation_family_id.clone(),
            candidate_id: CandidateId::unchecked(cand),
            candidate_revision: rev,
            vault_id: vault(),
            intent_id: reg.intent_id.clone(),
            policy_epoch: epoch,
            policy_hash: hash,
            exposure_limits: claims.asset_outflows.iter().map(|o| (o.asset_id.clone(), rule().rolling_limits[0].clone())).collect(),
            claims,
            grants: vec![],
            envelope_body_hash: oic_canonical_encoding::sha256(format!("env:{cand}:{rev}").as_bytes()),
            signer_session_id: SigningSessionId::unchecked(format!("sess-{cand}-{rev}")),
            issuance_deadline: UnixSeconds(self.clock.now().0 + 600),
            policy_decision: Decision::Allow { rule_id: "r-ops".into() },
        }
    }

    fn release_req(&self, req: &ReserveRequest) -> ReleaseRequest {
        ReleaseRequest {
            reservation_id: reservation_id_for(&req.family_id, &req.candidate_id, req.candidate_revision).unwrap(),
            reservation_version: 1,
            envelope_body_hash: req.envelope_body_hash,
            signer_session_id: req.signer_session_id.clone(),
            expected_policy_epoch: req.policy_epoch,
            freshness: FreshnessContext { now: self.clock.now() },
        }
    }

    fn exposure(&self) -> Amount {
        self.auth.exposure(&vault(), &BudgetKey::Asset { asset_id: usdc() }, DAY).unwrap()
    }

    fn view(&self) -> (Amount, Amount) {
        let v = self.auth.exposure_view(&vault(), &[usdc()], &[DAY], self.clock.now()).unwrap();
        (v.windows[0].settled, v.windows[0].outstanding)
    }

    fn freeze(&self, scope: FreezeScope) -> OicResult<u64> {
        let r = responder();
        let p = FreezeProposal::new(inst(), env(), scope.clone(), r.0.clone(), "incident");
        let sig = sign_cred(&r, &p.hash().unwrap()).signature;
        self.auth.freeze(scope, r.0, "incident", &sig)
    }

    fn unfreeze(&self, scope: FreezeScope, signers: &[u8]) -> OicResult<u64> {
        let rec = self.auth.freeze_record(&scope).unwrap().expect("frozen");
        let h = UnfreezeProposal::new(inst(), env(), scope.clone(), rec.at_commit_sequence).hash().unwrap();
        let sigs: Vec<_> = signers.iter().map(|n| sign_cred(&admin(*n), &h)).collect();
        self.auth.unfreeze(scope, &sigs)
    }
}

fn code<T>(r: OicResult<T>) -> ErrorCode {
    match r {
        Ok(_) => panic!("expected an error"),
        Err(e) => e.code,
    }
}

// ---------------------------------------------------------------------------

#[test]
fn keyless_transition_replays_canonical_commands_and_orders_freeze_against_release() {
    let e = setup();
    let registered = e.register(91);
    let request = e.request(&registered, "pure-candidate", 3, evm_claims(17, 373, 29));
    let initial = e.store.snapshot();
    let command = AuthorityCommand::Reserve { request: request.clone() };
    let encoded = oic_canonical_encoding::canonical_bytes(&command).unwrap();
    let decoded: AuthorityCommand = oic_canonical_encoding::from_canonical_bytes(&encoded).unwrap();
    let first = apply(&config(), initial.clone(), command, UnixSeconds(T0 + 7)).unwrap();
    let replay = apply(&config(), initial.clone(), decoded, UnixSeconds(T0 + 7)).unwrap();
    assert_eq!(first, replay);
    let (reserved, result, events) = first;
    let AuthorityOutput::Reserved { reservation, receipt } = result else { panic!("reserve output") };
    assert_eq!(reservation.created_at, UnixSeconds(T0 + 7), "only the explicit time enters the transition");
    assert_eq!(receipt.issued_at, UnixSeconds(T0 + 7));
    assert_eq!(receipt.envelope_body_hash, request.envelope_body_hash);
    assert_eq!(receipt.signer_session_id, request.signer_session_id);
    assert_eq!(reserved.outstanding(&vault(), &BudgetKey::Asset { asset_id: usdc() }), Some(Amount(373)));
    assert_eq!(events, vec![AuthorityEvent::Reserved { reservation_id: reservation.reservation_id.clone(), commit_sequence: initial.commit_sequence + 1 }]);
    assert_eq!(e.store.snapshot(), initial, "pure application does not touch the source store");

    let responder = responder();
    let proposal = FreezeProposal::new(inst(), env(), FreezeScope::Global, responder.0.clone(), "incident");
    let signature = sign_cred(&responder, &proposal.hash().unwrap()).signature;
    let freeze = AuthorityCommand::Freeze { scope: FreezeScope::Global, by: responder.0, reason: "incident".into(), signature };
    let release = AuthorityCommand::Release { request: e.release_req(&request) };
    let (frozen, _, _) = apply(&config(), reserved.clone(), freeze.clone(), UnixSeconds(T0 + 8)).unwrap();
    assert_eq!(code(apply(&config(), frozen, release.clone(), UnixSeconds(T0 + 9))), ErrorCode::Frozen);

    let (released, output, _) = apply(&config(), reserved, release.clone(), UnixSeconds(T0 + 8)).unwrap();
    let AuthorityOutput::Released { receipt, issuance } = output else { panic!("release output") };
    assert_eq!(receipt.expires_at, UnixSeconds(T0 + 68));
    assert_eq!(issuance.committed_at, UnixSeconds(T0 + 8));
    assert_eq!(issuance.commit_sequence, initial.commit_sequence + 2);
    let (frozen_after, _, _) = apply(&config(), released, freeze, UnixSeconds(T0 + 9)).unwrap();
    assert_eq!(frozen_after.issuance.len(), 1);
    assert_eq!(frozen_after.outstanding(&vault(), &BudgetKey::Asset { asset_id: usdc() }), Some(Amount(373)));
    let (repeated, output, events) = apply(&config(), frozen_after.clone(), release, UnixSeconds(T0 + 10)).unwrap();
    let AuthorityOutput::Released { issuance: repeated_issuance, .. } = output else { panic!("idempotent release output") };
    assert_eq!(repeated_issuance, issuance, "a later freeze cannot erase committed issuance");
    assert_eq!(repeated, frozen_after);
    assert!(events.is_empty());
}

#[test]
fn reserve_release_receipts_verify() {
    let e = setup();
    let reg = e.register(1);
    let req = e.request(&reg, "c1", 1, evm_claims(0, 400, 50));
    let (res, receipt) = e.auth.reserve(req.clone()).unwrap();
    let pk = e.auth.verifying_key();
    let mut exp = ReceiptExpectation {
        kind: ReceiptKind::Reserved,
        envelope_body_hash: req.envelope_body_hash,
        signer_session_id: req.signer_session_id.clone(),
        candidate_id: req.candidate_id.clone(),
        candidate_revision: 1,
        now: e.clock.now(),
        policy_epoch: Epoch(1),
    };
    verify_receipt(&receipt, &pk, &exp).unwrap();
    assert_eq!(res.reservation_id, reservation_id_for(&reg.operation_family_id, &req.candidate_id, 1).unwrap());

    let (rel, iss) = e.auth.release(e.release_req(&req)).unwrap();
    exp.kind = ReceiptKind::Release;
    verify_receipt(&rel, &pk, &exp).unwrap();
    assert_eq!(rel.body.commit_sequence, iss.commit_sequence);
    assert_eq!(e.auth.family(&reg.operation_family_id).unwrap().lifecycle, LifecycleState::IssuanceCommitted);

    // binding failures
    let mut wrong = exp.clone();
    wrong.envelope_body_hash = Hash32([9; 32]);
    assert_eq!(code(verify_receipt(&rel, &pk, &wrong)), ErrorCode::ScopeMismatch);
    let mut wrong = exp.clone();
    wrong.signer_session_id = SigningSessionId::unchecked("other");
    assert_eq!(code(verify_receipt(&rel, &pk, &wrong)), ErrorCode::ScopeMismatch);
    let mut wrong = exp.clone();
    wrong.kind = ReceiptKind::Reserved;
    assert_eq!(code(verify_receipt(&rel, &pk, &wrong)), ErrorCode::ScopeMismatch);
    let mut wrong = exp.clone();
    wrong.policy_epoch = Epoch(2);
    assert_eq!(code(verify_receipt(&rel, &pk, &wrong)), ErrorCode::StalePolicy);
    // release receipts are short-lived: valid until issued_at + 60, exclusive
    let mut later = exp.clone();
    later.now = UnixSeconds(rel.body.issued_at.0 + 59);
    verify_receipt(&rel, &pk, &later).unwrap();
    later.now = UnixSeconds(rel.body.issued_at.0 + 60);
    assert_eq!(code(verify_receipt(&rel, &pk, &later)), ErrorCode::ScopeMismatch);
    // tampered body / wrong key
    let mut tampered = rel.clone();
    tampered.body.commit_sequence += 1;
    assert_eq!(code(verify_receipt(&tampered, &pk, &exp)), ErrorCode::InvalidSignature);
    assert_eq!(code(verify_receipt(&rel, &SigningKey::from_bytes(&[1; 32]).verifying_key(), &exp)), ErrorCode::InvalidSignature);
}

#[test]
fn a07_duplicate_request_after_lost_response() {
    let e = setup();
    let i = intent(1);
    let key = IdempotencyKey { institution_id: inst(), route: "POST /v1/intents".into(), key: "k-1".into() };
    let a = e.auth.register_intent(&i, intent_hash(&i).unwrap(), key.clone()).unwrap();
    let b = e.auth.register_intent(&i, intent_hash(&i).unwrap(), key.clone()).unwrap();
    assert!(a.created && !b.created);
    assert_eq!(a.intent_id, b.intent_id);
    assert_eq!(a.operation_family_id, b.operation_family_id);
    assert_eq!(e.store.snapshot().families.len(), 1);

    // same key, different body
    let mut changed = intent(1);
    changed.external_reference = "different".into();
    assert_eq!(code(e.auth.register_intent(&changed, intent_hash(&changed).unwrap(), key.clone())), ErrorCode::Conflict);
    // different key, same intent id, different body
    let key2 = IdempotencyKey { key: "k-2".into(), ..key.clone() };
    assert_eq!(code(e.auth.register_intent(&changed, intent_hash(&changed).unwrap(), key2.clone())), ErrorCode::Conflict);
    // claimed hash must match the canonical body
    assert_eq!(code(e.auth.register_intent(&i, Hash32([1; 32]), key2)), ErrorCode::InvalidRequest);

    // idempotent reserve and release: no extra exposure, same issuance
    let req = e.request(&a, "c1", 1, evm_claims(0, 300, 10));
    let (r1, _) = e.auth.reserve(req.clone()).unwrap();
    let (r2, _) = e.auth.reserve(req.clone()).unwrap();
    assert_eq!(r1, r2);
    assert_eq!(e.exposure(), Amount(300));
    let (_, i1) = e.auth.release(e.release_req(&req)).unwrap();
    let (rc2, i2) = e.auth.release(e.release_req(&req)).unwrap();
    assert_eq!(i1, i2);
    assert_eq!(rc2.body.commit_sequence, i1.commit_sequence);
    assert_eq!(e.store.snapshot().issuance.len(), 1);
    assert_eq!(e.exposure(), Amount(300));
    // same reservation, different session -> conflict
    let mut other = e.release_req(&req);
    other.signer_session_id = SigningSessionId::unchecked("sess-attacker");
    assert_eq!(code(e.auth.release(other)), ErrorCode::Conflict);
    let mut other = e.release_req(&req);
    other.envelope_body_hash = Hash32([3; 32]);
    assert_eq!(code(e.auth.release(other)), ErrorCode::Conflict);
    // reserve of same candidate revision with different content -> conflict
    let mut changed_req = req.clone();
    changed_req.claims = evm_claims(0, 301, 10);
    changed_req.exposure_limits = vec![(usdc(), rule().rolling_limits[0].clone())];
    assert_eq!(code(e.auth.reserve(changed_req)), ErrorCode::Conflict);
}

#[test]
fn a08_concurrent_reserves_cannot_overspend() {
    let e = Arc::new(setup());
    let mut regs = Vec::new();
    for n in 0..80 {
        regs.push(e.register(n));
    }
    let regs = Arc::new(regs);
    let mut handles = Vec::new();
    for t in 0..8u32 {
        let e = e.clone();
        let regs = regs.clone();
        handles.push(std::thread::spawn(move || {
            let mut ok = 0u32;
            for k in 0..10u32 {
                let n = (t * 10 + k) as usize;
                let req = e.request(&regs[n], &format!("cand-{n}"), 1, evm_claims(n as u64, 150, 1));
                match e.auth.reserve(req) {
                    Ok(_) => ok += 1,
                    Err(err) => assert_eq!(err.code, ErrorCode::BudgetExceeded, "{err}"),
                }
            }
            ok
        }));
    }
    let total: u32 = handles.into_iter().map(|h| h.join().unwrap()).sum();
    assert_eq!(total, 6, "6 × 15% fits in 100%, a 7th does not");
    assert!(e.exposure().0 <= LIMIT);
    assert_eq!(e.exposure(), Amount(900));
}

#[test]
fn a09_split_views_cannot_both_hold_the_nonce() {
    let e = setup();
    let f1 = e.register(1);
    let f2 = e.register(2);
    // A+C were shown family 1, B+C family 2, both spending (sender, nonce 7).
    e.auth.reserve(e.request(&f1, "c-a", 1, evm_claims(7, 100, 1))).unwrap();
    assert_eq!(code(e.auth.reserve(e.request(&f2, "c-b", 1, evm_claims(7, 100, 1)))), ErrorCode::ResourceConflict);
    // a candidate cannot be re-filed under another family
    assert_eq!(code(e.auth.reserve(e.request(&f2, "c-a", 2, evm_claims(8, 100, 1)))), ErrorCode::Conflict);

    // same family, *different* nonces: both may execute, so exposure is summed
    // and the second may not be released once the first is possibly issued.
    let f3 = e.register(3);
    let r1 = e.request(&f3, "c-x", 1, evm_claims(20, 300, 1));
    let r2 = e.request(&f3, "c-y", 1, evm_claims(21, 300, 1));
    e.auth.reserve(r1.clone()).unwrap();
    e.auth.reserve(r2.clone()).unwrap();
    assert_eq!(e.exposure(), Amount(700));
    e.auth.release(e.release_req(&r1)).unwrap();
    assert_eq!(code(e.auth.release(e.release_req(&r2))), ErrorCode::IssuanceUncertain);
}

#[test]
fn a10_authority_unavailable_fails_closed_without_partial_writes() {
    let fail = Arc::new(AtomicBool::new(false));
    let f = fail.clone();
    let store = InMemoryAuthorityStore::new().with_persist_hook(Box::new(move |_st| {
        if f.load(Ordering::SeqCst) {
            Err(OicError::new(ErrorCode::AuthorityUnavailable, "replica quorum unreachable"))
        } else {
            Ok(())
        }
    }));
    let e = setup_with(store);
    let reg = e.register(1);
    let ok = e.request(&reg, "c0", 1, evm_claims(0, 100, 1));
    e.auth.reserve(ok.clone()).unwrap();
    let before = e.store.snapshot();
    fail.store(true, Ordering::SeqCst);
    let reg2 = RegisteredIntent { intent_id: reg.intent_id.clone(), operation_family_id: reg.operation_family_id.clone(), created: false };
    assert_eq!(code(e.auth.reserve(e.request(&reg2, "c1", 1, evm_claims(1, 100, 1)))), ErrorCode::AuthorityUnavailable);
    assert_eq!(code(e.auth.release(e.release_req(&ok))), ErrorCode::AuthorityUnavailable);
    assert_eq!(e.store.snapshot(), before, "nothing partially persisted");
    fail.store(false, Ordering::SeqCst);
    e.auth.release(e.release_req(&ok)).unwrap();
}

#[test]
fn a14_old_policy_epoch_rejected_everywhere() {
    let e = setup();
    let reg = e.register(1);
    let old = e.request(&reg, "c1", 1, evm_claims(0, 100, 1));
    e.auth.reserve(old.clone()).unwrap();
    e.auth.set_policy(&policy(2, &[2, 3])).unwrap();
    // a reservation made under epoch 1 cannot be released under epoch 2
    let mut rel = e.release_req(&old);
    assert_eq!(code(e.auth.release(rel.clone())), ErrorCode::StalePolicy);
    rel.expected_policy_epoch = Epoch(2);
    assert_eq!(code(e.auth.release(rel)), ErrorCode::StalePolicy);
    // a new request presenting the old epoch is refused
    let mut stale = e.request(&reg, "c2", 1, evm_claims(1, 100, 1));
    stale.policy_epoch = Epoch(1);
    stale.policy_hash = policy_hash(&policy(1, &[])).unwrap();
    assert_eq!(code(e.auth.reserve(stale)), ErrorCode::StalePolicy);
    // re-activating the old (validly signed) bundle is a rollback
    assert_eq!(code(e.auth.set_policy(&policy(1, &[1, 2]))), ErrorCode::StalePolicy);
    assert_eq!(code(e.auth.set_policy(&policy(2, &[1, 2]))), ErrorCode::StalePolicy);
}

#[test]
fn a15_single_admin_cannot_change_policy_or_unfreeze() {
    let e = setup();
    assert_eq!(code(e.auth.set_policy(&policy(2, &[1]))), ErrorCode::InvalidSignature);
    assert_eq!(code(e.auth.set_policy(&policy(2, &[1, 1]))), ErrorCode::InvalidSignature);
    let mut forged = policy(2, &[1, 2]);
    forged.rules[0].rolling_limits[0].max_outflow_base_units = Amount(1_000_000);
    assert_eq!(code(e.auth.set_policy(&forged)), ErrorCode::InvalidSignature);
    e.freeze(FreezeScope::Global).unwrap();
    assert_eq!(code(e.unfreeze(FreezeScope::Global, &[3])), ErrorCode::InvalidSignature);
    e.unfreeze(FreezeScope::Global, &[1, 3]).unwrap();
    // a non-responder cannot freeze
    let a = admin(1);
    let p = FreezeProposal::new(inst(), env(), FreezeScope::Global, a.0.clone(), "x");
    let sig = sign_cred(&a, &p.hash().unwrap()).signature;
    assert_eq!(code(e.auth.freeze(FreezeScope::Global, a.0, "x", &sig)), ErrorCode::InvalidSignature);
}

#[test]
fn a16_freeze_races_release_with_ordered_result() {
    let e = setup();
    let f1 = e.register(1);
    let f2 = e.register(2);
    let r1 = e.request(&f1, "c1", 1, evm_claims(1, 200, 1));
    let r2 = e.request(&f2, "c2", 1, evm_claims(2, 200, 1));
    e.auth.reserve(r1.clone()).unwrap();
    e.auth.reserve(r2.clone()).unwrap();
    let (_, iss1) = e.auth.release(e.release_req(&r1)).unwrap();
    let freeze_seq = e.freeze(FreezeScope::Global).unwrap();
    assert!(iss1.commit_sequence < freeze_seq);
    // after the commit point: no new release, no new reservation
    assert_eq!(code(e.auth.release(e.release_req(&r2))), ErrorCode::Frozen);
    let f3 = e.register(3);
    assert_eq!(code(e.auth.reserve(e.request(&f3, "c3", 1, evm_claims(3, 10, 1)))), ErrorCode::Frozen);
    // prior release identified and retained; no false revocation
    let prior = e.auth.releases_before(freeze_seq).unwrap();
    assert_eq!(prior, vec![iss1.clone()]);
    let rid1 = reservation_id_for(&f1.operation_family_id, &r1.candidate_id, 1).unwrap();
    assert!(matches!(e.auth.reservation(&rid1).unwrap().state, ReservationState::Released { .. }));
    assert_eq!(e.exposure(), Amount(400));
    // the already committed release can still be re-fetched for its own session
    let (_, again) = e.auth.release(e.release_req(&r1)).unwrap();
    assert_eq!(again, iss1);
    // unfreeze needs quorum; then issuance resumes for fresh reservations.
    e.unfreeze(FreezeScope::Global, &[1, 2]).unwrap();
    // A reservation from before the freeze is not released: signers refuse a
    // release from another freeze epoch, so committing it would strand the
    // payment as possibly issued. It aborts cleanly and is reserved again.
    let err = e.auth.release(e.release_req(&r2)).unwrap_err();
    assert_eq!(err.code, ErrorCode::Frozen);
    assert!(err.detail.contains("reserve again"), "{}", err.detail);
    let rid2 = reservation_id_for(&f2.operation_family_id, &r2.candidate_id, 1).unwrap();
    e.auth.abort_before_issuance(&rid2).unwrap();
    assert_eq!(e.exposure(), Amount(200));
    let r2_again = e.request(&f2, "c2", 2, evm_claims(2, 200, 1));
    let (reserved, _) = e.auth.reserve(r2_again.clone()).unwrap();
    assert_eq!(reserved.candidate_revision, 2);
    let (_, iss2) = e.auth.release(e.release_req(&r2_again)).unwrap();
    assert!(iss2.commit_sequence > freeze_seq);
}

/// The freeze epoch is one counter for every scope, so even a freeze of
/// another vault makes a pending release fail closed before issuance.
#[test]
fn any_freeze_after_reservation_aborts_release_before_issuance() {
    let e = setup();
    let f1 = e.register(1);
    let r1 = e.request(&f1, "c1", 1, evm_claims(1, 200, 1));
    e.auth.reserve(r1.clone()).unwrap();
    e.freeze(FreezeScope::Vault { vault_id: VaultId::unchecked("vault-other") }).unwrap();
    assert_eq!(code(e.auth.release(e.release_req(&r1))), ErrorCode::Frozen);
    let rid = reservation_id_for(&f1.operation_family_id, &r1.candidate_id, 1).unwrap();
    assert!(matches!(e.auth.reservation(&rid).unwrap().state, ReservationState::Reserved), "nothing was issued");
    e.auth.abort_before_issuance(&rid).unwrap();
    assert_eq!(e.exposure(), Amount(0));
    // A reservation made after the freeze carries the new epoch and releases.
    let r1_again = e.request(&f1, "c1", 2, evm_claims(1, 200, 1));
    let (_, receipt) = e.auth.reserve(r1_again.clone()).unwrap();
    let (release, _) = e.auth.release(e.release_req(&r1_again)).unwrap();
    assert_eq!(receipt.body.freeze_epoch, release.body.freeze_epoch);
}

#[test]
fn vault_freeze_is_scoped_and_unfreeze_binds_the_freeze() {
    let e = setup();
    let f1 = e.register(1);
    let scope = FreezeScope::Vault { vault_id: vault() };
    let first = e.auth.freeze_record(&scope).unwrap();
    assert!(first.is_none());
    e.freeze(scope.clone()).unwrap();
    assert_eq!(code(e.auth.reserve(e.request(&f1, "c1", 1, evm_claims(1, 10, 1)))), ErrorCode::Frozen);
    // an unfreeze approval for an earlier freeze does not lift a later one
    let old_rec = e.auth.freeze_record(&scope).unwrap().unwrap();
    let h_old = UnfreezeProposal::new(inst(), env(), scope.clone(), old_rec.at_commit_sequence).hash().unwrap();
    let old_sigs = vec![sign_cred(&admin(1), &h_old), sign_cred(&admin(2), &h_old)];
    e.auth.unfreeze(scope.clone(), &old_sigs).unwrap();
    e.freeze(scope.clone()).unwrap();
    assert_eq!(code(e.auth.unfreeze(scope.clone(), &old_sigs)), ErrorCode::InvalidSignature);
    e.unfreeze(scope, &[2, 3]).unwrap();
    e.auth.reserve(e.request(&f1, "c1", 1, evm_claims(1, 10, 1))).unwrap();
}

#[test]
fn a17_approval_expiry_after_issuance_keeps_exposure() {
    let e = setup();
    let f1 = e.register(1);
    let f2 = e.register(2);
    let issued = e.request(&f1, "c1", 1, evm_claims(1, 300, 1));
    let pending = e.request(&f2, "c2", 1, evm_claims(2, 200, 1));
    e.auth.reserve(issued.clone()).unwrap();
    e.auth.reserve(pending.clone()).unwrap();
    e.auth.release(e.release_req(&issued)).unwrap();
    let rid_issued = reservation_id_for(&f1.operation_family_id, &issued.candidate_id, 1).unwrap();
    let rid_pending = reservation_id_for(&f2.operation_family_id, &pending.candidate_id, 1).unwrap();
    assert_eq!(code(e.auth.approval_expired(&rid_pending)), ErrorCode::InvalidRequest, "deadline not yet passed");
    e.clock.advance(601);
    let aborted = e.auth.expire_approvals().unwrap();
    assert_eq!(aborted, vec![rid_pending.clone()]);
    assert_eq!(e.exposure(), Amount(300), "possibly issued exposure retained");
    assert_eq!(code(e.auth.approval_expired(&rid_issued)), ErrorCode::IssuanceUncertain);
    assert_eq!(code(e.auth.abort_before_issuance(&rid_issued)), ErrorCode::IssuanceUncertain);
    assert!(matches!(e.auth.reservation(&rid_issued).unwrap().state, ReservationState::Released { .. }));
    assert_eq!(e.auth.family(&f2.operation_family_id).unwrap().lifecycle, LifecycleState::ApprovalExpired);
    // the expired reservation's nonce is free again
    let f3 = e.register(3);
    e.auth.reserve(e.request(&f3, "c3", 1, evm_claims(2, 100, 1))).unwrap();
    // a reserved-but-unreleased candidate past its deadline cannot be released
    let f4 = e.register(4);
    let late = e.request(&f4, "c4", 1, evm_claims(4, 10, 1));
    e.auth.reserve(late.clone()).unwrap();
    e.clock.advance(601);
    let mut rel = e.release_req(&late);
    rel.freshness = FreshnessContext { now: e.clock.now() };
    assert_eq!(code(e.auth.release(rel)), ErrorCode::PolicyDenied);
}

#[test]
fn a36_outstanding_exposure_survives_window_reset() {
    let e = setup();
    let f1 = e.register(1);
    let r1 = e.request(&f1, "c1", 1, evm_claims(1, 900, 10));
    e.auth.reserve(r1.clone()).unwrap();
    e.auth.release(e.release_req(&r1)).unwrap();
    e.clock.advance(2 * DAY);
    assert_eq!(e.view(), (Amount(0), Amount(900)), "outstanding never expires by time");
    let f2 = e.register(2);
    let r2 = e.request(&f2, "c2", 1, evm_claims(2, 200, 10));
    assert_eq!(code(e.auth.reserve(r2.clone())), ErrorCode::BudgetExceeded);
    // finalization moves outstanding to settled without double charging
    assert_eq!(
        e.auth
            .record_observation(
                &f1.operation_family_id,
                &r1.candidate_id,
                ChainObservation::Finalized { l2_settlement: None,
                    tx_id: ChainTxId::unchecked("0xabc"),
                    state: StateReference { height: 10, hash: Bytes(vec![1; 32]), commitment: "finalized".into() },
                    execution_success: true,
                    fee_paid: Amount(7),
                    effects_hash: Hash32([0; 32]),
                }
            )
            .unwrap(),
        LifecycleState::FinalizedSuccess
    );
    assert_eq!(e.view(), (Amount(900), Amount(0)));
    assert_eq!(e.auth.exposure(&vault(), &BudgetKey::NativeFee { network_id: net() }, DAY).unwrap(), Amount(7));
    assert_eq!(code(e.auth.reserve(r2.clone())), ErrorCode::BudgetExceeded);
    // the settled debit rolls out of the window exactly one window later
    e.clock.advance(DAY - 1);
    assert_eq!(code(e.auth.reserve(e.request(&f2, "c2", 1, evm_claims(2, 200, 10)))), ErrorCode::BudgetExceeded);
    e.clock.advance(1);
    assert_eq!(e.view(), (Amount(0), Amount(0)));
    e.auth.reserve(e.request(&f2, "c2", 1, evm_claims(2, 200, 10))).unwrap();
}

#[test]
fn finalized_failure_settles_fee_only() {
    let e = setup();
    let f1 = e.register(1);
    let r1 = e.request(&f1, "c1", 1, evm_claims(1, 500, 30));
    e.auth.reserve(r1.clone()).unwrap();
    e.auth.release(e.release_req(&r1)).unwrap();
    let obs = ChainObservation::Finalized { l2_settlement: None,
        tx_id: ChainTxId::unchecked("0x1"),
        state: StateReference { height: 1, hash: Bytes(vec![1; 32]), commitment: "finalized".into() },
        execution_success: false,
        fee_paid: Amount(21),
        effects_hash: Hash32::ZERO,
    };
    assert_eq!(e.auth.record_observation(&f1.operation_family_id, &r1.candidate_id, obs.clone()).unwrap(), LifecycleState::FinalizedFailure);
    assert_eq!(e.view(), (Amount(0), Amount(0)));
    assert_eq!(e.auth.exposure(&vault(), &BudgetKey::NativeFee { network_id: net() }, DAY).unwrap(), Amount(21));
    // repeated identical evidence is idempotent; contradicting evidence conflicts
    e.auth.record_observation(&f1.operation_family_id, &r1.candidate_id, obs).unwrap();
    let contra = ChainObservation::Finalized { l2_settlement: None,
        tx_id: ChainTxId::unchecked("0x1"),
        state: StateReference { height: 1, hash: Bytes(vec![1; 32]), commitment: "finalized".into() },
        execution_success: true,
        fee_paid: Amount(21),
        effects_hash: Hash32::ZERO,
    };
    assert_eq!(code(e.auth.record_observation(&f1.operation_family_id, &r1.candidate_id, contra)), ErrorCode::Conflict);
    // the nonce lock is released
    assert!(e.store.snapshot().resource_locks.is_empty());
}

#[test]
fn reorg_and_invalidation() {
    let e = setup();
    let f1 = e.register(1);
    let r1 = e.request(&f1, "c1", 1, evm_claims(1, 500, 30));
    e.auth.reserve(r1.clone()).unwrap();
    e.auth.release(e.release_req(&r1)).unwrap();
    let st = StateReference { height: 5, hash: Bytes(vec![5; 32]), commitment: "latest".into() };
    let fam = &f1.operation_family_id;
    assert_eq!(
        e.auth
            .record_observation(
                fam,
                &r1.candidate_id,
                ChainObservation::Submitted { tx_id: ChainTxId::unchecked("t"), source: EvidenceSourceId::unchecked("node"), at: e.clock.now() }
            )
            .unwrap(),
        LifecycleState::Submitted
    );
    assert_eq!(
        e.auth
            .record_observation(
                fam,
                &r1.candidate_id,
                ChainObservation::Included { l2_settlement: None, tx_id: ChainTxId::unchecked("t"), state: st.clone(), execution_success: true, fee_paid: Amount(1) }
            )
            .unwrap(),
        LifecycleState::Included
    );
    assert_eq!(
        e.auth.record_observation(fam, &r1.candidate_id, ChainObservation::Reorged { tx_id: ChainTxId::unchecked("t"), previous_state: st.clone() }).unwrap(),
        LifecycleState::Reorged
    );
    assert_eq!(e.view(), (Amount(0), Amount(500)), "reorg retains exposure");
    // conflicting evidence quarantines; nothing is released
    e.auth.record_observation(fam, &r1.candidate_id, ChainObservation::Conflict { sources: vec![], detail: "split".into() }).unwrap();
    assert!(e.auth.family(fam).unwrap().quarantined);
    assert_eq!(e.view(), (Amount(0), Amount(500)));
    // definitive invalidation releases exposure and the nonce
    assert_eq!(
        e.auth
            .record_observation(
                fam,
                &r1.candidate_id,
                ChainObservation::DefinitivelyInvalidated { reason: "nonce consumed by other tx".into(), state: st.clone() }
            )
            .unwrap(),
        LifecycleState::DefinitivelyInvalidated
    );
    assert_eq!(e.view(), (Amount(0), Amount(0)));
    let f2 = e.register(2);
    e.auth.reserve(e.request(&f2, "c2", 1, evm_claims(1, 100, 1))).unwrap();
    // observations require a possibly issued candidate
    assert_eq!(
        code(e.auth.record_observation(
            &f2.operation_family_id,
            &CandidateId::unchecked("c2"),
            ChainObservation::DefinitivelyInvalidated { reason: "x".into(), state: st.clone() }
        )),
        ErrorCode::NotFound
    );
    // reorg after finality needs manual recovery
    let f3 = e.register(3);
    let r3 = e.request(&f3, "c3", 1, evm_claims(3, 100, 1));
    e.auth.reserve(r3.clone()).unwrap();
    e.auth.release(e.release_req(&r3)).unwrap();
    e.auth
        .record_observation(
            &f3.operation_family_id,
            &r3.candidate_id,
            ChainObservation::Finalized { l2_settlement: None,
                tx_id: ChainTxId::unchecked("t3"),
                state: st.clone(),
                execution_success: true,
                fee_paid: Amount(1),
                effects_hash: Hash32::ZERO,
            },
        )
        .unwrap();
    assert_eq!(
        code(e.auth.record_observation(
            &f3.operation_family_id,
            &r3.candidate_id,
            ChainObservation::Reorged { tx_id: ChainTxId::unchecked("t3"), previous_state: st }
        )),
        ErrorCode::RecoveryRequired
    );
}

#[test]
fn abort_before_issuance_releases_locks_and_exposure() {
    let e = setup();
    let f1 = e.register(1);
    let r1 = e.request(&f1, "c1", 1, evm_claims(9, 800, 1));
    e.auth.reserve(r1.clone()).unwrap();
    let rid = reservation_id_for(&f1.operation_family_id, &r1.candidate_id, 1).unwrap();
    e.auth.abort_before_issuance(&rid).unwrap();
    assert_eq!(code(e.auth.abort_before_issuance(&rid)), ErrorCode::Conflict);
    assert_eq!(code(e.auth.release(e.release_req(&r1))), ErrorCode::Conflict);
    assert_eq!(e.exposure(), Amount(0));
    assert_eq!(e.auth.family(&f1.operation_family_id).unwrap().lifecycle, LifecycleState::AbortedBeforeIssuance);
    let f2 = e.register(2);
    e.auth.reserve(e.request(&f2, "c2", 1, evm_claims(9, 800, 1))).unwrap();
}

fn btc_claims(outpoints: &[(u8, u32)], amount: u128, fee: u128) -> ResourceClaims {
    let btc = NetworkId::unchecked("bitcoin-signet");
    ResourceClaims {
        resources: outpoints.iter().map(|(t, v)| NativeResource::BitcoinUtxo { network_id: btc.clone(), txid: Bytes(vec![*t; 32]), vout: *v }).collect(),
        asset_outflows: vec![AssetOutflow { asset_id: usdc(), amount_base_units: Amount(amount) }],
        native_fees: vec![NativeFee { network_id: btc, amount_base_units: Amount(fee) }],
    }
}

/// The owner's ruling, at the authority: once-only binding is per
/// operation. A BIP-125 fee bump of the same operation over the same input
/// set (in any order) is released while the original may be issued and is
/// charged once; the same operation over a different input set (an added,
/// dropped or swapped input) is refused while a sibling may be issued.
#[test]
fn rbf_to_a_different_input_set_is_refused_and_the_same_set_is_one_exposure() {
    let e = setup();
    let f = e.register(1);
    let orig = e.request(&f, "btc-orig", 1, btc_claims(&[(0xa1, 0), (0xb2, 3)], 600, 10));
    e.auth.reserve(orig.clone()).unwrap();
    e.auth.release(e.release_req(&orig)).unwrap();
    let rid_orig = reservation_id_for(&f.operation_family_id, &orig.candidate_id, 1).unwrap();
    // Stored as `Additive`, so an older binary still opens the snapshot;
    // the authority derives the input-set mode from the claims.
    let rec = e.auth.reservation(&rid_orig).unwrap();
    assert_eq!(rec.claim_mode, ExposureClaimMode::Additive);
    assert!(matches!(rec.effective_claim_mode(), ExposureClaimMode::MutuallyExclusiveInputSet { .. }));

    // Another input set: a superset, a subset, and a swapped input. Each
    // reserves (same-family locks) but is never released.
    for (n, set) in [vec![(0xa1, 0), (0xb2, 3), (0xc3, 1)], vec![(0xa1, 0)], vec![(0xa1, 0), (0xc3, 1)]].iter().enumerate() {
        let other = e.request(&f, &format!("btc-other-{n}"), 1, btc_claims(set, 300, 20));
        e.auth.reserve(other.clone()).unwrap();
        assert_eq!(code(e.auth.release(e.release_req(&other))), ErrorCode::IssuanceUncertain, "input set {set:?}");
        e.auth.abort_before_issuance(&reservation_id_for(&f.operation_family_id, &other.candidate_id, 1).unwrap()).unwrap();
    }

    // The same set, listed in another order, with a higher fee: released.
    let bump = e.request(&f, "btc-bump", 1, btc_claims(&[(0xb2, 3), (0xa1, 0)], 600, 30));
    e.auth.reserve(bump.clone()).unwrap();
    e.auth.release(e.release_req(&bump)).unwrap();
    assert_eq!(e.exposure(), Amount(600), "max(600, 600), not 1200");
    assert_eq!(e.auth.exposure(&vault(), &BudgetKey::NativeFee { network_id: NetworkId::unchecked("bitcoin-signet") }, DAY).unwrap(), Amount(30));
    // Another family cannot spend those inputs.
    let g = e.register(2);
    assert_eq!(code(e.auth.reserve(e.request(&g, "btc-g", 1, btc_claims(&[(0xa1, 0)], 1, 1)))), ErrorCode::ResourceConflict);
    // A bump under a possibly issued sibling's candidate id (a higher
    // revision) is refused: settlement finds the issued candidate by id.
    let reused = e.request(&f, "btc-orig", 2, btc_claims(&[(0xa1, 0), (0xb2, 3)], 600, 40));
    e.auth.reserve(reused.clone()).unwrap();
    assert_eq!(code(e.auth.release(e.release_req(&reused))), ErrorCode::Conflict);
    e.auth.abort_before_issuance(&reservation_id_for(&f.operation_family_id, &reused.candidate_id, 2).unwrap()).unwrap();

    // The bump confirms: the original can never confirm, and the inputs are free.
    e.auth
        .record_observation(
            &f.operation_family_id,
            &bump.candidate_id,
            ChainObservation::Finalized { l2_settlement: None,
                tx_id: ChainTxId::unchecked("bump"),
                state: StateReference { height: 2, hash: Bytes(vec![2; 32]), commitment: "finalized".into() },
                execution_success: true,
                fee_paid: Amount(30),
                effects_hash: Hash32::ZERO,
            },
        )
        .unwrap();
    assert!(matches!(e.auth.reservation(&rid_orig).unwrap().state, ReservationState::Invalidated { issuance_id: Some(_) }));
    assert_eq!(e.view(), (Amount(600), Amount(0)));
    assert!(e.store.snapshot().resource_locks.is_empty());
}

/// Review finding on #80: a Bitcoin reservation persisted before
/// `MutuallyExclusiveInputSet` existed carries `Additive`. After the
/// upgrade its fee bump over the same inputs is still released and charged
/// once, because the authority derives the mode from the claims.
#[test]
fn rbf_of_a_bitcoin_reservation_stored_before_the_upgrade_is_released() {
    let e = setup();
    let f = e.register(1);
    let orig = e.request(&f, "btc-legacy", 1, btc_claims(&[(0xa1, 0)], 600, 10));
    e.auth.reserve(orig.clone()).unwrap();
    e.auth.release(e.release_req(&orig)).unwrap();
    let rid_orig = reservation_id_for(&f.operation_family_id, &orig.candidate_id, 1).unwrap();
    // The state as the previous release persisted it.
    let mut state = e.store.snapshot();
    state.reservations.get_mut(&rid_orig).unwrap().claim_mode = ExposureClaimMode::Additive;
    let store = Arc::new(InMemoryAuthorityStore::from_state(state));
    let auth = Authority::open(store, e.auth.fence_token(), config(), authority_key(), e.clock.clone()).unwrap();
    let e = Env { clock: e.clock.clone(), store: Arc::new(InMemoryAuthorityStore::new()), auth };
    let bump = e.request(&f, "btc-legacy-bump", 1, btc_claims(&[(0xa1, 0)], 600, 30));
    e.auth.reserve(bump.clone()).unwrap();
    e.auth.release(e.release_req(&bump)).unwrap();
    assert_eq!(e.exposure(), Amount(600), "max(600, 600), not 1200");
}

#[test]
fn evm_nonce_replacements_reserve_max_not_sum() {
    let e = setup();
    let f = e.register(1);
    let orig = e.request(&f, "c-orig", 1, evm_claims(5, 600, 10));
    let bump = e.request(&f, "c-bump", 1, evm_claims(5, 700, 20));
    e.auth.reserve(orig.clone()).unwrap();
    e.auth.release(e.release_req(&orig)).unwrap();
    e.auth.reserve(bump.clone()).unwrap();
    assert_eq!(e.exposure(), Amount(700), "max(600, 700), not 1300");
    assert_eq!(e.auth.exposure(&vault(), &BudgetKey::NativeFee { network_id: net() }, DAY).unwrap(), Amount(20));
    let rid_bump = reservation_id_for(&f.operation_family_id, &bump.candidate_id, 1).unwrap();
    assert!(matches!(e.auth.reservation(&rid_bump).unwrap().claim_mode, ExposureClaimMode::MutuallyExclusiveWithFamily { .. }));
    assert_eq!(e.auth.family(&f.operation_family_id).unwrap().lifecycle, LifecycleState::ReplacementPending);
    // same (sender, nonce): the replacement may be released while the original is outstanding
    e.auth.release(e.release_req(&bump)).unwrap();
    // another family cannot use the nonce
    let g = e.register(2);
    assert_eq!(code(e.auth.reserve(e.request(&g, "c-g", 1, evm_claims(5, 1, 1)))), ErrorCode::ResourceConflict);
    // replacement lands: original definitively invalid, 700 settled, nonce free
    e.auth
        .record_observation(
            &f.operation_family_id,
            &bump.candidate_id,
            ChainObservation::Finalized { l2_settlement: None,
                tx_id: ChainTxId::unchecked("0xb"),
                state: StateReference { height: 2, hash: Bytes(vec![2; 32]), commitment: "finalized".into() },
                execution_success: true,
                fee_paid: Amount(15),
                effects_hash: Hash32::ZERO,
            },
        )
        .unwrap();
    let rid_orig = reservation_id_for(&f.operation_family_id, &orig.candidate_id, 1).unwrap();
    assert!(matches!(e.auth.reservation(&rid_orig).unwrap().state, ReservationState::Invalidated { issuance_id: Some(_) }));
    assert_eq!(e.view(), (Amount(700), Amount(0)));
    assert!(e.store.snapshot().resource_locks.is_empty());
    // the family has paid: no further release in it
    let late = e.request(&f, "c-late", 1, evm_claims(6, 100, 1));
    e.auth.reserve(late.clone()).unwrap();
    assert_eq!(code(e.auth.release(e.release_req(&late))), ErrorCode::Conflict);
}

#[test]
fn replacement_exposure_view_charges_the_family_once() {
    let e = setup();
    let mut p = policy(2, &[]);
    p.rules[0].rolling_native_fee_limits = vec![ExposureLimit { window_seconds: DAY, max_outflow_base_units: Amount(100) }];
    e.auth.set_policy(&resign(p.clone(), &[1, 2])).unwrap();
    let f = e.register(1);
    let orig = e.request(&f, "c-orig", 1, evm_claims(5, 600, 10));
    e.auth.reserve(orig.clone()).unwrap();
    e.auth.release(e.release_req(&orig)).unwrap();
    let g = e.register(2);
    e.auth.reserve(e.request(&g, "c-other", 1, evm_claims(6, 100, 5))).unwrap();
    let outstanding = |v: oic_policy_kernel::ExposureView| (v.windows[0].outstanding, v.native_fee_windows[0].outstanding);
    // A new operation sees both families; a replacement in `f` sees only the
    // other one, because the kernel adds the replacement's own claim and the
    // authority charges `f`'s candidates once, at their maximum.
    let plain = e.auth.policy_exposure_view(&vault(), &p, &[usdc()], &[net()], e.clock.now()).unwrap();
    assert_eq!(outstanding(plain), (Amount(700), Amount(15)));
    let bump = e.auth.replacement_exposure_view(&vault(), &p, &[usdc()], &[net()], &f.operation_family_id, e.clock.now()).unwrap();
    assert_eq!(outstanding(bump), (Amount(100), Amount(5)));
    // That matches what reserving the replacement then charges: 100 + max(600, 600).
    e.auth.reserve(e.request(&f, "c-bump", 2, evm_claims(5, 600, 20))).unwrap();
    assert_eq!(e.exposure(), Amount(700));
}

#[test]
fn solana_rebuilt_blockhash_candidates_are_summed() {
    let e = setup();
    let f = e.register(1);
    let a = e.request(&f, "s-a", 1, solana_claims(1, 600));
    let b = e.request(&f, "s-b", 1, solana_claims(2, 700));
    e.auth.reserve(a.clone()).unwrap();
    assert_eq!(code(e.auth.reserve(b)), ErrorCode::BudgetExceeded, "600 + 700 > 1000: no exclusivity proof");
    let b_small = e.request(&f, "s-b", 1, solana_claims(2, 400));
    e.auth.reserve(b_small.clone()).unwrap();
    assert_eq!(e.exposure(), Amount(1000));
    // A23: after `a` is possibly issued, a fresh-blockhash retry cannot be released
    e.auth.release(e.release_req(&a)).unwrap();
    assert_eq!(code(e.auth.release(e.release_req(&b_small))), ErrorCode::IssuanceUncertain);
}

#[test]
fn reserve_validation_fails_closed() {
    let e = setup();
    let f = e.register(1);
    let base = e.request(&f, "c1", 1, evm_claims(1, 100, 1));

    let mut r = base.clone();
    r.policy_decision = Decision::Deny { reasons: vec![] };
    assert_eq!(code(e.auth.reserve(r)), ErrorCode::PolicyDenied);
    let mut r = base.clone();
    r.policy_decision = Decision::RequireApprovals { rule_id: "r-ops".into(), required: 1, satisfied: 0, roles: vec![], reasons: vec![] };
    assert_eq!(code(e.auth.reserve(r)), ErrorCode::ApprovalRequired);
    let mut r = base.clone();
    r.policy_decision = Decision::Allow { rule_id: "nope".into() };
    assert_eq!(code(e.auth.reserve(r)), ErrorCode::PolicyDenied);
    let mut r = base.clone();
    r.exposure_limits = vec![(usdc(), ExposureLimit { window_seconds: DAY, max_outflow_base_units: Amount(u128::MAX) })];
    assert_eq!(code(e.auth.reserve(r)), ErrorCode::InvalidRequest, "caller cannot substitute limits");
    let mut r = base.clone();
    r.claims = evm_claims(1, 1001, 1);
    assert_eq!(code(e.auth.reserve(r)), ErrorCode::PolicyDenied, "per-operation maximum");
    let mut r = base.clone();
    r.claims = evm_claims(1, 100, 101);
    assert_eq!(code(e.auth.reserve(r)), ErrorCode::PolicyDenied, "fee maximum");
    let mut r = base.clone();
    r.claims.resources.push(r.claims.resources[0].clone());
    assert_eq!(code(e.auth.reserve(r)), ErrorCode::InvalidRequest);
    let mut r = base.clone();
    r.issuance_deadline = e.clock.now();
    assert_eq!(code(e.auth.reserve(r)), ErrorCode::InvalidRequest);
    let mut r = base.clone();
    r.vault_id = VaultId::unchecked("vault-other");
    assert_eq!(code(e.auth.reserve(r)), ErrorCode::ScopeMismatch);
    let mut r = base.clone();
    r.intent_id = IntentId::unchecked("intent-unknown");
    assert_eq!(code(e.auth.reserve(r)), ErrorCode::NotFound);
    let g = e.register(2);
    let mut r = base.clone();
    r.family_id = g.operation_family_id.clone();
    assert_eq!(code(e.auth.reserve(r)), ErrorCode::Conflict);
    // grants must bind this intent
    let mut r = base.clone();
    r.grants = vec![ApprovalGrant {
        body: ApprovalGrantBody {
            grant_id: GrantId::unchecked("g"),
            institution_id: inst(),
            environment_id: env(),
            vault_id: vault(),
            intent_id: IntentId::unchecked("intent-2"),
            intent_hash: Hash32::ZERO,
            policy_id: PolicyId::unchecked("pol-1"),
            policy_epoch: Epoch(1),
            scope: GrantScope::ExactCandidate { candidate_id: CandidateId::unchecked("c1"), candidate_revision: 1, preview_hash: Hash32::ZERO },
            approver_credential_id: CredentialId::unchecked("cred-a"),
            approver_role: ApprovalRole::TreasuryApprover,
            issued_at: UnixSeconds(T0),
            expires_at: UnixSeconds(T0 + 100),
        },
        signature: SignatureBytes { scheme: SchemeId::Ed25519Pure, bytes: Bytes(vec![0; 64]) },
    }];
    assert_eq!(code(e.auth.reserve(r)), ErrorCode::ScopeMismatch);
    // nothing above changed state
    assert!(e.store.snapshot().reservations.is_empty());
    e.auth.reserve(base).unwrap();
}

#[test]
fn fencing_stale_writer_is_rejected() {
    let clock = Arc::new(ManualClock::new(T0));
    let store = Arc::new(InMemoryAuthorityStore::new());
    let first = Authority::open(store.clone(), 0, config(), authority_key(), clock.clone()).unwrap();
    first.set_policy(&policy(1, &[1, 2])).unwrap();
    let i = intent(1);
    let reg = first.register_intent(&i, intent_hash(&i).unwrap(), IdempotencyKey { institution_id: inst(), route: "r".into(), key: "k".into() }).unwrap();
    // a stale controller cannot open with an outdated expectation
    assert_eq!(code(Authority::open(store.clone(), 0, config(), authority_key(), clock.clone())), ErrorCode::AuthorityUnavailable);
    let second = Authority::open(store.clone(), first.fence_token(), config(), authority_key(), clock.clone()).unwrap();
    assert_eq!(second.fence_token(), first.fence_token() + 1);
    let before = store.snapshot();
    let i2 = intent(2);
    let e = first.register_intent(&i2, intent_hash(&i2).unwrap(), IdempotencyKey { institution_id: inst(), route: "r".into(), key: "k2".into() }).unwrap_err();
    assert_eq!(e.code, ErrorCode::AuthorityUnavailable);
    assert!(e.detail.contains("fenced"));
    assert_eq!(code(first.set_policy(&policy(2, &[1, 2]))), ErrorCode::AuthorityUnavailable);
    assert_eq!(code(first.checkpoint()), ErrorCode::AuthorityUnavailable);
    assert_eq!(code(first.exposure_view(&vault(), &[usdc()], &[DAY], clock.now())), ErrorCode::AuthorityUnavailable);
    assert_eq!(store.snapshot(), before);
    // the new writer proceeds
    let (epoch, hash) = second.current_policy().unwrap();
    let claims = evm_claims(0, 10, 1);
    second
        .reserve(ReserveRequest {
            family_id: reg.operation_family_id.clone(),
            candidate_id: CandidateId::unchecked("c"),
            candidate_revision: 1,
            vault_id: vault(),
            intent_id: reg.intent_id.clone(),
            policy_epoch: epoch,
            policy_hash: hash,
            exposure_limits: vec![(usdc(), rule().rolling_limits[0].clone())],
            claims,
            grants: vec![],
            envelope_body_hash: Hash32([1; 32]),
            signer_session_id: SigningSessionId::unchecked("s"),
            issuance_deadline: UnixSeconds(T0 + 60),
            policy_decision: Decision::Allow { rule_id: "r-ops".into() },
        })
        .unwrap();
    assert_eq!(store.snapshot().epoch, Epoch(2), "authority epoch bumped per writer generation");
}

#[test]
fn checkpoints_sign_state() {
    let e = setup();
    let f = e.register(1);
    e.auth.reserve(e.request(&f, "c1", 1, evm_claims(1, 10, 1))).unwrap();
    let cp = e.auth.checkpoint().unwrap();
    verify_checkpoint(&cp, &e.auth.verifying_key()).unwrap();
    assert_eq!(cp.body.commit_sequence, e.store.snapshot().commit_sequence);
    assert_eq!(cp.body.state_hash, state_hash(&e.store.snapshot()).unwrap());
    let mut bad = cp.clone();
    bad.body.commit_sequence -= 1;
    assert_eq!(code(verify_checkpoint(&bad, &e.auth.verifying_key())), ErrorCode::InvalidSignature);
    assert_eq!(code(verify_checkpoint(&cp, &SigningKey::from_bytes(&[3; 32]).verifying_key())), ErrorCode::InvalidSignature);
}

#[test]
fn audit_events_are_emitted_in_commit_order() {
    let clock = Arc::new(ManualClock::new(T0));
    let sink = Arc::new(MemoryAuditSink::default());
    let auth = Authority::open(Arc::new(InMemoryAuthorityStore::new()), 0, config(), authority_key(), clock).unwrap().with_audit(sink.clone());
    auth.set_policy(&policy(1, &[1, 2])).unwrap();
    let ev = sink.events();
    assert!(matches!(ev.as_slice(), [AuthorityEvent::PolicyActivated { policy_epoch: Epoch(1), .. }]));
}

// ---------------------------------------------------------------------------
// File-backed store: crash/restart round trip and rollback refusal (A12/A13)

struct TempDir(PathBuf);
impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("oic-authz-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn file_authority(path: &std::path::Path, fence: u64, clock: Arc<ManualClock>) -> OicResult<Authority<FileAuthorityStore>> {
    Authority::open(Arc::new(FileAuthorityStore::open(path, None)?), fence, config(), authority_key(), clock)
}

#[test]
fn file_store_round_trip_and_rollback_refusal() {
    let dir = TempDir::new("roundtrip");
    let path = dir.0.join("authority.state");
    let clock = Arc::new(ManualClock::new(T0));
    let i = intent(1);
    let key = IdempotencyKey { institution_id: inst(), route: "r".into(), key: "k".into() };

    let (reg, rid) = {
        let a = file_authority(&path, 0, clock.clone()).unwrap();
        a.set_policy(&policy(1, &[1, 2])).unwrap();
        let reg = a.register_intent(&i, intent_hash(&i).unwrap(), key.clone()).unwrap();
        let (epoch, hash) = a.current_policy().unwrap();
        let req = ReserveRequest {
            family_id: reg.operation_family_id.clone(),
            candidate_id: CandidateId::unchecked("c1"),
            candidate_revision: 1,
            vault_id: vault(),
            intent_id: reg.intent_id.clone(),
            policy_epoch: epoch,
            policy_hash: hash,
            exposure_limits: vec![(usdc(), rule().rolling_limits[0].clone())],
            claims: evm_claims(1, 400, 1),
            grants: vec![],
            envelope_body_hash: Hash32([4; 32]),
            signer_session_id: SigningSessionId::unchecked("s1"),
            issuance_deadline: UnixSeconds(T0 + 600),
            policy_decision: Decision::Allow { rule_id: "r-ops".into() },
        };
        let (res, _) = a.reserve(req).unwrap();
        (reg, res.reservation_id)
    };
    let old_snapshot = std::fs::read(&path).unwrap();
    let old_state = FileAuthorityStore::open(&path, None).unwrap().snapshot();

    // "crash" and restart: everything durable is back; idempotency preserved
    let witness = {
        let a = file_authority(&path, 1, clock.clone()).unwrap();
        assert!(matches!(a.reservation(&rid).unwrap().state, ReservationState::Reserved));
        let again = a.register_intent(&i, intent_hash(&i).unwrap(), key.clone()).unwrap();
        assert_eq!(again.operation_family_id, reg.operation_family_id);
        assert!(!again.created);
        a.release(ReleaseRequest {
            reservation_id: rid.clone(),
            reservation_version: 1,
            envelope_body_hash: Hash32([4; 32]),
            signer_session_id: SigningSessionId::unchecked("s1"),
            expected_policy_epoch: Epoch(1),
            freshness: FreshnessContext { now: clock.now() },
        })
        .unwrap();
        a.checkpoint().unwrap()
    };
    let newest = FileAuthorityStore::open(&path, None).unwrap().snapshot();
    assert!(newest.commit_sequence > old_state.commit_sequence);
    assert_eq!(newest.issuance.len(), 1);

    // rollback: restore the old snapshot file -> high-water mark refuses it
    let new_snapshot = std::fs::read(&path).unwrap();
    std::fs::write(&path, &old_snapshot).unwrap();
    assert_eq!(code(FileAuthorityStore::open(&path, None)), ErrorCode::RecoveryRequired);
    // attacker also deletes the sidecar: an explicit minimum or the witness still refuses
    std::fs::remove_file(dir.0.join("authority.state.hwm")).unwrap();
    FileAuthorityStore::open(&path, None).unwrap();
    assert_eq!(code(FileAuthorityStore::open(&path, Some(newest.commit_sequence))), ErrorCode::RecoveryRequired);
    let pk = authority_key().verifying_key();
    assert_eq!(code(FileAuthorityStore::open_with_witness(&path, &witness, &pk)), ErrorCode::RecoveryRequired);
    // the genuine latest snapshot is accepted by the witness
    std::fs::write(&path, &new_snapshot).unwrap();
    let ok = FileAuthorityStore::open_with_witness(&path, &witness, &pk).unwrap();
    assert_eq!(ok.snapshot(), newest);
    // a forged witness is rejected
    let mut forged = witness.clone();
    forged.body.commit_sequence += 100;
    assert_eq!(code(FileAuthorityStore::open_with_witness(&path, &forged, &pk)), ErrorCode::InvalidSignature);
    // same sequence but different content -> divergence detected
    let mut diverged = newest.clone();
    diverged.ledger.push(LedgerEntry {
        vault_id: vault(),
        budget: BudgetKey::Asset { asset_id: usdc() },
        amount: Amount(1),
        at: UnixSeconds(T0),
        reservation_id: rid,
    });
    drop(ok);
    let fake_dir = TempDir::new("diverged");
    let fake = fake_dir.0.join("authority.state");
    {
        let s = FileAuthorityStore::open(&fake, None).unwrap();
        s.transact(|st| {
            *st = diverged.clone();
            Ok(())
        })
        .unwrap();
    }
    assert_eq!(code(FileAuthorityStore::open_with_witness(&fake, &witness, &pk)), ErrorCode::RecoveryRequired);
    // corrupted snapshot is a recovery condition, not a silent reset
    std::fs::write(&path, b"garbage").unwrap();
    assert_eq!(code(FileAuthorityStore::open(&path, None)), ErrorCode::RecoveryRequired);
}

/// RFC 0003 §8.1 (audit 0003-12): a sealed store never writes an intent's
/// Class C fields in plaintext, needs its key to reopen, and refuses a
/// modified, foreign-key, or plaintext snapshot.
#[test]
fn sealed_store_never_writes_class_c_plaintext_and_needs_its_key() {
    let dir = TempDir::new("sealed");
    let path = dir.0.join("authority.state");
    let clock = Arc::new(ManualClock::new(T0));
    let key = || oic_at_rest::AtRestKey::from_bytes([42; 32]);
    let sealed = |key| -> OicResult<Authority<FileAuthorityStore>> {
        Authority::open(Arc::new(FileAuthorityStore::open_sealed(&path, None, key)?), 0, config(), authority_key(), clock.clone())
    };
    let i = intent(7);
    let marker = b"ref-7"; // the intent's external_reference, Class C
    {
        let a = sealed(key()).unwrap();
        a.set_policy(&policy(1, &[1, 2])).unwrap();
        a.register_intent(&i, intent_hash(&i).unwrap(), IdempotencyKey { institution_id: inst(), route: "r".into(), key: "k".into() }).unwrap();
    }
    let bytes = std::fs::read(&path).unwrap();
    assert!(oic_at_rest::is_sealed(&bytes));
    assert!(!bytes.windows(marker.len()).any(|w| w == marker), "intent reference written in plaintext");
    // Reopen with the key: the intent survived.
    assert!(FileAuthorityStore::open_sealed(&path, None, key()).unwrap().snapshot().intents.contains_key(&i.intent_id));
    // Without the key, or with another key, the snapshot does not open.
    assert_eq!(code(FileAuthorityStore::open(&path, None)), ErrorCode::RecoveryRequired);
    assert_eq!(code(FileAuthorityStore::open_sealed(&path, None, oic_at_rest::AtRestKey::from_bytes([43; 32]))), ErrorCode::RecoveryRequired);
    // A flipped byte is detected rather than decoded.
    let mut tampered = bytes.clone();
    *tampered.last_mut().unwrap() ^= 1;
    std::fs::write(&path, &tampered).unwrap();
    assert_eq!(code(FileAuthorityStore::open_sealed(&path, None, key())), ErrorCode::RecoveryRequired);

    // A plaintext snapshot does not open as a sealed store: swapping one in
    // would bypass the authenticated encryption.
    let plain_dir = TempDir::new("sealed-plaintext");
    let plain = plain_dir.0.join("authority.state");
    {
        let a = file_authority(&plain, 0, clock.clone()).unwrap();
        a.set_policy(&policy(1, &[1, 2])).unwrap();
    }
    assert_eq!(code(FileAuthorityStore::open_sealed(&plain, None, key())), ErrorCode::RecoveryRequired);
}

/// State grows with every settled payment. The snapshot must stay writable
/// and readable well past 64 KiB of string and byte payload.
#[test]
fn file_store_keeps_committing_as_state_grows() {
    const PAYMENTS: u32 = 120;
    let dir = TempDir::new("growth");
    let path = dir.0.join("authority.state");
    let clock = Arc::new(ManualClock::new(T0));
    let a = file_authority(&path, 0, clock.clone()).unwrap();
    a.set_policy(&policy(1, &[1, 2])).unwrap();
    for n in 1..=PAYMENTS {
        let i = intent(n);
        let key = IdempotencyKey { institution_id: inst(), route: "POST /v1/intents".into(), key: format!("idem-{n}") };
        let reg = a.register_intent(&i, intent_hash(&i).unwrap(), key).unwrap();
        let (epoch, hash) = a.current_policy().unwrap();
        let candidate_id = CandidateId::unchecked(format!("c{n}"));
        let envelope_body_hash = oic_canonical_encoding::sha256(format!("env:{n}").as_bytes());
        let signer_session_id = SigningSessionId::unchecked(format!("s{n}"));
        let (reservation, _) = a
            .reserve(ReserveRequest {
                family_id: reg.operation_family_id.clone(),
                candidate_id: candidate_id.clone(),
                candidate_revision: 1,
                vault_id: vault(),
                intent_id: reg.intent_id.clone(),
                policy_epoch: epoch,
                policy_hash: hash,
                exposure_limits: vec![(usdc(), rule().rolling_limits[0].clone())],
                claims: evm_claims(u64::from(n), 1, 1),
                grants: vec![],
                envelope_body_hash,
                signer_session_id: signer_session_id.clone(),
                issuance_deadline: UnixSeconds(clock.now().0 + 600),
                policy_decision: Decision::Allow { rule_id: "r-ops".into() },
            })
            .unwrap_or_else(|e| panic!("reserve for payment {n}: {e:?}"));
        a.release(ReleaseRequest {
            reservation_id: reservation.reservation_id,
            reservation_version: 1,
            envelope_body_hash,
            signer_session_id,
            expected_policy_epoch: epoch,
            freshness: FreshnessContext { now: clock.now() },
        })
        .unwrap_or_else(|e| panic!("release for payment {n}: {e:?}"));
        let finalized = ChainObservation::Finalized { l2_settlement: None,
            tx_id: ChainTxId::unchecked(format!("0x{n:064x}")),
            state: StateReference { height: u64::from(n), hash: Bytes(vec![1; 32]), commitment: "finalized".into() },
            execution_success: true,
            fee_paid: Amount(1),
            effects_hash: Hash32::ZERO,
        };
        a.record_observation(&reg.operation_family_id, &candidate_id, finalized).unwrap_or_else(|e| panic!("settle payment {n}: {e:?}"));
    }
    let before = a.store().snapshot();
    drop(a);
    let size = std::fs::metadata(&path).unwrap().len();
    assert!(size > 64 * 1024, "the test must grow the snapshot past 64 KiB, got {size} bytes");
    let reopened = FileAuthorityStore::open(&path, None).unwrap().snapshot();
    assert_eq!(reopened, before);
    assert_eq!(reopened.issuance.len(), PAYMENTS as usize);
}

#[test]
fn file_store_deleted_snapshot_is_detected() {
    let dir = TempDir::new("deleted");
    let path = dir.0.join("authority.state");
    let clock = Arc::new(ManualClock::new(T0));
    {
        let a = file_authority(&path, 0, clock.clone()).unwrap();
        a.set_policy(&policy(1, &[1, 2])).unwrap();
    }
    std::fs::remove_file(&path).unwrap();
    assert_eq!(code(FileAuthorityStore::open(&path, None)), ErrorCode::RecoveryRequired);
}

// Snapshot upgrade from the pre-`reserved_freeze_epoch` (v1) format. The two
// format tags "oic-authority-snapshot/v2" and ".../v1" are the same length, so
// a length-preserving byte patch turns a real v2 snapshot into a v1 one without
// reaching into the store's private types.
fn relabel_snapshot_v2_as_v1(path: &std::path::Path) {
    let bytes = std::fs::read(path).unwrap();
    let from: &[u8] = b"oic-authority-snapshot/v2";
    let to: &[u8] = b"oic-authority-snapshot/v1";
    let pos = bytes.windows(from.len()).position(|w| w == from).expect("v2 format tag present in snapshot");
    let mut patched = bytes.clone();
    patched[pos..pos + to.len()].copy_from_slice(to);
    std::fs::write(path, &patched).unwrap();
}

/// Opens a file-backed authority at `path`, sets the policy, and makes one
/// pending reservation. Returns the authority so a test can act on it further.
fn file_authority_with_pending_reservation(path: &std::path::Path, clock: &Arc<ManualClock>) -> (Authority<FileAuthorityStore>, ReservationId) {
    let a = file_authority(path, 0, clock.clone()).unwrap();
    a.set_policy(&policy(1, &[1, 2])).unwrap();
    let i = intent(1);
    let key = IdempotencyKey { institution_id: inst(), route: "r".into(), key: "k".into() };
    let reg = a.register_intent(&i, intent_hash(&i).unwrap(), key).unwrap();
    let (epoch, hash) = a.current_policy().unwrap();
    let req = ReserveRequest {
        family_id: reg.operation_family_id.clone(),
        candidate_id: CandidateId::unchecked("c1"),
        candidate_revision: 1,
        vault_id: vault(),
        intent_id: reg.intent_id.clone(),
        policy_epoch: epoch,
        policy_hash: hash,
        exposure_limits: vec![(usdc(), rule().rolling_limits[0].clone())],
        claims: evm_claims(1, 400, 1),
        grants: vec![],
        envelope_body_hash: Hash32([4; 32]),
        signer_session_id: SigningSessionId::unchecked("s1"),
        issuance_deadline: UnixSeconds(T0 + 600),
        policy_decision: Decision::Allow { rule_id: "r-ops".into() },
    };
    let (res, _) = a.reserve(req).unwrap();
    assert!(matches!(a.reservation(&res.reservation_id).unwrap().state, ReservationState::Reserved));
    (a, res.reservation_id)
}

/// Moves the freeze epoch on without freezing the vault under test.
fn freeze_another_vault(a: &Authority<FileAuthorityStore>) {
    let scope = FreezeScope::Vault { vault_id: VaultId::unchecked("vault-other") };
    let r = responder();
    let p = FreezeProposal::new(inst(), env(), scope.clone(), r.0.clone(), "incident");
    let sig = sign_cred(&r, &p.hash().unwrap()).signature;
    a.freeze(scope, r.0, "incident", &sig).unwrap();
}

#[test]
fn v1_snapshot_with_a_releasable_pending_reservation_upgrades() {
    let dir = TempDir::new("v1-releasable");
    let path = dir.0.join("authority.state");
    let clock = Arc::new(ManualClock::new(T0));
    let rid = file_authority_with_pending_reservation(&path, &clock).1;
    // No freeze since the reservation, so its epoch (a defaulted zero in a
    // genuine v1 snapshot) equals the current one and it is still releasable.
    // Refusing to open would stop the authority over a payment it can finish.
    relabel_snapshot_v2_as_v1(&path);
    let a = file_authority(&path, 1, clock.clone()).expect("v1 snapshot with a releasable reservation upgrades");
    a.release(ReleaseRequest {
        reservation_id: rid,
        reservation_version: 1,
        envelope_body_hash: Hash32([4; 32]),
        signer_session_id: SigningSessionId::unchecked("s1"),
        expected_policy_epoch: Epoch(1),
        freshness: FreshnessContext { now: clock.now() },
    })
    .expect("the upgraded reservation still releases");
}

#[test]
fn v1_snapshot_with_a_stale_pending_reservation_requires_recovery() {
    let dir = TempDir::new("v1-stale");
    let path = dir.0.join("authority.state");
    let clock = Arc::new(ManualClock::new(T0));
    {
        let (a, _) = file_authority_with_pending_reservation(&path, &clock);
        freeze_another_vault(&a);
    }
    // The freeze moved the epoch past the reservation's, so this version would
    // refuse its release, and in a genuine v1 snapshot its real epoch may be
    // lost. Loading would leave it stuck, so demand explicit recovery instead.
    relabel_snapshot_v2_as_v1(&path);
    let err = match FileAuthorityStore::open(&path, None) {
        Err(e) => e,
        Ok(_) => panic!("a v1 snapshot with a stale pending reservation must not load"),
    };
    assert_eq!(err.code, ErrorCode::RecoveryRequired);
    // This version cannot open the store to drain it, so the steps must start
    // on the previous version, and must not offer a release there: a pre-field
    // binary does not check the freeze epoch, so releasing would cross the freeze.
    assert!(err.detail.contains("abort them with the previous version"), "{}", err.detail);
    assert!(!err.detail.contains("release"), "{}", err.detail);
}

#[test]
fn v1_snapshot_without_pending_reservations_upgrades() {
    let dir = TempDir::new("v1-clean");
    let path = dir.0.join("authority.state");
    let clock = Arc::new(ManualClock::new(T0));
    {
        // A policy, no reservations: a v2 snapshot with nothing pending.
        let a = file_authority(&path, 0, clock.clone()).unwrap();
        a.set_policy(&policy(1, &[1, 2])).unwrap();
    }
    relabel_snapshot_v2_as_v1(&path);
    // Nothing pending depends on a captured freeze epoch, so the v1 snapshot
    // upgrades cleanly.
    let store = FileAuthorityStore::open(&path, None).expect("v1 snapshot without pending reservations upgrades");
    assert!(store.snapshot().reservations.values().all(|r| r.state != ReservationState::Reserved));
}

/// RFC 0003 §10: the sweep releases exposure whose approvals expired, and an
/// idle check does not commit.
#[test]
fn expire_due_approvals_commits_only_when_a_reservation_is_due() {
    let e = setup();
    let f = e.register(1);
    let pending = e.request(&f, "c1", 1, evm_claims(1, 200, 1));
    e.auth.reserve(pending.clone()).unwrap();
    let rid = reservation_id_for(&f.operation_family_id, &pending.candidate_id, 1).unwrap();
    let before = e.auth.checkpoint().unwrap().body.commit_sequence;
    assert!(e.auth.expire_due_approvals().unwrap().is_empty());
    assert_eq!(e.auth.checkpoint().unwrap().body.commit_sequence, before, "idle sweep does not commit");
    e.clock.advance(601);
    assert_eq!(e.auth.expire_due_approvals().unwrap(), vec![rid]);
    assert_eq!(e.exposure(), Amount(0), "expired reservation released its exposure");
    assert_eq!(e.auth.family(&f.operation_family_id).unwrap().lifecycle, LifecycleState::ApprovalExpired);
}

#[test]
fn ledger_marks_only_rise_and_survive_reopen() {
    let dir = TempDir::new("ledger-marks");
    let path = dir.0.join("authority.state");
    let clock = Arc::new(ManualClock::new(T0));
    let a = file_authority(&path, 0, clock.clone()).unwrap();
    let empty_hash = a.checkpoint().unwrap().body.state_hash;
    assert_eq!(a.ledger_mark("signer-1").unwrap(), 0);
    let seq = a.advance_ledger_mark("signer-1", 7).unwrap();
    assert_eq!(a.ledger_mark("signer-1").unwrap(), 7);
    assert_ne!(a.checkpoint().unwrap().body.state_hash, empty_hash, "marks are part of checkpointed state");
    assert_eq!(a.advance_ledger_mark("signer-1", 3).unwrap(), seq, "a lower report commits nothing");
    assert_eq!(a.advance_ledger_mark("signer-1", 7).unwrap(), seq, "an equal report commits nothing");
    assert_eq!(a.ledger_mark("signer-1").unwrap(), 7);
    assert_eq!(a.ledger_mark("signer-2").unwrap(), 0, "marks are per ledger");
    assert_eq!(code(a.advance_ledger_mark("", 1)), ErrorCode::InvalidRequest);
    let fence = a.fence_token();
    drop(a);
    let reopened = file_authority(&path, fence, clock).unwrap();
    assert_eq!(reopened.ledger_mark("signer-1").unwrap(), 7);
}

fn resign(mut b: PolicyBundle, signers: &[u8]) -> PolicyBundle {
    let h = policy_hash(&b).unwrap();
    b.administrative_signatures = signers.iter().map(|n| sign_cred(&admin(*n), &h)).collect();
    b
}

#[test]
fn native_fee_budget_counts_outstanding_reservations() {
    let e = setup();
    let mut p = policy(2, &[]);
    p.rules[0].rolling_native_fee_limits = vec![ExposureLimit { window_seconds: DAY, max_outflow_base_units: Amount(100) }];
    e.auth.set_policy(&resign(p.clone(), &[1, 2])).unwrap();
    let f1 = e.register(1);
    let r1 = e.request(&f1, "c1", 1, evm_claims(1, 10, 60));
    e.auth.reserve(r1.clone()).unwrap();
    // 60 outstanding + 50 > 100: refused even though the asset budget has room.
    let f2 = e.register(2);
    assert_eq!(code(e.auth.reserve(e.request(&f2, "c2", 1, evm_claims(2, 10, 50)))), ErrorCode::BudgetExceeded);
    // Fees on another network draw on that network's own budget.
    e.auth.reserve(e.request(&f2, "c2s", 1, solana_claims(7, 10))).unwrap();
    let f3 = e.register(3);
    e.auth.reserve(e.request(&f3, "c3", 1, evm_claims(3, 10, 40))).unwrap();
    let sol = NetworkId::unchecked("solana-devnet");
    let view = e.auth.policy_exposure_view(&vault(), &p, &[usdc()], &[net(), sol.clone()], e.clock.now()).unwrap();
    let evm = view.native_fee_windows.iter().find(|w| w.network_id == net()).unwrap();
    assert_eq!((evm.settled, evm.outstanding, evm.window_seconds), (Amount(0), Amount(100), DAY));
    assert_eq!(view.native_fee_windows.iter().find(|w| w.network_id == sol).unwrap().outstanding, Amount(50));
    // Finalization settles the fee actually paid and frees the rest.
    e.auth.release(e.release_req(&r1)).unwrap();
    e.auth
        .record_observation(
            &f1.operation_family_id,
            &r1.candidate_id,
            ChainObservation::Finalized { l2_settlement: None,
                tx_id: ChainTxId::unchecked("0xfee"),
                state: StateReference { height: 3, hash: Bytes(vec![3; 32]), commitment: "finalized".into() },
                execution_success: true,
                fee_paid: Amount(30),
                effects_hash: Hash32::ZERO,
            },
        )
        .unwrap();
    let view = e.auth.policy_exposure_view(&vault(), &p, &[usdc()], &[net()], e.clock.now()).unwrap();
    assert_eq!((view.native_fee_windows[0].settled, view.native_fee_windows[0].outstanding), (Amount(30), Amount(40)));
    let f4 = e.register(4);
    assert_eq!(code(e.auth.reserve(e.request(&f4, "c4", 1, evm_claims(4, 10, 31)))), ErrorCode::BudgetExceeded);
    e.auth.reserve(e.request(&f4, "c4", 1, evm_claims(4, 10, 30))).unwrap();
}

#[test]
fn widening_policy_waits_for_delay_and_narrowing_is_immediate() {
    let sink = Arc::new(MemoryAuditSink::default());
    let clock = Arc::new(ManualClock::new(T0));
    let auth = Authority::open(Arc::new(InMemoryAuthorityStore::new()), 0, config(), authority_key(), clock.clone()).unwrap().with_audit(sink.clone());
    auth.set_policy(&policy(1, &[1, 2])).unwrap();
    // Raising the delay is not widening, so it activates at once.
    let mut delayed = policy(2, &[]);
    delayed.privilege_expansion_delay_seconds = DAY;
    auth.set_policy(&resign(delayed.clone(), &[1, 2])).unwrap();

    let mut wider = delayed.clone();
    wider.policy_epoch = Epoch(3);
    wider.activation_epoch = Epoch(3);
    wider.rules[0].max_amount_per_operation = Amount(2000);
    let wider = resign(wider, &[1, 3]);
    assert_eq!(code(auth.set_policy(&wider)), ErrorCode::PolicyDenied, "the immediate path refuses expansion");
    let scheduled = auth.propose_policy(&wider).unwrap();
    let PolicyChangeOutcome::Scheduled { activates_at, .. } = scheduled else { panic!("{scheduled:?}") };
    assert_eq!(activates_at, UnixSeconds(T0 + DAY));
    assert_eq!(auth.propose_policy(&wider).unwrap(), scheduled, "repeat is idempotent");
    assert_eq!(auth.current_policy().unwrap().0, Epoch(2));
    clock.advance(DAY - 1);
    assert_eq!(code(auth.activate_scheduled_policy()), ErrorCode::PolicyDenied);

    // An emergency narrowing activates now and discards the pending expansion.
    let mut narrower = delayed.clone();
    narrower.policy_epoch = Epoch(4);
    narrower.activation_epoch = Epoch(4);
    narrower.rules[0].max_amount_per_operation = Amount(500);
    assert!(matches!(auth.propose_policy(&resign(narrower, &[2, 3])).unwrap(), PolicyChangeOutcome::Activated { .. }));
    assert_eq!(auth.scheduled_policy().unwrap(), None);
    clock.advance(1);
    assert_eq!(code(auth.activate_scheduled_policy()), ErrorCode::NotFound);

    // A later expansion activates once its own delay has passed.
    let mut wider = delayed;
    wider.policy_epoch = Epoch(5);
    wider.activation_epoch = Epoch(5);
    wider.rules[0].required_approvals = 0;
    wider.rules[0].max_amount_per_operation = Amount(5000);
    assert!(matches!(auth.propose_policy(&resign(wider, &[1, 2])).unwrap(), PolicyChangeOutcome::Scheduled { .. }));
    clock.advance(DAY);
    auth.activate_scheduled_policy().unwrap();
    assert_eq!(auth.current_policy().unwrap().0, Epoch(5));
    assert_eq!(auth.scheduled_policy().unwrap(), None);

    let kinds: Vec<&str> = sink
        .events()
        .iter()
        .map(|e| match e {
            AuthorityEvent::PolicyActivated { .. } => "activated",
            AuthorityEvent::PolicyScheduled { .. } => "scheduled",
            AuthorityEvent::PolicyScheduleDiscarded { .. } => "discarded",
            _ => "other",
        })
        .filter(|k| *k != "other")
        .collect();
    assert_eq!(kinds, ["activated", "activated", "scheduled", "discarded", "activated", "scheduled", "activated"]);
}

#[test]
fn policy_diff_classifies_widening_and_narrowing() {
    let base = policy(1, &[]);
    let dir = |f: &dyn Fn(&mut PolicyBundle)| {
        let mut b = base.clone();
        f(&mut b);
        policy_diff(Some(&base), &b).direction
    };
    use ChangeDirection::*;
    assert_eq!(dir(&|b| b.rules[0].rolling_limits[0].max_outflow_base_units = Amount(LIMIT - 1)), Narrowing);
    assert_eq!(dir(&|b| b.rules[0].rolling_limits[0].max_outflow_base_units = Amount(LIMIT + 1)), Widening);
    assert_eq!(dir(&|b| b.rules[0].rolling_limits.clear()), Widening);
    assert_eq!(dir(&|b| b.rules[0].assets.clear()), Widening, "empty scope matches every asset");
    assert_eq!(dir(&|b| b.rules[0].vault_tiers = vec![VaultTier::Operating]), Narrowing);
    assert_eq!(dir(&|b| b.rules[0].rolling_native_fee_limits = vec![ExposureLimit { window_seconds: DAY, max_outflow_base_units: Amount(1) }]), Narrowing);
    assert_eq!(dir(&|b| b.rules[0].operating_window = Some((0, 3600))), Narrowing);
    assert_eq!(dir(&|b| b.denied_assets.push(usdc())), Narrowing);
    assert_eq!(dir(&|b| b.rules.clear()), Narrowing);
    assert_eq!(dir(&|b| b.max_evidence_age_seconds += 1), Widening);
    let mut second = rule();
    second.rule_id = "r-2".into();
    assert_eq!(dir(&|b| b.rules.push(second.clone())), Widening);
    let mut denied = base.clone();
    denied.denied_assets.push(usdc());
    assert_eq!(policy_diff(Some(&denied), &base).direction, Widening, "removing a hard denial widens");
    let mut two = base.clone();
    two.rules.push(second.clone());
    let mut swapped = two.clone();
    swapped.rules.reverse();
    let d = policy_diff(Some(&two), &swapped);
    assert_eq!((d.direction, d.entries[0].path.as_str()), (Widening, "rules.order"));
    let d = policy_diff(Some(&base), &base);
    assert!(d.entries.is_empty() && d.direction == Narrowing);
    // First match wins: dropping r-1 exposes r-2 to what r-1 matched, while
    // dropping the last rule only falls through to deny.
    let mut only_second = two.clone();
    only_second.rules.remove(0);
    assert_eq!(policy_diff(Some(&two), &only_second).direction, Widening, "removing a shadowing rule widens");
    let mut only_first = two.clone();
    only_first.rules.pop();
    assert_eq!(policy_diff(Some(&two), &only_first).direction, Narrowing, "removing the last rule narrows");
    let mut pinned = base.clone();
    pinned.rules[0].allowed_authenticator_aaguids = vec![Bytes(vec![7; 16])];
    assert_eq!(policy_diff(Some(&pinned), &base).direction, Widening, "clearing the AAGUID allowlist admits every authenticator");
    assert_eq!(policy_diff(Some(&base), &pinned).direction, Narrowing);
    // Approval tiers: adding a tier or lowering its threshold asks for more
    // approvals (narrowing); raising the threshold or the tier's count
    // falling lets some amount pass with fewer approvers (widening).
    let tier = |above: u128, required: u8| ApprovalTier { above_base_units: Amount(above), required_approvals: required };
    let mut tiered = base.clone();
    tiered.rules[0].approval_tiers = vec![tier(500, 3)];
    assert_eq!(policy_diff(Some(&base), &tiered).direction, Narrowing, "a new tier only adds approvals");
    assert_eq!(policy_diff(Some(&tiered), &base).direction, Widening, "removing a tier lowers large amounts' quorum");
    let mut later = tiered.clone();
    later.rules[0].approval_tiers = vec![tier(501, 3)];
    assert_eq!(policy_diff(Some(&tiered), &later).direction, Widening, "501 base units now needs fewer approvals");
    assert_eq!(policy_diff(Some(&later), &tiered).direction, Narrowing);
    let mut fewer = tiered.clone();
    fewer.rules[0].approval_tiers = vec![tier(500, 2)];
    assert_eq!(policy_diff(Some(&tiered), &fewer).direction, Widening);

    let dest = CounterpartyDestination {
        destination_id: DestinationId::unchecked("dest-1"),
        version: 1,
        network_id: net(),
        address: Bytes(vec![1; 20]),
        address_display: "0x0101".into(),
        display_name: "Counterparty".into(),
        allowed_assets: vec![usdc()],
        verification_evidence: "kyc".into(),
        activation_epoch: Epoch(1),
        administrative_signatures: vec![],
    };
    assert_eq!(destination_diff(None, &dest).direction, Widening);
    let mut renamed = dest.clone();
    renamed.version = 2;
    renamed.display_name = "Counterparty Ltd".into();
    renamed.allowed_assets.clear();
    let d = destination_diff(Some(&dest), &renamed);
    assert_eq!(d.direction, Widening, "unrestricting assets widens: {d:?}");
    renamed.allowed_assets = vec![usdc()];
    assert_eq!(destination_diff(Some(&dest), &renamed).direction, Narrowing);
    renamed.address = Bytes(vec![2; 20]);
    assert_eq!(destination_diff(Some(&dest), &renamed).direction, Widening, "same display, new address bytes");
}

#[test]
fn signature_observation_is_ordered_once_per_release() {
    let e = setup();
    let f1 = e.register(1);
    let r1 = e.request(&f1, "c1", 1, evm_claims(1, 500, 30));
    let rid = reservation_id_for(&r1.family_id, &r1.candidate_id, r1.candidate_revision).unwrap();
    let observation = |tx: &str| SignatureObservation {
        envelope_body_hash: r1.envelope_body_hash,
        signer_session_id: r1.signer_session_id.clone(),
        signed_tx_id: ChainTxId::unchecked(tx),
        signed_transaction_hash: oic_canonical_encoding::sha256(tx.as_bytes()),
    };
    assert_eq!(code(e.auth.record_signature(&rid, observation("0xa"))), ErrorCode::NotFound);
    e.auth.reserve(r1.clone()).unwrap();
    // Reserved but not released: no signature can exist, so none is recorded.
    assert_eq!(code(e.auth.record_signature(&rid, observation("0xa"))), ErrorCode::Conflict);
    e.auth.release(e.release_req(&r1)).unwrap();
    assert_eq!(e.auth.family(&f1.operation_family_id).unwrap().lifecycle, LifecycleState::IssuanceCommitted);

    let mut other_session = observation("0xa");
    other_session.signer_session_id = SigningSessionId::unchecked("sess-other");
    assert_eq!(code(e.auth.record_signature(&rid, other_session)), ErrorCode::Conflict);
    let mut other_envelope = observation("0xa");
    other_envelope.envelope_body_hash = Hash32::ZERO;
    assert_eq!(code(e.auth.record_signature(&rid, other_envelope)), ErrorCode::Conflict);

    let before = e.store.snapshot().commit_sequence;
    assert_eq!(e.auth.record_signature(&rid, observation("0xa")).unwrap(), LifecycleState::SignatureObserved);
    let recorded = e.store.snapshot();
    assert_eq!(recorded.commit_sequence, before + 1);
    assert_eq!(recorded.reservations[&rid].observed_signature, Some(observation("0xa")));
    assert_eq!(recorded.reservations[&rid].candidate_lifecycle, LifecycleState::SignatureObserved);
    assert_eq!(e.auth.family(&f1.operation_family_id).unwrap().lifecycle, LifecycleState::SignatureObserved);
    // Still released and possibly issued: recording a signature frees nothing.
    assert!(matches!(recorded.reservations[&rid].state, ReservationState::Released { .. }));
    assert_eq!(e.view(), (Amount(0), Amount(500)));

    // The same observation again commits nothing; a second signature conflicts.
    assert_eq!(e.auth.record_signature(&rid, observation("0xa")).unwrap(), LifecycleState::SignatureObserved);
    assert_eq!(e.store.snapshot().commit_sequence, before + 1);
    assert_eq!(code(e.auth.record_signature(&rid, observation("0xb"))), ErrorCode::Conflict);

    // Chain observations continue from SIGNATURE_OBSERVED.
    let submitted = ChainObservation::Submitted { tx_id: ChainTxId::unchecked("0xa"), source: EvidenceSourceId::unchecked("src"), at: e.clock.now() };
    assert_eq!(e.auth.record_observation(&f1.operation_family_id, &r1.candidate_id, submitted).unwrap(), LifecycleState::Submitted);
}

#[test]
fn late_signature_observation_does_not_move_the_lifecycle_back() {
    let e = setup();
    let f1 = e.register(1);
    let r1 = e.request(&f1, "c1", 1, evm_claims(1, 500, 30));
    let rid = reservation_id_for(&r1.family_id, &r1.candidate_id, r1.candidate_revision).unwrap();
    e.auth.reserve(r1.clone()).unwrap();
    e.auth.release(e.release_req(&r1)).unwrap();
    let submitted = ChainObservation::Submitted { tx_id: ChainTxId::unchecked("0xa"), source: EvidenceSourceId::unchecked("src"), at: e.clock.now() };
    e.auth.record_observation(&f1.operation_family_id, &r1.candidate_id, submitted).unwrap();
    let observation = SignatureObservation {
        envelope_body_hash: r1.envelope_body_hash,
        signer_session_id: r1.signer_session_id.clone(),
        signed_tx_id: ChainTxId::unchecked("0xa"),
        signed_transaction_hash: Hash32::ZERO,
    };
    assert_eq!(e.auth.record_signature(&rid, observation.clone()).unwrap(), LifecycleState::Submitted);
    assert_eq!(e.store.snapshot().reservations[&rid].observed_signature, Some(observation));
}

/// Admin roster changes (RFC 0001 §4.2): adding an administrator widens and
/// waits for the policy's expansion delay, also across a restart; removing
/// one narrows and is in force at once, after which the removed
/// administrator's signature counts for nothing on a policy, an unfreeze, a
/// credential change or the next roster (A14). The roster in force survives a
/// reopen of the file store.
///
/// Verify: `cargo test -p oic-authorization-state --test authority admin_roster`
#[test]
fn admin_roster_widening_waits_narrowing_is_immediate_and_both_survive_reopen() {
    use oic_policy_kernel::sign_admin_roster;
    let dir = TempDir::new("admin-roster");
    let path = dir.0.join("authority.state");
    let clock = Arc::new(ManualClock::new(T0));
    let a = file_authority(&path, 0, clock.clone()).unwrap();
    a.set_policy(&policy(1, &[1, 2])).unwrap();
    let mut delayed = policy(2, &[]);
    delayed.privilege_expansion_delay_seconds = DAY;
    a.set_policy(&resign(delayed.clone(), &[1, 2])).unwrap();
    let genesis = a.admin_roster().unwrap();
    assert_eq!(genesis, config().genesis_roster());

    let mut wider = genesis.successor().unwrap();
    wider.admin_keys.push((admin(4).0, admin(4).1.verifying_key().into()));
    let wider = sign_admin_roster(wider, &[admin(1), admin(2)]).unwrap();
    let outcome = a.propose_admin_roster(&wider).unwrap();
    let PolicyChangeOutcome::Scheduled { activates_at, .. } = outcome else { panic!("{outcome:?}") };
    assert_eq!(activates_at, UnixSeconds(T0 + DAY));
    assert_eq!(a.admin_roster().unwrap(), genesis, "not in force during the delay");
    assert_eq!(code(a.activate_scheduled_admin_roster()), ErrorCode::PolicyDenied);

    let fence = a.fence_token();
    drop(a);
    let a = file_authority(&path, fence, clock.clone()).unwrap();
    assert_eq!(a.scheduled_admin_roster().unwrap().map(|s| s.roster), Some(wider.clone()), "the schedule survives a restart");
    clock.advance(DAY);
    a.activate_scheduled_admin_roster().unwrap();
    assert_eq!(a.admin_roster().unwrap(), wider);

    let mut narrower = wider.successor().unwrap();
    narrower.admin_keys.retain(|(id, _)| id.as_str() != "admin-3");
    let narrower = sign_admin_roster(narrower, &[admin(1), admin(4)]).unwrap();
    assert!(matches!(a.propose_admin_roster(&narrower).unwrap(), PolicyChangeOutcome::Activated { .. }), "narrowing skips the delay");
    assert_eq!(a.admin_roster().unwrap(), narrower);

    // admin-3 is out: its signature no longer completes any quorum.
    let mut next = delayed.clone();
    next.policy_epoch = Epoch(3);
    next.activation_epoch = Epoch(3);
    next.rules[0].max_amount_per_operation = Amount(500);
    assert_eq!(code(a.propose_policy(&resign(next.clone(), &[1, 3]))), ErrorCode::InvalidSignature);
    assert!(matches!(a.propose_policy(&resign(next, &[1, 4])).unwrap(), PolicyChangeOutcome::Activated { .. }), "admin-4 now counts");
    // Signers verify the active policy against the roster: a quorum of
    // three needs a policy three administrators signed.
    let mut three = narrower.successor().unwrap();
    three.admin_quorum = 3;
    assert_eq!(code(a.propose_admin_roster(&sign_admin_roster(three, &[admin(1), admin(2), admin(4)]).unwrap())), ErrorCode::InvalidSignature);
    let r = responder();
    let p = FreezeProposal::new(inst(), env(), FreezeScope::Global, r.0.clone(), "incident");
    a.freeze(FreezeScope::Global, r.0.clone(), "incident", &sign_cred(&r, &p.hash().unwrap()).signature).unwrap();
    let rec = a.freeze_record(&FreezeScope::Global).unwrap().unwrap();
    let h = UnfreezeProposal::new(inst(), env(), FreezeScope::Global, rec.at_commit_sequence).hash().unwrap();
    assert_eq!(code(a.unfreeze(FreezeScope::Global, &[sign_cred(&admin(1), &h), sign_cred(&admin(3), &h)])), ErrorCode::InvalidSignature);
    a.unfreeze(FreezeScope::Global, &[sign_cred(&admin(2), &h), sign_cred(&admin(4), &h)]).unwrap();
    let change = CredentialChange { institution_id: inst(), environment_id: env(), credential_id: CredentialId::unchecked("approver-9"), previous_change: 0, credential: None };
    let ch = change.hash().unwrap();
    assert_eq!(code(a.change_credential(change, vec![sign_cred(&admin(1), &ch), sign_cred(&admin(3), &ch)])), ErrorCode::InvalidSignature);
    let mut back = narrower.successor().unwrap();
    back.admin_keys.push((admin(3).0, admin(3).1.verifying_key().into()));
    assert_eq!(code(a.propose_admin_roster(&sign_admin_roster(back, &[admin(1), admin(3)]).unwrap())), ErrorCode::InvalidSignature);

    let fence = a.fence_token();
    drop(a);
    let a = file_authority(&path, fence, clock).unwrap();
    assert_eq!(a.admin_roster().unwrap(), narrower, "the roster in force survives a restart");
    assert_eq!(a.scheduled_admin_roster().unwrap(), None);
}

/// Codex finding on PR #117: administrators stay separate from approval
/// credentials whichever is enrolled first. A roster naming an enrolled
/// approver's id or key is refused, so is a credential matching a scheduled
/// roster's administrator, and so is a roster holding the authority's own
/// receipt key.
///
/// Verify: `cargo test -p oic-authorization-state --test authority admin_roster_keeps`
#[test]
fn admin_roster_keeps_administrators_separate_from_approvers() {
    use oic_policy_kernel::{sign_admin_roster, ApproverCredential, ApproverKey};
    let e = setup();
    let mut delayed = policy(2, &[]);
    delayed.privilege_expansion_delay_seconds = DAY;
    e.auth.set_policy(&resign(delayed, &[1, 2])).unwrap();
    let approver = SigningKey::from_bytes(&[90; 32]);
    let enroll = |id: &str, key: &SigningKey| {
        let change = CredentialChange {
            institution_id: inst(),
            environment_id: env(),
            credential_id: CredentialId::unchecked(id),
            previous_change: 0,
            credential: Some(ApproverCredential {
                credential_id: CredentialId::unchecked(id),
                person_id: CredentialId::unchecked(id),
                verifying_key: ApproverKey::Ed25519(key.verifying_key()),
                role: ApprovalRole::TreasuryApprover,
            }),
        };
        let h = change.hash().unwrap();
        e.auth.change_credential(change, vec![sign_cred(&admin(1), &h), sign_cred(&admin(2), &h)])
    };
    enroll("approver-1", &approver).unwrap();
    let genesis = e.auth.admin_roster().unwrap();
    let with = |id: &str, key: &SigningKey| {
        let mut r = genesis.successor().unwrap();
        r.admin_keys.push((CredentialId::unchecked(id), key.verifying_key().into()));
        sign_admin_roster(r, &[admin(1), admin(2)]).unwrap()
    };
    assert_eq!(code(e.auth.propose_admin_roster(&with("approver-1", &SigningKey::from_bytes(&[91; 32])))), ErrorCode::InvalidRequest, "an approver's id");
    assert_eq!(code(e.auth.propose_admin_roster(&with("admin-9", &approver))), ErrorCode::InvalidRequest, "an approver's key");
    assert_eq!(code(e.auth.propose_admin_roster(&with("admin-9", &authority_key()))), ErrorCode::InvalidRequest, "the receipt key");

    // admin-4 waits out the delay; meanwhile its key cannot become an approver.
    let admin4 = SigningKey::from_bytes(&[4; 32]);
    assert!(matches!(e.auth.propose_admin_roster(&with("admin-4", &admin4)).unwrap(), PolicyChangeOutcome::Scheduled { .. }));
    assert_eq!(code(enroll("approver-2", &admin4)), ErrorCode::InvalidRequest);
    assert_eq!(code(enroll("admin-4", &SigningKey::from_bytes(&[92; 32]))), ErrorCode::InvalidRequest);

    // Codex finding on PR #117: an authority reopened with admin-4's key as
    // its receipt key refuses to put the scheduled roster in force; the
    // authority RPC server would refuse every request under it.
    let reopened = Authority::open(e.store.clone(), e.auth.fence_token(), config(), admin4, e.clock.clone()).unwrap();
    e.clock.advance(DAY);
    assert_eq!(code(reopened.activate_scheduled_admin_roster()), ErrorCode::InvalidRequest);
    assert_eq!(reopened.admin_roster().unwrap(), genesis);
}
