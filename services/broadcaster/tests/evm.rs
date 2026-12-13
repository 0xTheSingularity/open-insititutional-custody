//! Broadcaster against the EVM development simulator and a real authority:
//! submitted → included → finalized, A18, A30, A31, crash before ack.

mod common;

use common::*;
use k256::ecdsa::SigningKey;
use oic_adapter_api::*;
use oic_adapter_evm::address::{eip55, Address};
use oic_adapter_evm::evidence::TxObservation;
use oic_adapter_evm::EvmAdapter;
use oic_authorization_state::*;
use oic_chain_simulator::evm::*;
use oic_chain_simulator::SimClock;
use oic_domain_types::*;
use oic_service_broadcaster::*;
use std::sync::Arc;

const ETH: u128 = 1_000_000_000_000_000_000;
const DEST: Address = [0xde; 20];
const AMOUNT: u128 = ETH / 10;

struct Fixture {
    sim: Arc<EvmSimulator>,
    clock: SimClock,
    auth: Arc<Authority<InMemoryAuthorityStore>>,
    t: Transfer,
    candidate: Candidate,
    verified: VerifiedSignedTransaction,
    reservation: ReservationId,
}

fn key() -> SigningKey {
    SigningKey::from_bytes(&[0x21u8; 32].into()).unwrap()
}

fn sign_digest(sk: &SigningKey, digest: &[u8]) -> SignatureBytes {
    let (sig, recid) = sk.sign_prehash_recoverable(digest).unwrap();
    let mut b = sig.to_bytes().to_vec();
    b.push(recid.to_byte());
    SignatureBytes { scheme: SchemeId::EcdsaSecp256k1Keccak256Prehashed, bytes: Bytes(b) }
}

/// Build a native transfer via the adapter, sign it, and make it possibly
/// issued at a real authority.
fn fixture() -> Fixture {
    let clock = SimClock::default();
    let sim = Arc::new(EvmSimulator::new(EvmSimConfig::with_seed([9; 32]), clock.clone()).unwrap());
    let sk = key();
    let sender = address_of(&sk).unwrap();
    sim.fund(sender, ETH).unwrap();
    sim.mine().unwrap();
    let p = sim.profile();
    let pk = sk.verifying_key().to_encoded_point(true).as_bytes().to_vec();
    let party = party(&p, SchemeId::EcdsaSecp256k1Keccak256Prehashed, pk, sender.to_vec(), eip55(&sender));
    let a = asset(&p, AssetKind::Native, 18, "ETH");
    let d = destination(&p, DEST.to_vec(), eip55(&DEST));
    let t = Transfer::new(p, party, a, d, AMOUNT, 10u128.pow(16), 1);
    let gas_call = EvmGasCall { from: sender, to: DEST, value: AMOUNT, data: vec![] };
    let ev = sim.evidence(&EvmEvidenceQuery::latest().sender(sender).contract(sender).allowances(sender).gas_call(gas_call)).unwrap();
    let candidate = EvmAdapter.build_candidate(&t.build_ctx(ev.clone(), "cand-1", clock.now())).unwrap();
    let op = EvmAdapter.verify_candidate(&candidate, &AuthorizationTarget::Intent(&t.intent), &t.vctx(&ev)).unwrap();
    let sig = sign_digest(&sk, candidate.signing_payloads[0].message_or_digest.as_slice());
    let signed = EvmAdapter.assemble_signed_transaction(&candidate, &t.party.key, &[sig]).unwrap();
    let verified = EvmAdapter.verify_signed_transaction(&signed, &candidate, &t.party.key).unwrap();
    let auth = authority(&clock);
    let reservation = issue(&auth, &clock, &t, &candidate, &op.claims);
    Fixture { sim, clock, auth, t, candidate, verified, reservation }
}

fn broadcaster(f: &Fixture, client: Arc<dyn ChainClient>, store: Arc<dyn SubmissionStore>) -> Broadcaster<InMemoryAuthorityStore> {
    let mut b = Broadcaster::new(f.auth.clone(), store, Arc::new(SimTime(f.clock.clone())));
    b.register_network(f.sim.profile(), Arc::new(EvmAdapter), client).unwrap();
    b
}

/// Delegates everything; `submit` really submits, then claims failure (A18).
struct FailureClaimingClient(EvmSimulatorClient);

impl ChainClient for FailureClaimingClient {
    fn network_id(&self) -> NetworkId {
        self.0.network_id()
    }
    fn sources(&self) -> Vec<EvidenceSourceId> {
        self.0.sources()
    }
    fn submit(&self, signed: &SignedTransaction) -> OicResult<ChainTxId> {
        self.0.submit(signed)?;
        Err(OicError::new(ErrorCode::AuthorityUnavailable, "rpc timeout"))
    }
    fn evidence_for_tx(&self, s: &EvidenceSourceId, id: &ChainTxId, c: Commitment) -> OicResult<EvidenceBundle> {
        self.0.evidence_for_tx(s, id, c)
    }
    fn evidence_for_candidates(&self, s: &EvidenceSourceId, c: &[PossiblyIssued], k: Commitment) -> OicResult<EvidenceBundle> {
        self.0.evidence_for_candidates(s, c, k)
    }
    fn head(&self) -> StateReference {
        self.0.head()
    }
    fn finalized(&self) -> StateReference {
        self.0.finalized()
    }
}

/// Really submits, then the process "dies" before the acknowledgement returns.
struct CrashingClient(EvmSimulatorClient);

impl ChainClient for CrashingClient {
    fn network_id(&self) -> NetworkId {
        self.0.network_id()
    }
    fn sources(&self) -> Vec<EvidenceSourceId> {
        self.0.sources()
    }
    fn submit(&self, signed: &SignedTransaction) -> OicResult<ChainTxId> {
        self.0.submit(signed).unwrap();
        panic!("simulated crash after the chain accepted the bytes and before the acknowledgement was recorded");
    }
    fn evidence_for_tx(&self, s: &EvidenceSourceId, id: &ChainTxId, c: Commitment) -> OicResult<EvidenceBundle> {
        self.0.evidence_for_tx(s, id, c)
    }
    fn evidence_for_candidates(&self, s: &EvidenceSourceId, c: &[PossiblyIssued], k: Commitment) -> OicResult<EvidenceBundle> {
        self.0.evidence_for_candidates(s, c, k)
    }
    fn head(&self) -> StateReference {
        self.0.head()
    }
    fn finalized(&self) -> StateReference {
        self.0.finalized()
    }
}

#[test]
fn evm_submitted_included_finalized_settles_exposure() {
    let f = fixture();
    let b = broadcaster(&f, Arc::new(EvmSimulatorClient::new(f.sim.clone())), Arc::new(MemorySubmissionStore::new()));
    let fam = f.t.family();
    let rec = b.submit(&fam, &f.candidate, &f.verified, &f.t.profile.chain_profile_id).unwrap();
    assert_eq!(rec.lifecycle, LifecycleState::Submitted);
    assert!(matches!(rec.attempts[0].outcome, AttemptOutcome::Acknowledged { .. }));
    assert!(!rec.has_unknown_attempt());
    // Acknowledged is not inclusion.
    assert_eq!(b.poll(&fam).unwrap(), LifecycleState::Submitted);
    assert_eq!(outstanding(&f.auth, &f.clock, &f.t.asset.asset_id), Amount(AMOUNT));

    // Included at the head, but the finalized view (depth 2) does not reach
    // the block yet, so it is not final.
    f.sim.mine().unwrap();
    assert_eq!(b.poll(&fam).unwrap(), LifecycleState::Included);
    // One more block puts the inclusion block inside the finalized view.
    f.sim.mine().unwrap();
    assert_eq!(b.poll(&fam).unwrap(), LifecycleState::FinalizedSuccess);
    assert!(matches!(f.auth.reservation(&f.reservation).unwrap().state, ReservationState::Settled { success: true, .. }));
    assert_eq!(outstanding(&f.auth, &f.clock, &f.t.asset.asset_id), Amount::ZERO);
    assert_eq!(settled(&f.auth, &f.clock, &f.t.asset.asset_id), Amount(AMOUNT));
    assert_eq!(f.auth.family(&fam).unwrap().lifecycle, LifecycleState::FinalizedSuccess);
    // Terminal: further polls are stable and a rebroadcast is refused.
    assert_eq!(b.poll(&fam).unwrap(), LifecycleState::FinalizedSuccess);
    assert_eq!(b.rebroadcast(&fam).unwrap_err().code, ErrorCode::Conflict);
    assert_eq!(f.sim.balance(&DEST), AMOUNT);
}

#[test]
fn a18_client_claims_failure_but_transaction_lands() {
    let f = fixture();
    let client = FailureClaimingClient(EvmSimulatorClient::new(f.sim.clone()));
    let b = broadcaster(&f, Arc::new(client), Arc::new(MemorySubmissionStore::new()));
    let fam = f.t.family();
    let rec = b.submit(&fam, &f.candidate, &f.verified, &f.t.profile.chain_profile_id).unwrap();
    assert_eq!(rec.lifecycle, LifecycleState::SubmissionUnknown);
    assert!(rec.has_unknown_attempt());
    assert!(matches!(&rec.attempts[0].outcome, AttemptOutcome::ErrorReported { code: ErrorCode::AuthorityUnavailable, .. }));
    // The claimed failure released nothing.
    assert_eq!(outstanding(&f.auth, &f.clock, &f.t.asset.asset_id), Amount(AMOUNT));
    f.sim.mine().unwrap();
    assert_eq!(b.poll(&fam).unwrap(), LifecycleState::Included);
    f.sim.mine_blocks(2).unwrap();
    assert_eq!(b.poll(&fam).unwrap(), LifecycleState::FinalizedSuccess);
    assert_eq!(f.sim.balance(&DEST), AMOUNT);
}

#[test]
fn a31_reorg_drops_transaction_then_reinclusion_finalizes() {
    let f = fixture();
    let b = broadcaster(&f, Arc::new(EvmSimulatorClient::new(f.sim.clone())), Arc::new(MemorySubmissionStore::new()));
    let fam = f.t.family();
    b.submit(&fam, &f.candidate, &f.verified, &f.t.profile.chain_profile_id).unwrap();
    f.sim.mine().unwrap();
    assert_eq!(b.poll(&fam).unwrap(), LifecycleState::Included);
    let included_at = b.record(&fam).unwrap().unwrap().last_inclusion.unwrap();

    f.sim.reorg(1, std::slice::from_ref(&f.verified.signed.chain_tx_id)).unwrap();
    assert_eq!(b.poll(&fam).unwrap(), LifecycleState::Reorged);
    assert_eq!(f.auth.family(&fam).unwrap().lifecycle, LifecycleState::Reorged);
    // Exposure retained: the signed bytes can still execute.
    assert_eq!(outstanding(&f.auth, &f.clock, &f.t.asset.asset_id), Amount(AMOUNT));
    let rec = b.record(&fam).unwrap().unwrap();
    assert_eq!(rec.last_inclusion, None);
    assert_eq!(rec.last_observation, Some(ChainObservation::Reorged { tx_id: f.verified.signed.chain_tx_id.clone(), previous_state: included_at }));

    let rec = b.rebroadcast(&fam).unwrap();
    assert_eq!(rec.lifecycle, LifecycleState::Submitted);
    assert_eq!(rec.attempts.len(), 2);
    f.sim.mine().unwrap();
    assert_eq!(b.poll(&fam).unwrap(), LifecycleState::Included);
    f.sim.mine_blocks(2).unwrap();
    assert_eq!(b.poll(&fam).unwrap(), LifecycleState::FinalizedSuccess);
    assert_eq!(outstanding(&f.auth, &f.clock, &f.t.asset.asset_id), Amount::ZERO);
}

#[test]
fn a31_reorg_reincluding_in_another_block_updates_inclusion() {
    let f = fixture();
    let b = broadcaster(&f, Arc::new(EvmSimulatorClient::new(f.sim.clone())), Arc::new(MemorySubmissionStore::new()));
    let fam = f.t.family();
    b.submit(&fam, &f.candidate, &f.verified, &f.t.profile.chain_profile_id).unwrap();
    f.sim.mine().unwrap();
    assert_eq!(b.poll(&fam).unwrap(), LifecycleState::Included);
    let first = b.record(&fam).unwrap().unwrap().last_inclusion.unwrap();
    // Reorg without dropping: re-included in the replacement block (new hash).
    f.sim.reorg(1, &[]).unwrap();
    assert_eq!(b.poll(&fam).unwrap(), LifecycleState::Included);
    let second = b.record(&fam).unwrap().unwrap().last_inclusion.unwrap();
    assert_eq!(first.height, second.height);
    assert_ne!(first.hash, second.hash);
    f.sim.mine_blocks(2).unwrap();
    assert_eq!(b.poll(&fam).unwrap(), LifecycleState::FinalizedSuccess);
}

#[test]
fn a30_conflicting_sources_quarantine_and_never_release() {
    let f = fixture();
    let honest = EvidenceSourceId::unchecked(SOURCE_ID);
    let liar = EvidenceSourceId::unchecked("devsim-evm-liar");
    let client = EvmSimulatorClient::with_sources(f.sim.clone(), vec![honest, liar.clone()]).unwrap();
    let b = broadcaster(&f, Arc::new(client), Arc::new(MemorySubmissionStore::new()));
    let fam = f.t.family();
    b.submit(&fam, &f.candidate, &f.verified, &f.t.profile.chain_profile_id).unwrap();
    // The liar claims deep inclusion while the transaction is still pending.
    let head = f.sim.head();
    let hash = parse_tx_id(&f.verified.signed.chain_tx_id).unwrap();
    let lie = TxObservation {
        included: true,
        block_height: head.height,
        block_hash: head.hash.clone(),
        success: true,
        gas_used: GAS_NATIVE_TRANSFER,
        effective_gas_price: Amount(DEFAULT_BASE_FEE),
        l1_fee: Amount::ZERO,
        operator_fee: Amount::ZERO,
        confirmations: 50,
        nonce_consumed_by: None,
    };
    f.sim.set_lie(&liar, hash, lie).unwrap();
    let lifecycle = b.poll(&fam).unwrap();
    assert_eq!(lifecycle, LifecycleState::Submitted);
    assert!(f.auth.family(&fam).unwrap().quarantined);
    let rec = b.record(&fam).unwrap().unwrap();
    assert!(rec.quarantined);
    assert!(matches!(rec.last_observation, Some(ChainObservation::Conflict { ref sources, .. }) if sources.len() == 2));

    // Even after the transaction really finalizes and the liar stops lying,
    // nothing is released while quarantined.
    f.sim.clear_lies(&liar);
    f.sim.mine_blocks(4).unwrap();
    assert_eq!(b.poll(&fam).unwrap(), LifecycleState::Submitted);
    assert_eq!(b.resolve_unknown(&fam).unwrap(), LifecycleState::Submitted);
    assert!(matches!(f.auth.reservation(&f.reservation).unwrap().state, ReservationState::Released { .. }));
    assert_eq!(outstanding(&f.auth, &f.clock, &f.t.asset.asset_id), Amount(AMOUNT));
    assert_eq!(b.rebroadcast(&fam).unwrap_err().code, ErrorCode::IssuanceUncertain);
    assert_eq!(b.submit(&fam, &f.candidate, &f.verified, &f.t.profile.chain_profile_id).unwrap_err().code, ErrorCode::IssuanceUncertain);
}

#[test]
fn source_views_report_each_source_without_feeding() {
    let f = fixture();
    let honest = EvidenceSourceId::unchecked(SOURCE_ID);
    let liar = EvidenceSourceId::unchecked("devsim-evm-liar");
    let client = EvmSimulatorClient::with_sources(f.sim.clone(), vec![honest.clone(), liar.clone()]).unwrap();
    let b = broadcaster(&f, Arc::new(client), Arc::new(MemorySubmissionStore::new()));
    let fam = f.t.family();
    b.submit(&fam, &f.candidate, &f.verified, &f.t.profile.chain_profile_id).unwrap();
    f.sim.mine_blocks(1).unwrap();
    assert_eq!(b.poll(&fam).unwrap(), LifecycleState::Included);
    let before = b.record(&fam).unwrap().unwrap();

    // The liar says the included transaction is not on its chain.
    let hash = parse_tx_id(&f.verified.signed.chain_tx_id).unwrap();
    let missing = TxObservation {
        included: false,
        block_height: 0,
        block_hash: Bytes(Vec::new()),
        success: false,
        gas_used: 0,
        effective_gas_price: Amount::ZERO,
        l1_fee: Amount::ZERO,
        operator_fee: Amount::ZERO,
        confirmations: 0,
        nonce_consumed_by: None,
    };
    f.sim.set_lie(&liar, hash, missing).unwrap();
    let report = b.source_views(&fam).unwrap();
    assert!(!report.agree);
    assert_eq!(report.chain_tx_id, f.verified.signed.chain_tx_id);
    assert_eq!(report.sources.len(), 2);
    assert_eq!(report.sources[0].source, honest);
    assert!(matches!(report.sources[0].observed, SourceObservation::Included { execution_success: true, .. }));
    assert_eq!(report.sources[1].source, liar);
    assert_eq!(report.sources[1].observed, SourceObservation::NotVisible);
    // Reading fed nothing: no quarantine, record unchanged.
    assert!(!f.auth.family(&fam).unwrap().quarantined);
    assert_eq!(b.record(&fam).unwrap().unwrap(), before);

    // Same block and result, different fee: `poll` would quarantine on this,
    // so the report must not call it agreement, and it shows both fees.
    let SourceObservation::Included { state, fee_paid, .. } = report.sources[0].observed.clone() else { unreachable!() };
    let fee_lie = TxObservation {
        included: true,
        block_height: state.height,
        block_hash: state.hash.clone(),
        success: true,
        gas_used: 21_000,
        effective_gas_price: Amount(fee_paid.0 / 21_000 + 1),
        l1_fee: Amount::ZERO,
        operator_fee: Amount::ZERO,
        confirmations: 1,
        nonce_consumed_by: None,
    };
    f.sim.set_lie(&liar, hash, fee_lie).unwrap();
    let report = b.source_views(&fam).unwrap();
    let fees: Vec<_> = report
        .sources
        .iter()
        .map(|s| match &s.observed {
            SourceObservation::Included { state: at, fee_paid, .. } => (at.height, *fee_paid),
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(fees[0].0, fees[1].0, "same block");
    assert_ne!(fees[0].1, fees[1].1, "the differing fee is shown");
    assert!(!report.agree, "a fee difference is a disagreement");

    f.sim.clear_lies(&liar);
    assert!(b.source_views(&fam).unwrap().agree);
    assert_eq!(b.source_views(&OperationFamilyId::unchecked("fam-none")).unwrap_err().code, ErrorCode::NotFound);
}

#[test]
fn crash_before_ack_reopens_as_submission_unknown_then_resolves() {
    let f = fixture();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("submissions.jsonl");
    let fam = f.t.family();
    {
        let store = Arc::new(FileSubmissionStore::open(&path).unwrap());
        assert_eq!(store.path(), path);
        let b = broadcaster(&f, Arc::new(CrashingClient(EvmSimulatorClient::new(f.sim.clone()))), store);
        let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| b.submit(&fam, &f.candidate, &f.verified, &f.t.profile.chain_profile_id)));
        assert!(crashed.is_err());
    }
    // Restart: the pending attempt was durable before the chain call.
    let store = Arc::new(FileSubmissionStore::open(&path).unwrap());
    let rec = store.get(&fam).unwrap().unwrap();
    assert_eq!(rec.attempts.len(), 1);
    assert_eq!(rec.attempts[0].outcome, AttemptOutcome::Pending);
    let b = broadcaster(&f, Arc::new(EvmSimulatorClient::new(f.sim.clone())), store.clone());
    assert_eq!(b.recover().unwrap(), vec![fam.clone()]);
    assert_eq!(b.recover().unwrap(), Vec::<OperationFamilyId>::new());
    let rec = b.record(&fam).unwrap().unwrap();
    assert_eq!(rec.lifecycle, LifecycleState::SubmissionUnknown);
    assert!(matches!(rec.attempts[0].outcome, AttemptOutcome::Interrupted { .. }));
    // Not yet mined, nonce not consumed: invalidation cannot be proved.
    assert_eq!(b.resolve_unknown(&fam).unwrap(), LifecycleState::SubmissionUnknown);
    assert_eq!(outstanding(&f.auth, &f.clock, &f.t.asset.asset_id), Amount(AMOUNT));

    // The chain had accepted the bytes: once mined, the real outcome wins.
    f.sim.mine().unwrap();
    assert_eq!(b.resolve_unknown(&fam).unwrap(), LifecycleState::Included);
    f.sim.mine_blocks(2).unwrap();
    assert_eq!(b.resolve_unknown(&fam).unwrap(), LifecycleState::FinalizedSuccess);
    drop(b);

    // The file survives a torn tail (truncated) but not an altered record.
    let reopened = FileSubmissionStore::open(&path).unwrap();
    assert_eq!(reopened.get(&fam).unwrap().unwrap().lifecycle, LifecycleState::FinalizedSuccess);
    drop(reopened);
    std::fs::OpenOptions::new().append(true).open(&path).and_then(|mut fh| std::io::Write::write_all(&mut fh, b"{\"torn")).unwrap();
    let reopened = FileSubmissionStore::open(&path).unwrap();
    assert_eq!(reopened.list().unwrap().len(), 1);
    drop(reopened);
    std::fs::OpenOptions::new().append(true).open(&path).and_then(|mut fh| std::io::Write::write_all(&mut fh, b"not json\n")).unwrap();
    assert_eq!(FileSubmissionStore::open(&path).err().unwrap().code, ErrorCode::RecoveryRequired);
}

#[test]
fn bindings_and_registration_are_checked() {
    let f = fixture();
    let mut b = Broadcaster::new(f.auth.clone(), Arc::new(MemorySubmissionStore::new()), Arc::new(SimTime(f.clock.clone())));
    // Client for another network than the profile.
    let other = Arc::new(EvmSimulator::new(EvmSimConfig { chain_id: 5, ..EvmSimConfig::with_seed([1; 32]) }, f.clock.clone()).unwrap());
    assert_eq!(b.register_network(f.sim.profile(), Arc::new(EvmAdapter), Arc::new(EvmSimulatorClient::new(other))).unwrap_err().code, ErrorCode::ScopeMismatch);
    assert_eq!(
        b.register_network(f.sim.profile(), Arc::new(oic_adapter_solana::SolanaAdapter), Arc::new(EvmSimulatorClient::new(f.sim.clone()))).unwrap_err().code,
        ErrorCode::ScopeMismatch
    );
    assert!(EvmSimulatorClient::with_sources(f.sim.clone(), vec![]).is_err());
    let client = EvmSimulatorClient::new(f.sim.clone());
    assert_eq!(
        client.evidence_for_tx(&EvidenceSourceId::unchecked("unknown"), &f.verified.signed.chain_tx_id, Commitment::Latest).unwrap_err().code,
        ErrorCode::InvalidRequest
    );
    b.register_network(f.sim.profile(), Arc::new(EvmAdapter), Arc::new(client)).unwrap();
    let prof = f.t.profile.chain_profile_id.clone();
    // Wrong family / wrong profile.
    assert_eq!(b.submit(&OperationFamilyId::unchecked("fam-x"), &f.candidate, &f.verified, &prof).unwrap_err().code, ErrorCode::ScopeMismatch);
    assert_eq!(b.submit(&f.t.family(), &f.candidate, &f.verified, &ChainProfileId::unchecked("other")).unwrap_err().code, ErrorCode::ScopeMismatch);
    assert_eq!(b.poll(&f.t.family()).unwrap_err().code, ErrorCode::NotFound);
    // A different candidate for an already recorded family is refused.
    b.submit(&f.t.family(), &f.candidate, &f.verified, &prof).unwrap();
    let mut other_candidate = f.candidate.clone();
    other_candidate.candidate_id = CandidateId::unchecked("cand-2");
    let mut other_signed = f.verified.clone();
    other_signed.signed.candidate_id = other_candidate.candidate_id.clone();
    assert_eq!(b.submit(&f.t.family(), &other_candidate, &other_signed, &prof).unwrap_err().code, ErrorCode::Conflict);
    // Recording it as possibly issued needs the authority to have released it.
    assert_eq!(b.register_possibly_issued(&f.t.family(), &other_candidate, &other_signed.signed, &prof).unwrap_err().code, ErrorCode::NotFound);
    // Same candidate again is an idempotent re-registration / rebroadcast.
    assert_eq!(b.register_possibly_issued(&f.t.family(), &f.candidate, &f.verified.signed, &prof).unwrap().attempts.len(), 1);
    let again = b.submit(&f.t.family(), &f.candidate, &f.verified, &prof).unwrap();
    assert_eq!(again.attempts.len(), 2);
    assert!(matches!(again.attempts[1].outcome, AttemptOutcome::ErrorReported { code: ErrorCode::ResourceConflict, .. }));
    assert_eq!(again.lifecycle, LifecycleState::Submitted);
    assert!(Arc::ptr_eq(b.authority(), &f.auth));
}

/// Build, sign, and release a fee replacement (revision 2) of the fixture's
/// candidate at the authority: a second possibly issued sibling.
fn replacement(f: &Fixture) -> (Candidate, VerifiedSignedTransaction, ReservationId) {
    let sender = address_of(&key()).unwrap();
    let gas_call = EvmGasCall { from: sender, to: DEST, value: AMOUNT, data: vec![] };
    let ev = f.sim.evidence(&EvmEvidenceQuery::latest().sender(sender).contract(sender).allowances(sender).gas_call(gas_call)).unwrap();
    let mut ctx = f.t.build_ctx(ev.clone(), "cand-2", f.clock.now());
    ctx.candidate_revision = 2;
    let candidate = EvmAdapter.build_fee_replacement(&ctx, &f.candidate).unwrap();
    let op = EvmAdapter.verify_candidate(&candidate, &AuthorizationTarget::Intent(&f.t.intent), &f.t.vctx(&ev)).unwrap();
    let sig = sign_digest(&key(), candidate.signing_payloads[0].message_or_digest.as_slice());
    let signed = EvmAdapter.assemble_signed_transaction(&candidate, &f.t.party.key, &[sig]).unwrap();
    let verified = EvmAdapter.verify_signed_transaction(&signed, &candidate, &f.t.party.key).unwrap();
    let reservation = release(&f.auth, &f.clock, &f.t.intent.intent_id, &candidate, &op.claims);
    (candidate, verified, reservation)
}

/// Acknowledges every submission without handing it to the chain, so the
/// earlier candidate already in the mempool is the one that executes.
struct SwallowingClient(EvmSimulatorClient);

impl ChainClient for SwallowingClient {
    fn network_id(&self) -> NetworkId {
        self.0.network_id()
    }
    fn sources(&self) -> Vec<EvidenceSourceId> {
        self.0.sources()
    }
    fn submit(&self, signed: &SignedTransaction) -> OicResult<ChainTxId> {
        Ok(signed.chain_tx_id.clone())
    }
    fn evidence_for_tx(&self, s: &EvidenceSourceId, id: &ChainTxId, c: Commitment) -> OicResult<EvidenceBundle> {
        self.0.evidence_for_tx(s, id, c)
    }
    fn evidence_for_candidates(&self, s: &EvidenceSourceId, c: &[PossiblyIssued], k: Commitment) -> OicResult<EvidenceBundle> {
        self.0.evidence_for_candidates(s, c, k)
    }
    fn head(&self) -> StateReference {
        self.0.head()
    }
    fn finalized(&self) -> StateReference {
        self.0.finalized()
    }
}

#[test]
fn replacement_is_broadcast_alongside_the_original_and_its_inclusion_invalidates_the_original() {
    let f = fixture();
    let b = broadcaster(&f, Arc::new(EvmSimulatorClient::new(f.sim.clone())), Arc::new(MemorySubmissionStore::new()));
    let fam = f.t.family();
    let profile = f.t.profile.chain_profile_id.clone();
    b.submit(&fam, &f.candidate, &f.verified, &profile).unwrap();
    let (cand2, ver2, res2) = replacement(&f);
    // The same revision again, or the old revision, is not a replacement.
    assert_eq!(b.submit(&fam, &f.candidate, &ver2, &profile).unwrap_err().code, ErrorCode::ScopeMismatch);
    let rec = b.submit(&fam, &cand2, &ver2, &profile).unwrap();
    assert_eq!(rec.candidate.candidate_id, cand2.candidate_id);
    assert_eq!(rec.superseded.len(), 1);
    assert_eq!(rec.superseded[0].candidate.candidate_id, f.candidate.candidate_id);
    assert_eq!(rec.possibly_issued().len(), 2);
    // Both may execute until the nonce is consumed: exposure counted once
    // (mutually exclusive siblings), not released.
    assert_eq!(outstanding(&f.auth, &f.clock, &f.t.asset.asset_id), Amount(AMOUNT));

    f.sim.mine().unwrap();
    assert_eq!(b.poll(&fam).unwrap(), LifecycleState::Included);
    assert_eq!(b.record(&fam).unwrap().unwrap().candidate.candidate_id, cand2.candidate_id);
    f.sim.mine_blocks(2).unwrap();
    assert_eq!(b.poll(&fam).unwrap(), LifecycleState::FinalizedSuccess);
    assert!(matches!(f.auth.reservation(&res2).unwrap().state, ReservationState::Settled { success: true, .. }));
    assert!(matches!(f.auth.reservation(&f.reservation).unwrap().state, ReservationState::Invalidated { .. }));
    assert_eq!(outstanding(&f.auth, &f.clock, &f.t.asset.asset_id), Amount::ZERO);
    assert_eq!(f.sim.balance(&DEST), AMOUNT, "paid exactly once");
    // Resubmitting the included candidate is a no-op on a resolved family.
    assert_eq!(b.submit(&fam, &cand2, &ver2, &profile).unwrap().lifecycle, LifecycleState::FinalizedSuccess);
}

#[test]
fn replacement_when_the_original_executes_promotes_the_original() {
    let f = fixture();
    let fam = f.t.family();
    let profile = f.t.profile.chain_profile_id.clone();
    let real = broadcaster(&f, Arc::new(EvmSimulatorClient::new(f.sim.clone())), Arc::new(MemorySubmissionStore::new()));
    real.submit(&fam, &f.candidate, &f.verified, &profile).unwrap();
    // A broadcaster whose replacement never reaches the network.
    let store = Arc::new(MemorySubmissionStore::new());
    store.put(&real.record(&fam).unwrap().unwrap()).unwrap();
    let b = broadcaster(&f, Arc::new(SwallowingClient(EvmSimulatorClient::new(f.sim.clone()))), store);
    let (cand2, ver2, res2) = replacement(&f);
    b.submit(&fam, &cand2, &ver2, &profile).unwrap();

    f.sim.mine().unwrap();
    assert_eq!(b.poll(&fam).unwrap(), LifecycleState::Included);
    let rec = b.record(&fam).unwrap().unwrap();
    assert_eq!(rec.candidate.candidate_id, f.candidate.candidate_id, "the included original is current again");
    assert_eq!(rec.superseded[0].candidate.candidate_id, cand2.candidate_id);
    f.sim.mine_blocks(2).unwrap();
    assert_eq!(b.poll(&fam).unwrap(), LifecycleState::FinalizedSuccess);
    assert!(matches!(f.auth.reservation(&f.reservation).unwrap().state, ReservationState::Settled { success: true, .. }));
    assert!(matches!(f.auth.reservation(&res2).unwrap().state, ReservationState::Invalidated { .. }));
    assert_eq!(f.sim.balance(&DEST), AMOUNT);
}

#[test]
fn cancel_request_stops_rebroadcast_and_replacement_but_not_observation() {
    let f = fixture();
    let b = broadcaster(&f, Arc::new(EvmSimulatorClient::new(f.sim.clone())), Arc::new(MemorySubmissionStore::new()));
    let fam = f.t.family();
    let profile = f.t.profile.chain_profile_id.clone();
    assert_eq!(b.request_cancel(&fam).unwrap_err().code, ErrorCode::NotFound);
    b.submit(&fam, &f.candidate, &f.verified, &profile).unwrap();
    let first = b.request_cancel(&fam).unwrap();
    let at = first.cancel_requested_at.expect("recorded");
    assert_eq!(b.request_cancel(&fam).unwrap().cancel_requested_at, Some(at), "idempotent");
    assert_eq!(b.rebroadcast(&fam).unwrap_err().code, ErrorCode::Conflict);
    assert_eq!(b.submit(&fam, &f.candidate, &f.verified, &profile).unwrap_err().code, ErrorCode::Conflict, "a same-bytes retry is a broadcast too");
    let (cand2, ver2, _) = replacement(&f);
    assert_eq!(b.submit(&fam, &cand2, &ver2, &profile).unwrap_err().code, ErrorCode::Conflict);
    // A request is not a guarantee: exposure stays, and the already sent
    // bytes still land and are reported.
    assert_eq!(outstanding(&f.auth, &f.clock, &f.t.asset.asset_id), Amount(AMOUNT));
    f.sim.mine_blocks(3).unwrap();
    assert_eq!(b.poll(&fam).unwrap(), LifecycleState::FinalizedSuccess);
    assert_eq!(f.sim.balance(&DEST), AMOUNT);
}

/// Build, sign, and release a same-nonce cancellation (revision 2) of the
/// fixture's candidate at the authority.
fn cancellation(f: &Fixture) -> (Candidate, VerifiedSignedTransaction, ReservationId) {
    cancellation_of(f, &f.candidate, 2)
}

/// A cancellation at `revision` that outbids `replaced`.
fn cancellation_of(f: &Fixture, replaced: &Candidate, revision: u32) -> (Candidate, VerifiedSignedTransaction, ReservationId) {
    let sender = address_of(&key()).unwrap();
    let ev = f.sim.evidence(&EvmEvidenceQuery::latest().sender(sender).contract(sender)).unwrap();
    let mut ctx = f.t.build_ctx(ev.clone(), &format!("cand-{revision}"), f.clock.now());
    ctx.candidate_revision = revision;
    let candidate = EvmAdapter.build_cancellation(&ctx, replaced).unwrap();
    let op = EvmAdapter.verify_candidate(&candidate, &AuthorizationTarget::Cancellation(&f.t.intent), &f.t.vctx(&ev)).unwrap();
    assert!(op.claims.asset_outflows.is_empty());
    let sig = sign_digest(&key(), candidate.signing_payloads[0].message_or_digest.as_slice());
    let signed = EvmAdapter.assemble_signed_transaction(&candidate, &f.t.party.key, &[sig]).unwrap();
    let verified = EvmAdapter.verify_signed_transaction(&signed, &candidate, &f.t.party.key).unwrap();
    let reservation = release(&f.auth, &f.clock, &f.t.intent.intent_id, &candidate, &op.claims);
    (candidate, verified, reservation)
}

#[test]
fn cancellation_invalidates_the_transfer_and_charges_only_its_fee() {
    let f = fixture();
    let b = broadcaster(&f, Arc::new(EvmSimulatorClient::new(f.sim.clone())), Arc::new(MemorySubmissionStore::new()));
    let fam = f.t.family();
    let profile = f.t.profile.chain_profile_id.clone();
    b.submit(&fam, &f.candidate, &f.verified, &profile).unwrap();
    let (cand2, ver2, res2) = cancellation(&f);
    // A plain cancel request does not stop the cancellation itself.
    b.request_cancel(&fam).unwrap();
    let rec = b.submit_cancellation(&fam, &cand2, &ver2, &profile).unwrap();
    assert!(rec.current_is_cancellation() && rec.cancel_requested_at.is_some());
    assert_eq!(rec.possibly_issued().len(), 2, "the transfer stays watched");
    // The transfer is never broadcast again; the cancellation may be.
    assert_eq!(b.submit(&fam, &f.candidate, &f.verified, &profile).unwrap_err().code, ErrorCode::Conflict);
    assert!(b.submit_cancellation(&fam, &cand2, &ver2, &profile).is_ok());
    assert_eq!(outstanding(&f.auth, &f.clock, &f.t.asset.asset_id), Amount(AMOUNT), "reserved until the nonce is used");

    f.sim.mine_blocks(3).unwrap();
    assert_eq!(b.poll(&fam).unwrap(), LifecycleState::DefinitivelyInvalidated);
    assert!(matches!(f.auth.reservation(&f.reservation).unwrap().state, ReservationState::Invalidated { .. }));
    assert!(matches!(f.auth.reservation(&res2).unwrap().state, ReservationState::Settled { .. }));
    assert_eq!(outstanding(&f.auth, &f.clock, &f.t.asset.asset_id), Amount::ZERO);
    assert_eq!(settled(&f.auth, &f.clock, &f.t.asset.asset_id), Amount::ZERO, "no asset moved");
    assert_eq!(f.sim.balance(&DEST), 0, "the payee was not paid");
}

/// Codex finding on PR #106: a cancellation released by the authority but
/// not recorded before a crash is adopted like any released sibling,
/// without its cancellation identity. Rebroadcast still refuses it after
/// the cancel request; the verified `submit_cancellation` of the same bytes
/// establishes the identity and sends it, once.
#[test]
fn recovered_cancellation_is_sent_by_submit_cancellation() {
    let f = fixture();
    let b = broadcaster(&f, Arc::new(EvmSimulatorClient::new(f.sim.clone())), Arc::new(MemorySubmissionStore::new()));
    let fam = f.t.family();
    let profile = f.t.profile.chain_profile_id.clone();
    b.submit(&fam, &f.candidate, &f.verified, &profile).unwrap();
    b.request_cancel(&fam).unwrap();
    let (cand2, ver2, _) = cancellation(&f);
    let adopted = b.register_possibly_issued(&fam, &cand2, &ver2.signed, &profile).unwrap();
    assert_eq!(adopted.candidate.candidate_id, cand2.candidate_id);
    assert!(adopted.attempts.is_empty() && !adopted.current_is_cancellation());
    assert_eq!(b.rebroadcast(&fam).unwrap_err().code, ErrorCode::Conflict, "unlabelled bytes are not sent after the cancel request");
    let rec = b.submit_cancellation(&fam, &cand2, &ver2, &profile).unwrap();
    assert!(rec.current_is_cancellation());
    assert_eq!(rec.attempts.len(), 1);
    assert_eq!(b.submit(&fam, &cand2, &ver2, &profile).unwrap().attempts.len(), 2, "a retry of the labelled cancellation is sent");
    f.sim.mine_blocks(3).unwrap();
    assert_eq!(b.poll(&fam).unwrap(), LifecycleState::DefinitivelyInvalidated);
    assert_eq!(f.sim.balance(&DEST), 0, "the payee was not paid");
}

#[test]
fn cancellation_that_loses_the_race_leaves_the_transfer_settled() {
    let f = fixture();
    let fam = f.t.family();
    let profile = f.t.profile.chain_profile_id.clone();
    let real = broadcaster(&f, Arc::new(EvmSimulatorClient::new(f.sim.clone())), Arc::new(MemorySubmissionStore::new()));
    real.submit(&fam, &f.candidate, &f.verified, &profile).unwrap();
    // The cancellation never reaches the network; the transfer is mined.
    let store = Arc::new(MemorySubmissionStore::new());
    store.put(&real.record(&fam).unwrap().unwrap()).unwrap();
    let b = broadcaster(&f, Arc::new(SwallowingClient(EvmSimulatorClient::new(f.sim.clone()))), store);
    let (cand2, ver2, res2) = cancellation(&f);
    b.submit_cancellation(&fam, &cand2, &ver2, &profile).unwrap();
    f.sim.mine_blocks(3).unwrap();
    assert_eq!(b.poll(&fam).unwrap(), LifecycleState::FinalizedSuccess);
    assert_eq!(b.record(&fam).unwrap().unwrap().candidate.candidate_id, f.candidate.candidate_id);
    assert!(matches!(f.auth.reservation(&f.reservation).unwrap().state, ReservationState::Settled { success: true, .. }));
    assert!(matches!(f.auth.reservation(&res2).unwrap().state, ReservationState::Invalidated { .. }));
    assert_eq!(f.sim.balance(&DEST), AMOUNT);
}

/// An earlier cancellation that the chain includes before a higher-fee one
/// is still a cancellation once promoted: its bytes stay broadcastable.
#[test]
fn promoted_earlier_cancellation_stays_a_cancellation() {
    let f = fixture();
    let fam = f.t.family();
    let profile = f.t.profile.chain_profile_id.clone();
    let real = broadcaster(&f, Arc::new(EvmSimulatorClient::new(f.sim.clone())), Arc::new(MemorySubmissionStore::new()));
    real.submit(&fam, &f.candidate, &f.verified, &profile).unwrap();
    let (cand2, ver2, _) = cancellation(&f);
    real.submit_cancellation(&fam, &cand2, &ver2, &profile).unwrap();
    // The higher-fee cancellation never reaches the network.
    let store = Arc::new(MemorySubmissionStore::new());
    store.put(&real.record(&fam).unwrap().unwrap()).unwrap();
    let b = broadcaster(&f, Arc::new(SwallowingClient(EvmSimulatorClient::new(f.sim.clone()))), store);
    let (cand3, ver3, _) = cancellation_of(&f, &cand2, 3);
    b.submit_cancellation(&fam, &cand3, &ver3, &profile).unwrap();
    f.sim.mine().unwrap();
    assert_eq!(b.poll(&fam).unwrap(), LifecycleState::Included);
    let rec = b.record(&fam).unwrap().unwrap();
    assert_eq!(rec.candidate.candidate_id, cand2.candidate_id, "the included earlier cancellation is current");
    assert!(rec.current_is_cancellation());
    b.rebroadcast(&fam).unwrap();
    f.sim.mine_blocks(2).unwrap();
    assert_eq!(b.poll(&fam).unwrap(), LifecycleState::DefinitivelyInvalidated);
    assert_eq!(f.sim.balance(&DEST), 0);
}

/// Class C at rest (audit 0001-19): a sealed submission journal never holds
/// the candidate's native bytes in clear (a plaintext journal of the same
/// crash does, as the control), still recovers a torn tail and the pending
/// attempt, needs its key, and refuses plaintext lines.
#[test]
fn sealed_submission_journal_hides_class_c_and_needs_its_key() {
    let f = fixture();
    let dir = tempfile::tempdir().unwrap();
    let fam = f.t.family();
    let key = || oic_at_rest::AtRestKey::from_bytes([0x41; 32]);
    let marker: String = f.candidate.native_unsigned_bytes.0.iter().map(|b| format!("{b:02x}")).collect();
    let crash = |store: Arc<FileSubmissionStore>| {
        let b = broadcaster(&f, Arc::new(CrashingClient(EvmSimulatorClient::new(f.sim.clone()))), store);
        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| b.submit(&fam, &f.candidate, &f.verified, &f.t.profile.chain_profile_id))).is_err());
    };
    let plain = dir.path().join("plain.jsonl");
    crash(Arc::new(FileSubmissionStore::open(&plain).unwrap()));
    assert!(String::from_utf8_lossy(&std::fs::read(&plain).unwrap()).contains(&marker), "control: plaintext journal holds the candidate");

    let sealed = dir.path().join("sealed.jsonl");
    crash(Arc::new(FileSubmissionStore::open_sealed(&sealed, key()).unwrap()));
    let mut bytes = std::fs::read(&sealed).unwrap();
    assert!(!String::from_utf8_lossy(&bytes).contains(&marker), "the sealed journal leaks the candidate");
    bytes.extend_from_slice(b"4f4943"); // torn tail of a sealed line
    std::fs::write(&sealed, &bytes).unwrap();
    let store = FileSubmissionStore::open_sealed(&sealed, key()).unwrap();
    assert_eq!(store.get(&fam).unwrap().unwrap().attempts[0].outcome, AttemptOutcome::Pending);
    drop(store);
    let refused = |r: OicResult<FileSubmissionStore>| r.err().unwrap().code;
    assert_eq!(refused(FileSubmissionStore::open_sealed(&sealed, oic_at_rest::AtRestKey::from_bytes([0x42; 32]))), ErrorCode::RecoveryRequired);
    assert_eq!(refused(FileSubmissionStore::open(&sealed)), ErrorCode::RecoveryRequired);
    let before = std::fs::read(&plain).unwrap();
    assert_eq!(refused(FileSubmissionStore::open_sealed(&plain, key())), ErrorCode::RecoveryRequired);
    assert_eq!(std::fs::read(&plain).unwrap(), before, "a refused journal is left untouched");
}
