//! Broadcaster against the Bitcoin and XRPL development simulators with a
//! real authority: submitted → included → finalized with two agreeing
//! sources, a Bitcoin reorg corrected by rebroadcast (A31), and possibly
//! issued candidates released only by a definitive invalidation proof
//! (a final conflicting spend on Bitcoin, a passed LastLedgerSequence on
//! XRPL), and a Bitcoin fee bump released before a crash and adopted once
//! after it.

mod common;

use common::*;
use oic_adapter_api::*;
use oic_adapter_bitcoin::psbt::Psbt;
use oic_adapter_bitcoin::tx::{Transaction, TxIn, TxOut, SEQUENCE_RBF};
use oic_adapter_bitcoin::BitcoinAdapter;
use oic_adapter_xrpl::{XrplAdapter, LEDGER_WINDOW};
use oic_authorization_state::*;
use oic_chain_simulator::bitcoin::{self as btc, BitcoinEvidenceQuery, BitcoinSimConfig, BitcoinSimulator};
use oic_chain_simulator::xrpl::{self as xrp, XrplEvidenceQuery, XrplSimConfig, XrplSimulator};
use oic_chain_simulator::SimClock;
use oic_domain_types::*;
use oic_service_broadcaster::*;
use std::sync::Arc;

struct Fixture<S> {
    sim: Arc<S>,
    clock: SimClock,
    auth: Arc<Authority<InMemoryAuthorityStore>>,
    t: Transfer,
    candidate: Candidate,
    verified: VerifiedSignedTransaction,
    reservation: ReservationId,
}

impl<S> Fixture<S> {
    fn broadcaster(&self, adapter: Arc<dyn ChainAdapter>, client: Arc<dyn ChainClient>) -> Broadcaster<InMemoryAuthorityStore> {
        let mut b = Broadcaster::new(self.auth.clone(), Arc::new(MemorySubmissionStore::new()), Arc::new(SimTime(self.clock.clone())));
        b.register_network(self.t.profile.clone(), adapter, client).unwrap();
        b
    }

    fn outstanding(&self) -> Amount {
        outstanding(&self.auth, &self.clock, &self.t.asset.asset_id)
    }
}

// ---------------------------------------------------------------------------
// Bitcoin
// ---------------------------------------------------------------------------

const SATS: u128 = 300_000;

fn btc_key() -> k256::ecdsa::SigningKey {
    k256::ecdsa::SigningKey::from_bytes(&[0x21u8; 32].into()).unwrap()
}

fn btc_dest() -> Vec<u8> {
    btc::script_of(&k256::ecdsa::SigningKey::from_bytes(&[0x44u8; 32].into()).unwrap())
}

/// `candidate` signed with [`btc_key`] and checked by the adapter.
fn btc_signed(t: &Transfer, candidate: &Candidate) -> VerifiedSignedTransaction {
    use k256::ecdsa::{signature::hazmat::PrehashSigner, Signature};
    let sigs: Vec<SignatureBytes> = candidate
        .signing_payloads
        .iter()
        .map(|pl| {
            let s: Signature = btc_key().sign_prehash(pl.message_or_digest.as_slice()).unwrap();
            SignatureBytes { scheme: btc_scheme(), bytes: Bytes(s.normalize_s().unwrap_or(s).to_bytes().to_vec()) }
        })
        .collect();
    let signed = BitcoinAdapter.assemble_signed_transaction(candidate, &t.party.key, &sigs).unwrap();
    BitcoinAdapter.verify_signed_transaction(&signed, candidate, &t.party.key).unwrap()
}

fn btc_fixture(seed: u8) -> Fixture<BitcoinSimulator> {
    let clock = SimClock::default();
    let sim = Arc::new(BitcoinSimulator::new(BitcoinSimConfig::with_seed([seed; 32]), clock.clone()).unwrap());
    let sk = btc_key();
    let script = btc::script_of(&sk);
    sim.fund(&script, 1_000_000).unwrap();
    sim.mine().unwrap();
    let p = sim.profile();
    let pk = sk.verifying_key().to_encoded_point(true).as_bytes().to_vec();
    let party = party(&p, btc_scheme(), pk, script.clone(), "wpkh".into());
    let a = asset(&p, AssetKind::Native, 8, "BTC");
    let d = destination(&p, btc_dest(), "dest".into());
    let t = Transfer::new(p, party, a, d, SATS, 10_000, 1);
    let ev = sim.evidence(&BitcoinEvidenceQuery::latest().script(&script)).unwrap();
    let candidate = BitcoinAdapter.build_candidate(&t.build_ctx(ev.clone(), "cand-1", clock.now())).unwrap();
    let op = BitcoinAdapter.verify_candidate(&candidate, &AuthorizationTarget::Intent(&t.intent), &t.vctx(&ev)).unwrap();
    let verified = btc_signed(&t, &candidate);
    let auth = authority(&clock);
    let reservation = issue(&auth, &clock, &t, &candidate, &op.claims);
    Fixture { sim, clock, auth, t, candidate, verified, reservation }
}

fn btc_scheme() -> SchemeId {
    oic_adapter_bitcoin::SCHEME
}

fn btc_two_sources(sim: &Arc<BitcoinSimulator>) -> Arc<dyn ChainClient> {
    Arc::new(BitcoinSimulatorClient::with_sources(sim.clone(), vec![EvidenceSourceId::unchecked(btc::SOURCE_ID), EvidenceSourceId::unchecked("devsim-bitcoin-second")]).unwrap())
}

#[test]
fn bitcoin_submitted_to_depth_finality_with_two_agreeing_sources() {
    let f = btc_fixture(1);
    let b = f.broadcaster(Arc::new(BitcoinAdapter), btc_two_sources(&f.sim));
    let fam = f.t.family();
    assert_eq!(b.submit(&fam, &f.candidate, &f.verified, &f.t.profile.chain_profile_id).unwrap().lifecycle, LifecycleState::Submitted);
    assert_eq!(b.poll(&fam).unwrap(), LifecycleState::Submitted);
    f.sim.mine().unwrap();
    assert_eq!(b.poll(&fam).unwrap(), LifecycleState::Included);
    f.sim.mine_blocks(btc::DEFAULT_FINALITY_DEPTH - 2).unwrap();
    assert_eq!(b.poll(&fam).unwrap(), LifecycleState::Included, "one block short of the finality view");
    assert_eq!(f.outstanding(), Amount(SATS));
    f.sim.mine().unwrap();
    assert_eq!(b.poll(&fam).unwrap(), LifecycleState::FinalizedSuccess);
    assert!(matches!(f.auth.reservation(&f.reservation).unwrap().state, ReservationState::Settled { success: true, .. }));
    assert_eq!(f.outstanding(), Amount::ZERO);
    assert_eq!(settled(&f.auth, &f.clock, &f.t.asset.asset_id), Amount(SATS));
    assert_eq!(f.sim.balance_at(&f.sim.head(), &btc_dest(), &AssetKind::Native).unwrap(), Amount(SATS));
}

#[test]
fn bitcoin_reorg_drops_inclusion_then_rebroadcast_finalizes() {
    let f = btc_fixture(2);
    let b = f.broadcaster(Arc::new(BitcoinAdapter), Arc::new(BitcoinSimulatorClient::new(f.sim.clone())));
    let fam = f.t.family();
    b.submit(&fam, &f.candidate, &f.verified, &f.t.profile.chain_profile_id).unwrap();
    f.sim.mine().unwrap();
    assert_eq!(b.poll(&fam).unwrap(), LifecycleState::Included);
    f.sim.reorg(1, std::slice::from_ref(&f.verified.signed.chain_tx_id)).unwrap();
    assert_eq!(b.poll(&fam).unwrap(), LifecycleState::Reorged);
    assert_eq!(f.outstanding(), Amount(SATS));
    // The inputs are still unspent: the same bytes are valid again.
    assert_eq!(b.rebroadcast(&fam).unwrap().lifecycle, LifecycleState::Submitted);
    f.sim.mine_blocks(btc::DEFAULT_FINALITY_DEPTH).unwrap();
    assert_eq!(b.poll(&fam).unwrap(), LifecycleState::FinalizedSuccess);
}

#[test]
fn bitcoin_issuance_unknown_resolves_only_after_a_final_conflicting_spend() {
    let f = btc_fixture(3);
    let b = f.broadcaster(Arc::new(BitcoinAdapter), btc_two_sources(&f.sim));
    let fam = f.t.family();
    assert_eq!(b.register_possibly_issued(&fam, &f.candidate, &f.verified.signed, &f.t.profile.chain_profile_id).unwrap().lifecycle, LifecycleState::IssuanceUnknown);
    assert_eq!(b.resolve_unknown(&fam).unwrap(), LifecycleState::IssuanceUnknown);
    // The wallet spends the same UTXO elsewhere (e.g. a sweep after recovery).
    let psbt = Psbt::decode_canonical(f.candidate.native_unsigned_bytes.as_slice()).unwrap();
    let prevout = psbt.tx.inputs[0].prevout;
    let value = psbt.inputs[0].witness_utxo.as_ref().unwrap().value;
    let mut conflict = Transaction {
        version: 2,
        inputs: vec![TxIn { prevout, script_sig: vec![], sequence: SEQUENCE_RBF, witness: vec![] }],
        outputs: vec![TxOut { value: value - 5_000, script_pubkey: btc::script_of(&btc_key()) }],
        lock_time: 0,
    };
    btc::sign_p2wpkh(&btc_key(), &mut conflict, &[value]).unwrap();
    f.sim.submit(&conflict.encode()).unwrap();
    f.sim.mine().unwrap();
    assert_eq!(b.resolve_unknown(&fam).unwrap(), LifecycleState::IssuanceUnknown, "conflict not yet in the finality view");
    assert_eq!(f.outstanding(), Amount(SATS));
    f.sim.mine_blocks(btc::DEFAULT_FINALITY_DEPTH - 1).unwrap();
    assert_eq!(b.resolve_unknown(&fam).unwrap(), LifecycleState::DefinitivelyInvalidated);
    assert!(matches!(f.auth.reservation(&f.reservation).unwrap().state, ReservationState::Invalidated { .. }));
    assert_eq!(f.outstanding(), Amount::ZERO);
    assert_eq!(settled(&f.auth, &f.clock, &f.t.asset.asset_id), Amount::ZERO);
}

/// Owner's fix for the #80 review: the authority releases a BIP-125 fee
/// bump, then the process crashes before the broadcaster records it. After
/// the restart the broadcaster adopts the released bump without
/// broadcasting it, adopting it again changes nothing, one `rebroadcast`
/// hands it to the chain once, and the family finalizes on the bump with
/// the original invalidated and the payment made once.
#[test]
fn bitcoin_fee_bump_released_but_unrecorded_before_a_crash_is_adopted_once() {
    let f = btc_fixture(4);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("submissions.jsonl");
    let open = |f: &Fixture<BitcoinSimulator>| {
        let mut b = Broadcaster::new(f.auth.clone(), Arc::new(FileSubmissionStore::open(&path).unwrap()), Arc::new(SimTime(f.clock.clone())));
        b.register_network(f.t.profile.clone(), Arc::new(BitcoinAdapter), btc_two_sources(&f.sim)).unwrap();
        b
    };
    let fam = f.t.family();
    let profile = f.t.profile.chain_profile_id.clone();
    let b = open(&f);
    b.submit(&fam, &f.candidate, &f.verified, &profile).unwrap();
    let original_tx = f.verified.signed.chain_tx_id.clone();
    assert_eq!(f.sim.mempool(), vec![original_tx.clone()]);

    // The fee bump over the same inputs is built, signed and released ...
    let script = btc::script_of(&btc_key());
    let ev = f.sim.evidence(&BitcoinEvidenceQuery::latest().script(&script)).unwrap();
    let mut ctx = f.t.build_ctx(ev.clone(), "cand-2", f.clock.now());
    ctx.candidate_revision = 2;
    let bump = BitcoinAdapter.build_fee_replacement(&ctx, &f.candidate).unwrap();
    let op = BitcoinAdapter.verify_candidate(&bump, &AuthorizationTarget::Intent(&f.t.intent), &f.t.vctx(&ev)).unwrap();
    let bump_signed = btc_signed(&f.t, &bump);
    let bump_reservation = release(&f.auth, &f.clock, &f.t.intent.intent_id, &bump, &op.claims);
    // ... and the process dies before `submit` records it.
    drop(b);

    let b = open(&f);
    b.recover().unwrap();
    let first = b.register_possibly_issued(&fam, &bump, &bump_signed.signed, &profile).unwrap();
    assert_eq!(first.candidate, bump, "the bump is now the current candidate");
    assert!(first.attempts.is_empty(), "adoption hands nothing to the chain");
    assert_eq!(first.superseded.len(), 1);
    assert_eq!(first.superseded[0].candidate, f.candidate, "the original stays watched");
    assert_eq!(f.sim.mempool(), vec![original_tx.clone()]);
    let again = b.register_possibly_issued(&fam, &bump, &bump_signed.signed, &profile).unwrap();
    assert_eq!((&again.candidate, &again.attempts, &again.superseded), (&first.candidate, &first.attempts, &first.superseded), "adopting twice changes nothing");
    // A candidate the authority never released is not adopted.
    let mut unreleased_ctx = f.t.build_ctx(ev, "cand-3", f.clock.now());
    unreleased_ctx.candidate_revision = 3;
    let unreleased = BitcoinAdapter.build_fee_replacement(&unreleased_ctx, &bump).unwrap();
    let unreleased_signed = btc_signed(&f.t, &unreleased);
    assert_eq!(b.register_possibly_issued(&fam, &unreleased, &unreleased_signed.signed, &profile).unwrap_err().code, ErrorCode::NotFound);

    // One rebroadcast hands the bump to the chain once; BIP-125 replaces the original.
    let sent = b.rebroadcast(&fam).unwrap();
    assert_eq!(sent.attempts.len(), 1);
    assert_eq!(f.sim.mempool(), vec![bump_signed.signed.chain_tx_id.clone()]);
    f.sim.mine_blocks(btc::DEFAULT_FINALITY_DEPTH).unwrap();
    assert_eq!(b.poll(&fam).unwrap(), LifecycleState::FinalizedSuccess);
    assert!(matches!(f.auth.reservation(&bump_reservation).unwrap().state, ReservationState::Settled { success: true, .. }));
    assert!(matches!(f.auth.reservation(&f.reservation).unwrap().state, ReservationState::Invalidated { .. }));
    assert_eq!(f.outstanding(), Amount::ZERO);
    assert_eq!(f.sim.balance_at(&f.sim.head(), &btc_dest(), &AssetKind::Native).unwrap(), Amount(SATS), "paid once");
    // Adopting the bump after the restart again still broadcasts nothing.
    assert_eq!(b.register_possibly_issued(&fam, &bump, &bump_signed.signed, &profile).unwrap().attempts.len(), 1);
}

/// A BIP-125 cancellation over the transfer's inputs, paid back to the
/// wallet: once final, the family settles DefinitivelyInvalidated, the
/// payee was not paid and only the fee was charged.
#[test]
fn bitcoin_cancellation_invalidates_the_transfer_and_charges_only_its_fee() {
    let f = btc_fixture(5);
    let b = f.broadcaster(Arc::new(BitcoinAdapter), btc_two_sources(&f.sim));
    let fam = f.t.family();
    let profile = f.t.profile.chain_profile_id.clone();
    b.submit(&fam, &f.candidate, &f.verified, &profile).unwrap();

    let script = btc::script_of(&btc_key());
    let ev = f.sim.evidence(&BitcoinEvidenceQuery::latest().script(&script)).unwrap();
    let mut ctx = f.t.build_ctx(ev.clone(), "cand-2", f.clock.now());
    ctx.candidate_revision = 2;
    let cancel = BitcoinAdapter.build_cancellation(&ctx, &f.candidate).unwrap();
    let op = BitcoinAdapter.verify_candidate(&cancel, &AuthorizationTarget::Cancellation(&f.t.intent), &f.t.vctx(&ev)).unwrap();
    assert!(op.claims.asset_outflows.is_empty());
    let cancel_signed = btc_signed(&f.t, &cancel);
    let cancel_reservation = release(&f.auth, &f.clock, &f.t.intent.intent_id, &cancel, &op.claims);

    b.request_cancel(&fam).unwrap();
    let rec = b.submit_cancellation(&fam, &cancel, &cancel_signed, &profile).unwrap();
    assert!(rec.current_is_cancellation());
    assert_eq!(rec.possibly_issued().len(), 2, "the transfer stays watched");
    // BIP-125 took the transfer out of the mempool.
    assert_eq!(f.sim.mempool(), vec![cancel_signed.signed.chain_tx_id.clone()]);
    assert_eq!(f.outstanding(), Amount(SATS), "reserved until a family spend is final");

    f.sim.mine_blocks(btc::DEFAULT_FINALITY_DEPTH).unwrap();
    assert_eq!(b.poll(&fam).unwrap(), LifecycleState::DefinitivelyInvalidated);
    assert!(matches!(f.auth.reservation(&f.reservation).unwrap().state, ReservationState::Invalidated { .. }));
    assert!(matches!(f.auth.reservation(&cancel_reservation).unwrap().state, ReservationState::Settled { .. }));
    assert_eq!(f.outstanding(), Amount::ZERO);
    assert_eq!(settled(&f.auth, &f.clock, &f.t.asset.asset_id), Amount::ZERO, "no asset moved");
    assert_eq!(f.sim.balance_at(&f.sim.head(), &btc_dest(), &AssetKind::Native).unwrap(), Amount(0), "the payee was not paid");
}

// ---------------------------------------------------------------------------
// XRPL
// ---------------------------------------------------------------------------

const DROPS: u128 = 5_000_000;

fn xrpl_fixture(seed: u8) -> Fixture<XrplSimulator> {
    use ed25519_dalek::{Signer, SigningKey};
    let clock = SimClock::default();
    let sim = Arc::new(XrplSimulator::new(XrplSimConfig::with_seed([seed; 32]), clock.clone()).unwrap());
    let sk = SigningKey::from_bytes(&[0x31; 32]);
    let me = xrp::account_of(&sk);
    let dest = xrp::account_of(&SigningKey::from_bytes(&[0x77; 32]));
    sim.fund(me, 100_000_000).unwrap();
    sim.close_ledgers(2).unwrap();
    let p = sim.profile();
    let party = party(&p, SchemeId::Ed25519Pure, sk.verifying_key().to_bytes().to_vec(), me.to_vec(), "r-me".into());
    let a = asset(&p, AssetKind::Native, 6, "XRP");
    let d = destination(&p, dest.to_vec(), "r-dest".into());
    let t = Transfer::new(p, party, a, d, DROPS, 100, 1);
    let ev = sim.evidence(&XrplEvidenceQuery::validated().account(me).account(dest)).unwrap();
    let candidate = XrplAdapter.build_candidate(&t.build_ctx(ev.clone(), "cand-1", clock.now())).unwrap();
    let op = XrplAdapter.verify_candidate(&candidate, &AuthorizationTarget::Intent(&t.intent), &t.vctx(&ev)).unwrap();
    let sig = SignatureBytes { scheme: SchemeId::Ed25519Pure, bytes: Bytes(sk.sign(candidate.signing_payloads[0].message_or_digest.as_slice()).to_bytes().to_vec()) };
    let signed = XrplAdapter.assemble_signed_transaction(&candidate, &t.party.key, &[sig]).unwrap();
    let verified = XrplAdapter.verify_signed_transaction(&signed, &candidate, &t.party.key).unwrap();
    let auth = authority(&clock);
    let reservation = issue(&auth, &clock, &t, &candidate, &op.claims);
    Fixture { sim, clock, auth, t, candidate, verified, reservation }
}

fn xrpl_two_sources(sim: &Arc<XrplSimulator>) -> Arc<dyn ChainClient> {
    Arc::new(XrplSimulatorClient::with_sources(sim.clone(), vec![EvidenceSourceId::unchecked(xrp::SOURCE_ID), EvidenceSourceId::unchecked("devsim-xrpl-second")]).unwrap())
}

#[test]
fn xrpl_submitted_to_validated_with_two_agreeing_sources() {
    let f = xrpl_fixture(1);
    let b = f.broadcaster(Arc::new(XrplAdapter), xrpl_two_sources(&f.sim));
    let fam = f.t.family();
    assert_eq!(b.submit(&fam, &f.candidate, &f.verified, &f.t.profile.chain_profile_id).unwrap().lifecycle, LifecycleState::Submitted);
    assert_eq!(b.poll(&fam).unwrap(), LifecycleState::Submitted);
    f.sim.close_ledger().unwrap();
    assert_eq!(b.poll(&fam).unwrap(), LifecycleState::Included, "closed, not yet validated");
    assert_eq!(f.outstanding(), Amount(DROPS));
    f.sim.close_ledger().unwrap();
    assert_eq!(b.poll(&fam).unwrap(), LifecycleState::FinalizedSuccess);
    assert!(matches!(f.auth.reservation(&f.reservation).unwrap().state, ReservationState::Settled { success: true, .. }));
    assert_eq!(f.outstanding(), Amount::ZERO);
    assert_eq!(settled(&f.auth, &f.clock, &f.t.asset.asset_id), Amount(DROPS));
}

#[test]
fn xrpl_lying_source_quarantines_instead_of_finalizing() {
    let f = xrpl_fixture(2);
    let b = f.broadcaster(Arc::new(XrplAdapter), xrpl_two_sources(&f.sim));
    let fam = f.t.family();
    b.submit(&fam, &f.candidate, &f.verified, &f.t.profile.chain_profile_id).unwrap();
    let hash = oic_adapter_xrpl::codec::tx_hash(f.verified.signed.signed_bytes.as_slice());
    let lie = oic_adapter_xrpl::evidence::TxObservation {
        found: true,
        validated: true,
        ledger_index: 3,
        ledger_hash: Bytes(vec![9; 32]),
        result: "tesSUCCESS".into(),
        fee_drops: 10,
        delivered_drops: DROPS as u64,
    };
    f.sim.set_lie(&EvidenceSourceId::unchecked("devsim-xrpl-second"), hash, lie).unwrap();
    f.sim.close_ledgers(2).unwrap();
    b.poll(&fam).unwrap();
    assert!(b.record(&fam).unwrap().unwrap().quarantined, "A30: disagreement quarantines");
    assert_eq!(f.outstanding(), Amount(DROPS), "no premature release");
}

/// Delegates to the XRPL simulator client and records `note_inclusion`.
struct NotingClient(XrplSimulatorClient, std::sync::Mutex<Vec<(ChainTxId, StateReference)>>);

impl ChainClient for NotingClient {
    fn network_id(&self) -> NetworkId {
        self.0.network_id()
    }
    fn sources(&self) -> Vec<EvidenceSourceId> {
        self.0.sources()
    }
    fn submit(&self, signed: &SignedTransaction) -> OicResult<ChainTxId> {
        self.0.submit(signed)
    }
    fn evidence_for_tx(&self, source: &EvidenceSourceId, tx_id: &ChainTxId, commitment: Commitment) -> OicResult<EvidenceBundle> {
        self.0.evidence_for_tx(source, tx_id, commitment)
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
    fn note_inclusion(&self, tx_id: &ChainTxId, state: &StateReference) {
        self.1.lock().unwrap().push((tx_id.clone(), state.clone()));
    }
}

/// After a restart the broadcaster hands the stored inclusion to the
/// client before polling, so an XRPL client can require its "not found" to
/// cover that ledger instead of reporting a reorg from a short window.
#[test]
fn xrpl_restart_hands_the_stored_inclusion_to_the_client() {
    let f = xrpl_fixture(4);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("submissions.jsonl");
    let fam = f.t.family();
    let client = || Arc::new(NotingClient(XrplSimulatorClient::new(f.sim.clone()), Default::default()));
    let broadcaster = |c: Arc<NotingClient>| {
        let mut b = Broadcaster::new(f.auth.clone(), Arc::new(FileSubmissionStore::open(&path).unwrap()), Arc::new(SimTime(f.clock.clone())));
        b.register_network(f.t.profile.clone(), Arc::new(XrplAdapter), c).unwrap();
        b
    };
    let included = {
        let c = client();
        let b = broadcaster(c.clone());
        b.submit(&fam, &f.candidate, &f.verified, &f.t.profile.chain_profile_id).unwrap();
        assert_eq!(b.poll(&fam).unwrap(), LifecycleState::Submitted);
        assert!(c.1.lock().unwrap().is_empty(), "nothing to hand over before an inclusion");
        f.sim.close_ledger().unwrap();
        assert_eq!(b.poll(&fam).unwrap(), LifecycleState::Included);
        b.record(&fam).unwrap().unwrap().last_inclusion.expect("inclusion is stored")
    };
    // Restart: a new client, the same store.
    let c = client();
    let b = broadcaster(c.clone());
    b.poll(&fam).unwrap();
    assert_eq!(c.1.lock().unwrap().first(), Some(&(f.verified.signed.chain_tx_id.clone(), included)));
}

#[test]
fn xrpl_issuance_unknown_resolves_after_last_ledger_sequence_passes() {
    let f = xrpl_fixture(3);
    let b = f.broadcaster(Arc::new(XrplAdapter), xrpl_two_sources(&f.sim));
    let fam = f.t.family();
    b.register_possibly_issued(&fam, &f.candidate, &f.verified.signed, &f.t.profile.chain_profile_id).unwrap();
    assert_eq!(b.resolve_unknown(&fam).unwrap(), LifecycleState::IssuanceUnknown);
    f.sim.close_ledgers(LEDGER_WINDOW).unwrap();
    assert_eq!(b.resolve_unknown(&fam).unwrap(), LifecycleState::IssuanceUnknown, "validated ledger not yet past LastLedgerSequence");
    assert_eq!(f.outstanding(), Amount(DROPS));
    f.sim.close_ledgers(2).unwrap();
    assert_eq!(b.resolve_unknown(&fam).unwrap(), LifecycleState::DefinitivelyInvalidated);
    assert!(matches!(f.auth.reservation(&f.reservation).unwrap().state, ReservationState::Invalidated { .. }));
    assert_eq!(f.outstanding(), Amount::ZERO);
    assert_eq!(b.rebroadcast(&fam).unwrap_err().code, ErrorCode::Conflict);
}
