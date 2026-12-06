//! XRPL simulator end to end with the pinned adapter: fund an Ed25519
//! account, build/verify/sign/assemble with `oic-adapter-xrpl` from
//! simulator evidence, submit, close ledgers to validation, LastLedgerSequence
//! expiry with an invalidation proof, `tec` results, sequence replacement,
//! and refusals.

mod common;

use common::*;
use ed25519_dalek::{Signer, SigningKey};
use oic_adapter_api::*;
use oic_adapter_xrpl::codec::{tx_hash_from_display, Payment};
use oic_adapter_xrpl::{XrplAdapter, LEDGER_WINDOW, SCHEME};
use oic_chain_simulator::xrpl::*;
use oic_chain_simulator::SimClock;
use oic_domain_types::*;

const FUNDS: u64 = 100_000_000;
const AMOUNT: u128 = 20_000_000;

fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}

struct Fx {
    sim: XrplSimulator,
    sk: SigningKey,
    sender: [u8; 20],
    t: Transfer,
}

fn fixture_paying(dest: [u8; 20], amount: u128) -> Fx {
    let sim = XrplSimulator::new(XrplSimConfig::with_seed([3; 32]), SimClock::default()).unwrap();
    let sk = key(0x31);
    let p = sim.profile();
    let pk = PublicKey { scheme: SCHEME, bytes: Bytes(sk.verifying_key().to_bytes().to_vec()) };
    let (address, display) = XrplAdapter.derive_address(&pk).unwrap();
    let sender: [u8; 20] = address.as_slice().try_into().unwrap();
    sim.fund(sender, FUNDS).unwrap();
    sim.close_ledgers(2).unwrap();
    let party = party(&p, SCHEME, pk.bytes.0.clone(), address.0, display, 1);
    let a = asset(&p, AssetKind::Native, 6, "XRP");
    let d = destination(&p, dest.to_vec(), "r-dest".into());
    let t = Transfer::new(p, party, a, d, amount, 100);
    Fx { sim, sk, sender, t }
}

fn fixture() -> Fx {
    fixture_paying(account_of(&key(0x44)), AMOUNT)
}

impl Fx {
    fn evidence(&self) -> EvidenceBundle {
        let dest: [u8; 20] = self.t.destination.address.as_slice()[..20].try_into().unwrap();
        self.sim.evidence(&XrplEvidenceQuery::validated().account(self.sender).account(dest)).unwrap()
    }

    fn build(&self) -> Candidate {
        XrplAdapter.build_candidate(&self.t.build_ctx(self.evidence(), "cand", 1, self.sim.clock().now())).unwrap()
    }

    fn signed(&self, c: &Candidate) -> SignedTransaction {
        let sig = SignatureBytes { scheme: SCHEME, bytes: Bytes(self.sk.sign(c.signing_payloads[0].message_or_digest.as_slice()).to_bytes().to_vec()) };
        XrplAdapter.assemble_signed_transaction(c, &self.t.party.key, &[sig]).unwrap()
    }

    fn observe(&self, id: &ChainTxId, q: XrplEvidenceQuery) -> ChainObservation {
        XrplAdapter.observe(id, &self.t.profile, &self.sim.evidence(&q.tx_id(id).unwrap()).unwrap()).unwrap()
    }
}

#[test]
fn funded_account_pays_and_reaches_validation() {
    let fx = fixture();
    let c = fx.build();
    let signed = fx.signed(&c);
    let id = fx.sim.submit(signed.signed_bytes.as_slice()).unwrap();
    assert_eq!(id, signed.chain_tx_id);
    assert!(matches!(fx.observe(&id, XrplEvidenceQuery::current()), ChainObservation::Submitted { .. }));
    fx.sim.close_ledger().unwrap();
    assert!(matches!(fx.observe(&id, XrplEvidenceQuery::current()), ChainObservation::Included { execution_success: true, .. }));
    // Not yet in the validated view.
    assert!(matches!(fx.observe(&id, XrplEvidenceQuery::validated()), ChainObservation::Submitted { .. }));
    fx.sim.close_ledger().unwrap();
    match fx.observe(&id, XrplEvidenceQuery::validated()) {
        ChainObservation::Finalized { execution_success, fee_paid, state, .. } => {
            assert!(execution_success);
            assert_eq!(fee_paid, Amount(DEFAULT_BASE_FEE as u128));
            assert_eq!(state.commitment, FINALITY_COMMITMENT);
        }
        other => panic!("{other:?}"),
    }
    let dest = account_of(&key(0x44));
    assert_eq!(fx.sim.account(&dest).balance, AMOUNT as u64);
    assert_eq!(fx.sim.account(&fx.sender).balance, FUNDS - AMOUNT as u64 - DEFAULT_BASE_FEE);
    let seq = Payment::decode(c.native_unsigned_bytes.as_slice()).unwrap().sequence;
    assert_eq!(fx.sim.account(&fx.sender).sequence, seq + 1, "the payment consumed exactly its sequence");
}

#[test]
fn expired_payment_is_never_included_and_invalidation_is_proved() {
    let fx = fixture();
    let c = fx.build();
    let signed = fx.signed(&c);
    let family = c.operation_family_id.clone();
    let invalidation = || {
        let ev = fx.sim.evidence(&XrplEvidenceQuery::validated().account(fx.sender)).unwrap();
        XrplAdapter.prove_invalidation(&family, std::slice::from_ref(&c), &fx.t.profile, &ev).unwrap()
    };
    // Withheld until LastLedgerSequence has passed: submission is refused.
    fx.sim.close_ledgers(LEDGER_WINDOW).unwrap();
    assert_eq!(invalidation(), InvalidationEvidence::Unknown, "validated ledger not yet past LastLedgerSequence");
    assert_eq!(fx.sim.submit(signed.signed_bytes.as_slice()).unwrap_err().code, ErrorCode::StaleEvidence);
    fx.sim.close_ledgers(DEFAULT_VALIDATION_LAG + 1).unwrap();
    assert!(matches!(invalidation(), InvalidationEvidence::Definitive { .. }));
}

#[test]
fn queued_payment_past_its_window_is_dropped() {
    let fx = fixture();
    let c = fx.build();
    let mut p = Payment::decode(c.native_unsigned_bytes.as_slice()).unwrap();
    // A gap in the sequence keeps it queued until it expires.
    p.sequence += 1;
    let blob = sign_payment(&fx.sk, &mut p);
    let id = fx.sim.submit(&blob).unwrap();
    fx.sim.close_ledgers(LEDGER_WINDOW + 1).unwrap();
    assert!(fx.sim.pending().is_empty());
    assert!(matches!(fx.observe(&id, XrplEvidenceQuery::current()), ChainObservation::Submitted { .. }));
}

#[test]
fn tec_results_charge_the_fee_and_deliver_nothing() {
    // An unfunded new account below the base reserve.
    let fresh = account_of(&key(0x55));
    let fx = fixture_paying(fresh, 2_000_000);
    let c = fx.build();
    let mut p = Payment::decode(c.native_unsigned_bytes.as_slice()).unwrap();
    p.amount_drops = 999;
    let blob = sign_payment(&fx.sk, &mut p);
    let id = fx.sim.submit(&blob).unwrap();
    fx.sim.close_ledgers(2).unwrap();
    let hash = tx_hash_from_display(id.as_str()).unwrap();
    let ev = fx.sim.evidence(&XrplEvidenceQuery::validated().tx(hash)).unwrap();
    match XrplAdapter.observe(&id, &fx.t.profile, &ev).unwrap() {
        ChainObservation::Finalized { execution_success, fee_paid, .. } => {
            assert!(!execution_success);
            assert_eq!(fee_paid, Amount(DEFAULT_BASE_FEE as u128));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(fx.sim.ledger(fx.sim.head().height as u32 - 1).unwrap().transactions[0].result, "tecNO_DST_INSUF_XRP");
    assert_eq!(fx.sim.account(&fresh), XrplAccount::default());
    assert_eq!(fx.sim.account(&fx.sender).balance, FUNDS - DEFAULT_BASE_FEE);
}

#[test]
fn same_sequence_replacement_needs_a_fee_bump_and_refusals_hold() {
    let fx = fixture();
    let c = fx.build();
    let signed = fx.signed(&c);
    let tampered = {
        let mut p = Payment::decode(signed.signed_bytes.as_slice()).unwrap();
        p.amount_drops += 1;
        p.encode_signed()
    };
    assert_eq!(fx.sim.submit(&tampered).unwrap_err().code, ErrorCode::InvalidSignature);
    fx.sim.submit(signed.signed_bytes.as_slice()).unwrap();
    assert_eq!(fx.sim.submit(signed.signed_bytes.as_slice()).unwrap_err().code, ErrorCode::ResourceConflict);
    let mut p = Payment::decode(c.native_unsigned_bytes.as_slice()).unwrap();
    p.fee_drops = DEFAULT_BASE_FEE + 1;
    assert_eq!(fx.sim.submit(&sign_payment(&fx.sk, &mut p)).unwrap_err().code, ErrorCode::ResourceConflict);
    p.fee_drops = DEFAULT_BASE_FEE * 2;
    let replacement = fx.sim.submit(&sign_payment(&fx.sk, &mut p)).unwrap();
    assert_eq!(fx.sim.pending(), vec![replacement.clone()]);
    fx.sim.close_ledger().unwrap();
    // The consumed sequence cannot be reused.
    assert_eq!(fx.sim.submit(signed.signed_bytes.as_slice()).unwrap_err().code, ErrorCode::ResourceConflict);
    // A fee below the base fee is refused.
    let mut low = Payment::decode(c.native_unsigned_bytes.as_slice()).unwrap();
    low.sequence += 1;
    low.fee_drops = DEFAULT_BASE_FEE - 1;
    assert_eq!(fx.sim.submit(&sign_payment(&fx.sk, &mut low)).unwrap_err().code, ErrorCode::BudgetExceeded);
}

#[test]
fn require_dest_tag_flag_reaches_the_adapter_through_evidence() {
    let fx = fixture();
    let dest = account_of(&key(0x44));
    fx.sim.fund(dest, 5_000_000).unwrap();
    fx.sim.close_ledger().unwrap();
    fx.sim.set_account_flags(dest, oic_adapter_xrpl::evidence::LSF_REQUIRE_DEST_TAG).unwrap();
    fx.sim.close_ledgers(DEFAULT_VALIDATION_LAG).unwrap();
    let e = XrplAdapter.build_candidate(&fx.t.build_ctx(fx.evidence(), "cand", 1, fx.sim.clock().now())).unwrap_err();
    assert_eq!(e.code, ErrorCode::ScopeMismatch);
}

#[test]
fn lying_source_differs_only_where_told() {
    let fx = fixture();
    let liar = EvidenceSourceId::unchecked("liar");
    let lie = oic_adapter_xrpl::evidence::TxObservation {
        found: true,
        validated: true,
        ledger_index: 1,
        ledger_hash: Bytes(vec![1; 32]),
        result: "tesSUCCESS".into(),
        fee_drops: 10,
        delivered_drops: 1,
    };
    assert!(fx.sim.set_lie(&EvidenceSourceId::unchecked(SOURCE_ID), [5; 32], lie.clone()).is_err());
    fx.sim.set_lie(&liar, [5; 32], lie).unwrap();
    let q = XrplEvidenceQuery::validated().tx([5; 32]);
    assert_ne!(fx.sim.evidence_from(&liar, &q).unwrap().items, fx.sim.evidence(&q).unwrap().items);
    fx.sim.clear_lies(&liar);
    assert_eq!(fx.sim.evidence_from(&liar, &q).unwrap().items, fx.sim.evidence(&q).unwrap().items);
}

#[test]
fn balance_at_reads_each_closed_ledger_and_refuses_unknown_states() {
    let fx = fixture();
    let funded = fx.sim.head();
    assert_eq!(fx.sim.balance_at(&funded, &fx.sender, &AssetKind::Native).unwrap(), Amount(FUNDS as u128));
    let genesis = fx.sim.ledger(1).unwrap();
    let genesis = StateReference { height: 1, hash: Bytes(genesis.hash.to_vec()), commitment: FINALITY_COMMITMENT.into() };
    assert_eq!(fx.sim.balance_at(&genesis, &fx.sender, &AssetKind::Native).unwrap(), Amount(0), "absent account holds 0");
    let c = fx.build();
    fx.sim.submit(fx.signed(&c).signed_bytes.as_slice()).unwrap();
    fx.sim.close_ledger().unwrap();
    let paid = fx.sim.head();
    assert_eq!(
        fx.sim.balance_at(&paid, &fx.sender, &AssetKind::Native).unwrap(),
        Amount(FUNDS as u128 - AMOUNT - DEFAULT_BASE_FEE as u128)
    );
    assert_eq!(fx.sim.balance_at(&funded, &fx.sender, &AssetKind::Native).unwrap(), Amount(FUNDS as u128), "older ledgers stay readable");
    let wrong = StateReference { hash: Bytes(vec![9; 32]), ..paid.clone() };
    assert_eq!(fx.sim.balance_at(&wrong, &fx.sender, &AssetKind::Native).unwrap_err().code, ErrorCode::StaleEvidence);
    let ahead = StateReference { height: paid.height + 1, ..paid.clone() };
    assert_eq!(fx.sim.balance_at(&ahead, &fx.sender, &AssetKind::Native).unwrap_err().code, ErrorCode::StaleEvidence);
    let zero = StateReference { height: 0, hash: Bytes(vec![0; 32]), commitment: CURRENT_COMMITMENT.into() };
    assert_eq!(fx.sim.balance_at(&zero, &fx.sender, &AssetKind::Native).unwrap_err().code, ErrorCode::StaleEvidence);
    let iou = AssetKind::Erc20 { contract: Bytes(vec![1; 20]) };
    assert_eq!(fx.sim.balance_at(&paid, &fx.sender, &iou).unwrap_err().code, ErrorCode::UnsupportedCapability);
}
