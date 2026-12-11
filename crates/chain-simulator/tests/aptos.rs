//! End-to-end: the pinned Aptos adapter builds from simulator evidence, the
//! simulator admits and commits the signed transaction, and the adapter
//! observes the result through simulator evidence.
//!
//! Run with `cargo test -p oic-chain-simulator --test aptos`.

mod common;

use common::*;
use ed25519_dalek::{Signer, SigningKey};
use oic_adapter_api::*;
use oic_adapter_aptos::evidence::*;
use oic_adapter_aptos::tx::{self, ed25519_authentication_key, transaction_hash};
use oic_adapter_aptos::AptosAdapter;
use oic_chain_simulator::aptos::*;
use oic_chain_simulator::SimClock;
use oic_domain_types::*;
use std::sync::Arc;

const APT: u64 = 100_000_000;
/// GAS_UNITS_PER_TRANSFER * the default gas unit price.
const FEE: u64 = 2_000;

fn sim_with(cfg: AptosSimConfig) -> (Arc<AptosSimulator>, SimClock) {
    let clock = SimClock::default();
    (Arc::new(AptosSimulator::new(cfg, clock.clone()).unwrap()), clock)
}

fn default_sim() -> (Arc<AptosSimulator>, SimClock) {
    sim_with(AptosSimConfig::with_seed([8; 32]))
}

fn key(seed: u8) -> SigningKey {
    let mut b = [0x6bu8; 32];
    b[0] = seed;
    SigningKey::from_bytes(&b)
}

fn addr(sk: &SigningKey) -> [u8; 32] {
    ed25519_authentication_key(&sk.verifying_key().to_bytes())
}

fn transfer(sim: &AptosSimulator, sk: &SigningKey, dest: [u8; 32], amount: u64) -> Transfer {
    let p = sim.profile();
    let a = addr(sk);
    let party = party(&p, SchemeId::Ed25519Pure, sk.verifying_key().to_bytes().to_vec(), a.to_vec(), format!("0x{}", hex::encode(a)), 1);
    let asset = asset(&p, AssetKind::Native, 8, "APT");
    let d = destination(&p, dest.to_vec(), format!("0x{}", hex::encode(dest)));
    Transfer::new(p, party, asset, d, amount as u128, 1_000_000)
}

fn build_and_sign(sim: &AptosSimulator, clock: &SimClock, t: &Transfer, sk: &SigningKey, cand: &str) -> (Candidate, SignedTransaction) {
    let ev = sim.evidence(&AptosEvidenceQuery::latest().account(addr(sk))).unwrap();
    AptosAdapter.identify_network(&t.profile, &ev).unwrap();
    let c = AptosAdapter.build_candidate(&t.build_ctx(ev.clone(), cand, 1, clock.now())).unwrap();
    AptosAdapter.verify_candidate(&c, &AuthorizationTarget::Intent(&t.intent), &t.vctx(&ev)).unwrap();
    let sig = SignatureBytes { scheme: SchemeId::Ed25519Pure, bytes: Bytes(sk.sign(c.signing_payloads[0].message_or_digest.as_slice()).to_bytes().to_vec()) };
    let signed = AptosAdapter.assemble_signed_transaction(&c, &t.party.key, &[sig]).unwrap();
    (c, signed)
}

fn observe(sim: &AptosSimulator, q: AptosEvidenceQuery, id: &ChainTxId) -> OicResult<ChainObservation> {
    let ev = sim.evidence(&q.tx_id(id).unwrap()).unwrap();
    AptosAdapter.observe(id, &sim.profile(), &ev)
}

fn funded(sim: &AptosSimulator, sk: &SigningKey, amount: u64) -> [u8; 32] {
    let a = addr(sk);
    sim.fund(&a, amount).unwrap();
    sim.produce_block().unwrap();
    a
}

#[test]
fn profile_versions_and_evidence_shape() {
    let (sim, clock) = default_sim();
    let p = sim.profile();
    assert_eq!(p.chain_profile_id.as_str(), CHAIN_PROFILE_ID);
    assert_eq!((p.finality_commitment.as_str(), p.finality_depth), ("finalized", 0));
    assert!(p.display_name.contains("DEVELOPMENT ONLY"));
    let a = funded(&sim, &key(1), 3 * APT);
    // Block 1: metadata at version 1, the faucet transfer at version 2.
    let b = sim.block(1).unwrap();
    assert_eq!((b.first_version, b.last_version), (1, 2));
    assert_eq!(b.transactions[0].version, 2);
    assert_eq!(sim.head().height, 2, "evidence anchor is the ledger version");
    assert_eq!(sim.head_block().height, 1, "indexer cursor is the block height");
    assert_eq!(sim.head().hash, sim.head_block().hash);
    // An empty block still advances the version by its metadata transaction.
    sim.produce_block().unwrap();
    assert_eq!(sim.head().height, 3);
    let ev = sim.evidence(&AptosEvidenceQuery::latest().account(a).account([0x99; 32])).unwrap();
    assert_eq!(ev.sources, vec![EvidenceSourceId::unchecked(SOURCE_ID)]);
    assert_eq!(ev.observed_at, clock.now());
    assert_eq!(ev.state, sim.head());
    assert_eq!(ev.items[KEY_CHAIN_ID], Bytes(vec![4]));
    assert_eq!(ev.items[KEY_LEDGER_TIMESTAMP], Bytes(clock.now().0.to_be_bytes().to_vec()));
    assert_eq!(ev.items[KEY_GAS_UNIT_PRICE], Bytes(100u64.to_be_bytes().to_vec()));
    assert_eq!(ev.items[KEY_MAX_GAS_AMOUNT], Bytes(2_000u64.to_be_bytes().to_vec()));
    let acct: AccountEvidence = get_canonical(&ev, &account_key(&a)).unwrap();
    assert_eq!(acct, AccountEvidence { sequence_number: 0, authentication_key: Bytes(a.to_vec()) });
    assert!(!ev.items.contains_key(&account_key(&[0x99; 32])));
    AptosAdapter.identify_network(&p, &ev).unwrap();
    let mut cfg = AptosSimConfig::with_seed([8; 32]);
    cfg.chain_id = 5;
    let (other, _) = sim_with(cfg);
    assert_eq!(AptosAdapter.identify_network(&other.profile(), &ev).unwrap_err().code, ErrorCode::ScopeMismatch);
    let faucet = sim.account(&sim.faucet_address()).unwrap();
    assert_eq!((faucet.sequence_number, faucet.balance), (1, FAUCET_GENESIS_BALANCE - 3 * APT - FEE));
}

#[test]
fn apt_transfer_end_to_end_included_then_finalized() {
    let (sim, clock) = default_sim();
    let sk = key(1);
    let wallet = funded(&sim, &sk, 3 * APT);
    let dest = [0x42; 32];
    let (_, signed) = build_and_sign(&sim, &clock, &transfer(&sim, &sk, dest, APT), &sk, "cand-1");
    let id = sim.submit(signed.signed_bytes.as_slice()).unwrap();
    assert_eq!(id, signed.chain_tx_id);
    assert_eq!(sender_of(signed.signed_bytes.as_slice()).unwrap(), wallet);
    assert_eq!(observe(&sim, AptosEvidenceQuery::latest(), &id).unwrap_err().code, ErrorCode::StaleEvidence);
    clock.advance(1).unwrap();
    let b = sim.produce_block().unwrap();
    match observe(&sim, AptosEvidenceQuery::latest(), &id).unwrap() {
        ChainObservation::Included { state, execution_success, fee_paid, .. } => {
            assert!(execution_success);
            assert_eq!(fee_paid, Amount(FEE as u128));
            assert_eq!((state.height, state.hash), (b.transactions[0].version, Bytes(b.hash.to_vec())));
        }
        o => panic!("expected Included, got {o:?}"),
    }
    assert_eq!(observe(&sim, AptosEvidenceQuery::finalized(), &id).unwrap_err().code, ErrorCode::StaleEvidence);
    sim.produce_block().unwrap();
    assert!(matches!(observe(&sim, AptosEvidenceQuery::finalized(), &id).unwrap(), ChainObservation::Finalized { execution_success: true, .. }));
    let r = sim.tx_result(&id).unwrap().unwrap();
    assert_eq!((r.sender, r.recipient, r.amount, r.fee(), r.success), (wallet, dest, APT, FEE, true));
    assert_eq!(sim.balance(&wallet), 2 * APT - FEE);
    // The recipient account was created with its address as authentication key.
    assert_eq!(sim.account(&dest).unwrap(), AptosAccount { sequence_number: 0, authentication_key: dest, balance: APT });
    assert_eq!(sim.balance_at(&sim.finalized_block(), &dest, &AssetKind::Native).unwrap(), Amount(APT as u128));
    let mut forged = sim.finalized_block();
    forged.hash = Bytes(vec![0; 32]);
    assert_eq!(sim.balance_at(&forged, &dest, &AssetKind::Native).unwrap_err().code, ErrorCode::StaleEvidence);
}

#[test]
fn a29_changed_chain_id_signer_fee_payer_or_sequence_is_refused() {
    let (sim, clock) = default_sim();
    let sk = key(1);
    let wallet = funded(&sim, &sk, 3 * APT);
    let (_, a) = build_and_sign(&sim, &clock, &transfer(&sim, &sk, [0x42; 32], 10), &sk, "cand-a");
    let (_, b) = build_and_sign(&sim, &clock, &transfer(&sim, &sk, [0x42; 32], 11), &sk, "cand-b");
    sim.submit(a.signed_bytes.as_slice()).unwrap();
    assert_eq!(sim.submit(a.signed_bytes.as_slice()).unwrap_err().code, ErrorCode::ResourceConflict);
    assert_eq!(sim.submit(b.signed_bytes.as_slice()).unwrap_err().code, ErrorCode::ResourceConflict);
    sim.produce_block().unwrap();
    assert!(sim.submit(b.signed_bytes.as_slice()).unwrap_err().detail.contains("SEQUENCE_NUMBER"));
    // Bytes for another chain id.
    let mut cfg = AptosSimConfig::with_seed([8; 32]);
    cfg.chain_id = 5;
    let (other, clock2) = sim_with(cfg);
    funded(&other, &sk, 3 * APT);
    let (_, foreign) = build_and_sign(&other, &clock2, &transfer(&other, &sk, [0x42; 32], 10), &sk, "cand-c");
    assert!(sim.submit(foreign.signed_bytes.as_slice()).unwrap_err().detail.contains("BAD_CHAIN_ID"));
    // A fee-payer authenticator (variant 3) is refused as unsupported.
    let (st, _) = tx::SignedTransaction::decode(a.signed_bytes.as_slice()).unwrap();
    let mut fee_payer = st.raw_bcs.clone();
    fee_payer.push(3);
    assert_eq!(sim.submit(&fee_payer).unwrap_err().code, ErrorCode::UnsupportedCapability);
    // Rotating the authentication key changes the signer set: old-key bytes are refused...
    let (_, c) = build_and_sign(&sim, &clock, &transfer(&sim, &sk, [0x42; 32], 12), &sk, "cand-d");
    sim.rotate_authentication_key(&wallet, addr(&key(9))).unwrap();
    let e = sim.submit(c.signed_bytes.as_slice()).unwrap_err();
    assert_eq!(e.code, ErrorCode::InvalidSignature);
    assert!(e.detail.contains("INVALID_AUTH_KEY"), "{e:?}");
    // ...and bytes admitted before a rotation are discarded at execution.
    sim.rotate_authentication_key(&wallet, wallet).unwrap();
    let id = sim.submit(c.signed_bytes.as_slice()).unwrap();
    sim.rotate_authentication_key(&wallet, addr(&key(9))).unwrap();
    sim.produce_block().unwrap();
    assert_eq!(sim.tx_result(&id).unwrap(), None);
    assert_eq!(sim.dropped_reason(&id).unwrap().as_deref(), Some("authentication key rotated"));
    // The adapter refuses to build against the rotated account.
    sim.produce_block().unwrap();
    let t = transfer(&sim, &sk, [0x42; 32], 13);
    let ev = sim.evidence(&AptosEvidenceQuery::latest().account(wallet)).unwrap();
    assert_eq!(AptosAdapter.build_candidate(&t.build_ctx(ev, "cand-e", 1, clock.now())).unwrap_err().code, ErrorCode::ScopeMismatch);
}

#[test]
fn out_of_gas_charges_and_bumps_sequence() {
    let mut cfg = AptosSimConfig::with_seed([8; 32]);
    cfg.max_gas_amount = GAS_UNITS_PER_TRANSFER - 1;
    let (sim, clock) = sim_with(cfg);
    let sk = key(1);
    let wallet = funded(&sim, &sk, 3 * APT);
    let (_, s) = build_and_sign(&sim, &clock, &transfer(&sim, &sk, [0x42; 32], APT), &sk, "cand-1");
    let id = sim.submit(s.signed_bytes.as_slice()).unwrap();
    sim.produce_blocks(2).unwrap();
    let charged = ((GAS_UNITS_PER_TRANSFER - 1) * 100) as u128;
    assert!(matches!(observe(&sim, AptosEvidenceQuery::finalized(), &id).unwrap(),
        ChainObservation::Finalized { execution_success: false, fee_paid, .. } if fee_paid == Amount(charged)));
    assert_eq!(sim.balance(&wallet) as u128, 3 * APT as u128 - charged);
    assert_eq!(sim.account(&wallet).unwrap().sequence_number, 1);
    assert_eq!(sim.balance(&[0x42; 32]), 0);
}

#[test]
fn expired_transactions_are_refused_discarded_and_provably_invalidated() {
    let mut cfg = AptosSimConfig::with_seed([8; 32]);
    cfg.max_expiration_secs = 30;
    let (sim, clock) = sim_with(cfg);
    let sk = key(1);
    let wallet = funded(&sim, &sk, 3 * APT);
    let (c, s) = build_and_sign(&sim, &clock, &transfer(&sim, &sk, [0x42; 32], APT), &sk, "cand-1");
    let hash = transaction_hash(s.signed_bytes.as_slice());
    let q = || AptosEvidenceQuery::finalized().account(wallet).tx(hash).signed("cand-1", 1, s.signed_bytes.0.clone());
    let family = c.operation_family_id.clone();
    assert_eq!(AptosAdapter.prove_invalidation(&family, std::slice::from_ref(&c), &sim.profile(), &sim.evidence(&q()).unwrap()).unwrap(), InvalidationEvidence::Unknown);
    // Admitted, then the next block is stamped at the expiration: discarded.
    let id = sim.submit(s.signed_bytes.as_slice()).unwrap();
    clock.advance(30).unwrap();
    sim.produce_block().unwrap();
    assert_eq!(sim.dropped_reason(&id).unwrap().as_deref(), Some("expired"));
    assert_eq!(sim.submit(s.signed_bytes.as_slice()).unwrap_err().detail, "TRANSACTION_EXPIRED");
    clock.advance(1).unwrap();
    sim.produce_blocks(2).unwrap();
    match AptosAdapter.prove_invalidation(&family, &[c], &sim.profile(), &sim.evidence(&q()).unwrap()).unwrap() {
        InvalidationEvidence::Definitive { reason, state } => {
            assert!(reason.contains("past expiration"), "{reason}");
            assert_eq!(state, sim.finalized());
        }
        o => panic!("expected Definitive, got {o:?}"),
    }
    assert_eq!(sim.balance(&wallet), 3 * APT);
}

#[test]
fn lying_source_is_scoped_and_honest_source_refuses_to_lie() {
    let (sim, clock) = default_sim();
    let sk = key(1);
    funded(&sim, &sk, 3 * APT);
    let (_, s) = build_and_sign(&sim, &clock, &transfer(&sim, &sk, [0x42; 32], APT), &sk, "cand-1");
    let h = parse_tx_id(&s.chain_tx_id).unwrap();
    let liar = EvidenceSourceId::unchecked("liar");
    let fake = TxLookup::Committed(TxObservation { version: 1, block_hash: Bytes(vec![7; 32]), success: true, gas_used: 1, gas_unit_price: 1, storage_refund: 0 });
    assert!(sim.set_lie(&EvidenceSourceId::unchecked(SOURCE_ID), h, fake.clone()).is_err());
    sim.set_lie(&liar, h, fake).unwrap();
    let q = AptosEvidenceQuery::latest().tx(h);
    assert!(matches!(AptosAdapter.observe(&s.chain_tx_id, &sim.profile(), &sim.evidence_from(&liar, &q).unwrap()).unwrap(), ChainObservation::Included { .. }));
    assert_eq!(AptosAdapter.observe(&s.chain_tx_id, &sim.profile(), &sim.evidence(&q).unwrap()).unwrap_err().code, ErrorCode::StaleEvidence);
    sim.clear_lies(&liar);
    assert_eq!(sim.evidence_from(&liar, &q).unwrap().items, sim.evidence(&q).unwrap().items);
}
