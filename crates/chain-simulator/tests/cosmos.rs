//! End-to-end: the pinned Cosmos adapter builds from simulator evidence, the
//! simulator runs CheckTx/DeliverTx on the signed `TxRaw`, and the adapter
//! observes the result through simulator evidence.
//!
//! Run with `cargo test -p oic-chain-simulator --test cosmos`.

mod common;

use common::*;
use k256::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey};
use oic_adapter_api::*;
use oic_adapter_cosmos::evidence::*;
use oic_adapter_cosmos::{address, CosmosAdapter};
use oic_chain_simulator::cosmos::*;
use oic_chain_simulator::SimClock;
use oic_domain_types::*;
use std::sync::Arc;

/// `fee_amount` evidence the default config offers.
const FEE: u128 = 2_500;

fn sim_with(cfg: CosmosSimConfig) -> (Arc<CosmosSimulator>, SimClock) {
    let clock = SimClock::default();
    (Arc::new(CosmosSimulator::new(cfg, clock.clone()).unwrap()), clock)
}

fn default_sim() -> (Arc<CosmosSimulator>, SimClock) {
    sim_with(CosmosSimConfig::with_seed([5; 32]))
}

fn key(seed: u8) -> SigningKey {
    let mut b = [0x21u8; 32];
    b[0] = seed;
    SigningKey::from_bytes((&b).into()).unwrap()
}

fn pk(sk: &SigningKey) -> [u8; 33] {
    sk.verifying_key().to_encoded_point(true).as_bytes().try_into().unwrap()
}

fn addr(sk: &SigningKey) -> [u8; 20] {
    address::account_address(&pk(sk))
}

fn transfer(sim: &CosmosSimulator, sk: &SigningKey, dest: [u8; 20], amount: u128) -> Transfer {
    let p = sim.profile();
    let party = party(&p, SchemeId::EcdsaSecp256k1Sha256Prehashed, pk(sk).to_vec(), addr(sk).to_vec(), sim.bech32(&addr(sk)), 1);
    let asset = asset(&p, AssetKind::Native, 6, "STAKE");
    let d = destination(&p, dest.to_vec(), sim.bech32(&dest));
    Transfer::new(p, party, asset, d, amount, 1_000_000)
}

fn build_and_sign(sim: &CosmosSimulator, clock: &SimClock, t: &Transfer, sk: &SigningKey, cand: &str) -> (Candidate, SignedTransaction) {
    let ev = sim.evidence(&CosmosEvidenceQuery::latest().account(addr(sk))).unwrap();
    CosmosAdapter.identify_network(&t.profile, &ev).unwrap();
    let c = CosmosAdapter.build_candidate(&t.build_ctx(ev.clone(), cand, 1, clock.now())).unwrap();
    CosmosAdapter.verify_candidate(&c, &AuthorizationTarget::Intent(&t.intent), &t.vctx(&ev)).unwrap();
    let sig: Signature = sk.sign_prehash(c.signing_payloads[0].message_or_digest.as_slice()).unwrap();
    let sig = sig.normalize_s().unwrap_or(sig);
    let sig = SignatureBytes { scheme: SchemeId::EcdsaSecp256k1Sha256Prehashed, bytes: Bytes(sig.to_bytes().to_vec()) };
    let signed = CosmosAdapter.assemble_signed_transaction(&c, &t.party.key, &[sig]).unwrap();
    (c, signed)
}

fn observe(sim: &CosmosSimulator, q: CosmosEvidenceQuery, id: &ChainTxId) -> OicResult<ChainObservation> {
    let ev = sim.evidence(&q.tx_id(id).unwrap()).unwrap();
    CosmosAdapter.observe(id, &sim.profile(), &ev)
}

fn funded(sim: &CosmosSimulator, sk: &SigningKey, amount: u128) -> [u8; 20] {
    let a = addr(sk);
    sim.fund(&a, amount).unwrap();
    sim.produce_block().unwrap();
    a
}

#[test]
fn profile_and_evidence_shape() {
    let (sim, clock) = default_sim();
    let p = sim.profile();
    assert_eq!(p.chain_profile_id.as_str(), CHAIN_PROFILE_ID);
    assert_eq!(p.network_id.as_str(), NETWORK_ID);
    assert_eq!(p.finality_commitment, "finalized");
    assert_eq!(p.finality_depth, 0);
    assert_eq!(p.accepted_trust_levels, vec![EvidenceTrustLevel::DevelopmentSimulator]);
    assert!(p.display_name.contains("DEVELOPMENT ONLY"));
    let a = funded(&sim, &key(1), 7_000);
    let ev = sim.evidence(&CosmosEvidenceQuery::latest().account(a).account([0x99; 20])).unwrap();
    assert_eq!(ev.sources, vec![EvidenceSourceId::unchecked(SOURCE_ID)]);
    assert_eq!(ev.trust_level, EvidenceTrustLevel::DevelopmentSimulator);
    assert_eq!(ev.observed_at, clock.now());
    assert_eq!(ev.state, sim.head());
    assert_eq!(ev.items[KEY_CHAIN_ID], Bytes(b"oic-devsim-cosmos-1".to_vec()));
    assert_eq!(ev.items[KEY_GAS_LIMIT], Bytes(100_000u64.to_be_bytes().to_vec()));
    assert_eq!(ev.items[KEY_FEE_AMOUNT], Bytes(FEE.to_be_bytes().to_vec()));
    // The faucet is account 0, the first funded account is 1; an absent account has no item.
    let acct: AccountEvidence = oic_canonical_encoding::from_canonical_bytes(ev.items[&account_key(&sim.bech32(&a))].as_slice()).unwrap();
    assert_eq!(acct, AccountEvidence { account_number: 1, sequence: 0, balance: Amount(7_000) });
    assert!(!ev.items.contains_key(&account_key(&sim.bech32(&[0x99; 20]))));
    CosmosAdapter.identify_network(&p, &ev).unwrap();
    // Another chain id is another network.
    let mut cfg = CosmosSimConfig::with_seed([5; 32]);
    cfg.chain_id = "other-1".into();
    let (other, _) = sim_with(cfg);
    assert_eq!(CosmosAdapter.identify_network(&other.profile(), &ev).unwrap_err().code, ErrorCode::ScopeMismatch);
    // The faucet paid its own minimum fee: 120_000 gas at 0.025.
    let faucet = sim.account(&sim.faucet_address()).unwrap();
    assert_eq!((faucet.account_number, faucet.sequence), (0, 1));
    assert_eq!(faucet.balance, FAUCET_GENESIS_BALANCE - 7_000 - 3_000);
}

#[test]
fn bank_send_end_to_end_included_then_finalized() {
    let (sim, clock) = default_sim();
    let sk = key(1);
    let wallet = funded(&sim, &sk, 1_000_000);
    let dest = [0x42; 20];
    let t = transfer(&sim, &sk, dest, 250_000);
    let (_, signed) = build_and_sign(&sim, &clock, &t, &sk, "cand-1");
    let id = sim.submit(signed.signed_bytes.as_slice()).unwrap();
    assert_eq!(id, signed.chain_tx_id);
    assert_eq!(sim.tx_result(&id).unwrap(), None);
    assert_eq!(observe(&sim, CosmosEvidenceQuery::latest(), &id).unwrap_err().code, ErrorCode::StaleEvidence);
    let block = sim.produce_block().unwrap();
    match observe(&sim, CosmosEvidenceQuery::latest(), &id).unwrap() {
        ChainObservation::Included { state, execution_success, fee_paid, .. } => {
            assert!(execution_success);
            assert_eq!(fee_paid, Amount(FEE));
            assert_eq!((state.height, state.hash), (block.height, Bytes(block.hash.to_vec())));
        }
        o => panic!("expected Included, got {o:?}"),
    }
    // finality_lag 1: the finalized view does not contain the block yet.
    assert_eq!(observe(&sim, CosmosEvidenceQuery::finalized(), &id).unwrap_err().code, ErrorCode::StaleEvidence);
    sim.produce_block().unwrap();
    assert_eq!(sim.finalized().height, block.height);
    assert!(matches!(observe(&sim, CosmosEvidenceQuery::finalized(), &id).unwrap(), ChainObservation::Finalized { execution_success: true, .. }));
    assert_eq!(sim.balance(&wallet), 1_000_000 - 250_000 - FEE);
    assert_eq!(sim.balance(&dest), 250_000);
    let r = sim.tx_result(&id).unwrap().unwrap();
    assert_eq!((r.from, r.to, r.amount, r.fee, r.code, r.gas_used), (wallet, dest, 250_000, FEE, 0, GAS_PER_SEND));
    assert_eq!(block.transactions, vec![r]);
    // balance_at reads the exact canonical block.
    assert_eq!(sim.balance_at(&sim.finalized(), &dest, &AssetKind::Native).unwrap(), Amount(250_000));
    let mut forged = sim.finalized();
    forged.hash = Bytes(vec![0; 32]);
    assert_eq!(sim.balance_at(&forged, &dest, &AssetKind::Native).unwrap_err().code, ErrorCode::StaleEvidence);
}

#[test]
fn check_tx_refusals_duplicate_stale_sequence_low_fee_wrong_chain() {
    let (sim, clock) = default_sim();
    let sk = key(1);
    funded(&sim, &sk, 1_000_000);
    let (_, a) = build_and_sign(&sim, &clock, &transfer(&sim, &sk, [0x42; 20], 10), &sk, "cand-a");
    let (_, b) = build_and_sign(&sim, &clock, &transfer(&sim, &sk, [0x42; 20], 11), &sk, "cand-b");
    sim.submit(a.signed_bytes.as_slice()).unwrap();
    // Byte-identical resubmission.
    assert_eq!(sim.submit(a.signed_bytes.as_slice()).unwrap_err().code, ErrorCode::ResourceConflict);
    // A conflicting rebuild on the same sequence while `a` is queued, and after it committed.
    assert_eq!(sim.submit(b.signed_bytes.as_slice()).unwrap_err().code, ErrorCode::ResourceConflict);
    sim.produce_block().unwrap();
    assert_eq!(sim.submit(b.signed_bytes.as_slice()).unwrap_err().code, ErrorCode::ResourceConflict);
    // A fee below gas_limit * min gas price.
    let mut cfg = CosmosSimConfig::with_seed([5; 32]);
    cfg.fee_amount = 2_499;
    let (cheap, clock2) = sim_with(cfg);
    funded(&cheap, &sk, 1_000_000);
    let (_, low) = build_and_sign(&cheap, &clock2, &transfer(&cheap, &sk, [0x42; 20], 10), &sk, "cand-c");
    let e = cheap.submit(low.signed_bytes.as_slice()).unwrap_err();
    assert_eq!(e.code, ErrorCode::InvalidRequest);
    assert!(e.detail.contains("insufficient fee"), "{e:?}");
    // Bytes signed for another chain id do not verify here.
    let mut cfg = CosmosSimConfig::with_seed([5; 32]);
    cfg.chain_id = "other-1".into();
    let (other, clock3) = sim_with(cfg);
    funded(&other, &sk, 1_000_000);
    let (_, foreign) = build_and_sign(&other, &clock3, &transfer(&other, &sk, [0x42; 20], 10), &sk, "cand-d");
    assert_eq!(sim.submit(foreign.signed_bytes.as_slice()).unwrap_err().code, ErrorCode::InvalidSignature);
    // Not a TxRaw at all.
    assert!(sim.submit(b"junk").is_err());
}

#[test]
fn out_of_gas_charges_fee_and_reports_failure() {
    let mut cfg = CosmosSimConfig::with_seed([5; 32]);
    cfg.gas_limit = GAS_PER_SEND - 1;
    let (sim, clock) = sim_with(cfg);
    let sk = key(1);
    let wallet = funded(&sim, &sk, 1_000_000);
    let (_, s) = build_and_sign(&sim, &clock, &transfer(&sim, &sk, [0x42; 20], 10), &sk, "cand-1");
    let id = sim.submit(s.signed_bytes.as_slice()).unwrap();
    sim.produce_blocks(2).unwrap();
    assert!(matches!(observe(&sim, CosmosEvidenceQuery::finalized(), &id).unwrap(), ChainObservation::Finalized { execution_success: false, fee_paid, .. } if fee_paid == Amount(FEE)));
    assert_eq!(sim.tx_result(&id).unwrap().unwrap().code, CODE_OUT_OF_GAS);
    assert_eq!(sim.balance(&wallet), 1_000_000 - FEE);
    assert_eq!(sim.balance(&[0x42; 20]), 0);
    assert_eq!(sim.account(&wallet).unwrap().sequence, 1);
}

#[test]
fn expired_candidate_is_refused_and_provably_invalidated() {
    let mut cfg = CosmosSimConfig::with_seed([5; 32]);
    cfg.max_timeout_blocks = 2;
    let (sim, clock) = sim_with(cfg);
    let sk = key(1);
    let wallet = funded(&sim, &sk, 1_000_000);
    let t = transfer(&sim, &sk, [0x42; 20], 10);
    let (c, s) = build_and_sign(&sim, &clock, &t, &sk, "cand-1");
    let q = || CosmosEvidenceQuery::finalized().account(wallet).tx(oic_adapter_cosmos::tx_hash(s.signed_bytes.as_slice())).signed("cand-1", 1, s.signed_bytes.0.clone());
    let family = c.operation_family_id.clone();
    // Not yet past the timeout: the adapter cannot prove anything.
    assert_eq!(CosmosAdapter.prove_invalidation(&family, std::slice::from_ref(&c), &sim.profile(), &sim.evidence(&q()).unwrap()).unwrap(), InvalidationEvidence::Unknown);
    sim.produce_blocks(2).unwrap();
    let e = sim.submit(s.signed_bytes.as_slice()).unwrap_err();
    assert!(e.detail.contains("timeout height"), "{e:?}");
    sim.produce_blocks(2).unwrap();
    match CosmosAdapter.prove_invalidation(&family, &[c], &sim.profile(), &sim.evidence(&q()).unwrap()).unwrap() {
        InvalidationEvidence::Definitive { reason, state } => {
            assert!(reason.contains("timeout_height"), "{reason}");
            assert_eq!(state, sim.finalized());
        }
        o => panic!("expected Definitive, got {o:?}"),
    }
}

#[test]
fn lying_source_is_scoped_and_honest_source_refuses_to_lie() {
    let (sim, clock) = default_sim();
    let sk = key(1);
    funded(&sim, &sk, 1_000_000);
    let (_, s) = build_and_sign(&sim, &clock, &transfer(&sim, &sk, [0x42; 20], 10), &sk, "cand-1");
    let h = oic_adapter_cosmos::tx_hash(s.signed_bytes.as_slice());
    let liar = EvidenceSourceId::unchecked("liar");
    let fake = TxLookup::Committed(TxObservation { height: 1, block_hash: Bytes(vec![7; 32]), code: 0, gas_used: 1, fee_paid: Amount(1) });
    assert!(sim.set_lie(&EvidenceSourceId::unchecked(SOURCE_ID), h, fake.clone()).is_err());
    sim.set_lie(&liar, h, fake).unwrap();
    let q = CosmosEvidenceQuery::latest().tx(h);
    let lie = sim.evidence_from(&liar, &q).unwrap();
    assert_eq!(lie.sources, vec![liar.clone()]);
    assert!(matches!(CosmosAdapter.observe(&s.chain_tx_id, &sim.profile(), &lie).unwrap(), ChainObservation::Included { .. }));
    assert_eq!(CosmosAdapter.observe(&s.chain_tx_id, &sim.profile(), &sim.evidence(&q).unwrap()).unwrap_err().code, ErrorCode::StaleEvidence);
    sim.clear_lies(&liar);
    assert_eq!(sim.evidence_from(&liar, &q).unwrap().items, sim.evidence(&q).unwrap().items);
}
