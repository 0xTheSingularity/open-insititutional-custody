//! End-to-end: the pinned Sui adapter builds from simulator evidence, the
//! simulator certifies and executes the signed transaction against live
//! object versions, and the adapter observes the result through simulator
//! evidence.
//!
//! Run with `cargo test -p oic-chain-simulator --test sui`.

mod common;

use common::*;
use ed25519_dalek::{Signer, SigningKey};
use oic_adapter_api::*;
use oic_adapter_sui::evidence::*;
use oic_adapter_sui::tx::{self, *};
use oic_adapter_sui::SuiAdapter;
use oic_chain_simulator::sui::*;
use oic_chain_simulator::SimClock;
use oic_domain_types::*;
use std::sync::Arc;

const SUI: u64 = 1_000_000_000;
/// GAS_UNITS_PER_TRANSFER * the default reference gas price.
const GAS: u64 = 2_000_000;

fn sim_with(cfg: SuiSimConfig) -> (Arc<SuiSimulator>, SimClock) {
    let clock = SimClock::default();
    (Arc::new(SuiSimulator::new(cfg, clock.clone()).unwrap()), clock)
}

fn default_sim() -> (Arc<SuiSimulator>, SimClock) {
    sim_with(SuiSimConfig::with_seed([6; 32]))
}

fn key(seed: u8) -> SigningKey {
    let mut b = [0x5au8; 32];
    b[0] = seed;
    SigningKey::from_bytes(&b)
}

fn addr(sk: &SigningKey) -> [u8; 32] {
    ed25519_address(&sk.verifying_key().to_bytes())
}

fn transfer(sim: &SuiSimulator, sk: &SigningKey, dest: [u8; 32], amount: u64) -> Transfer {
    let p = sim.profile();
    let a = addr(sk);
    let party = party(&p, SchemeId::Ed25519Pure, sk.verifying_key().to_bytes().to_vec(), a.to_vec(), format!("0x{}", hex::encode(a)), 1);
    let asset = asset(&p, AssetKind::Native, 9, "SUI");
    let d = destination(&p, dest.to_vec(), format!("0x{}", hex::encode(dest)));
    Transfer::new(p, party, asset, d, amount as u128, 10_000_000)
}

fn build_and_sign(sim: &SuiSimulator, clock: &SimClock, t: &Transfer, sk: &SigningKey, cand: &str) -> (Candidate, oic_adapter_api::SignedTransaction) {
    let ev = sim.evidence(&SuiEvidenceQuery::latest().owner(addr(sk))).unwrap();
    SuiAdapter.identify_network(&t.profile, &ev).unwrap();
    let c = SuiAdapter.build_candidate(&t.build_ctx(ev.clone(), cand, 1, clock.now())).unwrap();
    SuiAdapter.verify_candidate(&c, &AuthorizationTarget::Intent(&t.intent), &t.vctx(&ev)).unwrap();
    let sig = SignatureBytes { scheme: SchemeId::Ed25519Pure, bytes: Bytes(sk.sign(c.signing_payloads[0].message_or_digest.as_slice()).to_bytes().to_vec()) };
    let signed = SuiAdapter.assemble_signed_transaction(&c, &t.party.key, &[sig]).unwrap();
    (c, signed)
}

/// Hand-built split-and-transfer, for shapes the adapter would never build.
fn raw_tx(sk: &SigningKey, amount: u64, gas: Vec<ObjectRef>, owner: [u8; 32], price: u64, budget: u64, expiration: Expiration) -> Vec<u8> {
    let data = TransactionData {
        inputs: vec![CallArg::Pure(amount.to_le_bytes().to_vec()), CallArg::Pure([0x77; 32].to_vec())],
        commands: vec![
            Command::SplitCoins { coin: Argument::Gas, amounts: vec![Argument::Input(0)] },
            Command::TransferObjects { objects: vec![Argument::NestedResult(0, 0)], address: Argument::Input(1) },
        ],
        sender: addr(sk),
        gas: GasPayment { objects: gas, owner, price, budget },
        expiration,
    };
    let bcs = data.encode();
    let sig = sk.sign(&signing_digest(&bcs)).to_bytes();
    tx::SignedTransaction { tx_bcs: bcs, signatures: vec![ed25519_user_signature(&sig, &sk.verifying_key().to_bytes())] }.encode()
}

fn gas_refs(sim: &SuiSimulator, owner: &[u8; 32]) -> Vec<ObjectRef> {
    sim.coins(owner).into_iter().map(|(id, c)| ObjectRef { object_id: id, version: c.version, digest: c.digest }).collect()
}

fn observe(sim: &SuiSimulator, q: SuiEvidenceQuery, id: &ChainTxId) -> OicResult<ChainObservation> {
    let ev = sim.evidence(&q.tx_id(id).unwrap()).unwrap();
    SuiAdapter.observe(id, &sim.profile(), &ev)
}

/// Fund `sk` with one coin per amount, executed in one checkpoint.
fn funded(sim: &SuiSimulator, sk: &SigningKey, amounts: &[u64]) -> [u8; 32] {
    let a = addr(sk);
    for x in amounts {
        sim.fund(&a, *x).unwrap();
    }
    sim.produce_checkpoint().unwrap();
    a
}

#[test]
fn profile_and_evidence_shape() {
    let (sim, clock) = default_sim();
    let p = sim.profile();
    assert_eq!(p.chain_profile_id.as_str(), CHAIN_PROFILE_ID);
    assert_eq!((p.finality_commitment.as_str(), p.finality_depth), ("finalized", 0));
    assert!(p.display_name.contains("DEVELOPMENT ONLY"));
    let a = funded(&sim, &key(1), &[3 * SUI, 4 * SUI]);
    let coins = sim.coins(&a);
    assert_eq!(coins.len(), 2);
    let ev = sim.evidence(&SuiEvidenceQuery::latest().owner(a)).unwrap();
    assert_eq!(ev.sources, vec![EvidenceSourceId::unchecked(SOURCE_ID)]);
    assert_eq!(ev.observed_at, clock.now());
    assert_eq!(ev.state, sim.head());
    assert_eq!(ev.items[KEY_CHAIN_IDENTIFIER], Bytes(sim.chain_identifier().to_vec()));
    assert_eq!(ev.items[KEY_EPOCH], Bytes(0u64.to_be_bytes().to_vec()));
    assert_eq!(ev.items[KEY_REFERENCE_GAS_PRICE], Bytes(1_000u64.to_be_bytes().to_vec()));
    assert_eq!(ev.items[KEY_GAS_BUDGET], Bytes(5_000_000u64.to_be_bytes().to_vec()));
    for (id, c) in &coins {
        let o: ObjectEvidence = get_canonical(&ev, &object_key(id)).unwrap();
        assert_eq!(o, ObjectEvidence { version: 2, digest: Bytes(c.digest.to_vec()), owner: ObjectOwner::Address(Bytes(a.to_vec())), object_type: SUI_COIN_TYPE.into(), balance: c.balance });
    }
    // Only the asked-for owner's coins appear.
    assert_eq!(ev.items.keys().filter(|k| k.starts_with("object:")).count(), 2);
    SuiAdapter.identify_network(&p, &ev).unwrap();
    let (other, _) = sim_with(SuiSimConfig::with_seed([7; 32]));
    assert_ne!(other.chain_identifier(), sim.chain_identifier());
    assert_eq!(SuiAdapter.identify_network(&other.profile(), &ev).unwrap_err().code, ErrorCode::ScopeMismatch);
    // Each faucet coin is locked once per checkpoint.
    for _ in 0..FAUCET_COINS {
        sim.fund(&[0x01; 32], 1).unwrap();
    }
    assert_eq!(sim.fund(&[0x01; 32], 1).unwrap_err().code, ErrorCode::ResourceConflict);
    sim.produce_checkpoint().unwrap();
    assert_eq!(sim.balance(&[0x01; 32]), FAUCET_COINS as u64);
}

#[test]
fn split_transfer_end_to_end_smashes_gas_and_bumps_versions() {
    let (sim, clock) = default_sim();
    let sk = key(1);
    let wallet = funded(&sim, &sk, &[3 * SUI, 4 * SUI]);
    let dest = [0x42; 32];
    let (_, signed) = build_and_sign(&sim, &clock, &transfer(&sim, &sk, dest, 5 * SUI), &sk, "cand-1");
    let (_, gas) = inputs_of(signed.signed_bytes.as_slice()).unwrap();
    assert_eq!(gas.len(), 2, "the builder spends every wallet coin as gas");
    let id = sim.submit(signed.signed_bytes.as_slice()).unwrap();
    assert_eq!(id, signed.chain_tx_id);
    assert_eq!(observe(&sim, SuiEvidenceQuery::latest(), &id).unwrap_err().code, ErrorCode::StaleEvidence);
    let cp = sim.produce_checkpoint().unwrap();
    match observe(&sim, SuiEvidenceQuery::latest(), &id).unwrap() {
        ChainObservation::Included { state, execution_success, fee_paid, .. } => {
            assert!(execution_success);
            assert_eq!(fee_paid, Amount(GAS as u128));
            assert_eq!((state.height, state.hash), (cp.sequence, Bytes(cp.digest.to_vec())));
        }
        o => panic!("expected Included, got {o:?}"),
    }
    assert_eq!(observe(&sim, SuiEvidenceQuery::finalized(), &id).unwrap_err().code, ErrorCode::StaleEvidence);
    sim.produce_checkpoint().unwrap();
    assert!(matches!(observe(&sim, SuiEvidenceQuery::finalized(), &id).unwrap(), ChainObservation::Finalized { execution_success: true, .. }));
    // Both gas coins were smashed into the first; it and the new coin carry Lamport version 3.
    let primary = sim.object(&gas[0]).unwrap();
    assert_eq!((primary.version, primary.balance), (3, 7 * SUI - 5 * SUI - GAS));
    assert_eq!(sim.object(&gas[1]), None);
    let r = sim.tx_result(&id).unwrap().unwrap();
    assert_eq!((r.sender, r.recipient, r.amount, r.gas_charged, r.success), (wallet, dest, 5 * SUI, GAS, true));
    let created = sim.object(&r.created.unwrap()).unwrap();
    assert_eq!((created.version, created.owner, created.balance), (3, dest, 5 * SUI));
    assert_eq!(sim.balance(&wallet), 2 * SUI - GAS);
    assert_eq!(sim.balance_at(&sim.finalized(), &dest, &AssetKind::Native).unwrap(), Amount(5 * SUI as u128));
    // A deleted gas coin has no object item; the next build spends only the survivor.
    let ev = sim.evidence(&SuiEvidenceQuery::latest().object(gas[1]).owner(wallet)).unwrap();
    assert!(!ev.items.contains_key(&object_key(&gas[1])));
    let (_, again) = build_and_sign(&sim, &clock, &transfer(&sim, &sk, dest, SUI), &sk, "cand-2");
    assert_eq!(inputs_of(again.signed_bytes.as_slice()).unwrap().1, vec![gas[0]]);
}

#[test]
fn a28_stale_or_locked_object_versions_and_sponsored_gas_are_refused() {
    let (sim, clock) = default_sim();
    let sk = key(1);
    let wallet = funded(&sim, &sk, &[3 * SUI]);
    let (_, a) = build_and_sign(&sim, &clock, &transfer(&sim, &sk, [0x42; 32], SUI), &sk, "cand-a");
    let (_, b) = build_and_sign(&sim, &clock, &transfer(&sim, &sk, [0x42; 32], 2 * SUI), &sk, "cand-b");
    sim.submit(a.signed_bytes.as_slice()).unwrap();
    // Replay, then a conflicting transaction on the locked version.
    assert_eq!(sim.submit(a.signed_bytes.as_slice()).unwrap_err().code, ErrorCode::ResourceConflict);
    let e = sim.submit(b.signed_bytes.as_slice()).unwrap_err();
    assert_eq!(e.code, ErrorCode::ResourceConflict);
    assert!(e.detail.contains("locked"), "{e:?}");
    sim.produce_checkpoint().unwrap();
    // After execution the version `b` names is stale.
    let e = sim.submit(b.signed_bytes.as_slice()).unwrap_err();
    assert_eq!(e.code, ErrorCode::ResourceConflict);
    assert!(e.detail.contains("unavailable for consumption"), "{e:?}");
    // Gas owned by someone else (sponsorship) is not simulated.
    let sponsor = funded(&sim, &key(2), &[SUI]);
    let sponsored = raw_tx(&sk, 10, gas_refs(&sim, &sponsor), sponsor, 1_000, GAS, Expiration::None);
    assert_eq!(sim.submit(&sponsored).unwrap_err().code, ErrorCode::UnsupportedCapability);
    // The sender naming the sponsor's coin as its own gas: not owned.
    let stolen = raw_tx(&sk, 10, gas_refs(&sim, &sponsor), wallet, 1_000, GAS, Expiration::None);
    assert_eq!(sim.submit(&stolen).unwrap_err().code, ErrorCode::InvalidRequest);
    // Below the reference gas price; and signed by a key other than the sender.
    let cheap = raw_tx(&sk, 10, gas_refs(&sim, &wallet), wallet, 999, GAS, Expiration::None);
    assert_eq!(sim.submit(&cheap).unwrap_err().code, ErrorCode::InvalidRequest);
    let mut forged = raw_tx(&key(3), 10, gas_refs(&sim, &wallet), wallet, 1_000, GAS, Expiration::None);
    // Re-point the sender at the wallet while keeping key(3)'s signature.
    let (mut st, mut data) = tx::SignedTransaction::decode(&forged).unwrap();
    data.sender = wallet;
    st.tx_bcs = data.encode();
    forged = st.encode();
    assert_eq!(sim.submit(&forged).unwrap_err().code, ErrorCode::InvalidSignature);
}

#[test]
fn gas_failures_charge_gas_and_move_nothing() {
    // Budget below the charge: fails and charges the whole budget.
    let mut cfg = SuiSimConfig::with_seed([6; 32]);
    cfg.gas_budget = GAS - 1;
    let (sim, clock) = sim_with(cfg);
    let sk = key(1);
    let wallet = funded(&sim, &sk, &[3 * SUI]);
    let (_, s) = build_and_sign(&sim, &clock, &transfer(&sim, &sk, [0x42; 32], SUI), &sk, "cand-1");
    let id = sim.submit(s.signed_bytes.as_slice()).unwrap();
    sim.produce_checkpoints(2).unwrap();
    assert!(matches!(observe(&sim, SuiEvidenceQuery::finalized(), &id).unwrap(),
        ChainObservation::Finalized { execution_success: false, fee_paid, .. } if fee_paid == Amount((GAS - 1) as u128)));
    assert_eq!(sim.balance(&wallet), 3 * SUI - (GAS - 1));
    assert_eq!(sim.balance(&[0x42; 32]), 0);
    // Amount within the coins but above what is left after gas: fails, charges gas only.
    let (sim, _) = default_sim();
    let wallet = funded(&sim, &sk, &[3_000_000]);
    let over = raw_tx(&sk, 2_000_000, gas_refs(&sim, &wallet), wallet, 1_000, GAS, Expiration::None);
    let id = sim.submit(&over).unwrap();
    sim.produce_checkpoint().unwrap();
    let r = sim.tx_result(&id).unwrap().unwrap();
    assert_eq!((r.success, r.gas_charged, r.amount, r.created), (false, GAS, 0, None));
    assert_eq!(sim.balance(&wallet), 1_000_000);
}

#[test]
fn expired_transactions_are_refused_dropped_and_provably_invalidated() {
    let mut cfg = SuiSimConfig::with_seed([6; 32]);
    cfg.max_expiration_epochs = 1;
    let (sim, clock) = sim_with(cfg);
    let sk = key(1);
    let wallet = funded(&sim, &sk, &[3 * SUI]);
    let (c, s) = build_and_sign(&sim, &clock, &transfer(&sim, &sk, [0x42; 32], SUI), &sk, "cand-1");
    let (_, gas) = inputs_of(s.signed_bytes.as_slice()).unwrap();
    let digest = transaction_digest(&tx::SignedTransaction::decode(s.signed_bytes.as_slice()).unwrap().0.tx_bcs);
    let q = || {
        let mut q = SuiEvidenceQuery::finalized().tx(digest).signed("cand-1", 1, s.signed_bytes.0.clone());
        for g in &gas {
            q = q.object(*g);
        }
        q
    };
    let family = c.operation_family_id.clone();
    assert_eq!(SuiAdapter.prove_invalidation(&family, std::slice::from_ref(&c), &sim.profile(), &sim.evidence(&q()).unwrap()).unwrap(), InvalidationEvidence::Unknown);
    // Expiration is epoch 1: certified during epoch 1, dropped when epoch 2 starts.
    sim.advance_epoch().unwrap();
    let id = sim.submit(s.signed_bytes.as_slice()).unwrap();
    sim.advance_epoch().unwrap();
    assert_eq!(sim.tx_result(&id).unwrap(), None);
    assert!(sim.dropped_reason(&id).unwrap().unwrap().contains("expired"));
    assert_eq!(sim.balance(&wallet), 3 * SUI);
    // Resubmitting now is refused outright.
    assert_eq!(sim.submit(s.signed_bytes.as_slice()).unwrap_err().code, ErrorCode::InvalidRequest);
    sim.produce_checkpoint().unwrap();
    match SuiAdapter.prove_invalidation(&family, &[c], &sim.profile(), &sim.evidence(&q()).unwrap()).unwrap() {
        InvalidationEvidence::Definitive { reason, state } => {
            assert!(reason.contains("past expiration"), "{reason}");
            assert_eq!(state, sim.finalized());
        }
        o => panic!("expected Definitive, got {o:?}"),
    }
}

#[test]
fn lying_source_is_scoped_and_honest_source_refuses_to_lie() {
    let (sim, clock) = default_sim();
    let sk = key(1);
    funded(&sim, &sk, &[3 * SUI]);
    let (_, s) = build_and_sign(&sim, &clock, &transfer(&sim, &sk, [0x42; 32], SUI), &sk, "cand-1");
    let d = parse_tx_id(&s.chain_tx_id).unwrap();
    let liar = EvidenceSourceId::unchecked("liar");
    let fake = TxLookup::Executed(TxObservation { checkpoint: 1, checkpoint_digest: Bytes(vec![7; 32]), success: true, gas_charged: 1 });
    assert!(sim.set_lie(&EvidenceSourceId::unchecked(SOURCE_ID), d, fake.clone()).is_err());
    sim.set_lie(&liar, d, fake).unwrap();
    let q = SuiEvidenceQuery::latest().tx(d);
    assert!(matches!(SuiAdapter.observe(&s.chain_tx_id, &sim.profile(), &sim.evidence_from(&liar, &q).unwrap()).unwrap(), ChainObservation::Included { .. }));
    assert_eq!(SuiAdapter.observe(&s.chain_tx_id, &sim.profile(), &sim.evidence(&q).unwrap()).unwrap_err().code, ErrorCode::StaleEvidence);
    sim.clear_lies(&liar);
    assert_eq!(sim.evidence_from(&liar, &q).unwrap().items, sim.evidence(&q).unwrap().items);
}
