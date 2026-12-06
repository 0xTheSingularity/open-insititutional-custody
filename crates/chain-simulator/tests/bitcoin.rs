//! Bitcoin simulator end to end with the pinned adapter: fund a wpkh()
//! wallet, build/verify/sign/assemble with `oic-adapter-bitcoin` from
//! simulator evidence, submit, mine to depth finality, BIP-125
//! replacement, conflict and signature refusals, reorgs, and an
//! invalidation proof from a conflicting final spend.

mod common;

use common::*;
use k256::ecdsa::SigningKey;
use oic_adapter_api::*;
use oic_adapter_bitcoin::tx::{OutPoint, Transaction, TxIn, TxOut, SEQUENCE_RBF};
use oic_adapter_bitcoin::{psbt::Psbt, BitcoinAdapter, SCHEME};
use oic_chain_simulator::bitcoin::*;
use oic_chain_simulator::SimClock;
use oic_domain_types::*;

const FUNDS: u64 = 1_000_000;
const AMOUNT: u128 = 250_000;

fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32].into()).unwrap()
}

fn dest_script() -> Vec<u8> {
    script_of(&key(0x44))
}

struct Fx {
    sim: BitcoinSimulator,
    sk: SigningKey,
    t: Transfer,
}

fn fixture() -> Fx {
    let sim = BitcoinSimulator::new(BitcoinSimConfig::with_seed([7; 32]), SimClock::default()).unwrap();
    let sk = key(0x21);
    let p = sim.profile();
    let pk = PublicKey { scheme: SCHEME, bytes: Bytes(sk.verifying_key().to_encoded_point(true).as_bytes().to_vec()) };
    let (address, display) = BitcoinAdapter.derive_address(&pk).unwrap();
    sim.fund(address.as_slice(), FUNDS).unwrap();
    sim.mine().unwrap();
    let party = party(&p, SCHEME, pk.bytes.0.clone(), address.0, display, 1);
    let a = asset(&p, AssetKind::Native, 8, "BTC");
    let d = destination(&p, dest_script(), "bcrt1q-dest".into());
    let t = Transfer::new(p, party, a, d, AMOUNT, 10_000);
    Fx { sim, sk, t }
}

impl Fx {
    fn wallet_script(&self) -> Vec<u8> {
        self.t.party.wallet.address.0.clone()
    }

    fn evidence(&self) -> EvidenceBundle {
        self.sim.evidence(&BitcoinEvidenceQuery::latest().script(&self.wallet_script())).unwrap()
    }

    fn build(&self, revision: u32) -> Candidate {
        let ev = self.evidence();
        BitcoinAdapter.build_candidate(&self.t.build_ctx(ev, "cand", revision, self.sim.clock().now())).unwrap()
    }

    fn signed(&self, c: &Candidate) -> SignedTransaction {
        use k256::ecdsa::{signature::hazmat::PrehashSigner, Signature};
        let sigs: Vec<SignatureBytes> = c
            .signing_payloads
            .iter()
            .map(|p| {
                let s: Signature = self.sk.sign_prehash(p.message_or_digest.as_slice()).unwrap();
                let s = s.normalize_s().unwrap_or(s);
                SignatureBytes { scheme: SCHEME, bytes: Bytes(s.to_bytes().to_vec()) }
            })
            .collect();
        BitcoinAdapter.assemble_signed_transaction(c, &self.t.party.key, &sigs).unwrap()
    }

    fn observe(&self, id: &ChainTxId, q: BitcoinEvidenceQuery) -> ChainObservation {
        let ev = self.sim.evidence(&q.tx_id(id).unwrap()).unwrap();
        BitcoinAdapter.observe(id, &self.t.profile, &ev).unwrap()
    }
}

#[test]
fn funded_wallet_spends_to_depth_finality() {
    let fx = fixture();
    assert_eq!(fx.sim.utxos(&fx.wallet_script()).len(), 1);
    let c = fx.build(1);
    BitcoinAdapter.verify_candidate(&c, &AuthorizationTarget::Intent(&fx.t.intent), &fx.t.vctx(&fx.evidence())).unwrap();
    let signed = fx.signed(&c);
    let id = fx.sim.submit(signed.signed_bytes.as_slice()).unwrap();
    assert_eq!(id, signed.chain_tx_id);
    assert!(matches!(fx.observe(&id, BitcoinEvidenceQuery::latest()), ChainObservation::Submitted { .. }));
    fx.sim.mine().unwrap();
    assert!(matches!(fx.observe(&id, BitcoinEvidenceQuery::latest()), ChainObservation::Included { .. }));
    // Not yet in the finality view (anchored depth - 1 behind the head).
    assert!(matches!(fx.observe(&id, BitcoinEvidenceQuery::finality()), ChainObservation::Submitted { .. }));
    fx.sim.mine_blocks(DEFAULT_FINALITY_DEPTH - 1).unwrap();
    match fx.observe(&id, BitcoinEvidenceQuery::finality()) {
        ChainObservation::Finalized { fee_paid, state, .. } => {
            assert_eq!(state.commitment, FINALITY_COMMITMENT);
            assert_eq!(state.height, fx.sim.finalized().height);
            assert!(fee_paid.0 > 0);
        }
        other => panic!("{other:?}"),
    }
    // Balances moved exactly: destination got the amount, the wallet lost amount + fee.
    let head = fx.sim.head();
    let native = AssetKind::Native;
    assert_eq!(fx.sim.balance_at(&head, &dest_script(), &native).unwrap(), Amount(AMOUNT));
    let ChainObservation::Finalized { fee_paid, .. } = fx.observe(&id, BitcoinEvidenceQuery::finality()) else { unreachable!() };
    assert_eq!(fx.sim.balance_at(&head, &fx.wallet_script(), &native).unwrap(), Amount(FUNDS as u128 - AMOUNT - fee_paid.0));
}

#[test]
fn mempool_refuses_double_spends_bad_signatures_and_duplicates() {
    let fx = fixture();
    let c = fx.build(1);
    let signed = fx.signed(&c);
    // Tampered witness signature.
    let tx = Transaction::decode(signed.signed_bytes.as_slice()).unwrap();
    let mut bad = tx.clone();
    bad.inputs[0].witness[0][10] ^= 1;
    assert!(fx.sim.submit(&bad.encode()).is_err());
    // Signature for another value: a lower-fee copy with altered output fails verification.
    bad = tx.clone();
    bad.outputs[0].value -= 1;
    assert_eq!(fx.sim.submit(&bad.encode()).unwrap_err().code, ErrorCode::InvalidSignature);
    fx.sim.submit(signed.signed_bytes.as_slice()).unwrap();
    assert_eq!(fx.sim.submit(signed.signed_bytes.as_slice()).unwrap_err().code, ErrorCode::ResourceConflict);
    // A conflict paying the same fee is not a BIP-125 replacement and is refused.
    let prevout = tx.inputs[0].prevout;
    let value = fx.sim.utxos(&fx.wallet_script())[0].1.value;
    let fee = value - tx.outputs.iter().map(|o| o.value).sum::<u64>();
    let mut conflict = Transaction {
        version: 2,
        inputs: vec![TxIn { prevout, script_sig: vec![], sequence: SEQUENCE_RBF, witness: vec![] }],
        outputs: vec![TxOut { value: value - fee, script_pubkey: script_of(&key(9)) }],
        lock_time: 0,
    };
    sign_p2wpkh(&fx.sk, &mut conflict, &[value]).unwrap();
    assert_eq!(fx.sim.submit(&conflict.encode()).unwrap_err().code, ErrorCode::ResourceConflict);
    assert_eq!(fx.sim.mempool(), vec![signed.chain_tx_id]);
}

#[test]
fn rbf_replacement_and_conflicting_final_spend_prove_invalidation() {
    let fx = fixture();
    let c = fx.build(1);
    let signed = fx.signed(&c);
    fx.sim.submit(signed.signed_bytes.as_slice()).unwrap();
    let psbt = Psbt::decode_canonical(c.native_unsigned_bytes.as_slice()).unwrap();
    let prevout: OutPoint = psbt.tx.inputs[0].prevout;
    let value = psbt.inputs[0].witness_utxo.as_ref().unwrap().value;
    // A non-family spend of the same UTXO paying a much higher fee replaces it (BIP-125).
    let mut conflict = Transaction {
        version: 2,
        inputs: vec![TxIn { prevout, script_sig: vec![], sequence: SEQUENCE_RBF, witness: vec![] }],
        outputs: vec![TxOut { value: value - 50_000, script_pubkey: script_of(&key(9)) }],
        lock_time: 0,
    };
    sign_p2wpkh(&fx.sk, &mut conflict, &[value]).unwrap();
    let conflict_id = fx.sim.submit(&conflict.encode()).unwrap();
    assert_eq!(fx.sim.mempool(), vec![conflict_id.clone()]);
    let family = c.operation_family_id.clone();
    let invalidation = |q: BitcoinEvidenceQuery| {
        let ev = fx.sim.evidence(&q.tx(psbt.tx.txid()).outpoint(prevout)).unwrap();
        BitcoinAdapter.prove_invalidation(&family, std::slice::from_ref(&c), &fx.t.profile, &ev).unwrap()
    };
    // Mempool-only conflict: not definitive.
    assert_eq!(invalidation(BitcoinEvidenceQuery::latest()), InvalidationEvidence::Unknown);
    fx.sim.mine().unwrap();
    assert_eq!(invalidation(BitcoinEvidenceQuery::finality()), InvalidationEvidence::Unknown, "conflict not yet final");
    fx.sim.mine_blocks(DEFAULT_FINALITY_DEPTH - 1).unwrap();
    assert!(matches!(invalidation(BitcoinEvidenceQuery::finality()), InvalidationEvidence::Definitive { .. }));
    // The original can no longer be submitted.
    assert_eq!(fx.sim.submit(signed.signed_bytes.as_slice()).unwrap_err().code, ErrorCode::ResourceConflict);
}

#[test]
fn reorg_returns_transactions_and_can_drop_them() {
    let fx = fixture();
    let c = fx.build(1);
    let signed = fx.signed(&c);
    let id = fx.sim.submit(signed.signed_bytes.as_slice()).unwrap();
    let first = fx.sim.mine().unwrap();
    let ChainObservation::Included { state, .. } = fx.observe(&id, BitcoinEvidenceQuery::latest()) else { panic!() };
    assert_eq!(state.hash.as_slice(), first.hash);
    // Same transaction re-mined in a replacement block with a new hash (A31).
    let mined = fx.sim.reorg(1, &[]).unwrap();
    assert_ne!(mined[0].hash, first.hash);
    let ChainObservation::Included { state: again, .. } = fx.observe(&id, BitcoinEvidenceQuery::latest()) else { panic!() };
    assert_eq!(again.hash.as_slice(), mined[0].hash);
    assert!(fx.sim.balance_at(&state, &dest_script(), &AssetKind::Native).is_err(), "orphaned state is stale");
    // Dropped: back to unconfirmed and out of the mempool.
    fx.sim.reorg(1, std::slice::from_ref(&id)).unwrap();
    assert!(matches!(fx.observe(&id, BitcoinEvidenceQuery::latest()), ChainObservation::Submitted { .. }));
    assert!(fx.sim.mempool().is_empty());
    // Reorgs never cross the finality view.
    fx.sim.mine_blocks(DEFAULT_FINALITY_DEPTH + 2).unwrap();
    assert_eq!(fx.sim.reorg(DEFAULT_FINALITY_DEPTH, &[]).unwrap_err().code, ErrorCode::ResourceConflict);
}

#[test]
fn lying_source_differs_only_where_told() {
    let fx = fixture();
    let liar = EvidenceSourceId::unchecked("liar");
    let txid = [5u8; 32];
    let lie = oic_adapter_bitcoin::evidence::TxObservation { included: true, block_height: 1, block_hash: Bytes(vec![1; 32]), confirmations: 1, fee_sats: 1 };
    assert!(fx.sim.set_lie(&EvidenceSourceId::unchecked(SOURCE_ID), txid, lie.clone()).is_err());
    fx.sim.set_lie(&liar, txid, lie).unwrap();
    let q = BitcoinEvidenceQuery::latest().tx(txid);
    assert_ne!(fx.sim.evidence_from(&liar, &q).unwrap().items, fx.sim.evidence(&q).unwrap().items);
    fx.sim.clear_lies(&liar);
    assert_eq!(fx.sim.evidence_from(&liar, &q).unwrap().items, fx.sim.evidence(&q).unwrap().items);
}
