//! End-to-end Bitcoin adapter behaviour and the RFC 0001 §16 acceptance
//! cases A25 (external output labelled as change), A26 (unauthorized sighash
//! mode or misleading input value) and A37 (oversized/garbage encodings).
//!
//! Run with `cargo test -p oic-adapter-bitcoin --test adapter`.

mod common;

use common::*;
use oic_adapter_api::*;
use oic_adapter_bitcoin::evidence::*;
use oic_adapter_bitcoin::psbt::{KeySource, Psbt};
use oic_adapter_bitcoin::tx::{Transaction, TxOut};
use oic_adapter_bitcoin::*;
use oic_domain_types::*;
use proptest::prelude::*;

fn code<T: std::fmt::Debug>(r: OicResult<T>) -> ErrorCode {
    r.unwrap_err().code
}

/// The candidate with `psbt` as its bytes, keeping its payload array.
fn with_psbt(c: &Candidate, psbt: &Psbt) -> Candidate {
    let mut c = c.clone();
    c.native_unsigned_bytes = Bytes(psbt.encode());
    c
}

/// The candidate with `psbt` and payloads re-derived from the PSBT's own
/// claims, as an attacker controlling the builder would produce.
fn forged(fx: &Fx, c: &Candidate, psbt: &Psbt) -> Candidate {
    let mut c = with_psbt(c, psbt);
    c.signing_payloads = BitcoinAdapter.signing_payloads(&c.native_unsigned_bytes, &fx.key).unwrap();
    c
}

fn psbt_of(c: &Candidate) -> Psbt {
    Psbt::decode_canonical(c.native_unsigned_bytes.as_slice()).unwrap()
}

fn attacker_script() -> Vec<u8> {
    oic_adapter_bitcoin::script::p2wpkh_script(&[0x66; 20])
}

#[test]
fn build_verify_sign_round_trip() {
    let fx = fixture();
    let c = fx.build();
    let p = psbt_of(&c);
    // Largest UTXO alone funds the payment; change goes to the descriptor script.
    assert_eq!(p.tx.inputs.len(), 1);
    assert_eq!(p.tx.inputs[0].prevout, outpoint_a());
    assert_eq!(p.tx.outputs[0], TxOut { value: AMOUNT as u64, script_pubkey: dest_script() });
    assert_eq!(p.tx.outputs[1].script_pubkey, fx.desc.script_pubkey());
    let fee = UTXO_A - AMOUNT as u64 - p.tx.outputs[1].value;
    assert_eq!(fee, FEE_RATE * max_vsize(1, &[&dest_script(), &fx.desc.script_pubkey()]));
    assert_eq!(c.signing_payloads.len(), 1);
    assert_eq!(c.signing_payloads[0].native_signing_context, SIGNING_CONTEXT);
    assert_eq!(c.signing_payloads[0].scheme_id, SchemeId::EcdsaSecp256k1Sha256dPrehashed);

    let v = fx.verify(&c).unwrap();
    assert_eq!(v.decoded.amount(), Amount(AMOUNT));
    assert_eq!(v.decoded.recipient().as_slice(), dest_script());
    assert_eq!(v.decoded.sender().as_slice(), fx.desc.script_pubkey());
    assert_eq!(v.decoded.max_native_fee(), Amount(fee as u128));
    assert_eq!(
        v.claims.resources,
        vec![NativeResource::BitcoinUtxo { network_id: fx.profile.network_id.clone(), txid: Bytes(outpoint_a().txid.to_vec()), vout: 0 }]
    );
    assert_eq!(v.verifier_build_hash, oic_canonical_encoding::sha256(VERIFIER_BUILD_ID.as_bytes()));
    let DecodedOperation::DirectTransfer { native_detail, .. } = &v.decoded;
    let d: BitcoinNativeDetail = oic_canonical_encoding::from_canonical_bytes(native_detail.as_slice()).unwrap();
    assert_eq!(d.outputs.iter().map(|o| o.role.as_str()).collect::<Vec<_>>(), ["destination", "change"]);
    assert_eq!(d.inputs[0].value_sats, UTXO_A);
    assert_eq!(BitcoinAdapter.decode_candidate(&c, &fx.vctx()).unwrap(), v.decoded);

    let signed = BitcoinAdapter.assemble_signed_transaction(&c, &fx.key, &fx.sign(&c)).unwrap();
    let vs = BitcoinAdapter.verify_signed_transaction(&signed, &c, &fx.key).unwrap();
    assert_eq!(vs.verified_signers, vec![Bytes(fx.desc.public_key.to_vec())]);
    assert_eq!(signed.chain_tx_id.as_str(), d.txid, "SegWit txid is fixed before signing");
}

#[test]
fn builder_spends_two_inputs_when_one_is_short() {
    let mut fx = fixture();
    fx.intent.operation = IntentOperation::AssetTransfer {
        asset_id: fx.asset.asset_id.clone(),
        amount_base_units: Amount(180_000),
        destination_id: fx.destination.destination_id.clone(),
        destination_version: fx.destination.version,
    };
    let c = fx.build();
    assert_eq!(psbt_of(&c).tx.inputs.len(), 2);
    assert_eq!(c.signing_payloads.len(), 2);
    let signed = BitcoinAdapter.assemble_signed_transaction(&c, &fx.key, &fx.sign(&c)).unwrap();
    BitcoinAdapter.verify_signed_transaction(&signed, &c, &fx.key).unwrap();
    // Signatures in the wrong order verify against the wrong digests.
    let mut sigs = fx.sign(&c);
    sigs.swap(0, 1);
    assert_eq!(code(BitcoinAdapter.assemble_signed_transaction(&c, &fx.key, &sigs)), ErrorCode::InvalidSignature);
}

// ---------------------------------------------------------------------------
// A25: Bitcoin attacker labels external output as change
// ---------------------------------------------------------------------------

#[test]
fn a25_external_output_labelled_as_change_is_rejected() {
    let fx = fixture();
    let c = fx.build();
    let mut p = psbt_of(&c);
    // The attacker redirects the change value to its own script and keeps the
    // wallet key's BIP-32 label so a wallet UI would show it as change.
    p.tx.outputs[1].script_pubkey = attacker_script();
    let e = fx.verify(&forged(&fx, &c, &p)).unwrap_err();
    assert_eq!(e.code, ErrorCode::ScopeMismatch);
    assert!(e.detail.contains("labelled as change"), "{e}");
}

#[test]
fn a25_unlabelled_external_output_is_rejected() {
    let fx = fixture();
    let c = fx.build();
    let mut p = psbt_of(&c);
    p.tx.outputs[1].script_pubkey = attacker_script();
    p.outputs[1].bip32_derivation.clear();
    let e = fx.verify(&forged(&fx, &c, &p)).unwrap_err();
    assert_eq!(e.code, ErrorCode::UnverifiableTransaction);
    assert!(e.detail.contains("neither the destination nor wallet change"), "{e}");
}

#[test]
fn a25_change_label_for_a_foreign_key_is_rejected() {
    let fx = fixture();
    let c = fx.build();
    let mut p = psbt_of(&c);
    // Real change script, but labelled with an attacker key: still a false claim.
    let other = signing_key(9).verifying_key().to_encoded_point(true).as_bytes().to_vec();
    p.outputs[1].bip32_derivation = vec![(other.try_into().unwrap(), KeySource { fingerprint: [1, 2, 3, 4], path: vec![0] })];
    assert_eq!(code(fx.verify(&forged(&fx, &c, &p))), ErrorCode::ScopeMismatch);
    // A label on the destination output is also a false change claim.
    let mut p = psbt_of(&c);
    p.outputs[0].bip32_derivation = p.outputs[1].bip32_derivation.clone();
    assert_eq!(code(fx.verify(&forged(&fx, &c, &p))), ErrorCode::ScopeMismatch);
}

#[test]
fn a25_extra_change_and_split_destination_are_rejected() {
    let fx = fixture();
    let c = fx.build();
    let mut p = psbt_of(&c);
    let half = p.tx.outputs[1].value / 2;
    p.tx.outputs[1].value -= half;
    p.tx.outputs.push(TxOut { value: half, script_pubkey: fx.desc.script_pubkey() });
    p.outputs.push(p.outputs[1].clone());
    assert_eq!(code(fx.verify(&forged(&fx, &c, &p))), ErrorCode::UnverifiableTransaction);
}

// ---------------------------------------------------------------------------
// A26: unauthorized sighash mode or misleading input value
// ---------------------------------------------------------------------------

#[test]
fn a26_unauthorized_sighash_modes_are_rejected() {
    let fx = fixture();
    let c = fx.build();
    // NONE, SINGLE, ALL|ANYONECANPAY, NONE|ANYONECANPAY, SINGLE|ANYONECANPAY, and an undefined type.
    for t in [0x02u32, 0x03, 0x81, 0x82, 0x83, 0x00, 0x04] {
        let mut p = psbt_of(&c);
        p.inputs[0].sighash_type = Some(t);
        let cand = with_psbt(&c, &p);
        let e = fx.verify(&cand).unwrap_err();
        assert_eq!(e.code, ErrorCode::UnsupportedCapability, "sighash 0x{t:02x}");
        assert!(e.detail.contains("only SIGHASH_ALL"), "{e}");
        assert_eq!(code(BitcoinAdapter.signing_payloads(&cand.native_unsigned_bytes, &fx.key)), ErrorCode::UnsupportedCapability);
    }
}

#[test]
fn a26_witness_signature_with_another_sighash_byte_is_rejected() {
    let fx = fixture();
    let c = fx.build();
    let signed = BitcoinAdapter.assemble_signed_transaction(&c, &fx.key, &fx.sign(&c)).unwrap();
    let mut tx = Transaction::decode(signed.signed_bytes.as_slice()).unwrap();
    let last = tx.inputs[0].witness[0].len() - 1;
    tx.inputs[0].witness[0][last] = 0x83;
    let forged = SignedTransaction { signed_bytes: Bytes(tx.encode()), ..signed };
    assert_eq!(code(BitcoinAdapter.verify_signed_transaction(&forged, &c, &fx.key)), ErrorCode::UnsupportedCapability);
}

#[test]
fn a26_misleading_input_value_is_rejected() {
    let fx = fixture();
    let c = fx.build();
    // The PSBT claims the input is worth less than it is, hiding a large fee
    // (the classic SegWit v0 fee attack). Payloads are re-derived from the claim.
    let mut p = psbt_of(&c);
    p.inputs[0].witness_utxo.as_mut().unwrap().value = UTXO_A - 40_000;
    let e = fx.verify(&forged(&fx, &c, &p)).unwrap_err();
    assert_eq!(e.code, ErrorCode::UnverifiableTransaction);
    assert!(e.detail.contains("evidence shows"), "{e}");
    // Claiming a different script for the same outpoint is also refused.
    let mut p = psbt_of(&c);
    p.inputs[0].witness_utxo.as_mut().unwrap().script_pubkey = attacker_script();
    assert_eq!(code(fx.verify(&forged(&fx, &c, &p))), ErrorCode::UnverifiableTransaction);
}

#[test]
fn a26_non_witness_utxo_must_match_outpoint_and_evidence() {
    let fx = fixture();
    let c = fx.build();
    let mut p = psbt_of(&c);
    let prev = Transaction {
        version: 2,
        inputs: p.tx.inputs.clone(),
        outputs: vec![TxOut { value: UTXO_A, script_pubkey: fx.desc.script_pubkey() }],
        lock_time: 0,
    };
    // Its txid is not the outpoint's txid.
    p.inputs[0].non_witness_utxo = Some(prev);
    let e = fx.verify(&forged(&fx, &c, &p)).unwrap_err();
    assert_eq!(e.code, ErrorCode::UnverifiableTransaction);
    assert!(e.detail.contains("non-witness UTXO"), "{e}");
}

#[test]
fn a26_evidence_value_changes_the_signing_digest() {
    let mut fx = fixture();
    let c = fx.build();
    // If evidence and PSBT agree on another value, the payloads derived from
    // the bytes no longer match the candidate's array.
    let ws = fx.desc.script_pubkey();
    fx.evidence.items.insert(utxo_key(&outpoint_a()), utxo_item(UTXO_A + 1, &ws, 10));
    let mut p = psbt_of(&c);
    p.inputs[0].witness_utxo.as_mut().unwrap().value = UTXO_A + 1;
    let e = fx.verify(&with_psbt(&c, &p)).unwrap_err();
    assert_eq!(e.code, ErrorCode::UnverifiableTransaction);
    assert!(e.detail.contains("signing payloads"), "{e}");
}

// ---------------------------------------------------------------------------
// other verification rules
// ---------------------------------------------------------------------------

#[test]
fn inputs_must_be_confirmed_wallet_utxos_in_evidence() {
    let fx = fixture();
    let c = fx.build();
    // Missing evidence fails closed.
    let mut f2 = fixture();
    f2.evidence.items.remove(&utxo_key(&outpoint_a()));
    assert_eq!(code(f2.verify(&c)), ErrorCode::StaleEvidence);
    // A foreign script in evidence.
    let mut f3 = fixture();
    f3.evidence.items.insert(utxo_key(&outpoint_a()), utxo_item(UTXO_A, &attacker_script(), 10));
    assert_eq!(code(f3.verify(&c)), ErrorCode::ScopeMismatch);
    // Unconfirmed.
    let mut f4 = fixture();
    let ws = f4.desc.script_pubkey();
    f4.evidence.items.insert(utxo_key(&outpoint_a()), utxo_item(UTXO_A, &ws, 0));
    assert_eq!(code(f4.verify(&c)), ErrorCode::ResourceConflict);
    let _ = fx;
}

#[test]
fn amount_fee_sequence_locktime_and_destination_are_bound() {
    let fx = fixture();
    let c = fx.build();
    // Destination receives less, change more.
    let mut p = psbt_of(&c);
    p.tx.outputs[0].value -= 1_000;
    p.tx.outputs[1].value += 1_000;
    assert_eq!(code(fx.verify(&forged(&fx, &c, &p))), ErrorCode::UnverifiableTransaction);
    // Fee above the intent maximum.
    let mut p = psbt_of(&c);
    p.tx.outputs[1].value -= 20_000;
    assert_eq!(code(fx.verify(&forged(&fx, &c, &p))), ErrorCode::BudgetExceeded);
    // Non-RBF sequence and lock time.
    let mut p = psbt_of(&c);
    p.tx.inputs[0].sequence = 0xffff_ffff;
    assert_eq!(code(fx.verify(&forged(&fx, &c, &p))), ErrorCode::UnsupportedCapability);
    let mut p = psbt_of(&c);
    p.tx.lock_time = 800_000;
    assert_eq!(code(fx.verify(&forged(&fx, &c, &p))), ErrorCode::UnsupportedCapability);
    // Another destination version.
    let mut f2 = fixture();
    f2.destination.address = Bytes(attacker_script());
    assert_eq!(code(f2.verify(&c)), ErrorCode::UnverifiableTransaction);
    // Bounded templates are not defined for Bitcoin.
    let t = BoundedTransferTemplate {
        chain_wallet_id: fx.wallet.chain_wallet_id.clone(),
        network_id: fx.profile.network_id.clone(),
        asset_id: fx.asset.asset_id.clone(),
        amount_base_units: Amount(AMOUNT),
        destination_id: fx.destination.destination_id.clone(),
        destination_version: fx.destination.version,
        destination_address: fx.destination.address.clone(),
        max_native_fee_base_units: Amount(10_000),
        maximum_successful_payments: 1,
        fillable: vec![],
    };
    assert_eq!(code(BitcoinAdapter.verify_candidate(&c, &AuthorizationTarget::Template(&t), &fx.vctx())), ErrorCode::UnsupportedCapability);
}

#[test]
fn scope_and_profile_checks() {
    let fx = fixture();
    let c = fx.build();
    let mut other = c.clone();
    other.adapter_version = "0.0.0".into();
    assert_eq!(code(fx.verify(&other)), ErrorCode::ScopeMismatch);
    let mut f2 = fixture();
    f2.profile.accepted_versions = vec!["psbt-v2".into()];
    assert_eq!(code(f2.verify(&c)), ErrorCode::UnsupportedCapability);
    // identify_network binds the genesis hash.
    BitcoinAdapter.identify_network(&fx.profile, &fx.evidence).unwrap();
    let mut ev = fx.evidence.clone();
    ev.items.insert(KEY_GENESIS_HASH.into(), Bytes(vec![0; 32]));
    assert_eq!(code(BitcoinAdapter.identify_network(&fx.profile, &ev)), ErrorCode::ScopeMismatch);
    // Wallet address must be the key's script.
    let mut f3 = fixture();
    f3.wallet.address = Bytes(attacker_script());
    assert_eq!(code(f3.verify(&c)), ErrorCode::ScopeMismatch);
    // Non-native asset.
    let mut f4 = fixture();
    f4.asset.asset = AssetKind::Erc20 { contract: Bytes(vec![1; 20]) };
    assert_eq!(code(f4.verify(&c)), ErrorCode::UnsupportedCapability);
}

#[test]
fn builder_refuses_unfundable_and_bounded_requests() {
    let mut fx = fixture();
    fx.intent.operation = IntentOperation::AssetTransfer {
        asset_id: fx.asset.asset_id.clone(),
        amount_base_units: Amount((UTXO_A + UTXO_B) as u128),
        destination_id: fx.destination.destination_id.clone(),
        destination_version: fx.destination.version,
    };
    assert_eq!(code(BitcoinAdapter.build_candidate(&fx.build_ctx())), ErrorCode::BudgetExceeded);
    let mut fx = fixture();
    fx.intent.constraints.approval_mode = ApprovalMode::BoundedDirectTransfer;
    assert_eq!(code(BitcoinAdapter.build_candidate(&fx.build_ctx())), ErrorCode::UnsupportedCapability);
}

#[test]
fn non_canonical_psbt_is_rejected() {
    let fx = fixture();
    let c = fx.build();
    let mut bytes = c.native_unsigned_bytes.0.clone();
    // Insert an explicit PSBT_GLOBAL_VERSION=0 record: valid BIP-174, not canonical.
    bytes.splice(5..5, [0x01, 0xfb, 0x04, 0, 0, 0, 0]);
    let mut bad = c.clone();
    bad.native_unsigned_bytes = Bytes(bytes);
    assert_eq!(code(fx.verify(&bad)), ErrorCode::UnverifiableTransaction);
}

#[test]
fn signed_transaction_checks() {
    let fx = fixture();
    let c = fx.build();
    let sigs = fx.sign(&c);
    // Wrong signer.
    let other = Fx { sk: signing_key(9), ..fixture() };
    assert_eq!(code(BitcoinAdapter.assemble_signed_transaction(&c, &fx.key, &other.sign(&c))), ErrorCode::InvalidSignature);
    // Wrong count and scheme.
    assert_eq!(code(BitcoinAdapter.assemble_signed_transaction(&c, &fx.key, &[])), ErrorCode::InvalidSignature);
    let mut s = sigs.clone();
    s[0].scheme = SchemeId::EcdsaSecp256k1Keccak256Prehashed;
    assert_eq!(code(BitcoinAdapter.assemble_signed_transaction(&c, &fx.key, &s)), ErrorCode::InvalidSignature);
    // High-s is refused.
    let sig = k256::ecdsa::Signature::from_slice(sigs[0].bytes.as_slice()).unwrap();
    let (r, low) = sig.split_scalars();
    let high = k256::ecdsa::Signature::from_scalars(r, -*low).unwrap();
    let hs = vec![SignatureBytes { scheme: SCHEME, bytes: Bytes(high.to_bytes().to_vec()) }];
    assert_eq!(code(BitcoinAdapter.assemble_signed_transaction(&c, &fx.key, &hs)), ErrorCode::InvalidSignature);
    // Output tampering after signing.
    let signed = BitcoinAdapter.assemble_signed_transaction(&c, &fx.key, &sigs).unwrap();
    let mut tx = Transaction::decode(signed.signed_bytes.as_slice()).unwrap();
    tx.outputs[0].value -= 1;
    let t = SignedTransaction { signed_bytes: Bytes(tx.encode()), ..signed.clone() };
    assert_eq!(code(BitcoinAdapter.verify_signed_transaction(&t, &c, &fx.key)), ErrorCode::UnverifiableTransaction);
    // Wrong txid label.
    let t = SignedTransaction { chain_tx_id: ChainTxId::unchecked("00".repeat(32)), ..signed };
    assert_eq!(code(BitcoinAdapter.verify_signed_transaction(&t, &c, &fx.key)), ErrorCode::UnverifiableTransaction);
}

// ---------------------------------------------------------------------------
// lifecycle
// ---------------------------------------------------------------------------

fn tx_obs(included: bool, height: u64, fee: u64) -> Bytes {
    Bytes(
        oic_canonical_encoding::canonical_bytes(&TxObservation {
            included,
            block_height: height,
            block_hash: Bytes(if included { vec![9; 32] } else { vec![] }),
            confirmations: if included { HEAD - height + 1 } else { 0 },
            fee_sats: fee,
        })
        .unwrap(),
    )
}

#[test]
fn observe_reports_submission_inclusion_and_depth_finality() {
    let fx = fixture();
    let c = fx.build();
    let txid_hex = BitcoinAdapter.assemble_signed_transaction(&c, &fx.key, &fx.sign(&c)).unwrap().chain_tx_id;
    let txid = oic_adapter_bitcoin::tx::txid_from_display(txid_hex.as_str()).unwrap();
    let mut ev = fx.evidence.clone();
    assert_eq!(code(BitcoinAdapter.observe(&txid_hex, &fx.profile, &ev)), ErrorCode::StaleEvidence);
    ev.items.insert(tx_key(&txid), tx_obs(false, 0, 0));
    assert!(matches!(BitcoinAdapter.observe(&txid_hex, &fx.profile, &ev).unwrap(), ChainObservation::Submitted { .. }));
    ev.items.insert(tx_key(&txid), tx_obs(true, HEAD - 4, 1530)); // 5 confirmations < 6
    assert!(matches!(BitcoinAdapter.observe(&txid_hex, &fx.profile, &ev).unwrap(), ChainObservation::Included { fee_paid: Amount(1530), .. }));
    ev.items.insert(tx_key(&txid), tx_obs(true, HEAD - 5, 1530)); // 6 confirmations
    assert!(matches!(BitcoinAdapter.observe(&txid_hex, &fx.profile, &ev).unwrap(), ChainObservation::Finalized { .. }));
    // Confirmations inconsistent with the head are refused.
    let mut lie: TxObservation = oic_canonical_encoding::from_canonical_bytes(tx_obs(true, HEAD - 1, 1).as_slice()).unwrap();
    lie.confirmations = 100;
    ev.items.insert(tx_key(&txid), Bytes(oic_canonical_encoding::canonical_bytes(&lie).unwrap()));
    assert_eq!(code(BitcoinAdapter.observe(&txid_hex, &fx.profile, &ev)), ErrorCode::StaleEvidence);
    // In the finality view (anchored finality_depth - 1 behind the head) one
    // confirmation is final; the same item in a head view is only included.
    ev.state.commitment = fx.profile.finality_commitment.clone();
    ev.items.insert(tx_key(&txid), tx_obs(true, HEAD, 1530));
    assert!(matches!(BitcoinAdapter.observe(&txid_hex, &fx.profile, &ev).unwrap(), ChainObservation::Finalized { .. }));
    ev.state.commitment = "latest".into();
    assert!(matches!(BitcoinAdapter.observe(&txid_hex, &fx.profile, &ev).unwrap(), ChainObservation::Included { .. }));
}

fn spend(txid: [u8; 32], confirmations: u64) -> Bytes {
    Bytes(oic_canonical_encoding::canonical_bytes(&SpendObservation { spending_txid: Bytes(txid.to_vec()), confirmations }).unwrap())
}

#[test]
fn prove_invalidation_requires_a_final_non_family_spend() {
    let fx = fixture();
    let c = fx.build();
    let fam = c.operation_family_id.clone();
    let txid = psbt_of(&c).tx.txid();
    let mut ev = fx.evidence.clone();
    let inv = |ev: &EvidenceBundle| BitcoinAdapter.prove_invalidation(&fam, std::slice::from_ref(&c), &fx.profile, ev).unwrap();
    assert_eq!(inv(&ev), InvalidationEvidence::Unknown);
    ev.items.insert(tx_key(&txid), tx_obs(false, 0, 0));
    assert_eq!(inv(&ev), InvalidationEvidence::Unknown, "no spend evidence");
    ev.items.insert(spent_key(&outpoint_a()), spend([0x77; 32], 5));
    assert_eq!(inv(&ev), InvalidationEvidence::Unknown, "conflict below finality depth");
    ev.items.insert(spent_key(&outpoint_a()), spend(txid, 6));
    assert_eq!(inv(&ev), InvalidationEvidence::Unknown, "spent by the family itself");
    ev.items.insert(spent_key(&outpoint_a()), spend([0x77; 32], 6));
    assert!(matches!(inv(&ev), InvalidationEvidence::Definitive { .. }));
    // In the finality view a single confirmation of the conflicting spend is final.
    let mut fin = ev.clone();
    fin.state.commitment = fx.profile.finality_commitment.clone();
    fin.items.insert(spent_key(&outpoint_a()), spend([0x77; 32], 1));
    assert!(matches!(inv(&fin), InvalidationEvidence::Definitive { .. }));
    fin.items.insert(spent_key(&outpoint_a()), spend([0x77; 32], 0));
    assert_eq!(inv(&fin), InvalidationEvidence::Unknown, "mempool-only conflict");
    // A confirmed family transaction is execution, not invalidation.
    ev.items.insert(tx_key(&txid), tx_obs(true, HEAD - 6, 1530));
    assert_eq!(inv(&ev), InvalidationEvidence::Unknown);
    // Candidates from another family are refused.
    let other = OperationFamilyId::unchecked("other");
    assert_eq!(code(BitcoinAdapter.prove_invalidation(&other, std::slice::from_ref(&c), &fx.profile, &ev)), ErrorCode::InvalidRequest);
}

// ---------------------------------------------------------------------------
// A37: bounded rejection of garbage
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// A37: arbitrary bytes and single-byte corruptions of a valid PSBT never
    /// panic and never verify as something else.
    #[test]
    fn a37_corrupted_psbt_never_panics_or_passes(pos in 0usize..400, byte in any::<u8>(), junk in proptest::collection::vec(any::<u8>(), 0..300)) {
        let fx = fixture();
        let c = fx.build();
        let _ = Psbt::decode(&junk);
        let _ = Transaction::decode(&junk);
        let mut b = c.native_unsigned_bytes.0.clone();
        let i = pos % b.len();
        prop_assume!(b[i] != byte);
        b[i] = byte;
        let mut bad = c.clone();
        bad.native_unsigned_bytes = Bytes(b);
        prop_assert!(fx.verify(&bad).is_err());
    }
}
