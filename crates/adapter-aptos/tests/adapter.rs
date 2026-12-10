//! Acceptance tests for the Aptos adapter (RFC 0001 §11.2, A29).
//!
//! Run with `cargo test -p oic-adapter-aptos --test adapter`. Each test
//! builds a real candidate from the shared fixture in `common`, then edits
//! the BCS `RawTransaction`, the signed transaction or the evidence the way
//! an attacker controlling the builder, coordinator or evidence feed would,
//! recomputes the signing payload so only the semantic check can catch it,
//! and asserts that the signer-local verifier rejects it.

mod common;

use common::*;
use oic_adapter_api::*;
use oic_adapter_aptos::bcs::Writer;
use oic_adapter_aptos::evidence::*;
use oic_adapter_aptos::tx::*;
use oic_adapter_aptos::*;
use oic_domain_types::*;
use proptest::prelude::*;

/// Rewrite a candidate's transaction with `f`, then recompute its payloads
/// so the payload-equality check passes and only semantic verification remains.
fn tamper(fx: &Fx, c: &Candidate, f: impl FnOnce(&mut RawTransaction)) -> Candidate {
    let mut raw = raw_of(c);
    f(&mut raw);
    tamper_bytes(fx, c, raw.encode())
}

fn tamper_bytes(fx: &Fx, c: &Candidate, bytes: Vec<u8>) -> Candidate {
    let mut out = c.clone();
    out.signing_payloads = vec![NativeSigningPayload {
        payload_index: 0,
        scheme_id: SchemeId::Ed25519Pure,
        message_or_digest: Bytes(signing_message(&bytes)),
        required_key_id: fx.key.key_id.clone(),
        native_signing_context: SIGNING_CONTEXT.to_string(),
    }];
    out.native_unsigned_bytes = Bytes(bytes);
    out
}

fn verify(fx: &Fx, c: &Candidate) -> OicResult<VerifiedOperation> {
    AptosAdapter.verify_candidate(c, &AuthorizationTarget::Intent(&fx.intent), &fx.vctx())
}

fn code(r: OicResult<VerifiedOperation>) -> ErrorCode {
    r.expect_err("verification must reject").code
}

fn signed(fx: &Fx, c: &Candidate) -> oic_adapter_api::SignedTransaction {
    let sig = sign(&fx.sk, c.signing_payloads[0].message_or_digest.as_slice());
    AptosAdapter.assemble_signed_transaction(c, &fx.key, &[sig]).unwrap()
}

/// Replace the authenticator of a signed transaction with raw authenticator bytes.
fn with_authenticator(s: &oic_adapter_api::SignedTransaction, auth: &[u8]) -> oic_adapter_api::SignedTransaction {
    let (st, _) = oic_adapter_aptos::tx::SignedTransaction::decode(s.signed_bytes.as_slice()).unwrap();
    let mut b = st.raw_bcs.clone();
    b.extend_from_slice(auth);
    let mut out = s.clone();
    out.chain_tx_id = ChainTxId::unchecked(format!("0x{}", hex::encode(transaction_hash(&b))));
    out.signed_bytes = Bytes(b);
    out
}

#[test]
fn build_verify_sign_assemble_round_trip() {
    let fx = fixture();
    let c = fx.build();
    let raw = raw_of(&c);
    assert_eq!(raw.sender, fx.sender());
    assert_eq!(raw.sequence_number, SEQUENCE);
    assert_eq!(raw.chain_id, CHAIN_ID);
    assert_eq!(raw.expiration_timestamp_secs, LEDGER_TIME + EXPIRATION_WINDOW);
    assert_eq!((raw.max_gas_amount, raw.gas_unit_price), (MAX_GAS, GAS_PRICE));
    assert_eq!(raw.payload.apt_transfer_args().unwrap(), ([0x5a; 32], AMOUNT as u64));

    let v = verify(&fx, &c).unwrap();
    assert_eq!(v.decoded.amount(), Amount(AMOUNT));
    assert_eq!(v.decoded.max_native_fee(), Amount((MAX_GAS * GAS_PRICE) as u128));
    assert_eq!(v.decoded.recipient(), &fx.destination.address);
    assert_eq!(
        v.claims.resources,
        vec![NativeResource::AptosSequence { network_id: fx.profile.network_id.clone(), sender: fx.wallet.address.clone(), sequence: SEQUENCE }]
    );
    let [p] = c.signing_payloads.as_slice() else { panic!("one payload") };
    assert_eq!(p.message_or_digest.as_slice(), signing_message(c.native_unsigned_bytes.as_slice()));

    let s = signed(&fx, &c);
    assert_eq!(s.chain_tx_id.as_str(), format!("0x{}", hex::encode(transaction_hash(s.signed_bytes.as_slice()))));
    let vs = AptosAdapter.verify_signed_transaction(&s, &c, &fx.key).unwrap();
    assert_eq!(vs.verified_signers, vec![Bytes(fx.pk.to_vec())]);
    let vc = AptosAdapter.validity_constraints(&c, &fx.evidence).unwrap();
    assert_eq!(vc.expires_at_height, None);
    assert!(vc.replacement_rule.contains(&(LEDGER_TIME + EXPIRATION_WINDOW).to_string()));
}

#[test]
fn a29_changed_fee_payer_signer_set_expiration_or_chain_id_rejects() {
    let fx = fixture();
    let c = fx.build();
    let s = signed(&fx, &c);
    let raw_bcs = c.native_unsigned_bytes.0.clone();

    // --- Fee payer ---
    // The fee-payer signing form RawTransactionWithData::MultiAgentWithFeePayer
    // (tag 1, raw, [], fee_payer) is not a RawTransaction and never decodes as one.
    let mut fee_payer_msg = vec![1u8];
    fee_payer_msg.extend_from_slice(&raw_bcs);
    fee_payer_msg.push(0);
    fee_payer_msg.extend_from_slice(&[0x77; 32]);
    assert!(verify(&fx, &tamper_bytes(&fx, &c, fee_payer_msg)).is_err());
    // A signed transaction whose authenticator names a fee payer.
    let mut fp = Writer::default();
    fp.uleb(3); // TransactionAuthenticator::FeePayer
    fp.uleb(0); // sender: AccountAuthenticator::Ed25519
    fp.bytes(&fx.pk);
    fp.bytes(&[0; 64]);
    fp.uleb(0); // secondary signer addresses
    fp.uleb(0); // secondary signers
    fp.raw(&[0x77; 32]); // fee payer address
    fp.uleb(0);
    fp.bytes(&[0x78; 32]);
    fp.bytes(&[0; 64]);
    let e = AptosAdapter.verify_signed_transaction(&with_authenticator(&s, &fp.finish()), &c, &fx.key).unwrap_err();
    assert_eq!(e.code, ErrorCode::UnsupportedCapability);
    assert!(e.detail.contains("FeePayer"), "{e:?}");

    // --- Signer set ---
    // A secondary signer (MultiAgent) or a multi-key authenticator.
    for (tag, name) in [(2u32, "MultiAgent"), (1, "MultiEd25519"), (4, "SingleSender")] {
        let mut w = Writer::default();
        w.uleb(tag);
        w.bytes(&fx.pk);
        let e = AptosAdapter.verify_signed_transaction(&with_authenticator(&s, &w.finish()), &c, &fx.key).unwrap_err();
        assert_eq!(e.code, ErrorCode::UnsupportedCapability, "{name}");
        assert!(e.detail.contains(name), "{e:?}");
    }
    // A different key in the Ed25519 authenticator, with a valid signature by that key.
    let other = signing_key(6);
    let mut w = Writer::default();
    w.uleb(0);
    w.bytes(&other.verifying_key().to_bytes());
    w.bytes(&sign(&other, c.signing_payloads[0].message_or_digest.as_slice()).bytes.0);
    let e = AptosAdapter.verify_signed_transaction(&with_authenticator(&s, &w.finish()), &c, &fx.key).unwrap_err();
    assert_eq!(e.code, ErrorCode::InvalidSignature);
    // A signature from the wrong key is refused at assembly.
    let wrong = sign(&other, c.signing_payloads[0].message_or_digest.as_slice());
    assert_eq!(AptosAdapter.assemble_signed_transaction(&c, &fx.key, &[wrong]).unwrap_err().code, ErrorCode::InvalidSignature);
    // The sender changed to another account.
    let other_sender = tamper(&fx, &c, |r| r.sender = [0x77; 32]);
    assert_eq!(code(verify(&fx, &other_sender)), ErrorCode::ScopeMismatch);
    // The account's authentication key was rotated away from the registered key.
    let mut rotated = fixture();
    rotated.set_account(SEQUENCE, [0x44; 32]);
    let e = verify(&rotated, &c).unwrap_err();
    assert_eq!(e.code, ErrorCode::ScopeMismatch);
    assert!(e.detail.contains("rotated"), "{e:?}");

    // --- Expiration ---
    let far = tamper(&fx, &c, |r| r.expiration_timestamp_secs = LEDGER_TIME + EXPIRATION_WINDOW + 1);
    assert_eq!(code(verify(&fx, &far)), ErrorCode::UnverifiableTransaction);
    let never = tamper(&fx, &c, |r| r.expiration_timestamp_secs = u64::MAX);
    assert_eq!(code(verify(&fx, &never)), ErrorCode::UnverifiableTransaction);
    let expired = tamper(&fx, &c, |r| r.expiration_timestamp_secs = LEDGER_TIME);
    assert_eq!(code(verify(&fx, &expired)), ErrorCode::StaleEvidence);
    let mut later = fixture();
    later.set_u64(KEY_LEDGER_TIMESTAMP, LEDGER_TIME + EXPIRATION_WINDOW);
    assert_eq!(code(verify(&later, &c)), ErrorCode::StaleEvidence);

    // --- Chain id ---
    let mainnet = tamper(&fx, &c, |r| r.chain_id = 1);
    let e = verify(&fx, &mainnet).unwrap_err();
    assert_eq!(e.code, ErrorCode::ScopeMismatch);
    assert!(e.detail.contains("chain_id"), "{e:?}");
    let mut other_chain = fixture();
    other_chain.evidence.items.insert(KEY_CHAIN_ID.into(), Bytes(vec![1]));
    assert_eq!(code(verify(&other_chain, &c)), ErrorCode::ScopeMismatch);
    // A profile re-enrolled with another chain id refuses the old candidate.
    let mut reprofiled = fixture();
    reprofiled.profile.network_binding = AptosNetworkBinding { chain_id: 1, max_expiration_secs: EXPIRATION_WINDOW }.to_profile_bytes().unwrap();
    reprofiled.evidence.items.insert(KEY_CHAIN_ID.into(), Bytes(vec![1]));
    assert_eq!(code(verify(&reprofiled, &c)), ErrorCode::ScopeMismatch);
}

#[test]
fn payload_amount_recipient_fee_and_sequence() {
    let fx = fixture();
    let c = fx.build();
    let redirected = tamper(&fx, &c, |r| r.payload.args[0] = vec![0x66; 32]);
    assert_eq!(code(verify(&fx, &redirected)), ErrorCode::ScopeMismatch);
    let inflated = tamper(&fx, &c, |r| r.payload.args[1] = (AMOUNT as u64 + 1).to_le_bytes().to_vec());
    assert_eq!(code(verify(&fx, &inflated)), ErrorCode::UnverifiableTransaction);
    // Another entry function (coin::transfer, a custom module) is unsupported by name.
    let coin = tamper(&fx, &c, |r| r.payload.module_name = "coin".into());
    let e = verify(&fx, &coin).unwrap_err();
    assert_eq!(e.code, ErrorCode::UnsupportedCapability);
    assert!(e.detail.contains("0x1::aptos_account::transfer"), "{e:?}");
    let custom = tamper(&fx, &c, |r| r.payload.module_address = [0x99; 32]);
    assert_eq!(code(verify(&fx, &custom)), ErrorCode::UnsupportedCapability);
    let extra_arg = tamper(&fx, &c, |r| r.payload.args.push(vec![0]));
    assert_eq!(code(verify(&fx, &extra_arg)), ErrorCode::UnverifiableTransaction);
    // Fee above the intent maximum.
    let pricey = tamper(&fx, &c, |r| r.max_gas_amount = 1_000_000);
    assert_eq!(code(verify(&fx, &pricey)), ErrorCode::BudgetExceeded);
    // Sequence already consumed, or ahead of the account.
    let mut consumed = fixture();
    consumed.set_account(SEQUENCE + 1, consumed.sender());
    assert_eq!(code(verify(&consumed, &c)), ErrorCode::ResourceConflict);
    let ahead = tamper(&fx, &c, |r| r.sequence_number = SEQUENCE + 1);
    assert_eq!(code(verify(&fx, &ahead)), ErrorCode::UnverifiableTransaction);
    // Payloads that do not match the bytes.
    let mut swapped = c.clone();
    swapped.signing_payloads[0].message_or_digest = Bytes(vec![0; 32]);
    assert_eq!(code(verify(&fx, &swapped)), ErrorCode::UnverifiableTransaction);
}

fn tx_lookup(fx: &mut Fx, s: &oic_adapter_api::SignedTransaction, l: &TxLookup) {
    let h: [u8; 32] = hex::decode(&s.chain_tx_id.as_str()[2..]).unwrap().try_into().unwrap();
    fx.evidence.items.insert(tx_key(&h), canon(l));
}

#[test]
fn observe_and_prove_invalidation() {
    let mut fx = fixture();
    let c = fx.build();
    let s = signed(&fx, &c);
    let fam = c.operation_family_id.clone();
    fx.evidence.items.insert(signed_tx_key(c.candidate_id.as_str(), c.candidate_revision), s.signed_bytes.clone());
    let one = std::slice::from_ref(&c);

    tx_lookup(&mut fx, &s, &TxLookup::NotFound);
    assert_eq!(AptosAdapter.prove_invalidation(&fam, one, &fx.profile, &fx.evidence).unwrap(), InvalidationEvidence::Unknown);
    assert_eq!(AptosAdapter.observe(&s.chain_tx_id, &fx.profile, &fx.evidence).unwrap_err().code, ErrorCode::StaleEvidence);

    // Sequence consumed by something else: Definitive.
    let mut consumed = fixture();
    consumed.evidence.items = fx.evidence.items.clone();
    consumed.set_account(SEQUENCE + 1, consumed.sender());
    assert!(matches!(AptosAdapter.prove_invalidation(&fam, one, &consumed.profile, &consumed.evidence).unwrap(), InvalidationEvidence::Definitive { .. }));
    consumed.evidence.state.commitment = COMMITMENT_LATEST.into();
    assert_eq!(AptosAdapter.prove_invalidation(&fam, one, &consumed.profile, &consumed.evidence).unwrap(), InvalidationEvidence::Unknown);

    // Ledger time past expiration: Definitive.
    let mut expired = fixture();
    expired.evidence.items = fx.evidence.items.clone();
    expired.set_u64(KEY_LEDGER_TIMESTAMP, LEDGER_TIME + EXPIRATION_WINDOW + 1);
    assert!(matches!(AptosAdapter.prove_invalidation(&fam, one, &expired.profile, &expired.evidence).unwrap(), InvalidationEvidence::Definitive { .. }));

    // Committed and failed: Definitive. Committed and succeeded: never.
    let failed = TxObservation { version: LEDGER_VERSION - 5, block_hash: Bytes(vec![3; 32]), success: false, gas_used: 10, gas_unit_price: GAS_PRICE, storage_refund: 0 };
    tx_lookup(&mut fx, &s, &TxLookup::Committed(failed));
    assert!(matches!(AptosAdapter.prove_invalidation(&fam, one, &fx.profile, &fx.evidence).unwrap(), InvalidationEvidence::Definitive { .. }));
    let ok = TxObservation { version: LEDGER_VERSION - 5, block_hash: Bytes(vec![3; 32]), success: true, gas_used: 12, gas_unit_price: GAS_PRICE, storage_refund: 0 };
    tx_lookup(&mut fx, &s, &TxLookup::Committed(ok.clone()));
    assert_eq!(AptosAdapter.prove_invalidation(&fam, one, &fx.profile, &fx.evidence).unwrap(), InvalidationEvidence::Unknown);
    match AptosAdapter.observe(&s.chain_tx_id, &fx.profile, &fx.evidence).unwrap() {
        ChainObservation::Finalized { execution_success, fee_paid, state, .. } => {
            assert!(execution_success);
            assert_eq!(fee_paid, Amount(12 * GAS_PRICE as u128));
            assert_eq!(state.height, LEDGER_VERSION - 5);
        }
        o => panic!("expected Finalized, got {o:?}"),
    }
    // A storage refund lowers the fee paid; a refund above the charge
    // leaves a fee of zero, not a negative one.
    for (refund, fee) in [(5 * GAS_PRICE, 7 * GAS_PRICE as u128), (20 * GAS_PRICE, 0)] {
        tx_lookup(&mut fx, &s, &TxLookup::Committed(TxObservation { storage_refund: refund, ..ok.clone() }));
        match AptosAdapter.observe(&s.chain_tx_id, &fx.profile, &fx.evidence).unwrap() {
            ChainObservation::Finalized { fee_paid, .. } => assert_eq!(fee_paid, Amount(fee), "refund {refund}"),
            o => panic!("expected Finalized, got {o:?}"),
        }
    }
    tx_lookup(&mut fx, &s, &TxLookup::Committed(ok));
    fx.evidence.state.commitment = COMMITMENT_LATEST.into();
    assert!(matches!(AptosAdapter.observe(&s.chain_tx_id, &fx.profile, &fx.evidence).unwrap(), ChainObservation::Included { .. }));

    // Missing signed bytes: Unknown.
    let bare = fixture();
    assert_eq!(AptosAdapter.prove_invalidation(&fam, one, &bare.profile, &bare.evidence).unwrap(), InvalidationEvidence::Unknown);
}

#[test]
fn manifest_and_address() {
    let fx = fixture();
    let m = AptosAdapter.manifest();
    assert_eq!(m.adapter_id.as_str(), ADAPTER_ID);
    assert_eq!(m.signing_schemes, vec![SchemeId::Ed25519Pure]);
    let (raw, display) = AptosAdapter.derive_address(&fx.key.public_key).unwrap();
    assert_eq!(raw, fx.wallet.address);
    assert_eq!(display, fx.wallet.address_display);
}

proptest! {
    /// Arbitrary bytes never panic the decoders, and anything accepted re-encodes identically.
    #[test]
    fn decoder_is_total_and_canonical(bytes in proptest::collection::vec(proptest::arbitrary::any::<u8>(), 0..300)) {
        if let Ok(raw) = RawTransaction::decode(&bytes) {
            prop_assert_eq!(&raw.encode(), &bytes);
        }
        if let Ok((st, _)) = oic_adapter_aptos::tx::SignedTransaction::decode(&bytes) {
            prop_assert_eq!(&st.encode(), &bytes);
        }
    }

    /// Flipping any byte of a real candidate while keeping its approved
    /// signing payloads never verifies: the payload binds every byte.
    #[test]
    fn byte_mutation_breaks_payload_binding(i in 0usize..200, x in 1u8..=255) {
        let fx = fixture();
        let c = fx.build();
        let mut b = c.native_unsigned_bytes.0.clone();
        let i = i % b.len();
        b[i] ^= x;
        let mut m = c.clone();
        m.native_unsigned_bytes = Bytes(b);
        prop_assert!(verify(&fx, &m).is_err());
    }
}
