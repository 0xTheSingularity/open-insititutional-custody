//! XRPL adapter integration tests: the build -> verify -> sign -> assemble
//! sequence, every refusal RFC 0001 §11.5 calls for, lifecycle observation
//! and invalidation, and an A37 bounded-parser property test.

mod common;

use common::*;
use oic_adapter_api::*;
use oic_adapter_xrpl::address::*;
use oic_adapter_xrpl::codec::*;
use oic_adapter_xrpl::evidence::*;
use oic_adapter_xrpl::*;
use oic_domain_types::*;
use proptest::prelude::*;

fn code<T: std::fmt::Debug>(r: OicResult<T>) -> ErrorCode {
    r.unwrap_err().code
}

fn payment_of(c: &Candidate) -> Payment {
    Payment::decode(c.native_unsigned_bytes.as_slice()).unwrap()
}

/// A coherent forgery: new bytes with the payload re-derived from them, so
/// only the semantic checks can catch it.
fn forged(fx: &Fx, c: &Candidate, p: &Payment) -> Candidate {
    let native_unsigned_bytes = Bytes(p.encode_unsigned());
    let signing_payloads = XrplAdapter.signing_payloads(&native_unsigned_bytes, &fx.key).unwrap();
    Candidate { native_unsigned_bytes, signing_payloads, ..c.clone() }
}

fn tx_obs(found: bool, validated: bool, result: &str, delivered: u64) -> TxObservation {
    TxObservation { found, validated, ledger_index: VALIDATED + 3, ledger_hash: Bytes(vec![0xab; 32]), result: result.into(), fee_drops: BASE_FEE, delivered_drops: delivered }
}

#[test]
fn build_verify_sign_round_trip() {
    let fx = fixture();
    let c = fx.build().unwrap();
    let p = payment_of(&c);
    assert_eq!(
        p,
        Payment {
            network_id: None,
            flags: 0,
            sequence: SEQUENCE,
            destination_tag: Some(DEST_TAG),
            last_ledger_sequence: VALIDATED + LEDGER_WINDOW,
            amount_drops: AMOUNT as u64,
            fee_drops: BASE_FEE,
            signing_pub_key: ed25519_signing_pub_key(&fx.sk.verifying_key().to_bytes()),
            txn_signature: None,
            account: fx.sender,
            destination: dest_id(),
        }
    );
    let v = fx.verify(&c).unwrap();
    assert_eq!(v.signing_payloads, c.signing_payloads);
    assert_eq!(v.signing_payloads[0].message_or_digest.as_slice(), p.signing_message().as_slice());
    assert_eq!(v.decoded.amount(), Amount(AMOUNT));
    assert_eq!(v.decoded.max_native_fee(), Amount(BASE_FEE as u128));
    assert_eq!(v.decoded.recipient(), &fx.destination.address);
    assert_eq!(
        v.claims.resources,
        vec![NativeResource::XrplSequence { network_id: fx.profile.network_id.clone(), account: Bytes(fx.sender.to_vec()), sequence: SEQUENCE }]
    );
    let DecodedOperation::DirectTransfer { native_detail, .. } = &v.decoded else { panic!("a transfer") };
    let detail: XrplNativeDetail = oic_canonical_encoding::from_canonical_bytes(native_detail.as_slice()).unwrap();
    assert_eq!(detail.destination_tag, Some(DEST_TAG));
    assert!(!detail.creates_destination_account);
    assert_eq!(XrplAdapter.decode_candidate(&c, &fx.vctx()).unwrap(), v.decoded);
    assert_eq!(XrplAdapter.validity_constraints(&c, &fx.evidence).unwrap().expires_at_height, Some((VALIDATED + LEDGER_WINDOW) as u64));

    let signed = XrplAdapter.assemble_signed_transaction(&c, &fx.key, &fx.sign(&c)).unwrap();
    assert_eq!(signed.chain_tx_id.as_str(), tx_hash_display(&tx_hash(signed.signed_bytes.as_slice())));
    let vs = XrplAdapter.verify_signed_transaction(&signed, &c, &fx.key).unwrap();
    assert_eq!(vs.verified_signers, vec![fx.key.public_key.bytes.clone()]);
    let net = XrplAdapter.identify_network(&fx.profile, &fx.evidence).unwrap();
    assert_eq!(net.chain_profile_hash, fx.profile.hash().unwrap());
}

#[test]
fn network_id_field_is_present_exactly_above_1024() {
    let fx = fixture_on(21_338);
    let c = fx.build().unwrap();
    assert_eq!(payment_of(&c).network_id, Some(21_338));
    let p = Payment { network_id: None, ..payment_of(&c) };
    assert_eq!(code(fx.verify(&forged(&fx, &c, &p))), ErrorCode::ScopeMismatch);
    let p = Payment { network_id: Some(21_337), ..payment_of(&c) };
    assert_eq!(code(fx.verify(&forged(&fx, &c, &p))), ErrorCode::ScopeMismatch);

    let fx = fixture();
    let c = fx.build().unwrap();
    let p = Payment { network_id: Some(NETWORK), ..payment_of(&c) };
    assert_eq!(code(fx.verify(&forged(&fx, &c, &p))), ErrorCode::ScopeMismatch);
    // Evidence from another network is refused by identify_network.
    let mut other = fx.evidence.clone();
    other.items.insert(KEY_NETWORK_ID.into(), Bytes(1u32.to_be_bytes().to_vec()));
    assert_eq!(code(XrplAdapter.identify_network(&fx.profile, &other)), ErrorCode::ScopeMismatch);
}

#[test]
fn destination_account_and_tag_are_bound_to_the_registration() {
    let fx = fixture();
    let c = fx.build().unwrap();
    for tag in [None, Some(DEST_TAG + 1)] {
        let p = Payment { destination_tag: tag, ..payment_of(&c) };
        let e = fx.verify(&forged(&fx, &c, &p)).unwrap_err();
        assert_eq!(e.code, ErrorCode::UnverifiableTransaction, "{tag:?}");
        assert!(e.detail.contains("DestinationTag"), "{e}");
    }
    let p = Payment { destination: account_of(&signing_key(9)), ..payment_of(&c) };
    assert_eq!(code(fx.verify(&forged(&fx, &c, &p))), ErrorCode::UnverifiableTransaction);
    // Paying the sender itself is not a transfer.
    let mut fx2 = fixture();
    fx2.destination.address = Bytes(fx2.sender.to_vec());
    assert_eq!(code(fx2.build()), ErrorCode::UnsupportedCapability);
}

#[test]
fn destination_account_flags_and_existence_are_enforced() {
    // lsfRequireDestTag with an untagged registered destination.
    let mut fx = fixture();
    fx.destination.address = Bytes(dest_id().to_vec());
    let e = fx.build().unwrap_err();
    assert_eq!(e.code, ErrorCode::ScopeMismatch);
    assert!(e.detail.contains("requires a destination tag"), "{e}");
    // The same untagged destination is fine once the flag is gone.
    fx.set_item(&account_key(&dest_id()), &account(true, 1, 9, 0));
    fx.build().unwrap();
    // lsfDepositAuth.
    fx.set_item(&account_key(&dest_id()), &account(true, 1, 9, LSF_DEPOSIT_AUTH));
    assert_eq!(code(fx.build()), ErrorCode::UnsupportedCapability);
    // A missing destination item is stale evidence, not "no flags".
    fx.evidence.items.remove(&account_key(&dest_id()));
    assert_eq!(code(fx.build()), ErrorCode::StaleEvidence);
}

#[test]
fn unfunded_destination_needs_the_base_reserve() {
    let mut fx = fixture();
    fx.set_item(&account_key(&dest_id()), &account(false, 0, 0, 0));
    let c = fx.build().unwrap();
    let DecodedOperation::DirectTransfer { native_detail, .. } = fx.verify(&c).unwrap().decoded else { panic!("a transfer") };
    let detail: XrplNativeDetail = oic_canonical_encoding::from_canonical_bytes(native_detail.as_slice()).unwrap();
    assert!(detail.creates_destination_account);
    // One drop below the reserve fails; exactly the reserve passes.
    for (amount, ok) in [(RESERVE_BASE - 1, false), (RESERVE_BASE, true)] {
        let mut fx = fixture();
        fx.set_item(&account_key(&dest_id()), &account(false, 0, 0, 0));
        let IntentOperation::AssetTransfer { amount_base_units, .. } = &mut fx.intent.operation;
        *amount_base_units = Amount(amount as u128);
        assert_eq!(fx.build().is_ok(), ok, "amount {amount}");
        if !ok {
            assert_eq!(code(fx.build()), ErrorCode::InvalidRequest);
        }
    }
}

#[test]
fn partial_payment_and_any_other_flag_are_refused() {
    let fx = fixture();
    let c = fx.build().unwrap();
    let p = Payment { flags: TF_PARTIAL_PAYMENT, ..payment_of(&c) };
    let e = fx.verify(&forged(&fx, &c, &p)).unwrap_err();
    assert_eq!(e.code, ErrorCode::UnsupportedCapability);
    assert!(e.detail.contains("partial payments"), "{e}");
    for f in [0x8000_0000u32, 0x0001_0000, 1] {
        let p = Payment { flags: f, ..payment_of(&c) };
        assert_eq!(code(fx.verify(&forged(&fx, &c, &p))), ErrorCode::UnsupportedCapability, "flags {f:#x}");
    }
}

#[test]
fn last_ledger_sequence_window_is_enforced() {
    let fx = fixture();
    let c = fx.build().unwrap();
    for (lls, want) in [
        (VALIDATED, ErrorCode::StaleEvidence),
        (VALIDATED + LEDGER_WINDOW + 1, ErrorCode::UnverifiableTransaction),
        (u32::MAX, ErrorCode::UnverifiableTransaction),
    ] {
        let p = Payment { last_ledger_sequence: lls, ..payment_of(&c) };
        assert_eq!(code(fx.verify(&forged(&fx, &c, &p))), want, "lls {lls}");
    }
    let p = Payment { last_ledger_sequence: VALIDATED + 1, ..payment_of(&c) };
    fx.verify(&forged(&fx, &c, &p)).unwrap();
    // The signer re-verifying after the window passed refuses the expired candidate.
    let mut later = fixture();
    later.set_item(KEY_LEDGER, &ledger(VALIDATED + LEDGER_WINDOW));
    assert_eq!(code(later.verify(&c)), ErrorCode::StaleEvidence);
}

#[test]
fn sequence_must_be_the_accounts_next_sequence() {
    let fx = fixture();
    let c = fx.build().unwrap();
    for s in [SEQUENCE - 1, SEQUENCE + 1] {
        let p = Payment { sequence: s, ..payment_of(&c) };
        assert_eq!(code(fx.verify(&forged(&fx, &c, &p))), ErrorCode::ResourceConflict, "seq {s}");
    }
    let mut moved = fixture();
    moved.set_item(&account_key(&moved.sender.clone()), &account(true, BALANCE, SEQUENCE + 1, 0));
    assert_eq!(code(moved.verify(&c)), ErrorCode::ResourceConflict);
}

#[test]
fn external_authorities_over_the_sender_are_refused() {
    let base = account(true, BALANCE, SEQUENCE, 0);
    let cases = [
        AccountEvidence { regular_key: Some(Bytes(vec![5; 20])), ..base.clone() },
        AccountEvidence { signer_list: true, ..base.clone() },
        AccountEvidence { flags: LSF_DISABLE_MASTER, ..base.clone() },
    ];
    let c = fixture().build().unwrap();
    for a in cases {
        let mut fx = fixture();
        let sender = fx.sender;
        fx.set_item(&account_key(&sender), &a);
        assert_eq!(code(fx.build()), ErrorCode::ScopeMismatch, "{a:?}");
        assert_eq!(code(fx.verify(&c)), ErrorCode::ScopeMismatch, "{a:?}");
    }
}

#[test]
fn balance_above_reserve_must_cover_amount_and_fee() {
    let reserve = RESERVE_BASE + OWNER_COUNT as u64 * RESERVE_INC;
    let exact = AMOUNT as u64 + BASE_FEE + reserve;
    for (balance, ok) in [(exact, true), (exact - 1, false)] {
        let mut fx = fixture();
        let sender = fx.sender;
        fx.set_item(&account_key(&sender), &account(true, balance, SEQUENCE, 0));
        match fx.build() {
            Ok(_) => assert!(ok, "balance {balance} should not fund"),
            Err(e) => {
                assert!(!ok, "balance {balance}: {e}");
                assert_eq!(e.code, ErrorCode::BudgetExceeded);
            }
        }
    }
    let mut fx = fixture();
    let sender = fx.sender;
    fx.set_item(&account_key(&sender), &account(false, 0, 0, 0));
    assert_eq!(code(fx.build()), ErrorCode::BudgetExceeded);
}

#[test]
fn amount_fee_payload_and_signing_key_are_bound() {
    let fx = fixture();
    let c = fx.build().unwrap();
    let p = Payment { amount_drops: AMOUNT as u64 + 1, ..payment_of(&c) };
    let e = fx.verify(&forged(&fx, &c, &p)).unwrap_err();
    assert_eq!(e.code, ErrorCode::UnverifiableTransaction);
    assert!(e.detail.contains("authorized amount"), "{e}");
    let p = Payment { fee_drops: 101, ..payment_of(&c) };
    assert_eq!(code(fx.verify(&forged(&fx, &c, &p))), ErrorCode::BudgetExceeded);
    // New bytes with the old payload: the payload no longer matches the bytes.
    let p = Payment { fee_drops: 13, ..payment_of(&c) };
    let stale = Candidate { native_unsigned_bytes: Bytes(p.encode_unsigned()), ..c.clone() };
    assert_eq!(code(fx.verify(&stale)), ErrorCode::UnverifiableTransaction);
    // Another SigningPubKey (a key the custody system does not hold).
    let other = ed25519_signing_pub_key(&signing_key(9).verifying_key().to_bytes());
    let p = Payment { signing_pub_key: other, ..payment_of(&c) };
    let bad = Candidate { native_unsigned_bytes: Bytes(p.encode_unsigned()), ..c.clone() };
    assert_eq!(code(fx.verify(&bad)), ErrorCode::ScopeMismatch);
    assert_eq!(code(XrplAdapter.signing_payloads(&bad.native_unsigned_bytes, &fx.key)), ErrorCode::ScopeMismatch);
    // Builder honours the intent fee ceiling.
    let mut low = fixture();
    low.intent.constraints.max_network_fee_base_units = Amount(BASE_FEE as u128 - 1);
    assert_eq!(code(low.build()), ErrorCode::BudgetExceeded);
}

#[test]
fn scope_profile_asset_and_template_checks() {
    let fx = fixture();
    let c = fx.build().unwrap();
    let wrong_version = Candidate { adapter_version: "0.0.0".into(), ..c.clone() };
    assert_eq!(code(fx.verify(&wrong_version)), ErrorCode::ScopeMismatch);
    let mut fx2 = fixture();
    fx2.profile.accepted_versions = vec!["xrpl-payment-iou".into()];
    assert_eq!(code(fx2.verify(&c)), ErrorCode::UnsupportedCapability);
    let mut fx3 = fixture();
    fx3.asset.asset = AssetKind::Erc20 { contract: Bytes(vec![1; 20]) };
    assert_eq!(code(fx3.build()), ErrorCode::UnsupportedCapability);
    let mut fx4 = fixture();
    fx4.intent.constraints.approval_mode = ApprovalMode::BoundedDirectTransfer;
    assert_eq!(code(fx4.build()), ErrorCode::UnsupportedCapability);
    let mut fx5 = fixture();
    fx5.key.scheme = SchemeId::EcdsaSecp256k1Sha256Prehashed;
    assert_eq!(code(fx5.verify(&c)), ErrorCode::UnsupportedCapability);
    let mut fx6 = fixture();
    fx6.wallet.address = Bytes(vec![3; 20]);
    assert_eq!(code(fx6.verify(&c)), ErrorCode::ScopeMismatch);
    let mut fx7 = fixture();
    fx7.destination.address = Bytes(vec![3; 22]);
    assert_eq!(code(fx7.verify(&c)), ErrorCode::ScopeMismatch);
}

#[test]
fn signed_transaction_checks() {
    let fx = fixture();
    let c = fx.build().unwrap();
    let sigs = fx.sign(&c);
    let signed = XrplAdapter.assemble_signed_transaction(&c, &fx.key, &sigs).unwrap();
    assert_eq!(code(XrplAdapter.assemble_signed_transaction(&c, &fx.key, &[])), ErrorCode::InvalidSignature);
    assert_eq!(code(XrplAdapter.assemble_signed_transaction(&c, &fx.key, &[sigs[0].clone(), sigs[0].clone()])), ErrorCode::InvalidSignature);
    let mut bad = sigs[0].clone();
    bad.bytes.0[5] ^= 1;
    assert_eq!(code(XrplAdapter.assemble_signed_transaction(&c, &fx.key, &[bad])), ErrorCode::InvalidSignature);
    let wrong_scheme = SignatureBytes { scheme: SchemeId::EcdsaSecp256k1Keccak256Prehashed, ..sigs[0].clone() };
    assert_eq!(code(XrplAdapter.assemble_signed_transaction(&c, &fx.key, &[wrong_scheme])), ErrorCode::InvalidSignature);
    // A valid signature by another key.
    let other = SignatureBytes {
        scheme: SCHEME,
        bytes: Bytes(ed25519_dalek::Signer::sign(&signing_key(9), c.signing_payloads[0].message_or_digest.as_slice()).to_bytes().to_vec()),
    };
    assert_eq!(code(XrplAdapter.assemble_signed_transaction(&c, &fx.key, &[other])), ErrorCode::InvalidSignature);
    // Signed bytes for another payment (amount changed after signing).
    let mut p = Payment::decode(signed.signed_bytes.as_slice()).unwrap();
    p.amount_drops += 1;
    let tampered = SignedTransaction { signed_bytes: Bytes(p.encode_signed()), ..signed.clone() };
    assert_eq!(code(XrplAdapter.verify_signed_transaction(&tampered, &c, &fx.key)), ErrorCode::UnverifiableTransaction);
    let wrong_id = SignedTransaction { chain_tx_id: ChainTxId::unchecked("00".repeat(32)), ..signed.clone() };
    assert_eq!(code(XrplAdapter.verify_signed_transaction(&wrong_id, &c, &fx.key)), ErrorCode::UnverifiableTransaction);
    let unsigned = SignedTransaction { signed_bytes: c.native_unsigned_bytes.clone(), ..signed.clone() };
    assert_eq!(code(XrplAdapter.verify_signed_transaction(&unsigned, &c, &fx.key)), ErrorCode::InvalidSignature);
    let other_rev = SignedTransaction { candidate_revision: 2, ..signed };
    assert_eq!(code(XrplAdapter.verify_signed_transaction(&other_rev, &c, &fx.key)), ErrorCode::ScopeMismatch);
}

#[test]
fn observe_distinguishes_provisional_validated_and_failed_results() {
    let fx = fixture();
    let c = fx.build().unwrap();
    let signed = XrplAdapter.assemble_signed_transaction(&c, &fx.key, &fx.sign(&c)).unwrap();
    let hash = tx_hash(signed.signed_bytes.as_slice());
    let observe = |o: Option<TxObservation>| {
        let mut ev = fx.evidence.clone();
        if let Some(o) = o {
            ev.items.insert(tx_key(&hash), item(&o));
        }
        XrplAdapter.observe(&signed.chain_tx_id, &fx.profile, &ev)
    };
    assert_eq!(code(observe(None)), ErrorCode::StaleEvidence);
    assert!(matches!(observe(Some(tx_obs(false, false, "", 0))).unwrap(), ChainObservation::Submitted { .. }));
    match observe(Some(tx_obs(true, false, "tesSUCCESS", AMOUNT as u64))).unwrap() {
        ChainObservation::Included { execution_success, state, .. } => {
            assert!(execution_success);
            assert_eq!(state.commitment, "current");
        }
        other => panic!("{other:?}"),
    }
    match observe(Some(tx_obs(true, true, "tesSUCCESS", AMOUNT as u64))).unwrap() {
        ChainObservation::Finalized { execution_success, fee_paid, state, .. } => {
            assert!(execution_success);
            assert_eq!(fee_paid, Amount(BASE_FEE as u128));
            assert_eq!(state.height, (VALIDATED + 3) as u64);
            assert_eq!(state.commitment, "validated");
        }
        other => panic!("{other:?}"),
    }
    match observe(Some(tx_obs(true, true, "tecUNFUNDED_PAYMENT", 0))).unwrap() {
        ChainObservation::Finalized { execution_success, fee_paid, .. } => {
            assert!(!execution_success);
            assert_eq!(fee_paid, Amount(BASE_FEE as u128));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(code(observe(Some(tx_obs(true, true, "tesSUCCESS", 0)))), ErrorCode::StaleEvidence);
    assert_eq!(code(observe(Some(tx_obs(true, true, "telINSUF_FEE_P", 0)))), ErrorCode::StaleEvidence);
}

#[test]
fn prove_invalidation_needs_passed_expiry_and_unused_sequence() {
    let fx = fixture();
    let c = fx.build().unwrap();
    let family = c.operation_family_id.clone();
    let lls = VALIDATED + LEDGER_WINDOW;
    let at = |validated: u32, seq: u32| {
        let mut ev = fx.evidence.clone();
        ev.items.insert(KEY_LEDGER.into(), item(&ledger(validated)));
        ev.items.insert(account_key(&fx.sender), item(&account(true, BALANCE, seq, 0)));
        XrplAdapter.prove_invalidation(&family, std::slice::from_ref(&c), &fx.profile, &ev).unwrap()
    };
    // Not yet past LastLedgerSequence: could still be included.
    assert_eq!(at(lls, SEQUENCE), InvalidationEvidence::Unknown);
    // Past it, sequence unused: definitively cannot execute.
    assert!(matches!(at(lls + 1, SEQUENCE), InvalidationEvidence::Definitive { .. }));
    // Past it, but the sequence was consumed (maybe by this payment): not invalidation.
    assert_eq!(at(lls + 1, SEQUENCE + 1), InvalidationEvidence::Unknown);
    // A replacement with a later LastLedgerSequence keeps the family alive.
    let p = Payment { last_ledger_sequence: lls + 5, fee_drops: 20, ..payment_of(&c) };
    let bump = Candidate { candidate_revision: 2, ..forged(&fx, &c, &p) };
    let mut ev = fx.evidence.clone();
    ev.items.insert(KEY_LEDGER.into(), item(&ledger(lls + 1)));
    assert_eq!(XrplAdapter.prove_invalidation(&family, &[c.clone(), bump], &fx.profile, &ev).unwrap(), InvalidationEvidence::Unknown);
    let other = OperationFamilyId::unchecked("other");
    assert_eq!(code(XrplAdapter.prove_invalidation(&other, std::slice::from_ref(&c), &fx.profile, &ev)), ErrorCode::InvalidRequest);
    assert_eq!(XrplAdapter.prove_invalidation(&family, &[], &fx.profile, &ev).unwrap(), InvalidationEvidence::Unknown);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// A37: corrupted, truncated or extended candidate bytes never panic the
    /// verifier and never verify unless they are the original bytes.
    #[test]
    fn a37_corrupted_payment_bytes_never_panic_or_pass(edits in proptest::collection::vec((any::<usize>(), any::<u8>()), 1..6), cut in any::<usize>(), tail in proptest::collection::vec(any::<u8>(), 0..8)) {
        let fx = fixture();
        let c = fx.build().unwrap();
        let mut b = c.native_unsigned_bytes.0.clone();
        for (i, v) in edits {
            let n = b.len();
            b[i % n] = v;
        }
        b.truncate(cut % (b.len() + 1));
        b.extend_from_slice(&tail);
        let _ = Payment::decode(&b);
        let _ = XrplAdapter.signing_payloads(&Bytes(b.clone()), &fx.key);
        let cand = Candidate { native_unsigned_bytes: Bytes(b.clone()), ..c.clone() };
        if b != c.native_unsigned_bytes.0 {
            prop_assert!(fx.verify(&cand).is_err());
        }
    }
}
