//! Acceptance tests for the Sui adapter (RFC 0001 §11.2, A28).
//!
//! Run with `cargo test -p oic-adapter-sui --test adapter`. Each test builds
//! a real candidate from the shared fixture in `common`, then edits the BCS
//! `TransactionData` or the evidence the way an attacker controlling the
//! builder, coordinator or evidence feed would, recomputes the signing
//! payload so only the semantic check can catch it, and asserts that the
//! signer-local verifier rejects it.

mod common;

use common::*;
use oic_adapter_api::*;
use oic_adapter_sui::evidence::*;
use oic_adapter_sui::tx::*;
use oic_adapter_sui::*;
use oic_domain_types::*;
use proptest::prelude::*;

/// Rewrite a candidate's transaction with `f`, then recompute its payloads
/// so the payload-equality check passes and only semantic verification remains.
fn tamper(fx: &Fx, c: &Candidate, f: impl FnOnce(&mut TransactionData)) -> Candidate {
    let mut tx = tx_of(c);
    f(&mut tx);
    let bytes = tx.encode();
    let mut out = c.clone();
    out.signing_payloads = SuiAdapter.signing_payloads(&Bytes(bytes.clone()), &fx.key).unwrap();
    out.native_unsigned_bytes = Bytes(bytes);
    out
}

fn verify(fx: &Fx, c: &Candidate) -> OicResult<VerifiedOperation> {
    SuiAdapter.verify_candidate(c, &AuthorizationTarget::Intent(&fx.intent), &fx.vctx())
}

fn code(r: OicResult<VerifiedOperation>) -> ErrorCode {
    r.expect_err("verification must reject").code
}

fn signed(fx: &Fx, c: &Candidate) -> oic_adapter_api::SignedTransaction {
    let sig = sign(&fx.sk, c.signing_payloads[0].message_or_digest.as_slice());
    SuiAdapter.assemble_signed_transaction(c, &fx.key, &[sig]).unwrap()
}

#[test]
fn build_verify_sign_assemble_round_trip() {
    let fx = fixture();
    let c = fx.build();
    let tx = tx_of(&c);
    // Gas is every wallet-owned SUI coin, in key order; the foreign coin and the kiosk are skipped.
    assert_eq!(tx.gas.objects.iter().map(|o| o.object_id).collect::<Vec<_>>(), vec![GAS_A, GAS_B]);
    assert_eq!((tx.gas.owner, tx.gas.price, tx.gas.budget), (fx.sender(), RGP, BUDGET));
    assert_eq!(tx.expiration, Expiration::Epoch(EPOCH + EXPIRATION_WINDOW));

    let v = verify(&fx, &c).unwrap();
    assert_eq!(v.decoded.amount(), Amount(AMOUNT));
    assert_eq!(v.decoded.max_native_fee(), Amount(BUDGET as u128));
    assert_eq!(v.decoded.recipient(), &fx.destination.address);
    let net = fx.profile.network_id.clone();
    assert_eq!(
        v.claims.resources,
        vec![
            NativeResource::SuiObject { network_id: net.clone(), object_id: Bytes(GAS_A.to_vec()), version: GAS_VERSION },
            NativeResource::SuiObject { network_id: net, object_id: Bytes(GAS_B.to_vec()), version: GAS_VERSION + 3 },
        ]
    );
    let [p] = c.signing_payloads.as_slice() else { panic!("one payload") };
    assert_eq!(p.scheme_id, SchemeId::Ed25519Pure);
    assert_eq!(p.message_or_digest.as_slice(), signing_digest(c.native_unsigned_bytes.as_slice()));

    let s = signed(&fx, &c);
    assert_eq!(s.chain_tx_id.as_str(), bs58::encode(transaction_digest(c.native_unsigned_bytes.as_slice())).into_string());
    let vs = SuiAdapter.verify_signed_transaction(&s, &c, &fx.key).unwrap();
    assert_eq!(vs.verified_signers, vec![Bytes(fx.pk.to_vec())]);
    assert!(SuiAdapter.validity_constraints(&c, &fx.evidence).unwrap().replacement_rule.contains(&format!("epoch {}", EPOCH + EXPIRATION_WINDOW)));
}

#[test]
fn a28_stale_or_conflicting_object_or_altered_gas_owner_rejects() {
    let fx = fixture();
    let c = fx.build();
    let sender = fx.sender();

    // Stale object: the gas coin moved on (version or digest) since the candidate was built.
    let mut moved = fixture();
    moved.set_object(&GAS_A, &gas_coin(&sender, GAS_VERSION + 1, 1, 800_000_000));
    assert_eq!(code(SuiAdapter.verify_candidate(&c, &AuthorizationTarget::Intent(&moved.intent), &moved.vctx())), ErrorCode::ResourceConflict);
    let mut redigested = fixture();
    redigested.set_object(&GAS_B, &gas_coin(&sender, GAS_VERSION + 3, 0xee, 400_000_000));
    assert_eq!(code(SuiAdapter.verify_candidate(&c, &AuthorizationTarget::Intent(&redigested.intent), &redigested.vctx())), ErrorCode::ResourceConflict);
    // A candidate pinned to an older version than the evidence is equally stale.
    let older = tamper(&fx, &c, |t| t.gas.objects[0].version = GAS_VERSION - 1);
    assert_eq!(code(verify(&fx, &older)), ErrorCode::ResourceConflict);
    // No evidence for a gas coin: fail closed.
    let mut missing = fixture();
    missing.evidence.items.remove(&object_key(&GAS_A));
    assert_eq!(code(SuiAdapter.verify_candidate(&c, &AuthorizationTarget::Intent(&missing.intent), &missing.vctx())), ErrorCode::StaleEvidence);
    // The coin now belongs to someone else.
    let mut stolen = fixture();
    stolen.set_object(&GAS_A, &gas_coin(&[9; 32], GAS_VERSION, 1, 800_000_000));
    assert_eq!(code(SuiAdapter.verify_candidate(&c, &AuthorizationTarget::Intent(&stolen.intent), &stolen.vctx())), ErrorCode::ScopeMismatch);

    // Conflicting object: the same coin twice in the gas payment.
    let dup = tamper(&fx, &c, |t| {
        let first = t.gas.objects[0];
        t.gas.objects.push(first)
    });
    assert_eq!(code(verify(&fx, &dup)), ErrorCode::ResourceConflict);
    // A gas coin also passed as an object input (or any object input).
    let as_input = tamper(&fx, &c, |t| {
        let g = t.gas.objects[0];
        t.inputs.push(CallArg::ImmOrOwned(g))
    });
    let e = verify(&fx, &as_input).unwrap_err();
    assert_eq!(e.code, ErrorCode::UnsupportedCapability);
    assert!(e.detail.contains("object inputs"), "{e:?}");
    // Two families spending the same coin version claim the same SuiObject,
    // so the authority's resource lock refuses the second (see
    // oic-authorization-state tests/authority.rs ResourceConflict cases).
    let mut fam2 = fx.build_ctx();
    fam2.candidate_id = CandidateId::unchecked("cand-other");
    fam2.operation_family_id = OperationFamilyId::unchecked("fam-other");
    let c2 = SuiAdapter.build_candidate(&fam2).unwrap();
    let r1 = verify(&fx, &c).unwrap().claims.resources;
    let r2 = verify(&fx, &c2).unwrap().claims.resources;
    assert!(r1.iter().any(|r| r2.contains(r)), "overlapping gas coins must produce overlapping resource claims");

    // Altered gas owner: a sponsor (or attacker) as gas owner.
    let sponsored = tamper(&fx, &c, |t| t.gas.owner = [0x77; 32]);
    let e = verify(&fx, &sponsored).unwrap_err();
    assert_eq!(e.code, ErrorCode::ScopeMismatch);
    assert!(e.detail.contains("gas owner"), "{e:?}");
    // Changing the sender along with the owner fails on the sender.
    let other_sender = tamper(&fx, &c, |t| {
        t.sender = [0x77; 32];
        t.gas.owner = [0x77; 32]
    });
    assert_eq!(code(verify(&fx, &other_sender)), ErrorCode::ScopeMismatch);
}

#[test]
fn transaction_shape_is_exactly_split_then_transfer() {
    let fx = fixture();
    let c = fx.build();
    // Recipient and amount changes.
    let redirected = tamper(&fx, &c, |t| t.inputs[1] = CallArg::Pure(vec![0x66; 32]));
    assert_eq!(code(verify(&fx, &redirected)), ErrorCode::ScopeMismatch);
    let inflated = tamper(&fx, &c, |t| t.inputs[0] = CallArg::Pure((AMOUNT as u64 + 1).to_le_bytes().to_vec()));
    assert_eq!(code(verify(&fx, &inflated)), ErrorCode::UnverifiableTransaction);
    // An extra transfer of the whole gas coin.
    let drain = tamper(&fx, &c, |t| t.commands.push(Command::TransferObjects { objects: vec![Argument::Gas], address: Argument::Input(1) }));
    assert_eq!(code(verify(&fx, &drain)), ErrorCode::UnsupportedCapability);
    // MergeCoins smuggled in front.
    let merge = tamper(&fx, &c, |t| t.commands.insert(0, Command::MergeCoins { destination: Argument::Gas, sources: vec![] }));
    assert_eq!(code(verify(&fx, &merge)), ErrorCode::UnsupportedCapability);
    // A MoveCall anywhere is rejected by the decoder by name.
    let mut bytes = c.native_unsigned_bytes.0.clone();
    // inputs: [Pure(8), Pure(32)] start at offset 2; commands count follows them.
    let cmd_count_at = 2 + 1 + (1 + 1 + 8) + (1 + 1 + 32);
    assert_eq!(bytes[cmd_count_at], 2);
    bytes[cmd_count_at + 1] = 0; // first command tag -> MoveCall
    let e = SuiAdapter.signing_payloads(&Bytes(bytes), &fx.key).unwrap_err();
    assert!(e.detail.contains("MoveCall"), "{e:?}");
    // Result(0) is accepted as the same shape.
    let result0 = tamper(&fx, &c, |t| {
        t.commands[1] = Command::TransferObjects { objects: vec![Argument::Result(0)], address: Argument::Input(1) }
    });
    verify(&fx, &result0).unwrap();
}

#[test]
fn fee_expiration_and_network_binding() {
    let fx = fixture();
    let c = fx.build();
    let cheap = tamper(&fx, &c, |t| t.gas.price = RGP - 1);
    assert_eq!(code(verify(&fx, &cheap)), ErrorCode::UnverifiableTransaction);
    let pricey = tamper(&fx, &c, |t| t.gas.budget = 10_000_001);
    assert_eq!(code(verify(&fx, &pricey)), ErrorCode::BudgetExceeded);
    let broke = tamper(&fx, &c, |t| t.gas.objects.truncate(1));
    // 800_000_000 MIST cannot cover 1 SUI + budget.
    assert_eq!(code(verify(&fx, &broke)), ErrorCode::BudgetExceeded);
    let forever = tamper(&fx, &c, |t| t.expiration = Expiration::None);
    assert_eq!(code(verify(&fx, &forever)), ErrorCode::UnverifiableTransaction);
    let far = tamper(&fx, &c, |t| t.expiration = Expiration::Epoch(EPOCH + EXPIRATION_WINDOW + 1));
    assert_eq!(code(verify(&fx, &far)), ErrorCode::UnverifiableTransaction);
    let mut later = fixture();
    later.set_u64(KEY_EPOCH, EPOCH + EXPIRATION_WINDOW + 1);
    assert_eq!(code(SuiAdapter.verify_candidate(&c, &AuthorizationTarget::Intent(&later.intent), &later.vctx())), ErrorCode::StaleEvidence);
    let mut other_chain = fixture();
    other_chain.evidence.items.insert(KEY_CHAIN_IDENTIFIER.into(), Bytes(vec![1; 32]));
    assert_eq!(code(SuiAdapter.verify_candidate(&c, &AuthorizationTarget::Intent(&other_chain.intent), &other_chain.vctx())), ErrorCode::ScopeMismatch);
    // Payloads that do not match the bytes.
    let mut swapped = c.clone();
    swapped.signing_payloads[0].message_or_digest = Bytes(vec![0; 32]);
    assert_eq!(code(verify(&fx, &swapped)), ErrorCode::UnverifiableTransaction);
}

#[test]
fn signatures_bind_key_and_bytes() {
    let fx = fixture();
    let c = fx.build();
    let payload = c.signing_payloads[0].message_or_digest.as_slice();
    let wrong = sign(&signing_key(8), payload);
    assert_eq!(SuiAdapter.assemble_signed_transaction(&c, &fx.key, &[wrong]).unwrap_err().code, ErrorCode::InvalidSignature);
    // Ed25519 over the raw BCS (no intent) is not a Sui signature.
    let raw = sign(&fx.sk, c.native_unsigned_bytes.as_slice());
    assert_eq!(SuiAdapter.assemble_signed_transaction(&c, &fx.key, &[raw]).unwrap_err().code, ErrorCode::InvalidSignature);
    let s = signed(&fx, &c);
    let mut bad_id = s.clone();
    bad_id.chain_tx_id = ChainTxId::unchecked(bs58::encode([1u8; 32]).into_string());
    assert!(SuiAdapter.verify_signed_transaction(&bad_id, &c, &fx.key).is_err());
    let other = tamper(&fx, &c, |t| t.gas.budget -= 1);
    assert!(SuiAdapter.verify_signed_transaction(&s, &other, &fx.key).is_err());
}

fn tx_lookup(fx: &mut Fx, s: &oic_adapter_api::SignedTransaction, l: &TxLookup) {
    let d: [u8; 32] = bs58::decode(s.chain_tx_id.as_str()).into_vec().unwrap().try_into().unwrap();
    fx.evidence.items.insert(tx_key(&d), canon(l));
}

#[test]
fn observe_and_prove_invalidation() {
    let mut fx = fixture();
    let c = fx.build();
    let s = signed(&fx, &c);
    let fam = c.operation_family_id.clone();
    fx.evidence.items.insert(signed_tx_key(c.candidate_id.as_str(), c.candidate_revision), s.signed_bytes.clone());

    // Not executed, coins untouched, epoch not past expiry: Unknown.
    tx_lookup(&mut fx, &s, &TxLookup::NotFound);
    assert_eq!(SuiAdapter.prove_invalidation(&fam, std::slice::from_ref(&c), &fx.profile, &fx.evidence).unwrap(), InvalidationEvidence::Unknown);
    assert_eq!(SuiAdapter.observe(&s.chain_tx_id, &fx.profile, &fx.evidence).unwrap_err().code, ErrorCode::StaleEvidence);

    // A gas coin advanced in a finalized checkpoint: Definitive.
    let mut spent = fixture();
    spent.evidence.items = fx.evidence.items.clone();
    spent.set_object(&GAS_B, &gas_coin(&fx.sender(), GAS_VERSION + 9, 5, 1));
    assert!(matches!(SuiAdapter.prove_invalidation(&fam, std::slice::from_ref(&c), &spent.profile, &spent.evidence).unwrap(), InvalidationEvidence::Definitive { .. }));
    // The same evidence at `latest` is not enough.
    spent.evidence.state.commitment = COMMITMENT_LATEST.into();
    assert_eq!(SuiAdapter.prove_invalidation(&fam, std::slice::from_ref(&c), &spent.profile, &spent.evidence).unwrap(), InvalidationEvidence::Unknown);

    // Epoch past expiration: Definitive.
    let mut expired = fixture();
    expired.evidence.items = fx.evidence.items.clone();
    expired.set_u64(KEY_EPOCH, EPOCH + EXPIRATION_WINDOW + 1);
    assert!(matches!(SuiAdapter.prove_invalidation(&fam, std::slice::from_ref(&c), &expired.profile, &expired.evidence).unwrap(), InvalidationEvidence::Definitive { .. }));

    // Executed successfully: never invalidated; observe reports it final.
    let ok = TxObservation { checkpoint: CHECKPOINT - 2, checkpoint_digest: Bytes(vec![3; 32]), success: true, gas_charged: 1_234 };
    tx_lookup(&mut fx, &s, &TxLookup::Executed(ok));
    assert_eq!(SuiAdapter.prove_invalidation(&fam, std::slice::from_ref(&c), &fx.profile, &fx.evidence).unwrap(), InvalidationEvidence::Unknown);
    match SuiAdapter.observe(&s.chain_tx_id, &fx.profile, &fx.evidence).unwrap() {
        ChainObservation::Finalized { execution_success, fee_paid, state, .. } => {
            assert!(execution_success);
            assert_eq!(fee_paid, Amount(1_234));
            assert_eq!(state.height, CHECKPOINT - 2);
        }
        o => panic!("expected Finalized, got {o:?}"),
    }
    fx.evidence.state.commitment = COMMITMENT_LATEST.into();
    assert!(matches!(SuiAdapter.observe(&s.chain_tx_id, &fx.profile, &fx.evidence).unwrap(), ChainObservation::Included { .. }));

    // Missing signed bytes: Unknown.
    let bare = fixture();
    assert_eq!(SuiAdapter.prove_invalidation(&fam, std::slice::from_ref(&c), &bare.profile, &bare.evidence).unwrap(), InvalidationEvidence::Unknown);
}

#[test]
fn manifest_and_address() {
    let fx = fixture();
    let m = SuiAdapter.manifest();
    assert_eq!(m.adapter_id.as_str(), ADAPTER_ID);
    assert_eq!(m.signing_schemes, vec![SchemeId::Ed25519Pure]);
    let (raw, display) = SuiAdapter.derive_address(&fx.key.public_key).unwrap();
    assert_eq!(raw, fx.wallet.address);
    assert_eq!(display, fx.wallet.address_display);
    let secp = PublicKey { scheme: SchemeId::EcdsaSecp256k1Sha256Prehashed, bytes: Bytes(vec![2; 33]) };
    assert_eq!(SuiAdapter.derive_address(&secp).unwrap_err().code, ErrorCode::UnsupportedCapability);
}

proptest! {
    /// Arbitrary bytes never panic the decoder, and anything it accepts re-encodes identically.
    #[test]
    fn decoder_is_total_and_canonical(bytes in proptest::collection::vec(proptest::arbitrary::any::<u8>(), 0..400)) {
        if let Ok(tx) = TransactionData::decode(&bytes) {
            prop_assert_eq!(&tx.encode(), &bytes);
        }
        let _ = oic_adapter_sui::tx::SignedTransaction::decode(&bytes);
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
