//! Acceptance tests for the Cosmos adapter (RFC 0001 §11.2, A27).
//!
//! Run with `cargo test -p oic-adapter-cosmos --test adapter`. Each test
//! builds a real candidate from the shared fixture in `common`, then edits
//! the protobuf `SignDoc` the way an attacker controlling the builder or
//! coordinator would, recomputes the signing payload so only the semantic
//! check can catch it, and asserts the signer-local verifier rejects it.

mod common;

use common::*;
use oic_adapter_api::*;
use oic_adapter_cosmos::evidence::*;
use oic_adapter_cosmos::proto::Writer;
use oic_adapter_cosmos::tx::*;
use oic_adapter_cosmos::*;
use oic_domain_types::*;

/// Rewrite a candidate's SignDoc with `f`, then recompute its payloads so the
/// payload-equality check passes and only semantic verification remains.
fn tamper(fx: &Fx, c: &Candidate, f: impl FnOnce(&mut TxBody, &mut AuthInfo, &mut SignDoc)) -> Candidate {
    let mut doc = SignDoc::decode(c.native_unsigned_bytes.as_slice()).unwrap();
    let mut body = TxBody::decode(&doc.body_bytes).unwrap();
    let mut auth = AuthInfo::decode(&doc.auth_info_bytes).unwrap();
    f(&mut body, &mut auth, &mut doc);
    doc.body_bytes = body.encode();
    doc.auth_info_bytes = auth.encode();
    tamper_raw(fx, c, doc.encode())
}

fn tamper_raw(fx: &Fx, c: &Candidate, bytes: Vec<u8>) -> Candidate {
    let mut out = c.clone();
    out.native_unsigned_bytes = Bytes(bytes.clone());
    out.signing_payloads = CosmosAdapter.signing_payloads(&Bytes(bytes), &fx.key).unwrap();
    out
}

fn verify(fx: &Fx, c: &Candidate) -> OicResult<VerifiedOperation> {
    CosmosAdapter.verify_candidate(c, &AuthorizationTarget::Intent(&fx.intent), &fx.vctx())
}

fn any(type_url: &str, value: Vec<u8>) -> Any {
    Any { type_url: type_url.into(), value }
}

/// `cosmos.authz.v1beta1.MsgExec { grantee, msgs }` wrapping `inner`.
fn msg_exec(grantee: &str, inner: &Any) -> Any {
    let mut w = Writer::default();
    w.string(1, grantee);
    w.message(2, &inner.encode());
    any("/cosmos.authz.v1beta1.MsgExec", w.finish())
}

fn send_to(fx: &Fx, to: [u8; 20], amount: u128) -> Any {
    let m = MsgSend {
        from_address: fx.wallet_bech32(),
        to_address: address::encode(PREFIX, &to),
        amount: vec![Coin { denom: DENOM.into(), amount: amount.to_string() }],
    };
    any(MSG_SEND_TYPE_URL, m.encode())
}

fn code(r: OicResult<VerifiedOperation>) -> ErrorCode {
    r.expect_err("verification must reject").code
}

#[test]
fn build_verify_sign_assemble_round_trip() {
    let fx = fixture();
    let c = fx.build();
    let v = verify(&fx, &c).unwrap();
    assert_eq!(v.decoded.amount(), Amount(AMOUNT));
    assert_eq!(v.decoded.max_native_fee(), Amount(FEE));
    assert_eq!(v.decoded.recipient(), &fx.destination.address);
    assert_eq!(
        v.claims.resources,
        vec![NativeResource::CosmosSequence { network_id: fx.profile.network_id.clone(), account: fx.wallet.address.clone(), sequence: SEQUENCE }]
    );
    let [p] = c.signing_payloads.as_slice() else { panic!("one payload") };
    assert_eq!(p.scheme_id, SchemeId::EcdsaSecp256k1Sha256Prehashed);
    let sig = sign(&fx.sk, p.message_or_digest.as_slice());
    let signed = CosmosAdapter.assemble_signed_transaction(&c, &fx.key, &[sig]).unwrap();
    let vs = CosmosAdapter.verify_signed_transaction(&signed, &c, &fx.key).unwrap();
    assert_eq!(vs.verified_signers, vec![Bytes(fx.pk.to_vec())]);
    assert_eq!(signed.chain_tx_id.as_str(), hex::encode_upper(tx_hash(signed.signed_bytes.as_slice())));
    let vc = CosmosAdapter.validity_constraints(&c, &fx.evidence).unwrap();
    assert_eq!(vc.expires_at_height, Some(HEIGHT + TIMEOUT_WINDOW));
}

#[test]
fn a27_unknown_message_or_authz_hidden_in_batch_rejects_whole_candidate() {
    let fx = fixture();
    let c = fx.build();
    let attacker = [0xee; 20];
    let exec = msg_exec(&fx.wallet_bech32(), &send_to(&fx, attacker, 5));
    let mut grant = Writer::default();
    grant.string(1, &fx.wallet_bech32());
    grant.string(2, &address::encode(PREFIX, &attacker));
    let grant = any("/cosmos.authz.v1beta1.MsgGrant", grant.finish());
    let feegrant = any("/cosmos.feegrant.v1beta1.MsgGrantAllowance", vec![]);
    let unknown = any("/evil.v1.MsgDrain", vec![0x0a, 1, b'x']);
    let delegate = any("/cosmos.staking.v1beta1.MsgDelegate", vec![]);
    let wasm = any("/cosmwasm.wasm.v1.MsgExecuteContract", vec![]);
    let ibc = any("/ibc.applications.transfer.v1.MsgTransfer", vec![]);
    for (name, extra, after) in [
        ("authz MsgExec after", exec.clone(), true),
        ("authz MsgExec before", exec, false),
        ("authz MsgGrant", grant, true),
        ("feegrant", feegrant, true),
        ("unknown message", unknown, true),
        ("staking delegate", delegate, false),
        ("cosmwasm execute", wasm, true),
        ("ibc transfer", ibc, true),
    ] {
        let bad = tamper(&fx, &c, |b, _, _| if after { b.messages.push(extra.clone()) } else { b.messages.insert(0, extra.clone()) });
        let e = verify(&fx, &bad).expect_err(name);
        assert_eq!(e.code, ErrorCode::UnsupportedCapability, "{name}: {e:?}");
        assert!(e.detail.contains(&extra.type_url), "{name}: error names the message: {e:?}");
        // The structural checks that run outside verify_candidate refuse it too.
        assert!(CosmosAdapter.decode_candidate(&bad, &fx.vctx()).is_err(), "{name}");
        assert!(CosmosAdapter.validity_constraints(&bad, &fx.evidence).is_err(), "{name}");
    }
    // A second MsgSend, even of the authorized recipient, is a second payment.
    let dup = tamper(&fx, &c, |b, _, _| b.messages.push(send_to(&fx, [0x5a; 20], 1)));
    assert_eq!(code(verify(&fx, &dup)), ErrorCode::UnsupportedCapability);
    // No message at all.
    let empty = tamper(&fx, &c, |b, _, _| b.messages.clear());
    assert_eq!(code(verify(&fx, &empty)), ErrorCode::UnsupportedCapability);
    // Fee granter, foreign fee payer, memo, second signer.
    let granter = tamper(&fx, &c, |_, a, _| a.fee.granter = address::encode(PREFIX, &attacker));
    assert_eq!(code(verify(&fx, &granter)), ErrorCode::UnsupportedCapability);
    let payer = tamper(&fx, &c, |_, a, _| a.fee.payer = address::encode(PREFIX, &attacker));
    assert_eq!(code(verify(&fx, &payer)), ErrorCode::UnsupportedCapability);
    let memo = tamper(&fx, &c, |b, _, _| b.memo = "hi".into());
    assert_eq!(code(verify(&fx, &memo)), ErrorCode::UnsupportedCapability);
    let two = tamper(&fx, &c, |_, a, _| {
        let s = a.signer_infos[0].clone();
        a.signer_infos.push(s)
    });
    assert_eq!(code(verify(&fx, &two)), ErrorCode::UnsupportedCapability);
    // An explicit fee payer equal to the sender is the same transaction semantics.
    let self_payer = tamper(&fx, &c, |_, a, _| a.fee.payer = fx.wallet_bech32());
    verify(&fx, &self_payer).unwrap();
}

#[test]
fn recipient_amount_denom_and_fee_changes_reject() {
    let fx = fixture();
    let c = fx.build();
    let swap = tamper(&fx, &c, |b, _, _| b.messages[0] = send_to(&fx, [0xee; 20], AMOUNT));
    assert_eq!(code(verify(&fx, &swap)), ErrorCode::ScopeMismatch);
    let more = tamper(&fx, &c, |b, _, _| b.messages[0] = send_to(&fx, [0x5a; 20], AMOUNT + 1));
    assert_eq!(code(verify(&fx, &more)), ErrorCode::UnverifiableTransaction);
    let denom = tamper(&fx, &c, |b, _, _| {
        let m = MsgSend { from_address: fx.wallet_bech32(), to_address: address::encode(PREFIX, &[0x5a; 20]), amount: vec![Coin { denom: "ibc/27394FB0".into(), amount: AMOUNT.to_string() }] };
        b.messages[0] = any(MSG_SEND_TYPE_URL, m.encode());
    });
    assert_eq!(code(verify(&fx, &denom)), ErrorCode::ScopeMismatch);
    let fee = tamper(&fx, &c, |_, a, _| a.fee.amount[0].amount = "50001".into());
    assert_eq!(code(verify(&fx, &fee)), ErrorCode::BudgetExceeded);
    let wrong_prefix = tamper(&fx, &c, |b, _, _| {
        let m = MsgSend { from_address: fx.wallet_bech32(), to_address: address::encode("osmo", &[0x5a; 20]), amount: vec![Coin { denom: DENOM.into(), amount: AMOUNT.to_string() }] };
        b.messages[0] = any(MSG_SEND_TYPE_URL, m.encode());
    });
    assert_eq!(code(verify(&fx, &wrong_prefix)), ErrorCode::UnverifiableTransaction);
}

#[test]
fn chain_id_account_sequence_and_timeout_are_bound() {
    let fx = fixture();
    let c = fx.build();
    let chain = tamper(&fx, &c, |_, _, d| d.chain_id = "cosmoshub-4".into());
    assert_eq!(code(verify(&fx, &chain)), ErrorCode::ScopeMismatch);
    let acct = tamper(&fx, &c, |_, _, d| d.account_number += 1);
    assert_eq!(code(verify(&fx, &acct)), ErrorCode::ScopeMismatch);
    let seq = tamper(&fx, &c, |_, a, _| a.signer_infos[0].sequence = SEQUENCE - 1);
    assert_eq!(code(verify(&fx, &seq)), ErrorCode::StaleEvidence);
    let far = tamper(&fx, &c, |b, _, _| b.timeout_height = HEIGHT + TIMEOUT_WINDOW + 1);
    assert_eq!(code(verify(&fx, &far)), ErrorCode::UnverifiableTransaction);
    let none = tamper(&fx, &c, |b, _, _| b.timeout_height = 0);
    assert_eq!(code(verify(&fx, &none)), ErrorCode::UnverifiableTransaction);
    let past = tamper(&fx, &c, |b, _, _| b.timeout_height = HEIGHT);
    assert_eq!(code(verify(&fx, &past)), ErrorCode::StaleEvidence);
    // Evidence from another chain id fails closed.
    let mut fx2 = fixture();
    fx2.evidence.items.insert(KEY_CHAIN_ID.into(), Bytes(b"cosmoshub-4".to_vec()));
    assert_eq!(code(verify(&fx2, &c)), ErrorCode::ScopeMismatch);
    // A changed signer key is a different signer set.
    let other = compressed(&signing_key(9));
    let key = tamper(&fx, &c, |_, a, _| a.signer_infos[0].public_key = encode_secp256k1_pubkey(&other));
    assert_eq!(code(verify(&fx, &key)), ErrorCode::ScopeMismatch);
}

#[test]
fn non_canonical_and_payload_mismatch_reject() {
    let fx = fixture();
    let c = fx.build();
    // A trailing explicit default field in SignDoc.
    let mut bytes = c.native_unsigned_bytes.0.clone();
    bytes.extend_from_slice(&[0x20, 0x00]);
    assert_eq!(CosmosAdapter.signing_payloads(&Bytes(bytes.clone()), &fx.key).unwrap_err().code, ErrorCode::UnverifiableTransaction);
    let mut padded = c.clone();
    padded.native_unsigned_bytes = Bytes(bytes);
    assert_eq!(code(verify(&fx, &padded)), ErrorCode::UnverifiableTransaction);
    // Unchanged bytes but a substituted payload digest.
    let mut swapped = c.clone();
    swapped.signing_payloads[0].message_or_digest = Bytes(vec![0; 32]);
    assert_eq!(code(verify(&fx, &swapped)), ErrorCode::UnverifiableTransaction);
    // Bounded templates are not defined for Cosmos.
    let t = BoundedTransferTemplate {
        chain_wallet_id: fx.wallet.chain_wallet_id.clone(),
        network_id: fx.profile.network_id.clone(),
        asset_id: fx.asset.asset_id.clone(),
        amount_base_units: Amount(AMOUNT),
        destination_id: fx.destination.destination_id.clone(),
        destination_version: fx.destination.version,
        destination_address: fx.destination.address.clone(),
        max_native_fee_base_units: Amount(FEE),
        maximum_successful_payments: 1,
        fillable: vec![],
    };
    let e = CosmosAdapter.verify_candidate(&c, &AuthorizationTarget::Template(&t), &fx.vctx()).unwrap_err();
    assert_eq!(e.code, ErrorCode::UnsupportedCapability);
}

#[test]
fn signatures_must_be_low_s_and_from_the_key() {
    let fx = fixture();
    let c = fx.build();
    let digest = c.signing_payloads[0].message_or_digest.clone();
    let wrong = sign(&signing_key(9), digest.as_slice());
    assert_eq!(CosmosAdapter.assemble_signed_transaction(&c, &fx.key, &[wrong]).unwrap_err().code, ErrorCode::InvalidSignature);
    // Flip s to the high half: same math, rejected by the ante handler rule.
    let good = sign(&fx.sk, digest.as_slice());
    let sig = k256::ecdsa::Signature::from_slice(good.bytes.as_slice()).unwrap();
    let (r, s) = sig.split_scalars();
    let high = k256::ecdsa::Signature::from_scalars(r, -*s).unwrap();
    let high = SignatureBytes { scheme: SchemeId::EcdsaSecp256k1Sha256Prehashed, bytes: Bytes(high.to_bytes().to_vec()) };
    assert_eq!(CosmosAdapter.assemble_signed_transaction(&c, &fx.key, &[high]).unwrap_err().code, ErrorCode::InvalidSignature);
    // A signed tx whose body differs from the approved SignDoc is refused.
    let signed = CosmosAdapter.assemble_signed_transaction(&c, &fx.key, &[good]).unwrap();
    let mut raw = TxRaw::decode(signed.signed_bytes.as_slice()).unwrap();
    let mut body = TxBody::decode(&raw.body_bytes).unwrap();
    body.timeout_height += 1;
    raw.body_bytes = body.encode();
    let mut forged = signed.clone();
    forged.signed_bytes = Bytes(raw.encode());
    forged.chain_tx_id = ChainTxId::unchecked(hex::encode_upper(tx_hash(forged.signed_bytes.as_slice())));
    assert_eq!(CosmosAdapter.verify_signed_transaction(&forged, &c, &fx.key).unwrap_err().code, ErrorCode::UnverifiableTransaction);
}

fn signed(fx: &Fx, c: &Candidate) -> SignedTransaction {
    let sig = sign(&fx.sk, c.signing_payloads[0].message_or_digest.as_slice());
    CosmosAdapter.assemble_signed_transaction(c, &fx.key, &[sig]).unwrap()
}

fn lifecycle_evidence(fx: &Fx, height: u64, commitment: &str) -> EvidenceBundle {
    let mut ev = fx.evidence.clone();
    ev.state.height = height;
    ev.state.commitment = commitment.into();
    ev
}

#[test]
fn observe_reports_inclusion_then_finality() {
    let fx = fixture();
    let c = fx.build();
    let s = signed(&fx, &c);
    let hash = tx_hash(s.signed_bytes.as_slice());
    let obs = TxObservation { height: HEIGHT + 1, block_hash: Bytes(vec![3; 32]), code: 0, gas_used: 80_000, fee_paid: Amount(FEE) };
    let mut ev = lifecycle_evidence(&fx, HEIGHT + 1, COMMITMENT_LATEST);
    ev.items.insert(tx_key(&hash), canon(&TxLookup::Committed(obs.clone())));
    assert!(matches!(CosmosAdapter.observe(&s.chain_tx_id, &fx.profile, &ev).unwrap(), ChainObservation::Included { execution_success: true, .. }));
    let mut fin = ev.clone();
    fin.state.commitment = COMMITMENT_FINALIZED.into();
    fin.state.height = HEIGHT + 2;
    let o = CosmosAdapter.observe(&s.chain_tx_id, &fx.profile, &fin).unwrap();
    assert!(matches!(o, ChainObservation::Finalized { execution_success: true, fee_paid: Amount(FEE), .. }), "{o:?}");
    // A failed delivery is reported as included-but-failed, never as success.
    let mut failed = fin.clone();
    failed.items.insert(tx_key(&hash), canon(&TxLookup::Committed(TxObservation { code: 5, ..obs })));
    assert!(matches!(CosmosAdapter.observe(&s.chain_tx_id, &fx.profile, &failed).unwrap(), ChainObservation::Finalized { execution_success: false, .. }));
    // Not found is not an observation.
    let mut nf = fin;
    nf.items.insert(tx_key(&hash), canon(&TxLookup::NotFound));
    assert_eq!(CosmosAdapter.observe(&s.chain_tx_id, &fx.profile, &nf).unwrap_err().code, ErrorCode::StaleEvidence);
    // Lowercase ids are rejected.
    assert!(CosmosAdapter.observe(&ChainTxId::unchecked(hex::encode(hash)), &fx.profile, &ev).is_err());
}

#[test]
fn prove_invalidation_needs_finalized_absence_and_dead_sequence_or_timeout() {
    let fx = fixture();
    let c = fx.build();
    let s = signed(&fx, &c);
    let hash = tx_hash(s.signed_bytes.as_slice());
    let fam = c.operation_family_id.clone();
    let base = |height: u64, commitment: &str, seq: u64, lookup: Option<TxLookup>, with_signed: bool| {
        let mut ev = lifecycle_evidence(&fx, height, commitment);
        ev.items.insert(account_key(&fx.wallet_bech32()), canon(&AccountEvidence { account_number: ACCOUNT_NUMBER, sequence: seq, balance: Amount(1) }));
        if let Some(l) = lookup {
            ev.items.insert(tx_key(&hash), canon(&l));
        }
        if with_signed {
            ev.items.insert(signed_tx_key(c.candidate_id.as_str(), c.candidate_revision), s.signed_bytes.clone());
        }
        ev
    };
    let prove = |ev: &EvidenceBundle| CosmosAdapter.prove_invalidation(&fam, std::slice::from_ref(&c), &fx.profile, ev).unwrap();
    let unknown = InvalidationEvidence::Unknown;
    // Timed out and absent: definitive.
    assert!(matches!(prove(&base(HEIGHT + TIMEOUT_WINDOW + 1, COMMITMENT_FINALIZED, SEQUENCE, Some(TxLookup::NotFound), true)), InvalidationEvidence::Definitive { .. }));
    // Sequence consumed by something else, tx absent: definitive.
    assert!(matches!(prove(&base(HEIGHT + 5, COMMITMENT_FINALIZED, SEQUENCE + 1, Some(TxLookup::NotFound), true)), InvalidationEvidence::Definitive { .. }));
    // Committed with a failure code: definitive (no payment).
    let failed = TxLookup::Committed(TxObservation { height: HEIGHT + 2, block_hash: Bytes(vec![1; 32]), code: 11, gas_used: 1, fee_paid: Amount(FEE) });
    assert!(matches!(prove(&base(HEIGHT + 5, COMMITMENT_FINALIZED, SEQUENCE + 1, Some(failed), true)), InvalidationEvidence::Definitive { .. }));
    // Still within the window and sequence unused: unknown (a timeout is never proof).
    assert_eq!(prove(&base(HEIGHT + 5, COMMITMENT_FINALIZED, SEQUENCE, Some(TxLookup::NotFound), true)), unknown);
    // Non-final evidence, missing lookup, missing signed bytes: unknown.
    assert_eq!(prove(&base(HEIGHT + TIMEOUT_WINDOW + 1, COMMITMENT_LATEST, SEQUENCE, Some(TxLookup::NotFound), true)), unknown);
    assert_eq!(prove(&base(HEIGHT + TIMEOUT_WINDOW + 1, COMMITMENT_FINALIZED, SEQUENCE, None, true)), unknown);
    assert_eq!(prove(&base(HEIGHT + TIMEOUT_WINDOW + 1, COMMITMENT_FINALIZED, SEQUENCE, Some(TxLookup::NotFound), false)), unknown);
    // Landed successfully: unknown, so exposure is kept.
    let ok = TxLookup::Committed(TxObservation { height: HEIGHT + 2, block_hash: Bytes(vec![1; 32]), code: 0, gas_used: 1, fee_paid: Amount(FEE) });
    assert_eq!(prove(&base(HEIGHT + TIMEOUT_WINDOW + 1, COMMITMENT_FINALIZED, SEQUENCE + 1, Some(ok), true)), unknown);
}

#[test]
fn profile_and_manifest_are_strict() {
    let fx = fixture();
    let m = CosmosAdapter.manifest();
    assert_eq!(m.adapter_id.as_str(), ADAPTER_ID);
    assert_eq!(m.signing_schemes, vec![SchemeId::EcdsaSecp256k1Sha256Prehashed]);
    assert_eq!(m.verifier_build_hash, verifier_build_hash());
    CosmosAdapter.identify_network(&fx.profile, &fx.evidence).unwrap();
    let mut p = fx.profile.clone();
    p.accepted_versions.push("sign_mode_legacy_amino_json".into());
    assert_eq!(CosmosAdapter.identify_network(&p, &fx.evidence).unwrap_err().code, ErrorCode::UnsupportedCapability);
    let mut p = fx.profile.clone();
    p.network_binding = Bytes(b"cosmoshub-4".to_vec());
    assert_eq!(CosmosAdapter.identify_network(&p, &fx.evidence).unwrap_err().code, ErrorCode::ScopeMismatch);
    // A key under another scheme is unsupported.
    let mut fx2 = fixture();
    fx2.key.scheme = SchemeId::EcdsaSecp256k1Keccak256Prehashed;
    assert_eq!(CosmosAdapter.build_candidate(&fx2.build_ctx()).unwrap_err().code, ErrorCode::UnsupportedCapability);
    // Over-budget fee fails the build.
    let mut fx3 = fixture();
    fx3.intent.constraints.max_network_fee_base_units = Amount(FEE - 1);
    assert_eq!(CosmosAdapter.build_candidate(&fx3.build_ctx()).unwrap_err().code, ErrorCode::BudgetExceeded);
    let (bytes, display) = CosmosAdapter.derive_address(&fx.key.public_key).unwrap();
    assert_eq!(bytes, fx.wallet.address);
    assert_eq!(display, hex::encode(fx.wallet.address.as_slice()));
}

mod fuzz {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]
        /// Arbitrary bytes never panic, and anything that decodes re-encodes exactly.
        #[test]
        fn decoders_never_panic_and_round_trip(bytes in proptest::collection::vec(proptest::arbitrary::any::<u8>(), 0..256)) {
            if let Ok(d) = SignDoc::decode(&bytes) { prop_assert_eq!(d.encode(), bytes.clone()); }
            if let Ok(b) = TxBody::decode(&bytes) { prop_assert_eq!(b.encode(), bytes.clone()); }
            if let Ok(a) = AuthInfo::decode(&bytes) { prop_assert_eq!(a.encode(), bytes.clone()); }
            if let Ok(t) = TxRaw::decode(&bytes) { prop_assert_eq!(t.encode(), bytes.clone()); }
        }
    }
}
