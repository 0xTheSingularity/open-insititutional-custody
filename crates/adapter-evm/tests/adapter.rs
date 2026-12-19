//! End-to-end adapter behaviour and RFC 0001 §16 acceptance cases
//! (A02, A04, A19, A20, A37) for the EVM adapter.

mod common;
mod spot_fixtures;

use common::*;
use oic_adapter_api::*;
use oic_adapter_evm::calldata::encode_transfer;
use oic_adapter_evm::evidence::*;
use oic_adapter_evm::rlp::{self, RlpItem};
use oic_adapter_evm::tx::{AccessListItem, Eip1559Tx, EvmTx, LegacyTx, RawSignature};
use oic_adapter_evm::*;
use oic_domain_types::*;
use proptest::prelude::*;

fn code(e: OicError) -> ErrorCode {
    e.code
}

fn type2(fx: &Fx) -> Eip1559Tx {
    match EvmTx::decode_unsigned(fx.build().native_unsigned_bytes.as_slice()).unwrap() {
        EvmTx::Type2(t) => t,
        EvmTx::Legacy(_) => unreachable!(),
    }
}

#[test]
fn native_build_verify_sign_round_trip() {
    let fx = native_fixture();
    let c = fx.build();
    assert_eq!(c.native_unsigned_bytes.as_slice()[0], 0x02);
    assert_eq!(c.signing_payloads.len(), 1);
    let p = &c.signing_payloads[0];
    assert_eq!(p.payload_index, 0);
    assert_eq!(p.scheme_id, SchemeId::EcdsaSecp256k1Keccak256Prehashed);
    assert_eq!(p.native_signing_context, "evm-type2-eip1559");
    assert_eq!(p.message_or_digest.len(), 32);
    assert_eq!(c.evidence_bundle_hash, evidence_hash(&fx.evidence).unwrap());

    let v = EvmAdapter.verify_candidate(&c, &AuthorizationTarget::Intent(&fx.intent), &fx.vctx()).unwrap();
    assert_eq!(v.decoded.recipient().as_slice(), dest_address());
    assert_eq!(v.decoded.sender().as_slice(), fx.sender);
    assert_eq!(v.decoded.amount(), Amount(1_000_000));
    assert_eq!(v.decoded.asset(), &AssetKind::Native);
    let max_fee = GAS_LIMIT as u128 * (2 * BASE_FEE + PRIORITY_FEE);
    assert_eq!(v.decoded.max_native_fee(), Amount(max_fee));
    assert_eq!(v.decoded_operation_hash, decoded_operation_hash(&v.decoded).unwrap());
    assert_eq!(v.verifier_build_hash, oic_canonical_encoding::sha256(VERIFIER_BUILD_ID.as_bytes()));
    assert_eq!(
        v.claims.resources,
        vec![NativeResource::EvmNonce { network_id: fx.profile.network_id.clone(), sender: Bytes(fx.sender.to_vec()), nonce: NONCE }]
    );
    assert_eq!(v.claims.asset_outflows, vec![AssetOutflow { asset_id: fx.asset.asset_id.clone(), amount_base_units: Amount(1_000_000) }]);
    assert_eq!(v.claims.native_fees, vec![NativeFee { network_id: fx.profile.network_id.clone(), amount_base_units: Amount(max_fee) }]);
    assert_eq!(EvmAdapter.resource_requirements(&v).unwrap(), v.claims);

    let DecodedOperation::DirectTransfer { native_detail, .. } = &v.decoded else { panic!("a transfer") };
    let detail: EvmNativeDetail = oic_canonical_encoding::from_canonical_bytes(native_detail.as_slice()).unwrap();
    assert_eq!(detail.nonce, NONCE);
    assert_eq!(detail.chain_id, CHAIN_ID);
    assert_eq!(detail.selector, None);

    let decoded = EvmAdapter.decode_candidate(&c, &fx.vctx()).unwrap();
    assert_eq!(decoded, v.decoded);

    let sig = fx.sign(&c);
    let signed = EvmAdapter.assemble_signed_transaction(&c, &fx.key, &[sig]).unwrap();
    let vs = EvmAdapter.verify_signed_transaction(&signed, &c, &fx.key).unwrap();
    assert_eq!(vs.verified_signers, vec![Bytes(fx.sender.to_vec())]);
    assert_eq!(signed.chain_tx_id.as_str(), format!("0x{}", hex::encode(address::keccak256(signed.signed_bytes.as_slice()))));
}

#[test]
fn erc20_build_verify_round_trip() {
    let fx = erc20_fixture();
    let c = fx.build();
    let t = type2(&fx);
    assert_eq!(t.to, token_contract());
    assert_eq!(t.value, 0);
    assert_eq!(t.data, encode_transfer(&dest_address(), 1_000_000));
    let v = EvmAdapter.verify_candidate(&c, &AuthorizationTarget::Intent(&fx.intent), &fx.vctx()).unwrap();
    assert_eq!(v.decoded.asset(), &AssetKind::Erc20 { contract: Bytes(token_contract().to_vec()) });
    assert_eq!(v.decoded.recipient().as_slice(), dest_address());
    let signed = EvmAdapter.assemble_signed_transaction(&c, &fx.key, &[fx.sign(&c)]).unwrap();
    EvmAdapter.verify_signed_transaction(&signed, &c, &fx.key).unwrap();
}

/// O03.01 (0xTheSingularity/uvm#2447): spot profiles change nothing on the
/// transfer path. Native and ERC-20 transfers verify as before; the same K02
/// spot calldata is refused by `ChainAdapter::verify_candidate` under every
/// profile state, and the spot verifier admits it only under the matching,
/// enabled, reviewed profile.
#[test]
fn spot_profiles_leave_transfer_behavior_unchanged() {
    use oic_adapter_evm::spot::action::encode_k02_action;
    use oic_adapter_evm::spot::profile::SpotProfileRef;
    use spot_fixtures::{profile_ref, uniswap_scenario, Net};

    for fx in [native_fixture(), erc20_fixture()] {
        let c = fx.build();
        EvmAdapter.verify_candidate(&c, &AuthorizationTarget::Intent(&fx.intent), &fx.vctx()).expect("transfer control");
    }

    let s = uniswap_scenario(Net::Ethereum);
    let fx = erc20_fixture();
    let mut t = type2(&fx);
    t.data = encode_k02_action(&s.action);
    let spot_on_transfer_path = fx.candidate_for(EvmTx::Type2(t).encode_unsigned(), 2);

    let mut absent = s.clone();
    absent.order.profile_ref = None;
    let mut disabled = s.clone();
    disabled.enrolled[0].enabled = false;
    disabled.order.profile_ref = Some(profile_ref(&disabled.enrolled[0]));
    let mut incorrect = s.clone();
    incorrect.order.profile_ref = Some(SpotProfileRef { profile_id: s.enrolled[0].profile_id.clone(), profile_digest: Hash32([0; 32]) });
    for (state, sc, admitted) in [("absent", &absent, false), ("disabled", &disabled, false), ("incorrect", &incorrect, false), ("matching", &s, true)] {
        let e = EvmAdapter.verify_candidate(&spot_on_transfer_path, &AuthorizationTarget::Intent(&fx.intent), &fx.vctx()).unwrap_err();
        assert_eq!(e.code, ErrorCode::UnsupportedCapability, "{state}: transfer path must refuse spot calldata");
        assert_eq!(sc.verify().is_ok(), admitted, "{state}");
    }
}

#[test]
fn uncompressed_key_supported() {
    let mut fx = native_fixture();
    fx.key.public_key.bytes = Bytes(fx.sk.verifying_key().to_encoded_point(false).as_bytes().to_vec());
    let c = fx.build();
    let signed = EvmAdapter.assemble_signed_transaction(&c, &fx.key, &[fx.sign(&c)]).unwrap();
    EvmAdapter.verify_signed_transaction(&signed, &c, &fx.key).unwrap();
    let (addr, disp) = EvmAdapter.derive_address(&fx.key.public_key).unwrap();
    assert_eq!(addr.as_slice(), fx.sender);
    assert_eq!(disp, fx.wallet.address_display);
}

// --- A02 -------------------------------------------------------------------

#[test]
fn a02_changed_bytes_after_approval_fail() {
    let fx = native_fixture();
    let c = fx.build();
    let signed = EvmAdapter.assemble_signed_transaction(&c, &fx.key, &[fx.sign(&c)]).unwrap();

    // Every single-byte mutation of the approved candidate bytes is rejected.
    for i in 0..c.native_unsigned_bytes.len() {
        let mut mutated = c.clone();
        mutated.native_unsigned_bytes.0[i] ^= 0x01;
        assert!(EvmAdapter.verify_signed_transaction(&signed, &mutated, &fx.key).is_err(), "byte {i}");
        assert!(EvmAdapter.verify_candidate(&mutated, &AuthorizationTarget::Intent(&fx.intent), &fx.vctx()).is_err(), "byte {i}");
    }
    // Coordinator-swapped signed bytes (different value) also fail.
    let mut t = type2(&fx);
    t.value += 1;
    let mut forged = signed.clone();
    let (_, sig) = EvmTx::decode_signed(signed.signed_bytes.as_slice()).unwrap();
    forged.signed_bytes = Bytes(t.encode_signed(&sig));
    assert!(EvmAdapter.verify_signed_transaction(&forged, &c, &fx.key).is_err());
    // Signature by another key fails.
    let other = signing_key(9);
    let sig2 = sign_digest(&other, c.signing_payloads[0].message_or_digest.as_slice());
    assert_eq!(code(EvmAdapter.assemble_signed_transaction(&c, &fx.key, &[sig2]).unwrap_err()), ErrorCode::InvalidSignature);
}

#[test]
fn tampered_payload_array_rejected() {
    let fx = native_fixture();
    let mut c = fx.build();
    c.signing_payloads[0].message_or_digest = Bytes(vec![0u8; 32]);
    assert_eq!(
        code(EvmAdapter.verify_candidate(&c, &AuthorizationTarget::Intent(&fx.intent), &fx.vctx()).unwrap_err()),
        ErrorCode::UnverifiableTransaction
    );
}

// --- A04 -------------------------------------------------------------------

#[test]
fn a04_same_symbol_decimals_different_contract_rejected() {
    let real = erc20_fixture();
    // Attacker builds against a look-alike asset: same id/symbol/decimals, different contract.
    let mut fake = fixture_with(erc20_asset([0xbb; 20]), 1);
    fake.evidence.items.insert(code_key(&[0xbb; 20]), Bytes(code_hash(b"look-alike").to_vec()));
    fake.evidence.items.insert(code_bytes_key(&[0xbb; 20]), Bytes(b"look-alike".to_vec()));
    for (slot, _) in PROXY_SLOTS {
        fake.evidence.items.insert(storage_key(&[0xbb; 20], &slot), Bytes(vec![0; 32]));
    }
    fake.evidence.items.insert(loupe_key(&[0xbb; 20]), Bytes(vec![0; 64]));
    let c = fake.build();
    let e = EvmAdapter.verify_candidate(&c, &AuthorizationTarget::Intent(&real.intent), &real.vctx()).unwrap_err();
    assert!(matches!(e.code, ErrorCode::ScopeMismatch | ErrorCode::UnverifiableTransaction), "{e:?}");
    let e = EvmAdapter.decode_candidate(&c, &real.vctx()).unwrap_err();
    assert!(matches!(e.code, ErrorCode::ScopeMismatch | ErrorCode::UnverifiableTransaction), "{e:?}");
}

#[test]
fn native_candidate_against_erc20_registry_rejected() {
    let native = native_fixture();
    let erc = erc20_fixture();
    let c = native.build();
    let e = EvmAdapter.verify_candidate(&c, &AuthorizationTarget::Intent(&erc.intent), &erc.vctx()).unwrap_err();
    assert_eq!(e.code, ErrorCode::ScopeMismatch);
}

// --- A19 -------------------------------------------------------------------

#[test]
fn a19_fee_bump_changing_recipient_rejected() {
    let fx = native_fixture();
    let mut t = type2(&fx);
    t.max_fee_per_gas += 5_000_000_000;
    t.max_priority_fee_per_gas += 1_000_000_000;
    t.to = [0x66; 20];
    let bump = fx.candidate_for(t.encode_unsigned(), 2);
    let e = EvmAdapter.verify_candidate(&bump, &AuthorizationTarget::Intent(&fx.intent), &fx.vctx()).unwrap_err();
    assert_eq!(e.code, ErrorCode::ScopeMismatch);

    // Fee bump that sneaks in calldata is rejected too.
    let mut t = type2(&fx);
    t.max_fee_per_gas += 5_000_000_000;
    t.data = vec![0xde, 0xad, 0xbe, 0xef];
    let bump = fx.candidate_for(t.encode_unsigned(), 3);
    let e = EvmAdapter.verify_candidate(&bump, &AuthorizationTarget::Intent(&fx.intent), &fx.vctx()).unwrap_err();
    assert_eq!(e.code, ErrorCode::UnsupportedCapability);
}

fn template(fx: &Fx, fillable: Vec<FillableField>) -> BoundedTransferTemplate {
    BoundedTransferTemplate {
        chain_wallet_id: fx.wallet.chain_wallet_id.clone(),
        network_id: fx.profile.network_id.clone(),
        asset_id: fx.asset.asset_id.clone(),
        amount_base_units: Amount(1_000_000),
        destination_id: fx.destination.destination_id.clone(),
        destination_version: fx.destination.version,
        destination_address: fx.destination.address.clone(),
        max_native_fee_base_units: Amount(10u128.pow(16)),
        maximum_successful_payments: 1,
        fillable,
    }
}

#[test]
fn template_fillable_fields_enforced() {
    let fx = native_fixture();
    let c = fx.build();
    let fixed = template(&fx, vec![]);
    EvmAdapter.verify_candidate(&c, &AuthorizationTarget::Template(&fixed), &fx.vctx()).unwrap();

    let mut t = type2(&fx);
    t.max_fee_per_gas += 1;
    let bumped = fx.candidate_for(t.encode_unsigned(), 2);
    assert_eq!(
        code(EvmAdapter.verify_candidate(&bumped, &AuthorizationTarget::Template(&fixed), &fx.vctx()).unwrap_err()),
        ErrorCode::UnverifiableTransaction
    );
    let fee_ok = template(&fx, vec![FillableField::EvmFeeFields]);
    EvmAdapter.verify_candidate(&bumped, &AuthorizationTarget::Template(&fee_ok), &fx.vctx()).unwrap();

    let mut t = type2(&fx);
    t.nonce += 1;
    // Still within [estimate, estimate + 20%], so only the template rule applies.
    t.gas_limit -= 1;
    let moved = fx.candidate_for(t.encode_unsigned(), 3);
    assert!(EvmAdapter.verify_candidate(&moved, &AuthorizationTarget::Template(&fee_ok), &fx.vctx()).is_err());
    let all = template(&fx, vec![FillableField::EvmNonce, FillableField::EvmGasLimit]);
    EvmAdapter.verify_candidate(&moved, &AuthorizationTarget::Template(&all), &fx.vctx()).unwrap();

    // Fee cap above the template max is a budget failure even when fees are fillable.
    let mut tight = template(&fx, vec![FillableField::EvmFeeFields]);
    tight.max_native_fee_base_units = Amount(1);
    assert_eq!(
        code(EvmAdapter.verify_candidate(&c, &AuthorizationTarget::Template(&tight), &fx.vctx()).unwrap_err()),
        ErrorCode::BudgetExceeded
    );
    // Template for a different destination address fails.
    let mut wrong = template(&fx, vec![]);
    wrong.destination_address = Bytes(vec![0x01; 20]);
    assert_eq!(
        code(EvmAdapter.verify_candidate(&c, &AuthorizationTarget::Template(&wrong), &fx.vctx()).unwrap_err()),
        ErrorCode::ScopeMismatch
    );
}

// --- A20 -------------------------------------------------------------------

#[test]
fn a20_approve_permit_and_7702_denied() {
    let fx = erc20_fixture();
    let mut t = type2(&fx);
    t.data[..4].copy_from_slice(&[0x09, 0x5e, 0xa7, 0xb3]); // approve(address,uint256)
    let c = fx.candidate_for(t.encode_unsigned(), 2);
    let e = EvmAdapter.verify_candidate(&c, &AuthorizationTarget::Intent(&fx.intent), &fx.vctx()).unwrap_err();
    assert_eq!(e.code, ErrorCode::UnsupportedCapability);
    assert!(e.detail.contains("approve"), "{}", e.detail);

    let mut t = type2(&fx);
    t.data = [vec![0xd5, 0x05, 0xac, 0xcf], vec![0u8; 7 * 32]].concat(); // EIP-2612 permit
    let c = fx.candidate_for(t.encode_unsigned(), 3);
    let e = EvmAdapter.decode_candidate(&c, &fx.vctx()).unwrap_err();
    assert_eq!(e.code, ErrorCode::UnsupportedCapability);
    assert!(e.detail.contains("permit"));

    // Type 0x04 (EIP-7702) envelope disguised with a harmless-looking body.
    let mut b = type2(&fx).encode_unsigned();
    b[0] = 0x04;
    let c = fx.candidate_for(b.clone(), 4);
    let e = EvmAdapter.verify_candidate(&c, &AuthorizationTarget::Intent(&fx.intent), &fx.vctx()).unwrap_err();
    assert_eq!(e.code, ErrorCode::UnsupportedCapability);
    assert!(e.detail.contains("7702"));
    assert_eq!(code(EvmAdapter.signing_payloads(&Bytes(b), &fx.key).unwrap_err()), ErrorCode::UnsupportedCapability);

    for ty in [0x01u8, 0x03, 0x05, 0x7f] {
        let mut b = type2(&fx).encode_unsigned();
        b[0] = ty;
        assert_eq!(code(EvmAdapter.decode_candidate(&fx.candidate_for(b, 5), &fx.vctx()).unwrap_err()), ErrorCode::UnsupportedCapability);
    }
}

#[test]
fn access_list_and_contract_creation_denied() {
    let fx = native_fixture();
    let mut t = type2(&fx);
    t.access_list = vec![AccessListItem { address: [1; 20], storage_keys: vec![[2; 32]] }];
    let c = fx.candidate_for(t.encode_unsigned(), 2);
    assert_eq!(code(EvmAdapter.decode_candidate(&c, &fx.vctx()).unwrap_err()), ErrorCode::UnsupportedCapability);

    // Contract creation: empty `to`.
    let items = vec![
        RlpItem::uint(CHAIN_ID as u128),
        RlpItem::uint(0),
        RlpItem::uint(1),
        RlpItem::uint(2),
        RlpItem::uint(21000),
        RlpItem::bytes(vec![]),
        RlpItem::uint(0),
        RlpItem::bytes(vec![0x60, 0x00]),
        RlpItem::List(vec![]),
    ];
    let mut b = vec![0x02];
    rlp::encode_into(&mut b, &RlpItem::List(items));
    let c = fx.candidate_for(b, 3);
    let e = EvmAdapter.decode_candidate(&c, &fx.vctx()).unwrap_err();
    assert_eq!(e.code, ErrorCode::UnsupportedCapability);
    assert!(e.detail.contains("contract creation"));
}

#[test]
fn erc20_semantic_checks() {
    let fx = erc20_fixture();
    // Non-zero native value with a token transfer.
    let mut t = type2(&fx);
    t.value = 1;
    let c = fx.candidate_for(t.encode_unsigned(), 2);
    assert_eq!(code(EvmAdapter.decode_candidate(&c, &fx.vctx()).unwrap_err()), ErrorCode::UnverifiableTransaction);
    // Amount above u128.
    let mut t = type2(&fx);
    t.data[36] = 1;
    let c = fx.candidate_for(t.encode_unsigned(), 3);
    assert_eq!(code(EvmAdapter.decode_candidate(&c, &fx.vctx()).unwrap_err()), ErrorCode::UnverifiableTransaction);
    // Dirty recipient high bytes.
    let mut t = type2(&fx);
    t.data[4] = 1;
    let c = fx.candidate_for(t.encode_unsigned(), 4);
    assert_eq!(code(EvmAdapter.decode_candidate(&c, &fx.vctx()).unwrap_err()), ErrorCode::UnverifiableTransaction);
    // Trailing calldata.
    let mut t = type2(&fx);
    t.data.push(0);
    let c = fx.candidate_for(t.encode_unsigned(), 5);
    assert_eq!(code(EvmAdapter.decode_candidate(&c, &fx.vctx()).unwrap_err()), ErrorCode::UnverifiableTransaction);
    // Non-standard behavior profile.
    let mut ns = erc20_fixture();
    ns.asset.behavior = AssetBehaviorProfile::Nonstandard;
    assert_eq!(code(EvmAdapter.build_candidate(&ns.build_ctx()).unwrap_err()), ErrorCode::UnsupportedCapability);
    let c = fx.build();
    assert_eq!(code(EvmAdapter.decode_candidate(&c, &ns.vctx()).unwrap_err()), ErrorCode::UnsupportedCapability);
    // Missing code evidence.
    let mut nocode = erc20_fixture();
    nocode.evidence.items.remove(&code_key(&token_contract()));
    assert_eq!(
        code(EvmAdapter.verify_candidate(&c, &AuthorizationTarget::Intent(&nocode.intent), &nocode.vctx()).unwrap_err()),
        ErrorCode::StaleEvidence
    );
    // Evidence showing empty code.
    let mut empty = erc20_fixture();
    empty.evidence.items.insert(code_key(&token_contract()), Bytes(EMPTY_CODE_HASH.to_vec()));
    assert!(EvmAdapter.verify_candidate(&c, &AuthorizationTarget::Intent(&empty.intent), &empty.vctx()).is_err());
}

#[test]
fn scope_nonce_fee_and_chain_checks() {
    let fx = native_fixture();
    let c = fx.build();
    let intent = AuthorizationTarget::Intent(&fx.intent);

    // Missing nonce evidence -> StaleEvidence.
    let mut f2 = native_fixture();
    f2.evidence.items.remove(&nonce_key(&f2.sender));
    assert_eq!(code(EvmAdapter.verify_candidate(&c, &intent, &f2.vctx()).unwrap_err()), ErrorCode::StaleEvidence);
    assert_eq!(code(EvmAdapter.build_candidate(&f2.build_ctx()).unwrap_err()), ErrorCode::StaleEvidence);

    // Nonce already consumed.
    let mut f3 = native_fixture();
    f3.evidence.items.insert(nonce_key(&f3.sender), Bytes((NONCE + 1).to_be_bytes().to_vec()));
    assert_eq!(code(EvmAdapter.verify_candidate(&c, &intent, &f3.vctx()).unwrap_err()), ErrorCode::ResourceConflict);

    // Intent fee cap below the worst-case fee.
    let mut f4 = native_fixture();
    f4.intent.constraints.max_network_fee_base_units = Amount(1000);
    assert_eq!(code(EvmAdapter.build_candidate(&f4.build_ctx()).unwrap_err()), ErrorCode::BudgetExceeded);
    assert_eq!(
        code(EvmAdapter.verify_candidate(&c, &AuthorizationTarget::Intent(&f4.intent), &fx.vctx()).unwrap_err()),
        ErrorCode::BudgetExceeded
    );

    // Gas-fee overflow is unverifiable, not a wrap-around.
    let mut t = type2(&fx);
    t.gas_limit = u64::MAX;
    t.max_fee_per_gas = u128::MAX;
    let c2 = fx.candidate_for(t.encode_unsigned(), 2);
    assert_eq!(code(EvmAdapter.decode_candidate(&c2, &fx.vctx()).unwrap_err()), ErrorCode::UnverifiableTransaction);

    // Wrong chain id.
    let mut t = type2(&fx);
    t.chain_id = 1;
    let c3 = fx.candidate_for(t.encode_unsigned(), 3);
    assert_eq!(code(EvmAdapter.verify_candidate(&c3, &intent, &fx.vctx()).unwrap_err()), ErrorCode::ScopeMismatch);

    // Wallet address not derived from key.
    let mut f5 = native_fixture();
    f5.wallet.address = Bytes(vec![0x12; 20]);
    assert_eq!(code(EvmAdapter.verify_candidate(&c, &intent, &f5.vctx()).unwrap_err()), ErrorCode::ScopeMismatch);

    // Destination version / amount mismatch.
    let mut f6 = native_fixture();
    f6.destination.version = 4;
    assert_eq!(code(EvmAdapter.verify_candidate(&c, &intent, &f6.vctx()).unwrap_err()), ErrorCode::ScopeMismatch);
    let mut f7 = native_fixture();
    let IntentOperation::AssetTransfer { amount_base_units, .. } = &mut f7.intent.operation;
    *amount_base_units = Amount(2);
    assert_eq!(
        code(EvmAdapter.verify_candidate(&c, &AuthorizationTarget::Intent(&f7.intent), &fx.vctx()).unwrap_err()),
        ErrorCode::UnverifiableTransaction
    );

    // Evidence for another profile.
    let mut f8 = native_fixture();
    f8.evidence.chain_profile_id = ChainProfileId::unchecked("evm-mainnet-v1");
    assert_eq!(code(EvmAdapter.verify_candidate(&c, &intent, &f8.vctx()).unwrap_err()), ErrorCode::ScopeMismatch);

    // Unknown accepted version string fails closed.
    let mut f9 = native_fixture();
    f9.profile.accepted_versions.push("eip7702".into());
    assert_eq!(code(EvmAdapter.decode_candidate(&c, &f9.vctx()).unwrap_err()), ErrorCode::UnsupportedCapability);
}

#[test]
fn signature_canonicality() {
    let fx = native_fixture();
    let c = fx.build();
    let sig = fx.sign(&c);
    // High-s twin (n - s, flipped parity) is a valid ECDSA signature but must be rejected.
    let s = k256::Scalar::from_repr(*k256::FieldBytes::from_slice(&sig.bytes.as_slice()[32..64])).unwrap();
    let high = -s;
    let mut b = sig.bytes.0.clone();
    b[32..64].copy_from_slice(&high.to_bytes());
    b[64] ^= 1;
    let e = EvmAdapter
        .assemble_signed_transaction(&c, &fx.key, &[SignatureBytes { scheme: sig.scheme, bytes: Bytes(b) }])
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::InvalidSignature);
    // Wrong length / scheme / v / count.
    let mut short = sig.clone();
    short.bytes.0.pop();
    assert_eq!(code(EvmAdapter.assemble_signed_transaction(&c, &fx.key, &[short]).unwrap_err()), ErrorCode::InvalidSignature);
    let mut v27 = sig.clone();
    v27.bytes.0[64] = 27;
    assert_eq!(code(EvmAdapter.assemble_signed_transaction(&c, &fx.key, &[v27]).unwrap_err()), ErrorCode::InvalidSignature);
    let mut ed = sig.clone();
    ed.scheme = SchemeId::Ed25519Pure;
    assert_eq!(code(EvmAdapter.assemble_signed_transaction(&c, &fx.key, &[ed]).unwrap_err()), ErrorCode::InvalidSignature);
    assert!(EvmAdapter.assemble_signed_transaction(&c, &fx.key, &[sig.clone(), sig]).is_err());
}

use k256::elliptic_curve::PrimeField;

#[test]
fn legacy_gated_by_profile() {
    let mut fx = native_fixture();
    let t = type2(&fx);
    let legacy = LegacyTx {
        chain_id: CHAIN_ID,
        nonce: t.nonce,
        gas_price: t.max_fee_per_gas,
        gas_limit: t.gas_limit,
        to: t.to,
        value: t.value,
        data: vec![],
    };
    let c = fx.candidate_for(legacy.encode_unsigned(), 2);
    assert_eq!(c.signing_payloads[0].native_signing_context, "evm-legacy-eip155");
    let e = EvmAdapter.verify_candidate(&c, &AuthorizationTarget::Intent(&fx.intent), &fx.vctx()).unwrap_err();
    assert_eq!(e.code, ErrorCode::UnsupportedCapability);

    fx.profile.accepted_versions = vec![VERSION_TYPE2.into(), VERSION_LEGACY.into()];
    fx.wallet.chain_profile_id = fx.profile.chain_profile_id.clone();
    EvmAdapter.verify_candidate(&c, &AuthorizationTarget::Intent(&fx.intent), &fx.vctx()).unwrap();
    let signed = EvmAdapter.assemble_signed_transaction(&c, &fx.key, &[fx.sign(&c)]).unwrap();
    assert!(signed.signed_bytes.as_slice()[0] >= 0xc0);
    EvmAdapter.verify_signed_transaction(&signed, &c, &fx.key).unwrap();

    // Legacy-only profile cannot build.
    fx.profile.accepted_versions = vec![VERSION_LEGACY.into()];
    assert_eq!(code(EvmAdapter.build_candidate(&fx.build_ctx()).unwrap_err()), ErrorCode::UnsupportedCapability);
}

// --- observe / invalidation ---------------------------------------------------

fn obs(included: bool, confirmations: u64, consumed_by: Option<[u8; 32]>) -> Bytes {
    Bytes(
        oic_canonical_encoding::canonical_bytes(&TxObservation {
            included,
            block_height: if included { 990 } else { 0 },
            block_hash: Bytes(if included { vec![9; 32] } else { vec![] }),
            success: included,
            gas_used: if included { 21000 } else { 0 },
            effective_gas_price: Amount(if included { 11_000_000_000 } else { 0 }),
            l1_fee: Amount::ZERO,
            operator_fee: Amount::ZERO,
            confirmations,
            nonce_consumed_by: consumed_by.map(|h| Bytes(h.to_vec())),
        })
        .unwrap(),
    )
}

#[test]
fn observe_maps_lifecycle() {
    let fx = native_fixture();
    let c = fx.build();
    let signed = EvmAdapter.assemble_signed_transaction(&c, &fx.key, &[fx.sign(&c)]).unwrap();
    let hash: [u8; 32] = address::keccak256(signed.signed_bytes.as_slice());
    let mut ev = fx.evidence.clone();
    assert_eq!(code(EvmAdapter.observe(&signed.chain_tx_id, &fx.profile, &ev).unwrap_err()), ErrorCode::StaleEvidence);

    ev.items.insert(tx_key(&hash), obs(false, 0, None));
    assert!(matches!(EvmAdapter.observe(&signed.chain_tx_id, &fx.profile, &ev).unwrap(), ChainObservation::Submitted { .. }));

    let mut head = ev.clone();
    head.state.commitment = "latest".into();
    head.items.insert(tx_key(&hash), obs(true, 1, None));
    match EvmAdapter.observe(&signed.chain_tx_id, &fx.profile, &head).unwrap() {
        ChainObservation::Included { execution_success, fee_paid, state, .. } => {
            assert!(execution_success);
            assert_eq!(fee_paid, Amount(21000 * 11_000_000_000));
            assert_eq!(state.height, 990);
        }
        o => panic!("{o:?}"),
    }
    // Inclusion inside the finalized view is final at one confirmation: the
    // view already trails the head by the finality depth.
    ev.items.insert(tx_key(&hash), obs(true, 0, None));
    assert!(matches!(EvmAdapter.observe(&signed.chain_tx_id, &fx.profile, &ev).unwrap(), ChainObservation::Included { .. }), "inclusion without confirmations is never final");
    ev.items.insert(tx_key(&hash), obs(true, 1, None));
    assert!(matches!(EvmAdapter.observe(&signed.chain_tx_id, &fx.profile, &ev).unwrap(), ChainObservation::Finalized { .. }));

    // Audit 0001-08: the same confirmations seen at the latest head are only
    // inclusion. Finality comes from evidence at the finalized view.
    let mut latest = ev.clone();
    latest.state.commitment = "latest".into();
    latest.items.insert(tx_key(&hash), obs(true, 50, None));
    assert!(matches!(EvmAdapter.observe(&signed.chain_tx_id, &fx.profile, &latest).unwrap(), ChainObservation::Included { .. }));

    ev.items.insert(tx_key(&hash), Bytes(vec![0xff, 0x00]));
    assert_eq!(code(EvmAdapter.observe(&signed.chain_tx_id, &fx.profile, &ev).unwrap_err()), ErrorCode::StaleEvidence);
}

#[test]
fn prove_invalidation_requires_finalized_foreign_consumer() {
    let fx = native_fixture();
    let c1 = fx.build();
    let mut t = type2(&fx);
    t.max_fee_per_gas += 1_000_000_000;
    let c2 = fx.candidate_for(t.encode_unsigned(), 2);
    let s1 = EvmAdapter.assemble_signed_transaction(&c1, &fx.key, &[fx.sign(&c1)]).unwrap();
    let s2 = EvmAdapter.assemble_signed_transaction(&c2, &fx.key, &[fx.sign(&c2)]).unwrap();
    let h1 = address::keccak256(s1.signed_bytes.as_slice());
    let h2 = address::keccak256(s2.signed_bytes.as_slice());
    let foreign = [0x77u8; 32];
    let fam = c1.operation_family_id.clone();
    let cands = [c1.clone(), c2.clone()];

    let mut ev = fx.evidence.clone();
    ev.items.insert(nonce_key(&fx.sender), Bytes((NONCE + 1).to_be_bytes().to_vec()));
    ev.items.insert(signed_tx_key("cand-1", 1), s1.signed_bytes.clone());
    ev.items.insert(signed_tx_key("cand-1", 2), s2.signed_bytes.clone());
    ev.items.insert(tx_key(&h1), obs(false, 0, Some(foreign)));
    ev.items.insert(tx_key(&h2), obs(false, 0, Some(foreign)));
    ev.items.insert(tx_key(&foreign), obs(true, 5, None));
    assert!(matches!(
        EvmAdapter.prove_invalidation(&fam, &cands, &fx.profile, &ev).unwrap(),
        InvalidationEvidence::Definitive { .. }
    ));

    // A family replacement consuming the nonce is not invalidation.
    let mut ev2 = ev.clone();
    ev2.items.insert(tx_key(&h1), obs(false, 0, Some(h2)));
    ev2.items.insert(tx_key(&h2), obs(true, 5, None));
    assert_eq!(EvmAdapter.prove_invalidation(&fam, &cands, &fx.profile, &ev2).unwrap(), InvalidationEvidence::Unknown);

    // Merely submitted foreign tx is not proof.
    let mut ev3 = ev.clone();
    ev3.items.insert(tx_key(&foreign), obs(false, 0, None));
    assert_eq!(EvmAdapter.prove_invalidation(&fam, &cands, &fx.profile, &ev3).unwrap(), InvalidationEvidence::Unknown);

    // Nonce not advanced.
    let mut ev4 = ev.clone();
    ev4.items.insert(nonce_key(&fx.sender), Bytes(NONCE.to_be_bytes().to_vec()));
    assert_eq!(EvmAdapter.prove_invalidation(&fam, &cands, &fx.profile, &ev4).unwrap(), InvalidationEvidence::Unknown);

    // Unaccounted possibly-issued candidate.
    let mut ev5 = ev.clone();
    ev5.items.remove(&signed_tx_key("cand-1", 2));
    assert_eq!(EvmAdapter.prove_invalidation(&fam, &cands, &fx.profile, &ev5).unwrap(), InvalidationEvidence::Unknown);

    // Evidence not at the profile's finality commitment.
    let mut ev6 = ev.clone();
    ev6.state.commitment = "latest".into();
    assert_eq!(EvmAdapter.prove_invalidation(&fam, &cands, &fx.profile, &ev6).unwrap(), InvalidationEvidence::Unknown);
}

#[test]
fn manifest_identify_validity() {
    let fx = native_fixture();
    let m = EvmAdapter.manifest();
    assert_eq!(m.adapter_id.as_str(), "evm");
    assert_eq!(m.adapter_version, ADAPTER_VERSION);
    assert_eq!(m.verifier_build_hash, verifier_build_hash());
    assert_eq!(m.signing_schemes, vec![SchemeId::EcdsaSecp256k1Keccak256Prehashed]);
    let ctx = EvmAdapter.identify_network(&fx.profile, &fx.evidence).unwrap();
    assert_eq!(ctx.chain_profile_hash, fx.profile.hash().unwrap());
    let mut ev = fx.evidence.clone();
    ev.items.insert(KEY_CHAIN_ID.into(), Bytes(1u64.to_be_bytes().to_vec()));
    assert_eq!(code(EvmAdapter.identify_network(&fx.profile, &ev).unwrap_err()), ErrorCode::ScopeMismatch);
    let v = EvmAdapter.validity_constraints(&fx.build(), &fx.evidence).unwrap();
    assert_eq!(v.expires_at_height, None);
    assert_eq!(v.replacement_rule, REPLACEMENT_RULE);
}

// --- A37 -------------------------------------------------------------------

#[test]
fn a37_oversized_and_deeply_nested_bounded() {
    let fx = native_fixture();
    // 1 MiB of garbage behind a type-2 prefix and as a legacy list.
    let mut garbage = vec![0x02u8];
    garbage.extend((0..1024 * 1024).map(|i| (i * 31 % 251) as u8));
    let c = fx.candidate_for(garbage.clone(), 2);
    assert_eq!(code(EvmAdapter.decode_candidate(&c, &fx.vctx()).unwrap_err()), ErrorCode::UnverifiableTransaction);
    garbage[0] = 0xf9;
    assert!(EvmTx::decode_unsigned(&garbage).is_err());
    assert!(EvmTx::decode_signed(&garbage).is_err());

    // Deeply nested RLP inside the access-list slot.
    let mut nested = RlpItem::List(vec![]);
    for _ in 0..64 {
        nested = RlpItem::List(vec![nested]);
    }
    let mut b = vec![0x02];
    let items = vec![
        RlpItem::uint(CHAIN_ID as u128),
        RlpItem::uint(0),
        RlpItem::uint(1),
        RlpItem::uint(2),
        RlpItem::uint(21000),
        RlpItem::bytes(vec![1; 20]),
        RlpItem::uint(0),
        RlpItem::bytes(vec![]),
        nested,
    ];
    rlp::encode_into(&mut b, &RlpItem::List(items));
    let e = EvmTx::decode_unsigned(&b).unwrap_err();
    assert_eq!(e.code, ErrorCode::UnverifiableTransaction);
    // A long run of list prefixes.
    let deep: Vec<u8> = std::iter::once(0x02).chain(std::iter::repeat_n(0xc1, 50_000)).collect();
    assert!(EvmTx::decode_unsigned(&deep).is_err());
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn a37_arbitrary_bytes_never_panic(bytes in prop::collection::vec(any::<u8>(), 0..2048)) {
        let _ = rlp::decode(&bytes);
        let _ = EvmTx::decode_unsigned(&bytes);
        let _ = EvmTx::decode_signed(&bytes);
        let mut typed = vec![0x02];
        typed.extend_from_slice(&bytes);
        let _ = EvmTx::decode_unsigned(&typed);
        let _ = EvmTx::decode_signed(&typed);
    }

    #[test]
    fn a37_arbitrary_candidate_bytes_never_panic_in_adapter(bytes in prop::collection::vec(any::<u8>(), 0..512), prefix in prop::sample::select(vec![0x02u8, 0xc0, 0xf8, 0x04, 0x80])) {
        let fx = native_fixture();
        let mut b = vec![prefix];
        b.extend_from_slice(&bytes);
        let c = fx.candidate_for(b.clone(), 2);
        let _ = EvmAdapter.decode_candidate(&c, &fx.vctx());
        let _ = EvmAdapter.verify_candidate(&c, &AuthorizationTarget::Intent(&fx.intent), &fx.vctx());
        let _ = EvmAdapter.signing_payloads(&Bytes(b.clone()), &fx.key);
        let signed = SignedTransaction {
            candidate_id: c.candidate_id.clone(),
            candidate_revision: c.candidate_revision,
            signed_bytes: Bytes(b),
            chain_tx_id: ChainTxId::unchecked("0x00"),
        };
        let _ = EvmAdapter.verify_signed_transaction(&signed, &c, &fx.key);
    }

    #[test]
    fn mutated_valid_tx_never_panics(pos in 0usize..200, val in any::<u8>()) {
        let fx = erc20_fixture();
        let c = fx.build();
        let sig = fx.sign(&c);
        let raw = RawSignature { y_parity: sig.bytes.as_slice()[64], r: sig.bytes.as_slice()[..32].try_into().unwrap(), s: sig.bytes.as_slice()[32..64].try_into().unwrap() };
        let mut signed = EvmTx::decode_unsigned(c.native_unsigned_bytes.as_slice()).unwrap().encode_signed(&raw);
        let i = pos % signed.len();
        signed[i] = val;
        let _ = EvmTx::decode_signed(&signed);
        let mut unsigned = c.native_unsigned_bytes.0.clone();
        let j = pos % unsigned.len();
        unsigned[j] = val;
        let _ = EvmAdapter.decode_candidate(&fx.candidate_for(unsigned, 2), &fx.vctx());
    }
}

fn replacement_ctx(fx: &Fx, revision: u32) -> BuildContext {
    let mut ctx = fx.build_ctx();
    ctx.candidate_id = CandidateId::unchecked(format!("cand-1-r{revision}"));
    ctx.candidate_revision = revision;
    ctx
}

fn decode2(c: &Candidate) -> Eip1559Tx {
    match EvmTx::decode_unsigned(c.native_unsigned_bytes.as_slice()).unwrap() {
        EvmTx::Type2(t) => t,
        other => panic!("{other:?}"),
    }
}

#[test]
fn fee_replacement_keeps_the_nonce_and_transfer_and_bumps_both_fees() {
    let fx = erc20_fixture();
    let original = fx.build();
    let old = decode2(&original);
    let replacement = EvmAdapter.build_fee_replacement(&replacement_ctx(&fx, 2), &original).unwrap();
    let new = decode2(&replacement);
    assert_eq!((new.nonce, new.to, new.value, new.data.clone(), new.gas_limit), (old.nonce, old.to, old.value, old.data.clone(), old.gas_limit));
    // Same evidence, so the bump comes from the 110% rule, rounded up.
    assert_eq!(new.max_priority_fee_per_gas, old.max_priority_fee_per_gas + old.max_priority_fee_per_gas.div_ceil(10));
    assert_eq!(new.max_fee_per_gas, old.max_fee_per_gas + old.max_fee_per_gas.div_ceil(10));
    assert_ne!(replacement.signing_payloads, original.signing_payloads);
    assert_eq!((replacement.candidate_revision, replacement.operation_family_id.clone()), (2, original.operation_family_id.clone()));
    // The signer-side verifier accepts it against the same intent, and both
    // candidates claim the same (sender, nonce) resource.
    let v_old = EvmAdapter.verify_candidate(&original, &AuthorizationTarget::Intent(&fx.intent), &fx.vctx()).unwrap();
    let v_new = EvmAdapter.verify_candidate(&replacement, &AuthorizationTarget::Intent(&fx.intent), &fx.vctx()).unwrap();
    assert_eq!(v_old.claims.resources, v_new.claims.resources);
    assert!(v_new.claims.native_fees[0].amount_base_units > v_old.claims.native_fees[0].amount_base_units);
    // A second bump replaces the first.
    let third = EvmAdapter.build_fee_replacement(&replacement_ctx(&fx, 3), &replacement).unwrap();
    assert!(decode2(&third).max_fee_per_gas > new.max_fee_per_gas);
}

#[test]
fn fee_replacement_takes_the_fresh_fee_market_when_it_is_higher() {
    let fx = native_fixture();
    let original = fx.build();
    let old = decode2(&original);
    let mut fresh = fx.build_ctx();
    fresh.evidence.items.insert(KEY_BASE_FEE.to_string(), Bytes((old.max_fee_per_gas * 3).to_be_bytes().to_vec()));
    fresh.candidate_id = CandidateId::unchecked("cand-1-r2");
    fresh.candidate_revision = 2;
    let new = decode2(&EvmAdapter.build_fee_replacement(&fresh, &original).unwrap());
    assert!(new.max_fee_per_gas >= old.max_fee_per_gas * 6, "2 x the tripled base fee");
    assert_eq!(new.nonce, old.nonce);
}

#[test]
fn fee_replacement_refuses_a_spent_nonce_a_fee_above_the_intent_and_a_reused_revision() {
    let fx = native_fixture();
    let original = fx.build();
    // The original's nonce was consumed (it or another tx was mined).
    let mut mined = replacement_ctx(&fx, 2);
    mined.evidence.items.insert(nonce_key(&fx.sender), Bytes((NONCE + 1).to_be_bytes().to_vec()));
    assert_eq!(code(EvmAdapter.build_fee_replacement(&mined, &original).unwrap_err()), ErrorCode::ResourceConflict);
    // The bump would exceed the intent's fee ceiling.
    let mut tight = replacement_ctx(&fx, 2);
    let old = decode2(&original);
    tight.intent.constraints.max_network_fee_base_units = Amount(old.gas_limit as u128 * old.max_fee_per_gas);
    assert_eq!(code(EvmAdapter.build_fee_replacement(&tight, &original).unwrap_err()), ErrorCode::BudgetExceeded);
    // Same id or no higher revision.
    assert_eq!(code(EvmAdapter.build_fee_replacement(&fx.build_ctx(), &original).unwrap_err()), ErrorCode::InvalidRequest);
}

#[test]
fn fee_replacement_refuses_a_candidate_of_another_transfer() {
    let fx = native_fixture();
    let mut other = fx.build();
    let mut tx = decode2(&other);
    tx.value += 1;
    other = fx.candidate_for(EvmTx::Type2(tx).encode_unsigned(), 1);
    assert_eq!(code(EvmAdapter.build_fee_replacement(&replacement_ctx(&fx, 2), &other).unwrap_err()), ErrorCode::UnverifiableTransaction);
}

// --- audit 0001-08: genesis binding, gas estimate, L2 fee, proxy, delegation ---

/// RFC 0001 §9.2: the profile binds the genesis hash, not only the chain id.
#[test]
fn network_identity_is_bound_to_genesis() {
    let fx = native_fixture();
    let c = fx.build();
    let intent = AuthorizationTarget::Intent(&fx.intent);
    // Same chain id, different genesis (a fork or a local chain reusing the id).
    let mut other = native_fixture();
    other.evidence.items.insert(KEY_GENESIS_HASH.into(), Bytes(vec![0x26; 32]));
    assert_eq!(code(EvmAdapter.identify_network(&other.profile, &other.evidence).unwrap_err()), ErrorCode::ScopeMismatch);
    assert_eq!(code(EvmAdapter.build_candidate(&other.build_ctx()).unwrap_err()), ErrorCode::ScopeMismatch);
    assert_eq!(code(EvmAdapter.verify_candidate(&c, &intent, &other.vctx()).unwrap_err()), ErrorCode::ScopeMismatch);
    // Evidence without a genesis hash is stale, not accepted on chain id alone.
    let mut missing = native_fixture();
    missing.evidence.items.remove(KEY_GENESIS_HASH);
    assert_eq!(code(EvmAdapter.verify_candidate(&c, &intent, &missing.vctx()).unwrap_err()), ErrorCode::StaleEvidence);
    // A chain-id-only binding (the old 8-byte form) is refused.
    let mut old = native_fixture();
    old.profile.network_binding = Bytes(CHAIN_ID.to_be_bytes().to_vec());
    assert_eq!(code(EvmAdapter.identify_network(&old.profile, &old.evidence).unwrap_err()), ErrorCode::ScopeMismatch);
}

/// RFC 0001 §9.2 "Estimate gas using evidence, cap approved gas exposure".
#[test]
fn gas_limit_is_bound_to_the_estimated_call() {
    let fx = native_fixture();
    let c = fx.build();
    assert_eq!(type2(&fx).gas_limit, GAS_LIMIT);
    let intent = AuthorizationTarget::Intent(&fx.intent);
    let with_gas = |gas_limit: u64, rev: u32| {
        let mut t = type2(&fx);
        t.gas_limit = gas_limit;
        EvmAdapter.verify_candidate(&fx.candidate_for(t.encode_unsigned(), rev), &intent, &fx.vctx())
    };
    with_gas(GAS_ESTIMATE, 2).unwrap();
    assert_eq!(code(with_gas(GAS_ESTIMATE - 1, 3).unwrap_err()), ErrorCode::UnverifiableTransaction);
    assert_eq!(code(with_gas(GAS_LIMIT + 1, 4).unwrap_err()), ErrorCode::BudgetExceeded);

    // An estimate for another call (different amount) cannot set this call's limit.
    let mut wrong = native_fixture();
    wrong.evidence.items.insert(KEY_GAS_ESTIMATE.into(), gas_estimate(&wrong.sender, &AssetKind::Native, AMOUNT + 1, GAS_ESTIMATE));
    assert_eq!(code(EvmAdapter.build_candidate(&wrong.build_ctx()).unwrap_err()), ErrorCode::StaleEvidence);
    assert_eq!(code(EvmAdapter.verify_candidate(&c, &intent, &wrong.vctx()).unwrap_err()), ErrorCode::UnverifiableTransaction);
    // No estimate (the node could not estimate it) or one below intrinsic gas.
    let mut none = native_fixture();
    none.evidence.items.remove(KEY_GAS_ESTIMATE);
    assert_eq!(code(EvmAdapter.build_candidate(&none.build_ctx()).unwrap_err()), ErrorCode::StaleEvidence);
    assert_eq!(code(EvmAdapter.verify_candidate(&c, &intent, &none.vctx()).unwrap_err()), ErrorCode::StaleEvidence);
    let mut low = native_fixture();
    low.evidence.items.insert(KEY_GAS_ESTIMATE.into(), gas_estimate(&low.sender, &AssetKind::Native, AMOUNT, 20_999));
    assert_eq!(code(EvmAdapter.verify_candidate(&c, &intent, &low.vctx()).unwrap_err()), ErrorCode::StaleEvidence);
}

/// Ecotone L1 data fee the oracle charges for `signed` (no compression).
fn ecotone_fee(signed: &[u8], p: &L1FeeParams) -> u128 {
    let gas: u128 = signed.iter().map(|b| if *b == 0 { 4 } else { 16 }).sum();
    gas * (16 * p.base_fee_scalar as u128 * p.l1_base_fee.0 + p.blob_base_fee_scalar as u128 * p.blob_base_fee.0) / 16_000_000
}

/// RFC 0001 §9.2 "handle network-specific L2 fee components".
#[test]
fn op_stack_profile_adds_l1_data_fee_cap() {
    let mut fx = native_fixture();
    fx.profile.network_binding = network_binding(CHAIN_ID, GENESIS_HASH, EvmFeeModel::OpStack).unwrap();
    // Base mainnet-like parameters.
    let p = L1FeeParams { l1_base_fee: Amount(20_000_000_000), base_fee_scalar: 1368, blob_base_fee: Amount(3), blob_base_fee_scalar: 810_949, operator_fee_gas: GAS_LIMIT, operator_fee: Amount(0) };
    fx.evidence.items.insert(KEY_L1_FEE_PARAMS.into(), Bytes(oic_canonical_encoding::canonical_bytes(&p).unwrap()));
    let c = fx.build();
    let v = EvmAdapter.verify_candidate(&c, &AuthorizationTarget::Intent(&fx.intent), &fx.vctx()).unwrap();
    let tx = EvmTx::decode_unsigned(c.native_unsigned_bytes.as_slice()).unwrap();
    let cap = l1_data_fee_cap(&network_binding_from_profile(&fx.profile).unwrap(), &tx, &fx.evidence).unwrap();
    assert_eq!(v.decoded.max_native_fee(), Amount(GAS_LIMIT as u128 * (2 * BASE_FEE + PRIORITY_FEE) + cap));
    // The cap covers what the oracle charges for the real signed bytes, even
    // with L1 prices doubled since the evidence was read.
    let signed = EvmAdapter.assemble_signed_transaction(&c, &fx.key, &[fx.sign(&c)]).unwrap();
    let doubled = L1FeeParams { l1_base_fee: Amount(p.l1_base_fee.0 * 2), blob_base_fee: Amount(p.blob_base_fee.0 * 2), ..p.clone() };
    let charged = ecotone_fee(signed.signed_bytes.as_slice(), &doubled);
    assert!(charged > 0 && charged <= cap, "charged {charged} > cap {cap}");
    // Without the oracle parameters the fee cannot be bounded.
    fx.evidence.items.remove(KEY_L1_FEE_PARAMS);
    assert_eq!(code(EvmAdapter.verify_candidate(&c, &AuthorizationTarget::Intent(&fx.intent), &fx.vctx()).unwrap_err()), ErrorCode::StaleEvidence);
    // An L1 profile charges no data fee.
    let l1 = native_fixture();
    assert_eq!(l1_data_fee_cap(&network_binding_from_profile(&l1.profile).unwrap(), &tx, &l1.evidence).unwrap(), 0);
}

/// Arbitrum charges its L1 component as gas inside the gas limit: the
/// worst-case fee is `gas_limit * max_fee_per_gas` without `l1_fee_params`,
/// and the transaction still gets an L1 settlement level.
///
/// Verify: `cargo test -p oic-adapter-evm --test adapter fee_estimation_arbitrum`.
#[test]
fn fee_estimation_arbitrum_l1_component_inside_gas_limit() {
    let mut fx = native_fixture();
    fx.profile.network_binding = network_binding(CHAIN_ID, GENESIS_HASH, EvmFeeModel::Arbitrum).unwrap();
    assert!(!fx.evidence.items.contains_key(KEY_L1_FEE_PARAMS));
    let c = fx.build();
    let v = EvmAdapter.verify_candidate(&c, &AuthorizationTarget::Intent(&fx.intent), &fx.vctx()).unwrap();
    assert_eq!(v.decoded.max_native_fee(), Amount(GAS_LIMIT as u128 * (2 * BASE_FEE + PRIORITY_FEE)));
    let hash = [0x44u8; 32];
    fx.evidence.items.insert(tx_key(&hash), obs(true, 11, None));
    let h = L2SafetyHeads { safe_height: 995, safe_hash: Bytes(vec![1; 32]), finalized_height: 989, finalized_hash: Bytes(vec![2; 32]) };
    fx.evidence.items.insert(KEY_L2_SAFETY_HEADS.into(), Bytes(oic_canonical_encoding::canonical_bytes(&h).unwrap()));
    assert_eq!(l2_settlement(&fx.profile, &hash, &fx.evidence).unwrap(), Some(L2Settlement::SafeOnL1));
}

/// The proxy slot constants are the ones their standards define.
#[test]
fn proxy_slot_constants_match_their_definitions() {
    let minus_one = |label: &str| {
        let mut h = oic_adapter_evm::address::keccak256(label.as_bytes());
        // keccak256(label) - 1, big-endian; none of these hashes ends in 0x00.
        h[31] -= 1;
        h
    };
    assert_eq!(EIP1967_IMPLEMENTATION_SLOT, minus_one("eip1967.proxy.implementation"));
    assert_eq!(EIP1967_BEACON_SLOT, minus_one("eip1967.proxy.beacon"));
    assert_eq!(EIP1967_ADMIN_SLOT, minus_one("eip1967.proxy.admin"));
    assert_eq!(EIP1822_PROXIABLE_SLOT, oic_adapter_evm::address::keccak256(b"PROXIABLE"));
    assert_eq!(ZEPPELINOS_IMPLEMENTATION_SLOT, oic_adapter_evm::address::keccak256(b"org.zeppelinos.proxy.implementation"));
    assert_eq!(ZEPPELINOS_ADMIN_SLOT, oic_adapter_evm::address::keccak256(b"org.zeppelinos.proxy.admin"));
    assert_eq!(FACET_ADDRESSES_SELECTOR, oic_adapter_evm::address::keccak256(b"facetAddresses()")[..4]);
}

/// An EIP-2535 diamond (its loupe lists facets) is refused like any proxy;
/// a contract whose `facetAddresses()` reverts or answers anything but a
/// non-empty address list is not a diamond.
#[test]
fn diamonds_are_refused() {
    let word = |v: u64| {
        let mut w = [0u8; 32];
        w[24..].copy_from_slice(&v.to_be_bytes());
        w.to_vec()
    };
    let facet = |b: u8| [vec![0u8; 12], vec![b; 20]].concat();
    let with_loupe = |out: Vec<u8>| {
        let mut f = erc20_fixture();
        f.evidence.items.insert(loupe_key(&token_contract()), Bytes(out));
        f
    };
    let c = erc20_fixture().build();
    let verify = |f: &Fx| EvmAdapter.verify_candidate(&c, &AuthorizationTarget::Intent(&f.intent), &f.vctx());
    // A probe output: success word, size word, then the returned data.
    let probe = |ok: u64, data: Vec<u8>| [word(ok), word(data.len() as u64), data].concat();
    let diamond = with_loupe(probe(1, [word(32), word(2), facet(0xf1), facet(0xf2)].concat()));
    assert_eq!(code(EvmAdapter.build_candidate(&diamond.build_ctx()).unwrap_err()), ErrorCode::UnsupportedCapability);
    assert_eq!(code(verify(&diamond).unwrap_err()), ErrorCode::UnsupportedCapability);
    // Not diamonds: the call reverted (with or without data), returned an
    // empty list, a bare word, or a list whose length disagrees with its data.
    for out in [
        probe(0, vec![]),
        probe(0, vec![0x08, 0xc3, 0x79, 0xa0]),
        probe(1, [word(32), word(0)].concat()),
        probe(1, word(1)),
        probe(1, [word(32), word(2), facet(0xf1)].concat()),
        probe(1, [word(32), word(1), vec![0xff; 32]].concat()),
    ] {
        verify(&with_loupe(out)).unwrap();
    }
    // An answer above the probe's bound is refused, never read as "no facets".
    let oversized = [word(1), word(u64::from(LOUPE_MAX_OUT) + 1), vec![0; usize::from(LOUPE_MAX_OUT)]].concat();
    assert_eq!(code(verify(&with_loupe(oversized)).unwrap_err()), ErrorCode::UnverifiableTransaction);
    // Not the probe's shape: a success word of 2, a size that disagrees with
    // the data, or a bare word; the item is required.
    for out in [probe(2, vec![]), [word(1), word(5)].concat(), word(0)] {
        assert_eq!(code(verify(&with_loupe(out)).unwrap_err()), ErrorCode::UnverifiableTransaction);
    }
    let mut missing = erc20_fixture();
    missing.evidence.items.remove(&loupe_key(&token_contract()));
    assert_eq!(code(verify(&missing).unwrap_err()), ErrorCode::StaleEvidence);
}

/// Permit2 `Approval` and `Permit` logs set a Permit2 allowance and
/// `Lockdown` revokes one; only logs emitted by Permit2 itself count.
#[test]
fn permit2_logs_are_parsed() {
    let topic = |b: u8| {
        let mut t = [0u8; 32];
        t[12..].copy_from_slice(&[b; 20]);
        t
    };
    let uint = |v: u64| {
        let mut w = [0u8; 32];
        w[24..].copy_from_slice(&v.to_be_bytes());
        w
    };
    let mut amount = [0u8; 32];
    amount[12..].copy_from_slice(&[0xff; 20]); // type(uint160).max
    let approval = parse_approval_log(&PERMIT2_ADDRESS, &[PERMIT2_APPROVAL_TOPIC0, topic(1), topic(0xc0), topic(2)], &[amount, uint(99)].concat()).unwrap().unwrap();
    assert_eq!(approval, ApprovalLog { token: Bytes(vec![0xc0; 20]), owner: Bytes(vec![1; 20]), spender: Bytes(vec![2; 20]), amount: Bytes(amount.to_vec()), permit2: true });
    let permit = parse_approval_log(&PERMIT2_ADDRESS, &[PERMIT2_PERMIT_TOPIC0, topic(1), topic(0xc0), topic(2)], &[uint(5), uint(99), uint(3)].concat()).unwrap().unwrap();
    assert_eq!((permit.amount.as_slice(), permit.permit2), (&uint(5)[..], true));
    let lockdown = parse_approval_log(&PERMIT2_ADDRESS, &[PERMIT2_LOCKDOWN_TOPIC0, topic(1)], &[topic(0xc0), topic(2)].concat()).unwrap().unwrap();
    assert_eq!(lockdown, ApprovalLog { token: Bytes(vec![0xc0; 20]), owner: Bytes(vec![1; 20]), spender: Bytes(vec![2; 20]), amount: Bytes(vec![0; 32]), permit2: true });
    // The same log from any other address is not a Permit2 allowance.
    assert!(parse_approval_log(&[0xc0; 20], &[PERMIT2_APPROVAL_TOPIC0, topic(1), topic(0xc0), topic(2)], &[amount, uint(99)].concat()).unwrap().is_none());
    // Permit2's other logs change no allowance.
    assert!(parse_approval_log(&PERMIT2_ADDRESS, &[[0x11; 32], topic(1)], &[]).unwrap().is_none());
    // Malformed: an amount above uint160, a dirty address topic, wrong data length.
    for (topics, data) in [
        (vec![PERMIT2_APPROVAL_TOPIC0, topic(1), topic(0xc0), topic(2)], [uint(1), [0xff; 32]].concat()),
        (vec![PERMIT2_APPROVAL_TOPIC0, topic(1), topic(0xc0), topic(2)], [[0xff; 32], uint(1)].concat()),
        (vec![PERMIT2_APPROVAL_TOPIC0, [0xff; 32], topic(0xc0), topic(2)], [uint(1), uint(1)].concat()),
        (vec![PERMIT2_PERMIT_TOPIC0, topic(1), topic(0xc0), topic(2)], [uint(1), uint(1)].concat()),
        (vec![PERMIT2_LOCKDOWN_TOPIC0, topic(1)], [[0xff; 32], topic(2)].concat()),
    ] {
        assert_eq!(parse_approval_log(&PERMIT2_ADDRESS, &topics, &data).unwrap_err().code, ErrorCode::UnverifiableTransaction);
    }
}

/// RFC 0001 §9.2 proxy-upgradeable assets are not `Standard`: EIP-1967
/// (implementation, beacon, admin/transparent), EIP-1822 UUPS, and EIP-1167 /
/// ERC-7511 minimal proxies are refused.
#[test]
fn proxy_patterns_are_refused() {
    let fx = erc20_fixture();
    let c = fx.build();
    let verify = |f: &Fx| EvmAdapter.verify_candidate(&c, &AuthorizationTarget::Intent(&f.intent), &f.vctx());
    for (slot, _) in PROXY_SLOTS {
        let mut p = erc20_fixture();
        let mut word = vec![0u8; 32];
        word[31] = 0x77;
        p.evidence.items.insert(storage_key(&token_contract(), &slot), Bytes(word));
        assert_eq!(code(EvmAdapter.build_candidate(&p.build_ctx()).unwrap_err()), ErrorCode::UnsupportedCapability);
        assert_eq!(code(verify(&p).unwrap_err()), ErrorCode::UnsupportedCapability);
        let mut missing = erc20_fixture();
        missing.evidence.items.remove(&storage_key(&token_contract(), &slot));
        assert_eq!(code(verify(&missing).unwrap_err()), ErrorCode::StaleEvidence);
    }
    let with_code = |runtime: Vec<u8>| {
        let mut f = erc20_fixture();
        f.evidence.items.insert(code_key(&token_contract()), Bytes(code_hash(&runtime).to_vec()));
        f.evidence.items.insert(code_bytes_key(&token_contract()), Bytes(runtime));
        f
    };
    let target = [0x99u8; 20];
    let eip1167 = [hex::decode("363d3d373d3d3d363d73").unwrap(), target.to_vec(), hex::decode("5af43d82803e903d91602b57fd5bf3").unwrap()].concat();
    let erc7511 = [hex::decode("365f5f375f5f365f73").unwrap(), target.to_vec(), hex::decode("5af43d5f5f3e5f3d91602a57fd5bf3").unwrap()].concat();
    for proxy in [eip1167.clone(), erc7511] {
        let f = with_code(proxy);
        assert_eq!(code(EvmAdapter.build_candidate(&f.build_ctx()).unwrap_err()), ErrorCode::UnsupportedCapability);
        assert_eq!(code(verify(&f).unwrap_err()), ErrorCode::UnsupportedCapability);
    }
    // One byte longer than a minimal proxy is ordinary code.
    verify(&with_code([eip1167.clone(), vec![0]].concat())).unwrap();
    // Code that does not hash to the code evidence, or none at all.
    let mut lying = erc20_fixture();
    lying.evidence.items.insert(code_bytes_key(&token_contract()), Bytes(b"other code".to_vec()));
    assert_eq!(code(verify(&lying).unwrap_err()), ErrorCode::UnverifiableTransaction);
    let mut absent = erc20_fixture();
    absent.evidence.items.remove(&code_bytes_key(&token_contract()));
    assert_eq!(code(verify(&absent).unwrap_err()), ErrorCode::StaleEvidence);
    // Oversized code is refused before hashing.
    assert_eq!(code(verify(&with_code(vec![0x5b; MAX_CODE_BYTES + 1])).unwrap_err()), ErrorCode::UnverifiableTransaction);
}

/// RFC 0001 §9.3 / A20: an already-delegated (EIP-7702) sender is refused.
#[test]
fn delegated_sender_is_refused() {
    let fx = native_fixture();
    let c = fx.build();
    let mut d = native_fixture();
    // 0xef0100 || delegate: the EIP-7702 delegation designator.
    let designator = [vec![0xef, 0x01, 0x00], vec![0x99; 20]].concat();
    d.evidence.items.insert(code_key(&d.sender), Bytes(code_hash(&designator).to_vec()));
    assert_eq!(code(EvmAdapter.build_candidate(&d.build_ctx()).unwrap_err()), ErrorCode::UnsupportedCapability);
    assert_eq!(code(EvmAdapter.verify_candidate(&c, &AuthorizationTarget::Intent(&d.intent), &d.vctx()).unwrap_err()), ErrorCode::UnsupportedCapability);
    let mut missing = native_fixture();
    missing.evidence.items.remove(&code_key(&missing.sender));
    assert_eq!(code(EvmAdapter.verify_candidate(&c, &AuthorizationTarget::Intent(&missing.intent), &missing.vctx()).unwrap_err()), ErrorCode::StaleEvidence);
}

/// Isthmus/Jovian operator fee: the oracle's fee for the gas limit is added
/// to the worst case, and evidence priced for a smaller gas amount is refused.
#[test]
fn op_stack_profile_adds_operator_fee_cap() {
    let op_fixture = |operator_fee_gas: u64, operator_fee: u128| {
        let mut fx = native_fixture();
        fx.profile.network_binding = network_binding(CHAIN_ID, GENESIS_HASH, EvmFeeModel::OpStack).unwrap();
        let p = L1FeeParams { l1_base_fee: Amount(0), base_fee_scalar: 0, blob_base_fee: Amount(0), blob_base_fee_scalar: 0, operator_fee_gas, operator_fee: Amount(operator_fee) };
        fx.evidence.items.insert(KEY_L1_FEE_PARAMS.into(), Bytes(oic_canonical_encoding::canonical_bytes(&p).unwrap()));
        fx
    };
    // Jovian: constant 1_000 wei + gas_limit * scalar(7) * 100.
    let jovian = 1_000 + GAS_LIMIT as u128 * 7 * 100;
    let fx = op_fixture(GAS_LIMIT, jovian);
    let c = fx.build();
    let v = EvmAdapter.verify_candidate(&c, &AuthorizationTarget::Intent(&fx.intent), &fx.vctx()).unwrap();
    // L1 prices are zero here, so the data-fee bound is zero and the operator fee is the whole surcharge.
    assert_eq!(v.decoded.max_native_fee(), Amount(GAS_LIMIT as u128 * (2 * BASE_FEE + PRIORITY_FEE) + jovian));
    // Priced for a smaller transaction than the one being verified.
    let small = op_fixture(GAS_LIMIT - 1, jovian);
    assert_eq!(
        code(EvmAdapter.verify_candidate(&c, &AuthorizationTarget::Intent(&small.intent), &small.vctx()).unwrap_err()),
        ErrorCode::StaleEvidence
    );
    assert_eq!(code(EvmAdapter.build_candidate(&small.build_ctx()).unwrap_err()), ErrorCode::StaleEvidence);
    // The fee counts against the intent's maximum.
    let mut tight = op_fixture(GAS_LIMIT, jovian);
    tight.intent.constraints.max_network_fee_base_units = Amount(GAS_LIMIT as u128 * (2 * BASE_FEE + PRIORITY_FEE) + jovian - 1);
    assert_eq!(code(EvmAdapter.build_candidate(&tight.build_ctx()).unwrap_err()), ErrorCode::BudgetExceeded);
}

/// RFC 0001 §9.4: L2 inclusion and L1 settlement are distinct fields of
/// the observation.
#[test]
fn l2_settlement_separates_inclusion_from_l1_settlement() {
    let mut fx = native_fixture();
    let c = fx.build();
    let signed = EvmAdapter.assemble_signed_transaction(&c, &fx.key, &[fx.sign(&c)]).unwrap();
    let hash: [u8; 32] = address::keccak256(signed.signed_bytes.as_slice());
    // obs(..) puts the inclusion block at height 990; the evidence state is 1000
    // at the profile's finality commitment.
    fx.evidence.items.insert(tx_key(&hash), obs(true, 11, None));
    assert_eq!(l2_settlement(&fx.profile, &hash, &fx.evidence).unwrap(), None, "an L1 profile has no settlement field");
    assert!(matches!(EvmAdapter.observe(&signed.chain_tx_id, &fx.profile, &fx.evidence).unwrap(), ChainObservation::Finalized { l2_settlement: None, .. }));
    fx.profile.network_binding = network_binding(CHAIN_ID, GENESIS_HASH, EvmFeeModel::OpStack).unwrap();
    let with_heads = |ev: &EvidenceBundle, safe: u64, finalized: u64| {
        let mut ev = ev.clone();
        let h = L2SafetyHeads { safe_height: safe, safe_hash: Bytes(vec![1; 32]), finalized_height: finalized, finalized_hash: Bytes(vec![2; 32]) };
        ev.items.insert(KEY_L2_SAFETY_HEADS.into(), Bytes(oic_canonical_encoding::canonical_bytes(&h).unwrap()));
        ev
    };
    let mut latest = fx.evidence.clone();
    latest.state.commitment = "latest".into();
    for (safe, finalized, want) in [(989, 900, L2Settlement::UnsafeL2), (990, 989, L2Settlement::SafeOnL1), (995, 990, L2Settlement::FinalizedOnL1)] {
        let ev = with_heads(&latest, safe, finalized);
        assert_eq!(l2_settlement(&fx.profile, &hash, &ev).unwrap(), Some(want));
        match EvmAdapter.observe(&signed.chain_tx_id, &fx.profile, &ev).unwrap() {
            ChainObservation::Included { state, l2_settlement, .. } => {
                assert_eq!((state.height, l2_settlement), (990, Some(want)), "inclusion and settlement are reported separately");
            }
            o => panic!("{o:?}"),
        }
    }
    // Finalized-commitment evidence is final only with heads that finalize
    // the inclusion block; anything else contradicts its own commitment.
    assert!(matches!(
        EvmAdapter.observe(&signed.chain_tx_id, &fx.profile, &with_heads(&fx.evidence, 995, 990)).unwrap(),
        ChainObservation::Finalized { l2_settlement: Some(L2Settlement::FinalizedOnL1), .. }
    ));
    assert_eq!(code(EvmAdapter.observe(&signed.chain_tx_id, &fx.profile, &with_heads(&fx.evidence, 995, 989)).unwrap_err()), ErrorCode::StaleEvidence);
    // Inconsistent heads and missing heads are stale evidence, for both calls.
    assert_eq!(code(l2_settlement(&fx.profile, &hash, &with_heads(&latest, 980, 990)).unwrap_err()), ErrorCode::StaleEvidence);
    assert_eq!(code(l2_settlement(&fx.profile, &hash, &with_heads(&latest, 1001, 990)).unwrap_err()), ErrorCode::StaleEvidence);
    assert_eq!(code(l2_settlement(&fx.profile, &hash, &latest).unwrap_err()), ErrorCode::StaleEvidence);
    assert_eq!(code(EvmAdapter.observe(&signed.chain_tx_id, &fx.profile, &latest).unwrap_err()), ErrorCode::StaleEvidence);
    // A pending transaction has no settlement level.
    let mut pending = latest.clone();
    pending.items.insert(tx_key(&hash), obs(false, 0, None));
    assert_eq!(code(l2_settlement(&fx.profile, &hash, &with_heads(&pending, 995, 990)).unwrap_err()), ErrorCode::StaleEvidence);
    assert!(matches!(EvmAdapter.observe(&signed.chain_tx_id, &fx.profile, &pending).unwrap(), ChainObservation::Submitted { .. }));
}

/// RFC 0001 §9.3: a wallet with outstanding allowances needs an inventory;
/// without a defined compatible policy profile, any allowance is refused.
#[test]
fn outstanding_allowance_is_refused() {
    let fx = native_fixture();
    let c = fx.build();
    let with = |inv: Option<AllowanceInventory>| {
        let mut f = native_fixture();
        match inv {
            Some(i) => f.evidence.items.insert(allowances_key(&f.sender), Bytes(oic_canonical_encoding::canonical_bytes(&i).unwrap())),
            None => f.evidence.items.remove(&allowances_key(&f.sender)),
        };
        f
    };
    let empty = get_allowance_inventory(&fx.evidence, &fx.sender).unwrap();
    let verify = |f: &Fx| EvmAdapter.verify_candidate(&c, &AuthorizationTarget::Intent(&f.intent), &f.vctx());
    let entry = |token: u8, spender: u8| AllowanceEntry { token: Bytes(vec![token; 20]), spender: Bytes(vec![spender; 20]), amount: Bytes(vec![0xff; 32]), permit2: false };

    // An unlimited approval to any spender, even on another token than the one sent.
    let granted = with(Some(AllowanceInventory { entries: vec![entry(0xc1, 0x51)], ..empty.clone() }));
    assert_eq!(code(EvmAdapter.build_candidate(&granted.build_ctx()).unwrap_err()), ErrorCode::UnsupportedCapability);
    assert_eq!(code(verify(&granted).unwrap_err()), ErrorCode::UnsupportedCapability);
    // A Permit2 allowance alone is refused the same way.
    let via_permit2 = AllowanceEntry { permit2: true, ..entry(0xc1, 0x51) };
    let granted = with(Some(AllowanceInventory { entries: vec![via_permit2.clone()], ..empty.clone() }));
    let refused = EvmAdapter.build_candidate(&granted.build_ctx()).unwrap_err();
    assert!(code(refused.clone()) == ErrorCode::UnsupportedCapability && refused.detail.contains("Permit2"), "{refused:?}");
    assert_eq!(code(verify(&granted).unwrap_err()), ErrorCode::UnsupportedCapability);
    // An ERC-20 and a Permit2 allowance to the same pair are distinct entries, ERC-20 first.
    let both = with(Some(AllowanceInventory { entries: vec![entry(0xc1, 0x51), via_permit2.clone()], ..empty.clone() }));
    assert_eq!(code(verify(&both).unwrap_err()), ErrorCode::UnsupportedCapability);
    let swapped = with(Some(AllowanceInventory { entries: vec![via_permit2, entry(0xc1, 0x51)], ..empty.clone() }));
    assert_eq!(code(verify(&swapped).unwrap_err()), ErrorCode::StaleEvidence);
    // No inventory, or one that does not cover the evidence block.
    assert_eq!(code(verify(&with(None)).unwrap_err()), ErrorCode::StaleEvidence);
    assert_eq!(code(verify(&with(Some(AllowanceInventory { as_of_height: 999, ..empty.clone() }))).unwrap_err()), ErrorCode::StaleEvidence);
    assert_eq!(
        code(verify(&with(Some(AllowanceInventory { as_of_hash: Bytes(vec![8; 32]), ..empty.clone() }))).unwrap_err()),
        ErrorCode::StaleEvidence
    );
    // A newer inventory (an indexer ahead of the evidence view) covers it.
    verify(&with(Some(AllowanceInventory { as_of_height: 1001, as_of_hash: Bytes(vec![8; 32]), ..empty.clone() }))).unwrap();
    // Malformed inventories: zero amounts, unsorted or duplicate entries, another owner.
    let zero = AllowanceEntry { amount: Bytes(vec![0; 32]), ..entry(1, 2) };
    for entries in [vec![zero], vec![entry(2, 2), entry(1, 2)], vec![entry(1, 2), entry(1, 2)]] {
        assert_eq!(code(verify(&with(Some(AllowanceInventory { entries, ..empty.clone() }))).unwrap_err()), ErrorCode::StaleEvidence);
    }
    let mut other = with(None);
    other.evidence.items.insert(allowances_key(&other.sender), Bytes(oic_canonical_encoding::canonical_bytes(&AllowanceInventory { owner: Bytes(vec![1; 20]), ..empty }).unwrap()));
    assert_eq!(code(verify(&other).unwrap_err()), ErrorCode::StaleEvidence);
}

// --- audit 0001-06: same-nonce cancellation ---------------------------------

/// RFC 0001 §12.2: a cancellation is a 0-value self-transfer at the
/// replaced nonce with both fees raised; it moves no asset and claims the
/// same nonce, so once mined it invalidates the transfer.
#[test]
fn cancellation_is_a_self_transfer_at_the_nonce_with_bumped_fees() {
    let fx = erc20_fixture();
    let original = fx.build();
    let old = decode2(&original);
    let cancel = EvmAdapter.build_cancellation(&replacement_ctx(&fx, 2), &original).unwrap();
    let new = decode2(&cancel);
    assert_eq!((new.nonce, new.to, new.value, new.data.is_empty(), new.gas_limit), (old.nonce, fx.sender, 0, true, 21_000));
    assert_eq!(new.max_priority_fee_per_gas, old.max_priority_fee_per_gas + old.max_priority_fee_per_gas.div_ceil(10));
    assert_eq!(new.max_fee_per_gas, old.max_fee_per_gas + old.max_fee_per_gas.div_ceil(10));
    let target = AuthorizationTarget::Cancellation(&fx.intent);
    let v = EvmAdapter.verify_candidate(&cancel, &target, &fx.vctx()).unwrap();
    assert!(v.decoded.is_cancellation());
    assert_eq!(v.decoded.amount(), Amount::ZERO);
    let v_old = EvmAdapter.verify_candidate(&original, &AuthorizationTarget::Intent(&fx.intent), &fx.vctx()).unwrap();
    assert_eq!(v.claims.resources, v_old.claims.resources, "the same (sender, nonce)");
    assert!(v.claims.asset_outflows.is_empty());
    assert_eq!(v.claims.native_fees[0].amount_base_units, Amount(21_000 * new.max_fee_per_gas));
    assert_eq!(EvmAdapter.decode_candidate(&cancel, &fx.vctx()).unwrap(), v.decoded);
    // A second cancellation outbids the first.
    let again = EvmAdapter.build_cancellation(&replacement_ctx(&fx, 3), &cancel).unwrap();
    assert!(decode2(&again).max_fee_per_gas > new.max_fee_per_gas);
}

/// Each target accepts only its own kind: a transfer approval never signs a
/// cancellation and a cancellation approval never signs a transfer.
#[test]
fn cancellation_and_transfer_targets_do_not_cross() {
    let fx = native_fixture();
    let original = fx.build();
    let cancel = EvmAdapter.build_cancellation(&replacement_ctx(&fx, 2), &original).unwrap();
    assert_eq!(code(EvmAdapter.verify_candidate(&cancel, &AuthorizationTarget::Intent(&fx.intent), &fx.vctx()).unwrap_err()), ErrorCode::UnverifiableTransaction);
    assert_eq!(code(EvmAdapter.verify_candidate(&original, &AuthorizationTarget::Cancellation(&fx.intent), &fx.vctx()).unwrap_err()), ErrorCode::UnverifiableTransaction);
}

/// Anything other than an exact 0-value, data-free self-transfer with
/// 21,000 gas is not a cancellation, and the bytes are refused.
#[test]
fn cancellation_refuses_value_another_recipient_extra_gas_and_spent_nonce() {
    let fx = native_fixture();
    let cancel = EvmAdapter.build_cancellation(&replacement_ctx(&fx, 2), &fx.build()).unwrap();
    let target = AuthorizationTarget::Cancellation(&fx.intent);
    let refused = |mutate: &dyn Fn(&mut Eip1559Tx)| {
        let mut t = decode2(&cancel);
        mutate(&mut t);
        EvmAdapter.verify_candidate(&fx.candidate_for(EvmTx::Type2(t).encode_unsigned(), 2), &target, &fx.vctx()).unwrap_err()
    };
    // A value, another recipient or calldata make the bytes a transfer or
    // a call, which the cancellation target refuses.
    assert_eq!(refused(&|t| t.value = 1).code, ErrorCode::UnverifiableTransaction);
    assert_eq!(refused(&|t| t.to = [0x66; 20]).code, ErrorCode::UnverifiableTransaction);
    refused(&|t| t.data = vec![0]);
    assert_eq!(refused(&|t| t.gas_limit = 50_000).code, ErrorCode::UnverifiableTransaction);
    let mut mined = native_fixture();
    mined.evidence.items.insert(nonce_key(&fx.sender), Bytes((NONCE + 1).to_be_bytes().to_vec()));
    assert_eq!(code(EvmAdapter.verify_candidate(&cancel, &target, &mined.vctx()).unwrap_err()), ErrorCode::ResourceConflict);
    // The fee must fit the intent's ceiling.
    let mut tight = replacement_ctx(&fx, 2);
    tight.intent.constraints.max_network_fee_base_units = Amount(1);
    assert_eq!(code(EvmAdapter.build_cancellation(&tight, &fx.build()).unwrap_err()), ErrorCode::BudgetExceeded);
}

/// Arbitrum charges its L1 component as gas above 21,000, so no 21,000-gas
/// cancellation can be built or verified there.
#[test]
fn cancellation_is_unsupported_on_arbitrum() {
    let mut fx = native_fixture();
    fx.profile.network_binding = network_binding(CHAIN_ID, GENESIS_HASH, EvmFeeModel::Arbitrum).unwrap();
    let original = fx.build();
    assert_eq!(code(EvmAdapter.build_cancellation(&replacement_ctx(&fx, 2), &original).unwrap_err()), ErrorCode::UnsupportedCapability);
}
