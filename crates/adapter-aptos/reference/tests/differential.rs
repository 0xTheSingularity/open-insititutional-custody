//! Differential tests: the hand-written BCS codec, signing message,
//! transaction hash and address derivation against `aptos-sdk =0.8.1`
//! (Aptos Labs).
//!
//! Run with
//! `cargo +1.95.0 test --manifest-path crates/adapter-aptos/reference/Cargo.toml`.
//! This crate is outside the main workspace (see its `Cargo.toml`), so the
//! workspace suite checks the same bytes through the constants in
//! `crates/adapter-aptos/tests/reference_vectors/mod.rs`, which
//! `pinned_vectors_are_what_aptos_sdk_produces` here re-derives with aptos-sdk.

#[path = "../../tests/common/mod.rs"]
mod common;
#[path = "../../tests/reference_vectors/mod.rs"]
mod reference_vectors;

use aptos_sdk::transaction::authenticator::{AccountAuthenticator, TransactionAuthenticator};
use aptos_sdk::transaction::payload::{EntryFunction as RefEntryFunction, TransactionPayload};
use aptos_sdk::transaction::types::{RawTransaction as RefRaw, SignedTransaction as RefSigned};
use aptos_sdk::types::{Identifier, MoveModuleId};
use aptos_sdk::{AccountAddress, ChainId};
use common::*;
use oic_adapter_api::*;
use oic_adapter_aptos::tx::*;
use oic_adapter_aptos::*;
use oic_domain_types::{Bytes, ChainTxId};
use proptest::prelude::*;

fn to_ref(raw: &RawTransaction) -> RefRaw {
    let module = MoveModuleId::new(AccountAddress::new(raw.payload.module_address), Identifier::new(raw.payload.module_name.clone()).unwrap());
    let ef = RefEntryFunction::new(module, raw.payload.function.clone(), vec![], raw.payload.args.clone());
    RefRaw {
        sender: AccountAddress::new(raw.sender),
        sequence_number: raw.sequence_number,
        payload: TransactionPayload::EntryFunction(ef),
        max_gas_amount: raw.max_gas_amount,
        gas_unit_price: raw.gas_unit_price,
        expiration_timestamp_secs: raw.expiration_timestamp_secs,
        chain_id: ChainId::new(raw.chain_id),
    }
}

fn check(raw: &RawTransaction) {
    let ours = raw.encode();
    let reference = to_ref(raw);
    assert_eq!(ours, reference.to_bcs().unwrap(), "BCS differs");
    assert_eq!(aptos_sdk::aptos_bcs::from_bytes::<RefRaw>(&ours).unwrap(), reference);
    assert_eq!(signing_message(&ours), reference.signing_message().unwrap(), "signing message differs");
}

#[test]
fn built_candidate_matches_aptos_sdk() {
    let fx = fixture();
    let c = fx.build();
    let raw = raw_of(&c);
    check(&raw);
    let reference_payload = RefEntryFunction::from_function_id(
        "0x1::aptos_account::transfer",
        vec![],
        vec![raw.payload.args[0].clone(), raw.payload.args[1].clone()],
    )
    .unwrap();
    assert_eq!(to_ref(&raw).payload, TransactionPayload::EntryFunction(reference_payload));

    let sig = sign(&fx.sk, c.signing_payloads[0].message_or_digest.as_slice());
    let signed = AptosAdapter.assemble_signed_transaction(&c, &fx.key, std::slice::from_ref(&sig)).unwrap();
    let reference = RefSigned::new(to_ref(&raw), TransactionAuthenticator::ed25519(fx.pk.to_vec(), sig.bytes.0.clone()));
    assert_eq!(reference.to_bcs().unwrap(), signed.signed_bytes.0, "signed transaction BCS differs");
    assert_eq!(signed.chain_tx_id.as_str(), format!("0x{}", hex::encode(reference.hash().unwrap().to_bytes())));
    let decoded: RefSigned = aptos_sdk::aptos_bcs::from_bytes(signed.signed_bytes.as_slice()).unwrap();
    assert_eq!(decoded, reference);
}

#[test]
fn fee_payer_transaction_from_reference_is_rejected() {
    let fx = fixture();
    let c = fx.build();
    let raw = raw_of(&c);
    let sig = sign(&fx.sk, c.signing_payloads[0].message_or_digest.as_slice()).bytes.0;
    let sender = AccountAuthenticator::ed25519(fx.pk.to_vec(), sig.clone());
    let payer = AccountAuthenticator::ed25519(signing_key(6).verifying_key().to_bytes().to_vec(), sig);
    let fp = RefSigned::new(to_ref(&raw), TransactionAuthenticator::fee_payer(sender, vec![], vec![], AccountAddress::new([0x77; 32]), payer));
    let bytes = fp.to_bcs().unwrap();
    let s = oic_adapter_api::SignedTransaction {
        candidate_id: c.candidate_id.clone(),
        candidate_revision: c.candidate_revision,
        chain_tx_id: ChainTxId::unchecked(format!("0x{}", hex::encode(fp.hash().unwrap().to_bytes()))),
        signed_bytes: Bytes(bytes),
    };
    let e = AptosAdapter.verify_signed_transaction(&s, &c, &fx.key).unwrap_err();
    assert_eq!(e.code, oic_domain_types::ErrorCode::UnsupportedCapability);
    assert!(e.detail.contains("FeePayer"), "{e:?}");
}

#[test]
fn pinned_vectors_are_what_aptos_sdk_produces() {
    use reference_vectors::*;
    let fx = fixture();
    let c = fx.build();
    let raw = to_ref(&raw_of(&c));
    assert_eq!(hex::encode(raw.to_bcs().unwrap()), RAW_TRANSACTION_HEX);
    assert_eq!(hex::encode(&raw.signing_message().unwrap()[..32]), SIGNING_PREFIX_HEX);
    let sig = sign(&fx.sk, c.signing_payloads[0].message_or_digest.as_slice());
    let reference = RefSigned::new(raw, TransactionAuthenticator::ed25519(fx.pk.to_vec(), sig.bytes.0.clone()));
    assert_eq!(hex::encode(reference.to_bcs().unwrap()), SIGNED_TRANSACTION_HEX);
    assert_eq!(hex::encode(reference.hash().unwrap().to_bytes()), TRANSACTION_HASH_HEX);
    assert_eq!(hex::encode(aptos_sdk::crypto::Ed25519PublicKey::from_bytes(&fx.pk).unwrap().to_address().to_bytes()), ADDRESS_HEX);
}

#[test]
fn ed25519_address_matches_reference() {
    for seed in [1u8, 5, 200] {
        let pk = signing_key(seed).verifying_key().to_bytes();
        let reference = aptos_sdk::crypto::Ed25519PublicKey::from_bytes(&pk).unwrap().to_address();
        assert_eq!(ed25519_authentication_key(&pk), reference.to_bytes());
    }
}

fn ident() -> impl Strategy<Value = String> {
    "[a-z][a-z0-9_]{0,12}"
}

fn arb_raw() -> impl Strategy<Value = RawTransaction> {
    (
        proptest::arbitrary::any::<([u8; 32], u64, [u8; 32])>(),
        (ident(), ident(), proptest::collection::vec(proptest::collection::vec(proptest::arbitrary::any::<u8>(), 0..40), 0..4)),
        proptest::arbitrary::any::<(u64, u64, u64, u8)>(),
    )
        .prop_map(|((sender, sequence_number, module_address), (module_name, function, args), (max_gas_amount, gas_unit_price, expiration_timestamp_secs, chain_id))| {
            RawTransaction {
                sender,
                sequence_number,
                payload: EntryFunction { module_address, module_name, function, args },
                max_gas_amount,
                gas_unit_price,
                expiration_timestamp_secs,
                chain_id,
            }
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]
    /// Random entry-function transactions agree with aptos-sdk on BCS bytes,
    /// decoding and the signing message.
    #[test]
    fn random_transactions_agree_with_aptos_sdk(raw in arb_raw()) {
        check(&raw);
        prop_assert_eq!(RawTransaction::decode(&raw.encode()).unwrap(), raw);
    }
}
