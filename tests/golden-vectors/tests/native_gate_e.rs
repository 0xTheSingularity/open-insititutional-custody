//! Conformance of the Gate E native vectors (`vectors/native-cosmos.json`,
//! `native-sui.json`, `native-aptos.json`).
//!
//! Run with `cargo test -p oic-golden-vectors --test native_gate_e`. For each
//! vector: (a) the `input` fields rebuild the recorded bytes and the bytes
//! decode back to `input`; (b) the pinned adapter re-derives the recorded
//! signing payload and accepts the profile; (c) an independent library
//! decodes the bytes, re-encodes them identically, and computes the same
//! payload. The file-equality check against a fresh build lives in
//! `conformance.rs`.

mod common;

use common::gate_e::*;
use oic_adapter_api::*;
use oic_canonical_encoding::canonical_bytes;
use oic_domain_types::*;
use oic_golden_vectors::*;

fn read(file: &str) -> NativeVector {
    let text = std::fs::read_to_string(vectors_dir().join(file)).unwrap();
    let mut vs: Vec<NativeVector> = serde_json::from_str(&text).unwrap();
    assert_eq!(vs.len(), 1, "{file}");
    vs.remove(0)
}

fn check(v: &NativeVector, adapter: &dyn ChainAdapter, profile: &ChainProfile, key: &KeyDescriptor) -> (Vec<u8>, NativeSigningPayload) {
    let m = adapter.manifest();
    assert_eq!(v.adapter_id, m.adapter_id.as_str());
    assert_eq!(v.adapter_version, m.adapter_version);
    assert_eq!(v.verifier_build_hash_hex, m.verifier_build_hash.to_hex());
    assert_eq!(v.chain_profile, serde_json::to_value(profile).unwrap());
    let bytes = hex::decode(&v.native_unsigned_bytes_hex).unwrap();
    let derived = adapter.signing_payloads(&Bytes(bytes.clone()), key).unwrap();
    let recorded: NativeSigningPayload = serde_json::from_value(v.signing_payload.clone()).unwrap();
    assert_eq!(derived, vec![recorded.clone()], "{}", v.name);
    assert_eq!(hex::encode(canonical_bytes(&recorded).unwrap()), v.signing_payload_canonical_cbor_hex);
    assert_eq!(recorded.required_key_id, key.key_id);
    (bytes, recorded)
}

#[test]
fn native_cosmos_vector_matches_adapter_and_cosmos_sdk_proto() {
    use cosmos_sdk_proto::cosmos::bank::v1beta1::MsgSend;
    use cosmos_sdk_proto::cosmos::tx::v1beta1::{AuthInfo, SignDoc, TxBody};
    use prost::Message;
    use sha2::{Digest, Sha256};
    let v = read("native-cosmos.json");
    let (bytes, p) = check(&v, &oic_adapter_cosmos::CosmosAdapter, &cosmos_profile(), &cosmos_key());
    assert_eq!(cosmos_from_json(&v.input), bytes);
    assert_eq!(cosmos_json(&bytes), v.input);
    assert_eq!(p.scheme_id, SchemeId::EcdsaSecp256k1Sha256Prehashed);
    assert_eq!(p.native_signing_context, oic_adapter_cosmos::SIGNING_CONTEXT);
    // Reference: decode, re-encode identically, and read the same fields.
    let doc = SignDoc::decode(bytes.as_slice()).unwrap();
    assert_eq!(doc.encode_to_vec(), bytes);
    assert_eq!(doc.chain_id, v.input["chain_id"]);
    let body = TxBody::decode(doc.body_bytes.as_slice()).unwrap();
    assert_eq!(body.encode_to_vec(), doc.body_bytes);
    let send = MsgSend::decode(body.messages[0].value.as_slice()).unwrap();
    assert_eq!(send.to_address, v.input["messages"][0]["to_address"]);
    let auth = AuthInfo::decode(doc.auth_info_bytes.as_slice()).unwrap();
    assert_eq!(auth.encode_to_vec(), doc.auth_info_bytes);
    assert_eq!(p.message_or_digest.as_slice(), Sha256::digest(&bytes).as_slice());
    // The payload is what a Cosmos secp256k1 key signs: verify with k256.
    use k256::ecdsa::signature::hazmat::{PrehashSigner, PrehashVerifier};
    let sk = cosmos_signing_key();
    let sig: k256::ecdsa::Signature = sk.sign_prehash(p.message_or_digest.as_slice()).unwrap();
    sk.verifying_key().verify_prehash(&Sha256::digest(&bytes), &sig).unwrap();
}

#[test]
fn native_sui_vector_matches_adapter_and_sui_sdk_types() {
    let v = read("native-sui.json");
    let (bytes, p) = check(&v, &oic_adapter_sui::SuiAdapter, &sui_profile(), &sui_key());
    assert_eq!(sui_from_json(&v.input), bytes);
    assert_eq!(sui_json(&bytes), v.input);
    assert_eq!(p.scheme_id, SchemeId::Ed25519Pure);
    assert_eq!(p.native_signing_context, oic_adapter_sui::SIGNING_CONTEXT);
    let tx: sui_sdk_types::Transaction = bcs::from_bytes(&bytes).unwrap();
    assert_eq!(bcs::to_bytes(&tx).unwrap(), bytes);
    assert_eq!(p.message_or_digest.as_slice(), tx.signing_digest().as_slice());
    assert_eq!(tx.sender.into_inner(), sui_sdk_types::Ed25519PublicKey::new(sui_signing_key().verifying_key().to_bytes()).derive_address().into_inner());
}

/// aptos-sdk is not linked here: it forces `serde_json/preserve_order`,
/// which would reorder the keys of every vector file. The Aptos BCS layout
/// and signing message are checked against aptos-sdk in
/// `crates/adapter-aptos/reference`; this test recomputes the payload
/// independently with SHA3-256 and verifies an Ed25519 signature over it.
#[test]
fn native_aptos_vector_matches_adapter_and_independent_sha3() {
    use ed25519_dalek::{Signer, Verifier};
    use sha3::{Digest, Sha3_256};
    let v = read("native-aptos.json");
    let (bytes, p) = check(&v, &oic_adapter_aptos::AptosAdapter, &aptos_profile(), &aptos_key());
    assert_eq!(aptos_from_json(&v.input), bytes);
    assert_eq!(aptos_json(&bytes), v.input);
    assert_eq!(p.scheme_id, SchemeId::Ed25519Pure);
    assert_eq!(p.native_signing_context, oic_adapter_aptos::SIGNING_CONTEXT);
    let mut msg = Sha3_256::digest(b"APTOS::RawTransaction").to_vec();
    msg.extend_from_slice(&bytes);
    assert_eq!(p.message_or_digest.0, msg);
    // Sender is SHA3-256(key || 0x00), the first 32 bytes of the BCS.
    let sk = aptos_signing_key();
    let mut h = Sha3_256::new();
    h.update(sk.verifying_key().to_bytes());
    h.update([0u8]);
    assert_eq!(&bytes[..32], h.finalize().as_slice());
    sk.verifying_key().verify(&msg, &sk.sign(p.message_or_digest.as_slice())).unwrap();
}
