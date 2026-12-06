//! Differential check against `aptos-sdk =0.8.1`, through pinned bytes.
//!
//! Run with `cargo test -p oic-adapter-aptos --test differential`. The
//! constants in `reference_vectors/mod.rs` are what aptos-sdk produces for
//! the fixture candidate; the standalone crate `crates/adapter-aptos/reference`
//! re-derives them with aptos-sdk and also runs a random-transaction
//! differential (`cargo +1.95.0 test --manifest-path
//! crates/adapter-aptos/reference/Cargo.toml`). aptos-sdk is kept out of the
//! workspace because it forces `serde_json/preserve_order` on every crate.

mod common;
mod reference_vectors;

use common::*;
use oic_adapter_api::*;
use oic_adapter_aptos::tx::*;
use oic_adapter_aptos::*;
use reference_vectors::*;

#[test]
fn built_candidate_matches_pinned_aptos_sdk_bytes() {
    let fx = fixture();
    let c = fx.build();
    assert_eq!(hex::encode(c.native_unsigned_bytes.as_slice()), RAW_TRANSACTION_HEX);
    let mut msg = hex::decode(SIGNING_PREFIX_HEX).unwrap();
    msg.extend_from_slice(c.native_unsigned_bytes.as_slice());
    assert_eq!(c.signing_payloads[0].message_or_digest.0, msg);
    let sig = sign(&fx.sk, c.signing_payloads[0].message_or_digest.as_slice());
    let signed = AptosAdapter.assemble_signed_transaction(&c, &fx.key, &[sig]).unwrap();
    assert_eq!(hex::encode(signed.signed_bytes.as_slice()), SIGNED_TRANSACTION_HEX);
    assert_eq!(signed.chain_tx_id.as_str(), format!("0x{TRANSACTION_HASH_HEX}"));
    assert_eq!(hex::encode(ed25519_authentication_key(&fx.pk)), ADDRESS_HEX);
    // The pinned signed bytes decode back to the candidate and verify.
    let (st, raw) = oic_adapter_aptos::tx::SignedTransaction::decode(&hex::decode(SIGNED_TRANSACTION_HEX).unwrap()).unwrap();
    assert_eq!(raw, raw_of(&c));
    verify_signature(&fx.pk, &st.raw_bcs, &st.signature).unwrap();
}
