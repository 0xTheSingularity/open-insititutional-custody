//! Bytes `aptos-sdk =0.8.1` produces for the `tests/common` fixture's
//! candidate (sender key seed 5, sequence 11, 1.5 APT to 0x5a..5a, chain 2).
//!
//! `tests/differential.rs` asserts the adapter produces exactly these in the
//! workspace suite. The standalone crate `crates/adapter-aptos/reference`
//! (outside the workspace, because aptos-sdk forces `serde_json/preserve_order`)
//! re-derives every constant with aptos-sdk in
//! `pinned_vectors_are_what_aptos_sdk_produces`; regenerate them from its
//! `print_pinned_values` output if the fixture changes.
#![allow(dead_code)]

/// `aptos_bcs::to_bytes(&RawTransaction)`.
pub const RAW_TRANSACTION_HEX: &str = "7d89318c0cab59e1ba83ac392b747ed2e5ab7222aa8edc425e6b3b42ae8d51990b000000000000000200000000000000000000000000000000000000000000000000000000000000010d6170746f735f6163636f756e74087472616e736665720002205a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a0880d1f00800000000d007000000000000640000000000000058f353650000000002";
/// `sha3_256(b"APTOS::RawTransaction")`, the signing-message prefix.
pub const SIGNING_PREFIX_HEX: &str = "b5e97db07fa0bd0e5598aa3643a9bc6f6693bddc1a9fec9e674a461eaa00b193";
/// `SignedTransaction::to_bcs()` with an Ed25519 authenticator (Ed25519 is deterministic).
pub const SIGNED_TRANSACTION_HEX: &str = "7d89318c0cab59e1ba83ac392b747ed2e5ab7222aa8edc425e6b3b42ae8d51990b000000000000000200000000000000000000000000000000000000000000000000000000000000010d6170746f735f6163636f756e74087472616e736665720002205a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a0880d1f00800000000d007000000000000640000000000000058f35365000000000200206e7a1cdd29b0b78fd13af4c5598feff4ef2a97166e3ca6f2e4fbfccd80505bf140f6af3029ab6d04b8d2306dd7ced70859e40c4915fd1529e9e46725cb529cad60d58e8e17339409dc8c2aec8ed757f51b1dd6734c2bb3014822fd491b35ff3b0c";
/// `SignedTransaction::hash()`.
pub const TRANSACTION_HASH_HEX: &str = "429d4de707bc4d375f20b4d8d123851f38c765cf1657c807ee097859c9297c29";
/// `Ed25519PublicKey::to_address()` of the fixture key.
pub const ADDRESS_HEX: &str = "7d89318c0cab59e1ba83ac392b747ed2e5ab7222aa8edc425e6b3b42ae8d5199";
