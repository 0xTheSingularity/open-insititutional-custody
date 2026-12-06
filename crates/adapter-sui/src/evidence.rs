//! Evidence item keys and value formats the Sui adapter reads.
//!
//! An evidence source fills an `EvidenceBundle` with these items; the adapter
//! never fetches anything. Integers are 8-byte big-endian; structs are
//! canonical CBOR. Object ids in keys are `0x` + 64 lowercase hex characters;
//! transaction digests are base58.
//!
//! | Key | Value | Read by |
//! |---|---|---|
//! | `chain_identifier` | 32-byte genesis checkpoint digest; must equal the profile binding | every call |
//! | `epoch` | u64 current epoch | build, verify, prove_invalidation |
//! | `reference_gas_price` | u64 MIST per gas unit | build, verify |
//! | `gas_budget` | u64 MIST the builder offers | build |
//! | `object:<0xid>` | canonical [`ObjectEvidence`] | build, verify, prove_invalidation |
//! | `tx:<digest>` | canonical [`TxLookup`] | observe, prove_invalidation |
//! | `signed_tx:<candidate_id>:<rev>` | signed transaction bytes | prove_invalidation |
//!
//! `EvidenceBundle.state.height` is the checkpoint sequence number and
//! `state.commitment` is [`COMMITMENT_LATEST`] or [`COMMITMENT_FINALIZED`].
//! The builder spends every `object:` item that is a SUI coin owned by the
//! wallet, in key order, as gas. Missing or malformed items fail with
//! `StaleEvidence`; see `tests/adapter.rs` for complete bundles.

use oic_domain_types::{Bytes, EvidenceBundle, OicError, OicResult};
use serde::{de::DeserializeOwned, Deserialize, Serialize};

pub const KEY_CHAIN_IDENTIFIER: &str = "chain_identifier";
pub const KEY_EPOCH: &str = "epoch";
pub const KEY_REFERENCE_GAS_PRICE: &str = "reference_gas_price";
pub const KEY_GAS_BUDGET: &str = "gas_budget";

/// Head view; never used to finalize.
pub const COMMITMENT_LATEST: &str = "latest";
/// Included in a certified checkpoint: final on Sui.
pub const COMMITMENT_FINALIZED: &str = "finalized";

/// Move type of the native coin.
pub const SUI_COIN_TYPE: &str = "0x2::coin::Coin<0x2::sui::SUI>";

/// `object:<0xid>`.
pub fn object_key(id: &[u8; 32]) -> String {
    format!("object:0x{}", hex::encode(id))
}

/// `tx:<base58 digest>`.
pub fn tx_key(digest: &[u8; 32]) -> String {
    format!("tx:{}", bs58::encode(digest).into_string())
}

/// `signed_tx:<candidate_id>:<rev>`.
pub fn signed_tx_key(candidate_id: &str, revision: u32) -> String {
    format!("signed_tx:{candidate_id}:{revision}")
}

/// Who owns an object.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObjectOwner {
    Address(Bytes),
    Object(Bytes),
    Shared { initial_shared_version: u64 },
    Immutable,
}

/// The live version of one object at the evidence checkpoint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectEvidence {
    pub version: u64,
    pub digest: Bytes,
    pub owner: ObjectOwner,
    /// Full Move type, such as [`SUI_COIN_TYPE`].
    pub object_type: String,
    /// Coin balance in MIST when the object is a coin, else 0.
    pub balance: u64,
}

/// Result of looking a transaction digest up at the evidence checkpoint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TxLookup {
    NotFound,
    Executed(TxObservation),
}

/// An executed transaction's effects summary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxObservation {
    pub checkpoint: u64,
    pub checkpoint_digest: Bytes,
    /// `true` when the effects status is success. A failed transaction still
    /// consumes its gas objects and charges gas but moves no funds.
    pub success: bool,
    /// Net gas charged in MIST (computation + storage - rebate, floored at 0).
    pub gas_charged: u64,
}

/// Raw bytes of item `key`, or `StaleEvidence` when absent.
pub fn get_item<'a>(ev: &'a EvidenceBundle, key: &str) -> OicResult<&'a [u8]> {
    ev.items.get(key).map(|b| b.as_slice()).ok_or_else(|| OicError::stale_evidence(format!("required evidence item `{key}` is missing")))
}

/// Item `key` as a big-endian u64.
pub fn get_u64(ev: &EvidenceBundle, key: &str) -> OicResult<u64> {
    let b: [u8; 8] = get_item(ev, key)?.try_into().map_err(|_| OicError::stale_evidence(format!("evidence item `{key}` must be 8 bytes")))?;
    Ok(u64::from_be_bytes(b))
}

/// Item `key` decoded from canonical CBOR.
pub fn get_canonical<T: DeserializeOwned>(ev: &EvidenceBundle, key: &str) -> OicResult<T> {
    oic_canonical_encoding::from_canonical_bytes(get_item(ev, key)?)
        .map_err(|e| OicError::stale_evidence(format!("evidence item `{key}` is not canonical: {}", e.detail)))
}
