//! Evidence item keys and value formats the Aptos adapter reads.
//!
//! An evidence source fills an `EvidenceBundle` with these items; the adapter
//! never fetches anything. Integers are 8-byte big-endian; structs are
//! canonical CBOR. Addresses in keys are `0x` + 64 lowercase hex characters;
//! transaction hashes are `0x` + 64 lowercase hex characters, as the REST API
//! prints them.
//!
//! | Key | Value | Read by |
//! |---|---|---|
//! | `chain_id` | 1 byte; must equal the profile binding's `chain_id` | every call |
//! | `ledger_timestamp` | u64 ledger time in seconds at `state.height` | build, verify, prove_invalidation |
//! | `account:<0xaddr>` | canonical [`AccountEvidence`] | build, verify, prove_invalidation |
//! | `gas_unit_price` | u64 octas per gas unit the builder offers | build |
//! | `max_gas_amount` | u64 gas units the builder offers | build |
//! | `tx:<0xhash>` | canonical [`TxLookup`] | observe, prove_invalidation |
//! | `signed_tx:<candidate_id>:<rev>` | signed transaction bytes | prove_invalidation |
//!
//! `EvidenceBundle.state.height` is the ledger version and `state.commitment`
//! is [`COMMITMENT_LATEST`] or [`COMMITMENT_FINALIZED`]. Missing or malformed
//! items fail with `StaleEvidence`; see `tests/common/mod.rs` for a complete bundle.
//!
//! ```
//! use oic_adapter_aptos::evidence::account_key;
//! assert_eq!(account_key(&[0xab; 32]), format!("account:0x{}", "ab".repeat(32)));
//! ```

use oic_domain_types::{Bytes, EvidenceBundle, OicError, OicResult};
use serde::{de::DeserializeOwned, Deserialize, Serialize};

/// Key of the 1-byte chain id the node reports.
pub const KEY_CHAIN_ID: &str = "chain_id";
/// Key of the ledger timestamp, in seconds, that expiration is measured from.
pub const KEY_LEDGER_TIMESTAMP: &str = "ledger_timestamp";
/// Key of the u64 gas unit price, in octas, the builder offers.
pub const KEY_GAS_UNIT_PRICE: &str = "gas_unit_price";
/// Key of the u64 maximum gas units the builder allows.
pub const KEY_MAX_GAS_AMOUNT: &str = "max_gas_amount";

/// Head view; never used to finalize.
pub const COMMITMENT_LATEST: &str = "latest";
/// Committed by the validator quorum: final on Aptos.
pub const COMMITMENT_FINALIZED: &str = "finalized";

/// `account:<0xaddr>`.
pub fn account_key(addr: &[u8; 32]) -> String {
    format!("account:0x{}", hex::encode(addr))
}

/// `tx:<0xhash>`.
pub fn tx_key(hash: &[u8; 32]) -> String {
    format!("tx:0x{}", hex::encode(hash))
}

/// `signed_tx:<candidate_id>:<rev>`.
pub fn signed_tx_key(candidate_id: &str, revision: u32) -> String {
    format!("signed_tx:{candidate_id}:{revision}")
}

/// On-chain `0x1::account::Account` fields the adapter needs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountEvidence {
    /// The next sequence number the account accepts.
    pub sequence_number: u64,
    /// 32-byte authentication key; differs from the address after a key rotation.
    pub authentication_key: Bytes,
}

/// Result of looking a transaction hash up at the evidence ledger version.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TxLookup {
    /// No such transaction is committed at the evidence ledger version.
    NotFound,
    /// The transaction is committed (successfully or not).
    Committed(TxObservation),
}

/// A committed transaction's outcome.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxObservation {
    /// Ledger version the transaction was committed at.
    pub version: u64,
    /// Hash of the block that contains it.
    pub block_hash: Bytes,
    /// `vm_status == "Executed successfully"`. A failed transaction still
    /// consumes its sequence number and charges gas but moves no funds.
    pub success: bool,
    /// Gas units used.
    pub gas_used: u64,
    /// Octas charged per gas unit.
    pub gas_unit_price: u64,
    /// Octas refunded for freed storage (`storage_fee_refund_octas` of the
    /// transaction's `FeeStatement`), paid back to the fee payer; the net
    /// fee is `gas_used * gas_unit_price - storage_refund`, never below 0.
    #[serde(default)]
    pub storage_refund: u64,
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
