//! Evidence item keys and value formats the Cosmos adapter reads.
//!
//! An evidence source (a validating node or the development simulator)
//! fills an `EvidenceBundle` with these items; the adapter never fetches
//! anything itself. Integers are 8-byte (u64) or 16-byte (u128) big-endian.
//! Structs are canonical CBOR (`oic-canonical-encoding`). Addresses in keys
//! are the bech32 form; transaction hashes are uppercase hex, as CometBFT
//! prints them.
//!
//! | Key | Value | Read by |
//! |---|---|---|
//! | `chain_id` | UTF-8 chain id; must equal the profile binding's `chain_id` | every call |
//! | `account:<bech32>` | canonical [`AccountEvidence`] | build, verify |
//! | `gas_limit` | u64 BE gas limit the builder writes into `Fee` | build |
//! | `fee_amount` | u128 BE fee, in the native denom, the builder offers | build |
//! | `tx:<HASH>` | canonical [`TxLookup`] | observe, prove_invalidation |
//! | `signed_tx:<candidate_id>:<rev>` | `TxRaw` bytes of a possibly issued candidate | prove_invalidation |
//!
//! `EvidenceBundle.state.height` is the block height and `state.commitment`
//! is [`COMMITMENT_LATEST`] or [`COMMITMENT_FINALIZED`].
//!
//! Missing or malformed items fail with `StaleEvidence`:
//!
//! ```
//! use oic_adapter_cosmos::evidence::{get_u64, KEY_GAS_LIMIT};
//! use oic_domain_types::*;
//! let ev = EvidenceBundle {
//!     chain_profile_id: ChainProfileId::unchecked("p"), network_id: NetworkId::unchecked("n"),
//!     state: StateReference { height: 1, hash: Bytes(vec![]), commitment: "finalized".into() },
//!     sources: vec![], trust_level: EvidenceTrustLevel::DevelopmentSimulator,
//!     observed_at: UnixSeconds(0), max_staleness_seconds: 0, verifier_version: String::new(),
//!     items: Default::default(), attestations: vec![],
//! };
//! assert_eq!(get_u64(&ev, KEY_GAS_LIMIT).unwrap_err().code, ErrorCode::StaleEvidence);
//! ```

use oic_domain_types::{Amount, Bytes, EvidenceBundle, OicError, OicResult};
use serde::{de::DeserializeOwned, Deserialize, Serialize};

/// Key of the UTF-8 chain id the node reports.
pub const KEY_CHAIN_ID: &str = "chain_id";
/// Key of the u64 BE gas limit the builder writes into `Fee`.
pub const KEY_GAS_LIMIT: &str = "gas_limit";
/// Key of the u128 BE fee, in the native denom, the builder offers.
pub const KEY_FEE_AMOUNT: &str = "fee_amount";

/// Head view of the chain; never used to finalize.
pub const COMMITMENT_LATEST: &str = "latest";
/// Committed and final under CometBFT; the only accepted finality commitment.
pub const COMMITMENT_FINALIZED: &str = "finalized";

/// `account:<bech32>`.
pub fn account_key(bech32: &str) -> String {
    format!("account:{bech32}")
}

/// `tx:<HASH>` with an uppercase hex hash.
pub fn tx_key(hash: &[u8; 32]) -> String {
    format!("tx:{}", hex::encode_upper(hash))
}

/// `signed_tx:<candidate_id>:<rev>`.
pub fn signed_tx_key(candidate_id: &str, revision: u32) -> String {
    format!("signed_tx:{candidate_id}:{revision}")
}

/// `x/auth` account state at the evidence height.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountEvidence {
    /// `x/auth` account number; signed into the `SignDoc`.
    pub account_number: u64,
    /// Next sequence the chain will accept from this account.
    pub sequence: u64,
    /// Native-denom balance, for display and funding checks only.
    pub balance: Amount,
}

/// Result of looking a transaction hash up at the evidence height.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TxLookup {
    /// The node's tx index has no such transaction up to `state.height`.
    NotFound,
    /// Committed in a block (successfully or not).
    Committed(TxObservation),
}

/// A committed transaction's result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxObservation {
    /// Block height the transaction was committed in.
    pub height: u64,
    /// Hash of that block.
    pub block_hash: Bytes,
    /// ABCI result code; 0 is success. A non-zero code still consumes the
    /// sequence and the fee, but moves no funds.
    pub code: u32,
    /// Gas the transaction used.
    pub gas_used: u64,
    /// Fee charged, in the native denom.
    pub fee_paid: Amount,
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

/// Item `key` as a big-endian u128.
pub fn get_u128(ev: &EvidenceBundle, key: &str) -> OicResult<u128> {
    let b: [u8; 16] = get_item(ev, key)?.try_into().map_err(|_| OicError::stale_evidence(format!("evidence item `{key}` must be 16 bytes")))?;
    Ok(u128::from_be_bytes(b))
}

/// Item `key` decoded from canonical CBOR.
pub fn get_canonical<T: DeserializeOwned>(ev: &EvidenceBundle, key: &str) -> OicResult<T> {
    oic_canonical_encoding::from_canonical_bytes(get_item(ev, key)?)
        .map_err(|e| OicError::stale_evidence(format!("evidence item `{key}` is not canonical: {}", e.detail)))
}
