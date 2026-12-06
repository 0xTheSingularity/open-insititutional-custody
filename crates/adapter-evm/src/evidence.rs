//! Evidence item keys and value formats understood by the EVM adapter.
//!
//! All hex in keys is lowercase, without a `0x` prefix.
//!
//! | key                               | value                                                    |
//! |-----------------------------------|----------------------------------------------------------|
//! | `chain_id`                        | 8-byte big-endian chain id                                |
//! | `genesis_hash`                    | 32-byte hash of block 0                                   |
//! | `nonce:<sender hex>`              | 8-byte big-endian next account nonce at evidence block   |
//! | `base_fee`                        | 16-byte big-endian base fee per gas                       |
//! | `priority_fee`                    | 16-byte big-endian priority fee per gas                   |
//! | `gas_estimate`                    | canonical [`GasEstimate`] for the exact call being built  |
//! | `l1_fee_params`                   | canonical [`L1FeeParams`] (OP Stack fee model only)       |
//! | `code:<address hex>`              | 32-byte keccak256 of the account code at evidence block   |
//! | `storage:<contract hex>:<slot hex>` | 32-byte storage word at evidence block                  |
//! | `tx:<tx hash hex>`                | canonical bytes of [`TxObservation`]                      |
//! | `signed_tx:<candidate_id>:<rev>`  | signed transaction bytes for a possibly-issued candidate  |
//!
//! How a source fills a bundle for one transfer: read `chain_id` and the
//! hash of block 0 once; at the view block read the base fee, the priority
//! fee, `nonce:` and `code:` of the sender, run `eth_estimateGas` for the
//! exact `(from, to, value, data)` the adapter will build and store it as
//! [`GasEstimate`]; for an ERC-20 add `code:` of the contract and the
//! [`EIP1967_IMPLEMENTATION_SLOT`] and [`EIP1967_BEACON_SLOT`] storage words.
//! `services/chain-rpc/src/evm.rs` (`EvmRpcClient::build_evidence`) and
//! `crates/chain-simulator/src/evm.rs` are the two producers in this
//! repository.

use crate::address::Address;
use oic_domain_types::{Amount, Bytes, EvidenceBundle, OicError, OicResult};
use serde::{Deserialize, Serialize};

pub const KEY_CHAIN_ID: &str = "chain_id";
pub const KEY_BASE_FEE: &str = "base_fee";
pub const KEY_PRIORITY_FEE: &str = "priority_fee";
pub const KEY_GENESIS_HASH: &str = "genesis_hash";
pub const KEY_GAS_ESTIMATE: &str = "gas_estimate";
pub const KEY_L1_FEE_PARAMS: &str = "l1_fee_params";

/// EIP-1967 implementation slot: `keccak256("eip1967.proxy.implementation") - 1`.
pub const EIP1967_IMPLEMENTATION_SLOT: [u8; 32] = [
    0x36, 0x08, 0x94, 0xa1, 0x3b, 0xa1, 0xa3, 0x21, 0x06, 0x67, 0xc8, 0x28, 0x49, 0x2d, 0xb9, 0x8d, 0xca, 0x3e, 0x20, 0x76, 0xcc, 0x37,
    0x35, 0xa9, 0x20, 0xa3, 0xca, 0x50, 0x5d, 0x38, 0x2b, 0xbc,
];
/// EIP-1967 beacon slot: `keccak256("eip1967.proxy.beacon") - 1`.
pub const EIP1967_BEACON_SLOT: [u8; 32] = [
    0xa3, 0xf0, 0xad, 0x74, 0xe5, 0x42, 0x3a, 0xeb, 0xfd, 0x80, 0xd3, 0xef, 0x43, 0x46, 0x57, 0x83, 0x35, 0xa9, 0xa7, 0x2a, 0xea, 0xee,
    0x59, 0xff, 0x6c, 0xb3, 0x58, 0x2b, 0x35, 0x13, 0x3d, 0x50,
];

/// keccak256 of empty code: an account with this code hash has no code.
pub const EMPTY_CODE_HASH: [u8; 32] = [
    0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7, 0x03, 0xc0, 0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82,
    0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85, 0xa4, 0x70,
];

pub fn nonce_key(sender: &Address) -> String {
    format!("nonce:{}", hex::encode(sender))
}

pub fn code_key(contract: &Address) -> String {
    format!("code:{}", hex::encode(contract))
}

/// Key of one storage word of `contract`, such as
/// `storage_key(&token, &EIP1967_IMPLEMENTATION_SLOT)`. Read it back with
/// [`get_hash`]; an absent item is missing evidence, not a zero word.
pub fn storage_key(contract: &Address, slot: &[u8; 32]) -> String {
    format!("storage:{}:{}", hex::encode(contract), hex::encode(slot))
}

pub fn tx_key(hash: &[u8; 32]) -> String {
    format!("tx:{}", hex::encode(hash))
}

pub fn signed_tx_key(candidate_id: &str, revision: u32) -> String {
    format!("signed_tx:{candidate_id}:{revision}")
}

/// Gas used by one call at the evidence block, as `eth_estimateGas` reports
/// it, bound to the exact call so the adapter can check it describes the
/// transaction being built (RFC 0001 §9.2 "Estimate gas using evidence").
///
/// How to use it: a source runs the estimate for `(from, to, value, data)`
/// of the transfer and inserts the result under [`KEY_GAS_ESTIMATE`]. The
/// adapter refuses a candidate whose call differs from the estimated one,
/// whose gas limit is below `gas`, or whose gas limit exceeds
/// `crate::gas_limit_for_estimate(gas)`. A call that reverts during
/// estimation has no estimate, and the source omits the item. Test:
/// `gas_limit_is_bound_to_the_estimated_call` in `tests/adapter.rs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GasEstimate {
    pub from: Bytes,
    pub to: Bytes,
    pub value: Amount,
    pub data: Bytes,
    pub gas: u64,
}

/// OP Stack L1 data-fee parameters read from the `GasPriceOracle` predeploy
/// at the evidence block (`l1BaseFee()`, `baseFeeScalar()`, `blobBaseFee()`,
/// `blobBaseFeeScalar()`).
///
/// Required under [`KEY_L1_FEE_PARAMS`] when the profile's network binding
/// uses `EvmFeeModel::OpStack`; the adapter derives the worst-case L1 data
/// fee from them with `crate::l1_data_fee_cap`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct L1FeeParams {
    pub l1_base_fee: Amount,
    pub base_fee_scalar: u32,
    pub blob_base_fee: Amount,
    pub blob_base_fee_scalar: u32,
}

/// Receipt-level observation of one transaction hash at the evidence block.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxObservation {
    pub included: bool,
    pub block_height: u64,
    pub block_hash: Bytes,
    pub success: bool,
    pub gas_used: u64,
    pub effective_gas_price: Amount,
    /// L1 data fee charged on an OP Stack chain (receipt `l1Fee`); zero on L1.
    pub l1_fee: Amount,
    /// Blocks on the canonical chain from the inclusion block to the evidence head, inclusive.
    pub confirmations: u64,
    /// When `included == false`: hash of the *other* transaction that consumed this sender/nonce.
    pub nonce_consumed_by: Option<Bytes>,
}

pub fn get_item<'a>(ev: &'a EvidenceBundle, key: &str) -> OicResult<&'a [u8]> {
    ev.items
        .get(key)
        .map(|b| b.as_slice())
        .ok_or_else(|| OicError::stale_evidence(format!("required evidence item `{key}` is missing")))
}

fn fixed<const N: usize>(ev: &EvidenceBundle, key: &str) -> OicResult<[u8; N]> {
    get_item(ev, key)?
        .try_into()
        .map_err(|_| OicError::stale_evidence(format!("evidence item `{key}` must be {N} bytes")))
}

pub fn get_u64(ev: &EvidenceBundle, key: &str) -> OicResult<u64> {
    Ok(u64::from_be_bytes(fixed::<8>(ev, key)?))
}

pub fn get_u128(ev: &EvidenceBundle, key: &str) -> OicResult<u128> {
    Ok(u128::from_be_bytes(fixed::<16>(ev, key)?))
}

pub fn get_hash(ev: &EvidenceBundle, key: &str) -> OicResult<[u8; 32]> {
    fixed::<32>(ev, key)
}

/// Read the [`GasEstimate`]; `StaleEvidence` when missing or not canonical.
pub fn get_gas_estimate(ev: &EvidenceBundle) -> OicResult<GasEstimate> {
    let raw = get_item(ev, KEY_GAS_ESTIMATE)?;
    oic_canonical_encoding::from_canonical_bytes(raw)
        .map_err(|e| OicError::stale_evidence(format!("evidence item `{KEY_GAS_ESTIMATE}` is not a canonical GasEstimate: {}", e.detail)))
}

/// Read the [`L1FeeParams`]; `StaleEvidence` when missing or not canonical.
pub fn get_l1_fee_params(ev: &EvidenceBundle) -> OicResult<L1FeeParams> {
    let raw = get_item(ev, KEY_L1_FEE_PARAMS)?;
    oic_canonical_encoding::from_canonical_bytes(raw)
        .map_err(|e| OicError::stale_evidence(format!("evidence item `{KEY_L1_FEE_PARAMS}` is not canonical L1FeeParams: {}", e.detail)))
}

pub fn get_tx_observation(ev: &EvidenceBundle, hash: &[u8; 32]) -> OicResult<TxObservation> {
    let key = tx_key(hash);
    let raw = get_item(ev, &key)?;
    let obs: TxObservation = oic_canonical_encoding::from_canonical_bytes(raw)
        .map_err(|e| OicError::stale_evidence(format!("evidence item `{key}` is not a canonical TxObservation: {}", e.detail)))?;
    if obs.included && obs.block_hash.len() != 32 {
        return Err(OicError::stale_evidence(format!("evidence item `{key}` block_hash must be 32 bytes")));
    }
    if let Some(other) = &obs.nonce_consumed_by {
        if other.len() != 32 {
            return Err(OicError::stale_evidence(format!("evidence item `{key}` nonce_consumed_by must be 32 bytes")));
        }
    }
    Ok(obs)
}
