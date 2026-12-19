//! # oic-adapter-evm
//!
//! EVM chain adapter for Open Institutional Custody (RFC 0001 §8, §9).
//!
//! Supported: EIP-1559 type-2 transactions (build, decode, verify, assemble)
//! and, only when the profile enables `"eip155-legacy"`, decode/verify/assemble
//! of EIP-155 legacy transactions. Semantics: native transfers and ERC-20
//! `transfer(address,uint256)` to a registered `Standard` contract instance.
//! Everything else fails with `UnsupportedCapability`.
//!
//! The adapter is pure: no I/O, no clock. All chain state arrives through
//! `EvidenceBundle` items described in [`evidence`].
//!
//! ## How to use it
//!
//! 1. Enrol a `ChainProfile` with `adapter_id = "evm"`,
//!    `accepted_versions = ["eip1559-type2"]` (add `"eip155-legacy"` only to
//!    verify legacy transactions), and `network_binding` from
//!    [`network_binding`] with the chain id, the genesis hash and an
//!    [`EvmFeeModel`].
//! 2. Fill an evidence bundle as the [`evidence`] table describes;
//!    `services/chain-rpc` does it against a node and
//!    `crates/chain-simulator` does it from simulated state.
//! 3. Call [`EvmAdapter`] through `oic_adapter_api::ChainAdapter`:
//!    `build_candidate`, then on each signer `verify_candidate` and
//!    `signing_payloads`, then `assemble_signed_transaction` with one 65-byte
//!    `r || s || v` signature. For a stuck transaction use
//!    `build_fee_replacement` (same nonce, fees bumped by at least 10%).
//! 4. Observe with `observe`; on OP Stack and Arbitrum its `l2_settlement`
//!    field reports L1 settlement next to L2 inclusion ([`l2_settlement`]).
//!
//! `tests/adapter.rs` covers each step and each refusal by name;
//! `tests/differential.rs` checks encodings, digests and signer recovery
//! against `alloy`.

pub mod address;
pub mod calldata;
pub mod evidence;
pub mod rlp;
pub mod spot;
pub mod tx;

use address::{address_from_public_key, address_from_uncompressed, eip55, keccak256, Address};
use evidence::*;
use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
use oic_adapter_api::*;
use oic_domain_types::*;
use serde::Serialize;
use tx::{Eip1559Tx, EvmTx, RawSignature};

/// `ChainProfile.adapter_id` and `Candidate.adapter_id` of this adapter; a
/// profile with any other id is refused with `ScopeMismatch`.
pub const ADAPTER_ID: &str = "evm";
/// Crate version, reported in the manifest and in every candidate.
pub const ADAPTER_VERSION: &str = env!("CARGO_PKG_VERSION");
/// Identity of the pinned verification code; its SHA-256 is `verifier_build_hash`.
pub const VERIFIER_BUILD_ID: &str =
    concat!("oic-adapter-evm/", env!("CARGO_PKG_VERSION"), "/verifier/strict-rlp-eip1559-erc20transfer-genesis-gasestimate-l1fee-operatorfee-proxies-allowances-cancel-permit2-loupe-v5");

/// `ChainProfile.accepted_versions` strings understood by this adapter.
///
///
/// Enable it in a profile to build and verify EIP-1559 transactions; building
/// requires it.
pub const VERSION_TYPE2: &str = "eip1559-type2";
/// Enable it in a profile to decode, verify and assemble EIP-155 legacy
/// transactions; the builder never produces them. Test:
/// `legacy_gated_by_profile`.
pub const VERSION_LEGACY: &str = "eip155-legacy";

/// `NativeSigningPayload` context for the digest of a type-2 transaction.
pub const SIGNING_CONTEXT_TYPE2: &str = "evm-type2-eip1559";
/// `NativeSigningPayload` context for the digest of a legacy transaction.
pub const SIGNING_CONTEXT_LEGACY: &str = "evm-legacy-eip155";

/// Replacement rule reported in the manifest and in
/// `ChainAdapter::validity_constraints`: EVM transactions never expire, so a
/// candidate's `(sender, nonce)` stays reserved until that nonce is consumed
/// under the profile's finality.
pub const REPLACEMENT_RULE: &str =
    "EIP-1559 EOA transactions do not expire; replacement shares (sender, nonce); exposure retained until nonce consumed under profile finality";

/// floor(n / 2) for the secp256k1 group order n. Signatures with s above this are rejected (EIP-2).
pub const SECP256K1_HALF_ORDER: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4,
    0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa0,
];

/// `SHA256(VERIFIER_BUILD_ID)`.
pub fn verifier_build_hash() -> Hash32 {
    oic_canonical_encoding::sha256(VERIFIER_BUILD_ID.as_bytes())
}

/// Canonically-encoded `native_detail` of a decoded EVM operation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct EvmNativeDetail {
    /// [`VERSION_TYPE2`] or [`VERSION_LEGACY`].
    pub tx_type: String,
    /// Chain id signed into the transaction.
    pub chain_id: u64,
    /// Sender nonce the transaction consumes.
    pub nonce: u64,
    /// Priority fee per gas (legacy: the gas price).
    pub max_priority_fee_per_gas: Amount,
    /// Fee cap per gas (legacy: the gas price).
    pub max_fee_per_gas: Amount,
    /// Gas limit, bound to the evidence gas estimate.
    pub gas_limit: u64,
    /// Call target: the recipient for a native transfer, the token contract for
    /// an ERC-20 transfer.
    pub to: Bytes,
    /// Wei sent with the call; zero for an ERC-20 transfer.
    pub value: Amount,
    /// 4-byte calldata selector, `None` for a native transfer.
    pub selector: Option<Bytes>,
    /// Keccak-256 digest the key signs.
    pub signing_digest: Hash32,
}

/// The EVM adapter. Stateless.
///
///
/// How to use it: `EvmAdapter` (or `EvmAdapter::new()`) is the whole adapter;
/// call it through [`oic_adapter_api::ChainAdapter`]. Enrol a profile with
/// `adapter_id = "evm"`, `accepted_versions` containing [`VERSION_TYPE2`], and
/// `network_binding` from [`network_binding`]; give it evidence as described
/// in [`evidence`]. Keys must use `EcdsaSecp256k1Keccak256Prehashed`.
///
/// It builds only native transfers and ERC-20 `transfer` to a registered
/// `Standard` token and refuses everything else with `UnsupportedCapability`
/// (other calldata, contract creation, access lists, blob and set-code
/// transactions, proxies, senders with code, outstanding allowances). Tests:
/// `native_build_verify_sign_round_trip` and `erc20_build_verify_round_trip`
/// in `tests/adapter.rs`; `tests/differential.rs` checks digests and
/// signatures against `alloy`.
#[derive(Clone, Copy, Debug, Default)]
pub struct EvmAdapter;

impl EvmAdapter {
    /// Same as `EvmAdapter` or `EvmAdapter::default()`.
    pub fn new() -> Self {
        EvmAdapter
    }
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

/// How a network charges fees beyond `gas_used * effective_gas_price`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, serde::Deserialize)]
pub enum EvmFeeModel {
    /// Execution gas only (Ethereum L1 and chains without a data fee).
    L1,
    /// OP Stack (Ecotone and later): an L1 data fee is charged on top of
    /// execution gas, priced by the `GasPriceOracle` predeploy. Evidence
    /// must carry `l1_fee_params`.
    OpStack,
    /// Arbitrum Nitro: the L1 data cost is charged as extra L2 gas units
    /// inside `gas_used` (NodeInterface `gasEstimateL1Component` reports
    /// them), and `eth_estimateGas` already includes them. The worst-case
    /// fee is therefore `gas_limit * max_fee_per_gas` with no separate L1
    /// term, and [`l2_settlement`] applies as on OP Stack. If the L1 price
    /// rises past the gas limit's 20% headroom before inclusion, the
    /// sequencer rejects the transaction (no fee is charged); rebuild it
    /// from fresh evidence.
    ///
    /// Verify: `cargo test -p oic-adapter-evm --test adapter fee_estimation_arbitrum`.
    Arbitrum,
}

/// What `ChainProfile.network_binding` holds for an EVM profile: the chain id
/// together with the genesis block hash and the fee model (RFC 0001 §9.2
/// "Bind the configured network/chain ID and trusted checkpoint/genesis
/// profile").
///
/// How to use it: enroll a profile with
/// `network_binding: network_binding(chain_id, genesis_hash, EvmFeeModel::L1)?`
/// where `genesis_hash` is the hash of block 0 read from a node you trust.
/// Every evidence bundle must then carry matching `chain_id` and
/// `genesis_hash` items; `identify_network`, `build_candidate` and
/// `verify_candidate` refuse a mismatch with `ScopeMismatch`. A chain id alone
/// is not accepted: two networks can share one (forks, local test chains).
///
/// ```
/// use oic_adapter_evm::{network_binding, network_binding_from_bytes, EvmFeeModel};
/// let b = network_binding(1, [0xd4; 32], EvmFeeModel::L1).unwrap();
/// let decoded = network_binding_from_bytes(b.as_slice()).unwrap();
/// assert_eq!((decoded.chain_id, decoded.fee_model), (1, EvmFeeModel::L1));
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct EvmNetworkBinding {
    /// EIP-155 chain id every transaction must sign.
    pub chain_id: u64,
    /// Hash of block 0; evidence must report the same `genesis_hash`.
    pub genesis_hash: Hash32,
    /// Fee model used for the worst-case fee.
    pub fee_model: EvmFeeModel,
}

/// Canonical `ChainProfile.network_binding` bytes for an EVM network; see
/// [`EvmNetworkBinding`].
pub fn network_binding(chain_id: u64, genesis_hash: [u8; 32], fee_model: EvmFeeModel) -> OicResult<Bytes> {
    Ok(Bytes(oic_canonical_encoding::canonical_bytes(&EvmNetworkBinding { chain_id, genesis_hash: Hash32(genesis_hash), fee_model })?))
}

/// Decode `ChainProfile.network_binding`; `ScopeMismatch` unless it is the
/// canonical encoding of an [`EvmNetworkBinding`].
pub fn network_binding_from_bytes(b: &[u8]) -> OicResult<EvmNetworkBinding> {
    let nb: EvmNetworkBinding = oic_canonical_encoding::from_canonical_bytes(b)
        .map_err(|e| OicError::scope(format!("EVM profile network_binding is not a canonical EvmNetworkBinding: {}", e.detail)))?;
    Ok(nb)
}

/// The profile's decoded [`EvmNetworkBinding`].
pub fn network_binding_from_profile(profile: &ChainProfile) -> OicResult<EvmNetworkBinding> {
    network_binding_from_bytes(profile.network_binding.as_slice())
}

/// Evidence must name the profile's chain id and genesis hash.
fn check_network_evidence(binding: &EvmNetworkBinding, evidence: &EvidenceBundle) -> OicResult<()> {
    let observed = get_u64(evidence, KEY_CHAIN_ID)?;
    if observed != binding.chain_id {
        return Err(OicError::scope(format!("evidence chain_id {observed} does not match profile chain_id {}", binding.chain_id)));
    }
    if get_hash(evidence, KEY_GENESIS_HASH)? != binding.genesis_hash.0 {
        return Err(OicError::scope("evidence genesis hash does not match the profile network binding"));
    }
    Ok(())
}

/// Headroom added to an evidence gas estimate: the built gas limit is
/// `estimate + ceil(estimate * GAS_LIMIT_MARGIN_PERCENT / 100)`.
pub const GAS_LIMIT_MARGIN_PERCENT: u64 = 20;
/// Intrinsic gas of any transaction; no estimate below it is credible.
pub const INTRINSIC_GAS: u64 = 21_000;

/// Gas limit the builder sets for an evidence estimate, and the most the
/// verifier accepts for it. `None` on overflow.
///
/// ```
/// assert_eq!(oic_adapter_evm::gas_limit_for_estimate(51_000), Some(61_200));
/// assert_eq!(oic_adapter_evm::gas_limit_for_estimate(21_001), Some(25_202));
/// ```
pub fn gas_limit_for_estimate(estimate: u64) -> Option<u64> {
    estimate.checked_add(estimate.checked_mul(GAS_LIMIT_MARGIN_PERCENT)?.div_ceil(100))
}

/// Check the evidence gas estimate describes exactly this call and return
/// its gas.
fn check_gas_estimate(tx: &EvmTx, sender: &Address, evidence: &EvidenceBundle) -> OicResult<u64> {
    let est = get_gas_estimate(evidence)?;
    if est.from.as_slice() != sender || est.to.as_slice() != tx.to() || est.value.0 != tx.value() || est.data.as_slice() != tx.data() {
        return Err(OicError::unverifiable("evidence gas estimate is for a different call than this transaction"));
    }
    if est.gas < INTRINSIC_GAS {
        return Err(OicError::stale_evidence(format!("evidence gas estimate {} is below intrinsic gas {INTRINSIC_GAS}", est.gas)));
    }
    let cap = gas_limit_for_estimate(est.gas).ok_or_else(|| OicError::unverifiable("gas estimate overflows"))?;
    if tx.gas_limit() < est.gas {
        return Err(OicError::unverifiable(format!("gas_limit {} is below the evidence estimate {}", tx.gas_limit(), est.gas)));
    }
    if tx.gas_limit() > cap {
        return Err(OicError::budget(format!(
            "gas_limit {} exceeds the evidence estimate {} plus {GAS_LIMIT_MARGIN_PERCENT}% ({cap})",
            tx.gas_limit(),
            est.gas
        )));
    }
    Ok(est.gas)
}

/// Upper bound, in bytes, on the transaction size the OP Stack data fee is
/// charged for: the signed encoding adds at most `y_parity` (1), `r` and `s`
/// (33 each) and 2 list-header bytes to the unsigned encoding, and Fjord
/// charges at least 100 bytes.
fn signed_size_bound(tx: &EvmTx) -> u128 {
    (tx.encode_unsigned().len() as u128 + 69).max(100)
}

/// Worst-case L1 data fee of `tx` under the profile's fee model, in wei;
/// zero for [`EvmFeeModel::L1`] and [`EvmFeeModel::Arbitrum`] (Arbitrum
/// charges its L1 component as gas inside the gas limit).
///
/// What it is for: on an OP Stack chain the sender pays an L1 data fee on
/// top of `gas_used * effective_gas_price`, so the worst-case fee the
/// adapter reports (and the intent's `max_network_fee_base_units` must
/// cover) is `gas_limit * max_fee_per_gas + l1_data_fee_cap(..)`.
///
/// How it is computed for [`EvmFeeModel::OpStack`]: with `size` an upper
/// bound on the signed size in bytes and both L1 prices from
/// `l1_fee_params` doubled (the same headroom `max_fee_per_gas` gives the L2
/// base fee),
/// `ceil(size * (16 * base_fee_scalar * l1_base_fee + blob_base_fee_scalar * blob_base_fee) / 1e6)`.
/// This bounds both oracle formulas: Ecotone charges
/// `calldata_gas * (...) / 16e6` with `calldata_gas <= 16 * size`, and Fjord
/// charges `estimated_size * (...) / 1e6` with a FastLZ-based
/// `estimated_size <= size`.
///
/// Limits, stated so callers do not over-trust it: the data fee has no
/// on-chain cap, so an L1 price spike past twice the evidence price can
/// still charge more, which reconciliation records from the receipt `l1Fee`
/// (`TxObservation::l1_fee`). The OP Stack operator fee is a separate
/// component; see [`operator_fee_cap`].
///
/// Errors: `StaleEvidence` when `l1_fee_params` is missing or not canonical,
/// `UnverifiableTransaction` on overflow. Test:
/// `op_stack_profile_adds_l1_data_fee_cap` in `tests/adapter.rs`.
pub fn l1_data_fee_cap(binding: &EvmNetworkBinding, tx: &EvmTx, evidence: &EvidenceBundle) -> OicResult<u128> {
    match binding.fee_model {
        EvmFeeModel::L1 | EvmFeeModel::Arbitrum => Ok(0),
        EvmFeeModel::OpStack => {
            let p = get_l1_fee_params(evidence)?;
            let over = || OicError::unverifiable("L1 data fee bound overflows u128");
            let base = (16 * u128::from(p.base_fee_scalar)).checked_mul(p.l1_base_fee.0.checked_mul(2).ok_or_else(over)?).ok_or_else(over)?;
            let blob = u128::from(p.blob_base_fee_scalar).checked_mul(p.blob_base_fee.0.checked_mul(2).ok_or_else(over)?).ok_or_else(over)?;
            let weighted = base.checked_add(blob).ok_or_else(over)?;
            Ok(signed_size_bound(tx).checked_mul(weighted).ok_or_else(over)?.div_ceil(1_000_000))
        }
    }
}

/// Worst-case OP Stack operator fee of `tx`, in wei; zero for
/// [`EvmFeeModel::L1`] and [`EvmFeeModel::Arbitrum`].
///
/// What it is for: from Isthmus on, an OP Stack chain charges the sender an
/// operator fee on top of execution gas and the L1 data fee, and it charges
/// the worst case on the transaction's gas limit before execution. This
/// function returns that worst case so `max_native_fee` covers it.
///
/// How it works: `l1_fee_params.operator_fee` is the oracle's
/// `getOperatorFee(operator_fee_gas)` at the evidence block. Both the
/// Isthmus and the Jovian formula grow with gas, so the value for any
/// `operator_fee_gas >= gas_limit` bounds the fee of `tx`; the adapter
/// returns it unchanged.
///
/// Refusals: `StaleEvidence` when `l1_fee_params` is missing or its
/// `operator_fee_gas` is below the transaction's gas limit (the oracle was
/// asked about a smaller transaction). Limit: the scalar and constant are
/// SystemConfig parameters the chain operator can raise after the evidence
/// was read; the bound holds only for the parameters in force at the
/// evidence block. Test: `op_stack_profile_adds_operator_fee_cap`.
pub fn operator_fee_cap(binding: &EvmNetworkBinding, tx: &EvmTx, evidence: &EvidenceBundle) -> OicResult<u128> {
    match binding.fee_model {
        EvmFeeModel::L1 | EvmFeeModel::Arbitrum => Ok(0),
        EvmFeeModel::OpStack => {
            let p = get_l1_fee_params(evidence)?;
            if p.operator_fee_gas < tx.gas_limit() {
                return Err(OicError::stale_evidence(format!(
                    "operator fee evidence is for {} gas, below the transaction gas limit {}",
                    p.operator_fee_gas,
                    tx.gas_limit()
                )));
            }
            Ok(p.operator_fee.0)
        }
    }
}

/// Worst-case native fee: execution gas plus any L1 data fee and operator fee.
fn max_native_fee(binding: &EvmNetworkBinding, tx: &EvmTx, evidence: &EvidenceBundle) -> OicResult<u128> {
    let l1 = l1_data_fee_cap(binding, tx, evidence)?;
    let operator = operator_fee_cap(binding, tx, evidence)?;
    tx.max_fee()?
        .checked_add(l1)
        .and_then(|f| f.checked_add(operator))
        .ok_or_else(|| OicError::unverifiable("worst-case native fee overflows u128"))
}

/// L1 settlement of an included transaction on an OP Stack or Arbitrum
/// profile (RFC 0001 §9.4 "L2 inclusion versus L1 settlement as distinct
/// fields"); `None` on an [`EvmFeeModel::L1`] profile, where inclusion and
/// settlement are one chain.
///
/// `observe` reports the same value in the `l2_settlement` field of its
/// `Included` and `Finalized` observations, so callers normally read it
/// there. Evidence for the transaction (`tx:<hash>`) on an L2 profile must
/// also carry `l2_safety_heads` (the live client adds it to every
/// transaction view on those profiles). On OP Stack and Arbitrum Nitro the
/// node's `finalized` tag is itself the L1-finalized head, so `Finalized`
/// from `finalized`-commitment evidence always comes with `FinalizedOnL1`;
/// the extra information is the `SafeOnL1` stage in between.
///
/// Errors: `StaleEvidence` when the `tx:` or `l2_safety_heads` item is
/// missing, when the transaction is not included, or when the heads are
/// inconsistent (`finalized > safe`, or `safe` above the evidence state).
/// Test: `l2_settlement_separates_inclusion_from_l1_settlement`.
pub fn l2_settlement(profile: &ChainProfile, tx_hash: &[u8; 32], evidence: &EvidenceBundle) -> OicResult<Option<L2Settlement>> {
    check_evidence_scope(profile, evidence, None)?;
    let obs = get_tx_observation(evidence, tx_hash)?;
    if !obs.included {
        return Err(OicError::stale_evidence("transaction is not included; it has no settlement level"));
    }
    settlement_of(profile, obs.block_height, evidence)
}

/// Settlement level of an inclusion at `block_height`, from the evidence's
/// `l2_safety_heads`; `None` on an L1 profile.
fn settlement_of(profile: &ChainProfile, block_height: u64, evidence: &EvidenceBundle) -> OicResult<Option<L2Settlement>> {
    if network_binding_from_profile(profile)?.fee_model == EvmFeeModel::L1 {
        return Ok(None);
    }
    let heads = get_l2_safety_heads(evidence)?;
    if heads.finalized_height > heads.safe_height || heads.safe_height > evidence.state.height {
        return Err(OicError::stale_evidence("l2_safety_heads are inconsistent with each other or with the evidence state"));
    }
    Ok(Some(if block_height <= heads.finalized_height {
        L2Settlement::FinalizedOnL1
    } else if block_height <= heads.safe_height {
        L2Settlement::SafeOnL1
    } else {
        L2Settlement::UnsafeL2
    }))
}

/// The `(to, value, data)` of the call this adapter builds for a transfer.
///
/// Evidence sources use it to ask the node for the gas estimate of exactly
/// the call `build_candidate` will produce: native transfers call the
/// recipient with the amount as value; ERC-20 transfers call the contract
/// with zero value and `transfer(recipient, amount)` calldata. Fails with
/// `UnsupportedCapability` for non-EVM assets.
///
/// ```
/// use oic_adapter_evm::{transfer_call, TransferCall};
/// use oic_domain_types::{AssetKind, Bytes};
/// let call = transfer_call(&AssetKind::Erc20 { contract: Bytes(vec![0xc0; 20]) }, &[0xde; 20], 5).unwrap();
/// assert_eq!((call.to, call.value, call.data.len()), ([0xc0; 20], 0, 68));
/// ```
pub fn transfer_call(asset: &AssetKind, recipient: &Address, amount: u128) -> OicResult<TransferCall> {
    match asset {
        AssetKind::Native => Ok(TransferCall { to: *recipient, value: amount, data: Vec::new() }),
        AssetKind::Erc20 { contract } => Ok(TransferCall {
            to: address::to_address(contract.as_slice(), "ERC-20 contract")?,
            value: 0,
            data: calldata::encode_transfer(recipient, amount),
        }),
        other => Err(OicError::unsupported(format!("asset kind {other:?} is not an EVM asset"))),
    }
}

/// A call as [`transfer_call`] returns it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransferCall {
    /// Call target.
    pub to: Address,
    /// Wei sent with the call.
    pub value: u128,
    /// Calldata; empty for a native transfer.
    pub data: Vec<u8>,
}

/// RFC 0001 §9.3 "wallets with existing allowances require inventory and a
/// compatible policy profile": the sender's [`AllowanceInventory`] must be
/// present, cover the evidence block, and be empty.
///
/// Refusals: `StaleEvidence` when the item is missing or malformed, when its
/// `as_of_height` is below the evidence state height, or when it is at the
/// same height with a different block hash (another fork);
/// `UnsupportedCapability` when it lists any outstanding allowance. The
/// spec does not define the "compatible policy profile" under which a
/// wallet with allowances may send, so none is accepted. Test:
/// `outstanding_allowance_is_refused`.
pub fn check_allowances(evidence: &EvidenceBundle, sender: &Address) -> OicResult<()> {
    let inv = get_allowance_inventory(evidence, sender)?;
    if inv.as_of_height < evidence.state.height || (inv.as_of_height == evidence.state.height && inv.as_of_hash != evidence.state.hash) {
        return Err(OicError::stale_evidence(format!(
            "allowance inventory is as of block {}, which does not cover evidence block {}",
            inv.as_of_height, evidence.state.height
        )));
    }
    if let Some(e) = inv.entries.first() {
        return Err(OicError::unsupported(format!(
            "sender has {} outstanding allowance(s), e.g. {} token 0x{} to spender 0x{}; no policy profile admits wallets with allowances",
            inv.entries.len(),
            if e.permit2 { "Permit2" } else { "ERC-20" },
            hex::encode(&e.token.0),
            hex::encode(&e.spender.0)
        )));
    }
    Ok(())
}

/// RFC 0001 §9.3: an account with code (an EIP-7702 delegation designator
/// or a contract) can be driven by that code; refuse to sign for it.
fn check_sender_has_no_code(evidence: &EvidenceBundle, sender: &Address) -> OicResult<()> {
    if get_hash(evidence, &code_key(sender))? != EMPTY_CODE_HASH {
        return Err(OicError::unsupported(
            "sender account has code (EIP-7702 delegation or contract account); delegated accounts need a dedicated profile",
        ));
    }
    Ok(())
}

fn check_profile(profile: &ChainProfile) -> OicResult<EvmNetworkBinding> {
    if profile.adapter_id.as_str() != ADAPTER_ID {
        return Err(OicError::scope(format!("profile adapter_id `{}` is not `{ADAPTER_ID}`", profile.adapter_id)));
    }
    if profile.accepted_versions.is_empty() {
        return Err(OicError::unsupported("profile enables no EVM transaction versions"));
    }
    for v in &profile.accepted_versions {
        if v != VERSION_TYPE2 && v != VERSION_LEGACY {
            return Err(OicError::unsupported(format!("profile accepted version `{v}` is not supported by this adapter")));
        }
    }
    network_binding_from_profile(profile)
}

fn version_enabled(profile: &ChainProfile, v: &str) -> bool {
    profile.accepted_versions.iter().any(|x| x == v)
}

fn check_key_scheme(key: &KeyDescriptor) -> OicResult<Address> {
    if key.scheme != SchemeId::EcdsaSecp256k1Keccak256Prehashed {
        return Err(OicError::unsupported(format!("EVM adapter does not support key scheme {:?}", key.scheme)));
    }
    address_from_public_key(&key.public_key)
}

/// Wallet/key/profile binding. Returns the sender address derived from the key.
fn check_wallet_scope(profile: &ChainProfile, wallet: &ChainWallet, key: &KeyDescriptor) -> OicResult<Address> {
    let derived = check_key_scheme(key)?;
    if wallet.address.as_slice() != derived {
        return Err(OicError::scope("wallet address does not match the address derived from the key's public key"));
    }
    if wallet.chain_profile_id != profile.chain_profile_id {
        return Err(OicError::scope("wallet chain_profile_id does not match profile"));
    }
    if wallet.network_id != profile.network_id {
        return Err(OicError::scope("wallet network_id does not match profile"));
    }
    if wallet.key_id != key.key_id || wallet.key_epoch != key.key_epoch {
        return Err(OicError::scope("wallet key_id/key_epoch does not match key descriptor"));
    }
    if !key.networks.contains(&profile.network_id) {
        return Err(OicError::scope("key descriptor is not enrolled for this network"));
    }
    Ok(derived)
}

fn check_candidate_scope(candidate: &Candidate, profile: &ChainProfile) -> OicResult<()> {
    if candidate.chain_profile_id != profile.chain_profile_id {
        return Err(OicError::scope("candidate chain_profile_id does not match profile"));
    }
    if candidate.adapter_id.as_str() != ADAPTER_ID {
        return Err(OicError::scope("candidate was not built for the EVM adapter"));
    }
    if candidate.adapter_version != ADAPTER_VERSION {
        return Err(OicError::scope(format!(
            "candidate adapter_version `{}` does not match pinned verifier `{ADAPTER_VERSION}`",
            candidate.adapter_version
        )));
    }
    Ok(())
}

/// Strictly decode candidate bytes and apply profile gating.
fn parse_candidate_tx(bytes: &[u8], profile: &ChainProfile) -> OicResult<EvmTx> {
    let chain_id = check_profile(profile)?.chain_id;
    let tx = EvmTx::decode_unsigned(bytes)?;
    if !version_enabled(profile, tx.type_name()) {
        return Err(OicError::unsupported(format!("transaction version `{}` is not enabled by the chain profile", tx.type_name())));
    }
    reject_access_list(&tx)?;
    if tx.chain_id() != chain_id {
        return Err(OicError::scope(format!("transaction chain_id {} does not match profile chain_id {chain_id}", tx.chain_id())));
    }
    Ok(tx)
}

fn reject_access_list(tx: &EvmTx) -> OicResult<()> {
    if let EvmTx::Type2(t) = tx {
        if !t.access_list.is_empty() {
            return Err(OicError::unsupported("non-empty EIP-2930 access list is not supported by this profile"));
        }
    }
    Ok(())
}

fn payloads_for(tx: &EvmTx, key: &KeyDescriptor) -> Vec<NativeSigningPayload> {
    vec![NativeSigningPayload {
        payload_index: 0,
        scheme_id: SchemeId::EcdsaSecp256k1Keccak256Prehashed,
        message_or_digest: Bytes(tx.signing_digest().to_vec()),
        required_key_id: key.key_id.clone(),
        native_signing_context: tx.signing_context().to_string(),
    }]
}

/// Semantic decode: (asset, recipient, amount).
fn decode_semantics(tx: &EvmTx, ctx: &VerifyContext<'_>) -> OicResult<(AssetKind, Address, u128)> {
    let data = tx.data();
    if data.is_empty() {
        return Ok((AssetKind::Native, *tx.to(), tx.value()));
    }
    calldata::require_transfer_selector(data)?;
    let contract = match &ctx.asset.asset {
        AssetKind::Erc20 { contract } => contract,
        other => {
            return Err(OicError::unsupported(format!(
                "ERC-20 transfer calldata but the registered asset is {other:?}, not an ERC-20 instance"
            )))
        }
    };
    if ctx.asset.network_id != ctx.profile.network_id {
        return Err(OicError::scope("registered asset belongs to a different network"));
    }
    if contract.as_slice() != tx.to() {
        return Err(OicError::scope("transaction target is not the registered ERC-20 contract for this asset"));
    }
    if ctx.asset.behavior != AssetBehaviorProfile::Standard {
        return Err(OicError::unsupported("asset behavior profile is non-standard; watch-only, not automatically sendable"));
    }
    let t = calldata::decode_transfer(data)?;
    if tx.value() != 0 {
        return Err(OicError::unverifiable("ERC-20 transfer must carry zero native value"));
    }
    Ok((AssetKind::Erc20 { contract: Bytes(tx.to().to_vec()) }, t.recipient, t.amount))
}

/// Whether `tx` is a cancellation: zero value and empty calldata sent from
/// `sender` to itself, so executing it only consumes the nonce and pays gas.
fn is_cancellation(tx: &EvmTx, sender: &Address) -> bool {
    tx.to() == sender && tx.value() == 0 && tx.data().is_empty()
}

fn decode_tx(tx: &EvmTx, ctx: &VerifyContext<'_>, sender: &Address) -> OicResult<DecodedOperation> {
    let max_fee = max_native_fee(&network_binding_from_profile(ctx.profile)?, tx, ctx.evidence)?;
    let detail = |tx: &EvmTx| EvmNativeDetail {
        tx_type: tx.type_name().to_string(),
        chain_id: tx.chain_id(),
        nonce: tx.nonce(),
        max_priority_fee_per_gas: Amount(tx.priority_fee_per_gas()),
        max_fee_per_gas: Amount(tx.fee_cap_per_gas()),
        gas_limit: tx.gas_limit(),
        to: Bytes(tx.to().to_vec()),
        value: Amount(tx.value()),
        selector: calldata::selector(tx.data()).map(|s| Bytes(s.to_vec())),
        signing_digest: Hash32(tx.signing_digest()),
    };
    if is_cancellation(tx, sender) {
        return Ok(DecodedOperation::Cancellation {
            network_id: ctx.profile.network_id.clone(),
            sender: Bytes(sender.to_vec()),
            max_native_fee_base_units: Amount(max_fee),
            native_detail: Bytes(oic_canonical_encoding::canonical_bytes(&detail(tx))?),
        });
    }
    let (asset, recipient, amount) = decode_semantics(tx, ctx)?;
    let detail = EvmNativeDetail {
        tx_type: tx.type_name().to_string(),
        chain_id: tx.chain_id(),
        nonce: tx.nonce(),
        max_priority_fee_per_gas: Amount(tx.priority_fee_per_gas()),
        max_fee_per_gas: Amount(tx.fee_cap_per_gas()),
        gas_limit: tx.gas_limit(),
        to: Bytes(tx.to().to_vec()),
        value: Amount(tx.value()),
        selector: calldata::selector(tx.data()).map(|s| Bytes(s.to_vec())),
        signing_digest: Hash32(tx.signing_digest()),
    };
    Ok(DecodedOperation::DirectTransfer {
        network_id: ctx.profile.network_id.clone(),
        asset,
        sender: Bytes(sender.to_vec()),
        recipient: Bytes(recipient.to_vec()),
        amount_base_units: Amount(amount),
        native_value_base_units: Amount(tx.value()),
        max_native_fee_base_units: Amount(max_fee),
        native_detail: Bytes(oic_canonical_encoding::canonical_bytes(&detail)?),
    })
}

/// The registered ERC-20 must have code at the evidence block and must not
/// be a proxy: a `Standard` asset claims plain, non-upgradeable semantics
/// (RFC 0001 §9.2), and a proxy's behavior is whatever code it delegates to.
///
/// Detected, each refused with `UnsupportedCapability`: a non-zero word in
/// any of [`PROXY_SLOTS`] (EIP-1967 implementation, beacon and admin, the
/// last covering OpenZeppelin transparent proxies, and EIP-1822 UUPS), and
/// runtime code that is an EIP-1167 or ERC-7511 minimal proxy, and an
/// EIP-2535 diamond, whose loupe `facetAddresses()` answers a non-empty
/// address list in the `loupe:` item (the output of [`evidence::loupe_probe`]
/// at the evidence block). The code must be supplied as `code_bytes:` and
/// hash to the `code:` item (`UnverifiableTransaction` otherwise). Not
/// detected: proxies keeping their target in any slot outside
/// [`PROXY_SLOTS`] or hard-coding it in larger code, which no evidence can
/// identify in general; registering one as `Standard` is an onboarding
/// error. Missing items are `StaleEvidence`. Test: `proxy_patterns_are_refused`.
fn check_code_evidence(evidence: &EvidenceBundle, contract: &[u8]) -> OicResult<()> {
    let contract: Address = address::to_address(contract, "ERC-20 contract")?;
    let code_hash = get_hash(evidence, &code_key(&contract))?;
    if code_hash == EMPTY_CODE_HASH {
        return Err(OicError::unverifiable("evidence shows no code at the registered ERC-20 contract"));
    }
    let code = get_item(evidence, &code_bytes_key(&contract))?;
    if code.len() > MAX_CODE_BYTES {
        return Err(OicError::unverifiable(format!("code_bytes item is {} bytes, above the {MAX_CODE_BYTES}-byte bound", code.len())));
    }
    if keccak256(code) != code_hash {
        return Err(OicError::unverifiable("code_bytes evidence does not hash to the code evidence"));
    }
    if let Some(target) = minimal_proxy_target(code) {
        return Err(OicError::unsupported(format!(
            "registered ERC-20 is a minimal proxy (EIP-1167) delegating to {}; proxies are watch-only",
            eip55(&target)
        )));
    }
    for (slot, what) in PROXY_SLOTS {
        if get_hash(evidence, &storage_key(&contract, &slot))? != [0u8; 32] {
            return Err(OicError::unsupported(format!("registered ERC-20 is a proxy ({what} slot set); proxy-upgradeable assets are watch-only")));
        }
    }
    if let Some(facets) = diamond_facets(get_item(evidence, &loupe_key(&contract))?)? {
        return Err(OicError::unsupported(format!(
            "registered ERC-20 is an EIP-2535 diamond with {} facet(s); proxy-upgradeable assets are watch-only",
            facets.len()
        )));
    }
    Ok(())
}

fn fee_cap_from_evidence(evidence: &EvidenceBundle) -> OicResult<(u128, u128)> {
    let base = get_u128(evidence, KEY_BASE_FEE)?;
    let prio = get_u128(evidence, KEY_PRIORITY_FEE)?;
    let max = base
        .checked_mul(2)
        .and_then(|x| x.checked_add(prio))
        .ok_or_else(|| OicError::unverifiable("2*base_fee + priority_fee overflows u128"))?;
    Ok((max, prio))
}

/// Bounded-template rule: only fields declared fillable may differ from the
/// evidence-determined build.
fn check_template_fill(tx: &EvmTx, template: &BoundedTransferTemplate, evidence: &EvidenceBundle, sender: &Address) -> OicResult<()> {
    let fill = |f: FillableField| template.fillable.contains(&f);
    if fill(FillableField::SolanaRecentBlockhash) {
        return Err(OicError::scope("template declares a Solana fillable field for an EVM wallet"));
    }
    if !fill(FillableField::EvmNonce) {
        let n = get_u64(evidence, &nonce_key(sender))?;
        if tx.nonce() != n {
            return Err(OicError::unverifiable("nonce differs from evidence but template does not permit filling EvmNonce"));
        }
    }
    if !fill(FillableField::EvmFeeFields) {
        let (max, prio) = fee_cap_from_evidence(evidence)?;
        let ok = match tx {
            EvmTx::Type2(t) => t.max_fee_per_gas == max && t.max_priority_fee_per_gas == prio,
            EvmTx::Legacy(t) => t.gas_price == max,
        };
        if !ok {
            return Err(OicError::unverifiable("fee fields differ from evidence but template does not permit filling EvmFeeFields"));
        }
    }
    if !fill(FillableField::EvmGasLimit) {
        let g = gas_limit_for_estimate(get_gas_estimate(evidence)?.gas).ok_or_else(|| OicError::unverifiable("gas estimate overflows"))?;
        if tx.gas_limit() != g {
            return Err(OicError::unverifiable("gas_limit differs from the evidence estimate but template does not permit filling EvmGasLimit"));
        }
    }
    Ok(())
}

/// Verify a decoded cancellation against the intent it cancels (the
/// `AuthorizationTarget::Cancellation` arm of `verify_candidate`).
#[allow(clippy::too_many_arguments)]
fn verify_cancellation(
    candidate: &Candidate,
    intent: &Intent,
    ctx: &VerifyContext<'_>,
    binding: &EvmNetworkBinding,
    tx: &EvmTx,
    sender: &Address,
    decoded: DecodedOperation,
    payloads: Vec<NativeSigningPayload>,
) -> OicResult<VerifiedOperation> {
    let profile = ctx.profile;
    if intent.chain_profile_id != profile.chain_profile_id || candidate.intent_id != intent.intent_id {
        return Err(OicError::scope("cancellation is not bound to this intent and chain profile"));
    }
    if intent.chain_wallet_id != ctx.wallet.chain_wallet_id {
        return Err(OicError::scope("authorization target is for a different chain wallet"));
    }
    if binding.fee_model == EvmFeeModel::Arbitrum {
        return Err(OicError::unsupported("cancellation is not supported on the Arbitrum fee model"));
    }
    if !matches!(tx, EvmTx::Type2(_)) {
        return Err(OicError::unsupported("a cancellation must be an EIP-1559 type-2 transaction"));
    }
    if tx.gas_limit() != INTRINSIC_GAS {
        return Err(OicError::unverifiable(format!("a cancellation's gas limit must be exactly {INTRINSIC_GAS}, not {}", tx.gas_limit())));
    }
    let max_fee = intent.constraints.max_network_fee_base_units;
    if decoded.max_native_fee() > max_fee {
        return Err(OicError::budget(format!("worst-case native fee {} exceeds authorized maximum {max_fee}", decoded.max_native_fee())));
    }
    let ev_nonce = get_u64(ctx.evidence, &nonce_key(sender))?;
    if tx.nonce() < ev_nonce {
        return Err(OicError::resource_conflict(format!("nonce {} already consumed (account nonce {ev_nonce})", tx.nonce())));
    }
    // With code at the sender (an EIP-7702 delegation), the self-call would
    // run that code instead of doing nothing.
    check_sender_has_no_code(ctx.evidence, sender)?;
    let claims = ResourceClaims {
        resources: vec![NativeResource::EvmNonce { network_id: profile.network_id.clone(), sender: Bytes(sender.to_vec()), nonce: tx.nonce() }],
        asset_outflows: vec![],
        native_fees: vec![NativeFee { network_id: profile.network_id.clone(), amount_base_units: decoded.max_native_fee() }],
    };
    Ok(VerifiedOperation {
        decoded_operation_hash: decoded_operation_hash(&decoded)?,
        decoded,
        signing_payloads: payloads,
        claims,
        adapter_id: AdapterId::unchecked(ADAPTER_ID),
        adapter_version: ADAPTER_VERSION.to_string(),
        verifier_build_hash: verifier_build_hash(),
    })
}

fn check_low_s(s: &[u8; 32]) -> OicResult<()> {
    if s.as_slice() > SECP256K1_HALF_ORDER.as_slice() {
        return Err(OicError::invalid_signature("signature s is above n/2 (high-s, non-canonical)"));
    }
    Ok(())
}

/// Recover the signing address from a digest and canonical signature.
///
///
/// Refuses with `InvalidSignature` when `s` is above
/// [`SECP256K1_HALF_ORDER`] (EIP-2), when `r` or `s` is out of range, or when
/// no key recovers. `verify_signed_transaction` compares the result with the
/// registered key's address.
pub fn recover_address(digest: &[u8; 32], sig: &RawSignature) -> OicResult<Address> {
    check_low_s(&sig.s)?;
    let mut rs = [0u8; 64];
    rs[..32].copy_from_slice(&sig.r);
    rs[32..].copy_from_slice(&sig.s);
    let signature = Signature::from_slice(&rs).map_err(|_| OicError::invalid_signature("r or s out of range"))?;
    if sig.y_parity > 1 {
        return Err(OicError::invalid_signature("recovery id must be 0 or 1"));
    }
    let recid = RecoveryId::from_byte(sig.y_parity).ok_or_else(|| OicError::invalid_signature("invalid recovery id"))?;
    let vk = VerifyingKey::recover_from_prehash(digest, &signature, recid)
        .map_err(|_| OicError::invalid_signature("public key recovery failed"))?;
    address_from_uncompressed(vk.to_encoded_point(false).as_bytes())
}

fn parse_tx_id(tx_id: &ChainTxId) -> OicResult<[u8; 32]> {
    let s = tx_id.as_str();
    let s = s.strip_prefix("0x").unwrap_or(s);
    let v = hex::decode(s).map_err(|_| OicError::invalid_request("EVM tx id must be hex"))?;
    v.try_into().map_err(|_| OicError::invalid_request("EVM tx id must be 32 bytes"))
}

fn chain_tx_id(hash: &[u8; 32]) -> ChainTxId {
    ChainTxId::unchecked(format!("0x{}", hex::encode(hash)))
}

impl EvmAdapter {
    /// Wrap `tx` as a candidate for `ctx` and self-check it with the same
    /// verifier the signer runs.
    fn candidate_for(&self, ctx: &BuildContext, tx: &EvmTx) -> OicResult<Candidate> {
        self.candidate_checked(ctx, tx, &AuthorizationTarget::Intent(&ctx.intent))
    }

    /// [`Self::candidate_for`] checked against `target`.
    fn candidate_checked(&self, ctx: &BuildContext, tx: &EvmTx, target: &AuthorizationTarget<'_>) -> OicResult<Candidate> {
        let profile = &ctx.profile;
        let intent = &ctx.intent;
        // Worst-case fee under the profile's fee model (including an OP Stack
        // L1 data fee), checked for fresh builds and fee replacements alike.
        let fee_cap = max_native_fee(&check_profile(profile)?, tx, &ctx.evidence)?;
        if fee_cap > intent.constraints.max_network_fee_base_units.0 {
            return Err(OicError::budget(format!(
                "worst-case fee {fee_cap} exceeds intent max network fee {}",
                intent.constraints.max_network_fee_base_units
            )));
        }
        let candidate = Candidate {
            candidate_id: ctx.candidate_id.clone(),
            candidate_revision: ctx.candidate_revision,
            intent_id: intent.intent_id.clone(),
            operation_family_id: ctx.operation_family_id.clone(),
            chain_profile_id: profile.chain_profile_id.clone(),
            adapter_id: AdapterId::unchecked(ADAPTER_ID),
            adapter_version: ADAPTER_VERSION.to_string(),
            native_unsigned_bytes: Bytes(tx.encode_unsigned()),
            signing_payloads: payloads_for(tx, &ctx.key),
            evidence_bundle_hash: evidence_hash(&ctx.evidence)?,
            built_at: ctx.built_at,
        };
        // Builder self-check with the same verifier the signer runs.
        let vctx = VerifyContext {
            profile,
            wallet: &ctx.wallet,
            key: &ctx.key,
            asset: &ctx.asset,
            destination: &ctx.destination,
            evidence: &ctx.evidence,
        };
        self.verify_candidate(&candidate, target, &vctx)?;
        Ok(candidate)
    }
}

// ---------------------------------------------------------------------------
// ChainAdapter
// ---------------------------------------------------------------------------

impl ChainAdapter for EvmAdapter {
    fn manifest(&self) -> AdapterManifest {
        AdapterManifest {
            adapter_id: AdapterId::unchecked(ADAPTER_ID),
            adapter_version: ADAPTER_VERSION.to_string(),
            verifier_build_hash: verifier_build_hash(),
            signing_schemes: vec![SchemeId::EcdsaSecp256k1Keccak256Prehashed],
            accepted_transaction_versions: vec![VERSION_TYPE2.to_string(), VERSION_LEGACY.to_string()],
            supported_operations: vec![
                "native_transfer".to_string(),
                "erc20_transfer(address,uint256)".to_string(),
                "cancellation (zero-value self-transfer at a reserved nonce, gas 21000)".to_string(),
            ],
            supported_asset_standards: vec![
                "native".to_string(),
                "erc20 (registered contract instance, behavior=standard)".to_string(),
            ],
            replay_protection: "chain_id bound in the signing digest (EIP-1559 / EIP-155); evidence chain_id and genesis hash checked \
                against profile network_binding; per-(sender, nonce) uniqueness"
                .to_string(),
            expiry_behavior: "none: EOA transactions never expire on-chain; envelope deadlines do not limit chain validity".to_string(),
            resource_lock_rules: "reserve (network_id, sender, nonce); nonce must be >= evidence `nonce:<sender>`".to_string(),
            fee_accounting: "worst-case native fee = gas_limit * max_fee_per_gas (legacy: gas_price) + OP Stack L1 data-fee bound \
                (Arbitrum charges its L1 component as gas inside gas_limit), checked u128; builder sets max_fee_per_gas = 2*base_fee + priority_fee and gas_limit = evidence estimate + 20%; \
                plus the OP Stack operator fee from GasPriceOracle.getOperatorFee(gas_limit); the L1 data fee has no on-chain cap"
                .to_string(),
            replacement_rules: REPLACEMENT_RULE.to_string(),
            known_external_authorities: vec![
                "ERC-20 contract owner/admin (pause, blocklist, upgrade) for any enrolled token".to_string(),
                "existing ERC-20 allowances on the sender (refused: evidence `allowances:<sender>` must be an empty inventory)".to_string(),
                "EIP-7702 delegation on the sender (refused: sender must have no code at the evidence block)".to_string(),
            ],
            conformance_vector_set: format!(
                "oic-adapter-evm/{ADAPTER_VERSION}: rlp classic vectors, published EIP-1559 encodings, alloy-consensus differential (signing hash, signer recovery)"
            ),
        }
    }

    fn identify_network(&self, profile: &ChainProfile, evidence: &EvidenceBundle) -> OicResult<VerifiedNetworkContext> {
        let binding = check_profile(profile)?;
        check_evidence_scope(profile, evidence, None)?;
        check_network_evidence(&binding, evidence)?;
        Ok(VerifiedNetworkContext {
            chain_profile_id: profile.chain_profile_id.clone(),
            chain_profile_hash: profile.hash()?,
            network_id: profile.network_id.clone(),
            state: evidence.state.clone(),
        })
    }

    fn build_candidate(&self, ctx: &BuildContext) -> OicResult<Candidate> {
        let profile = &ctx.profile;
        let binding = check_profile(profile)?;
        let chain_id = binding.chain_id;
        if !version_enabled(profile, VERSION_TYPE2) {
            return Err(OicError::unsupported("building requires `eip1559-type2` to be enabled; legacy building is not supported"));
        }
        check_evidence_scope(profile, &ctx.evidence, Some(ctx.built_at))?;
        check_network_evidence(&binding, &ctx.evidence)?;
        let sender = check_wallet_scope(profile, &ctx.wallet, &ctx.key)?;
        check_sender_has_no_code(&ctx.evidence, &sender)?;
        check_allowances(&ctx.evidence, &sender)?;
        let intent = &ctx.intent;
        if intent.chain_profile_id != profile.chain_profile_id || intent.chain_wallet_id != ctx.wallet.chain_wallet_id || intent.vault_id != ctx.wallet.vault_id {
            return Err(OicError::scope("intent wallet/profile/vault does not match build context"));
        }
        let IntentOperation::AssetTransfer { asset_id, amount_base_units, destination_id, destination_version } = &intent.operation;
        if *asset_id != ctx.asset.asset_id || ctx.asset.network_id != profile.network_id {
            return Err(OicError::scope("intent asset does not match the registered asset for this network"));
        }
        if *destination_id != ctx.destination.destination_id
            || *destination_version != ctx.destination.version
            || ctx.destination.network_id != profile.network_id
        {
            return Err(OicError::scope("intent destination/version/network does not match the registered destination"));
        }
        let dest = address::to_address(ctx.destination.address.as_slice(), "destination address")?;

        let nonce = get_u64(&ctx.evidence, &nonce_key(&sender))?;
        let (max_fee_per_gas, priority) = fee_cap_from_evidence(&ctx.evidence)?;

        if let AssetKind::Erc20 { contract } = &ctx.asset.asset {
            if ctx.asset.behavior != AssetBehaviorProfile::Standard {
                return Err(OicError::unsupported("asset behavior profile is non-standard; not automatically sendable"));
            }
            check_code_evidence(&ctx.evidence, contract.as_slice())?;
        }
        let TransferCall { to, value, data } = transfer_call(&ctx.asset.asset, &dest, amount_base_units.0)?;
        // The estimate must be for exactly this call; it sets the gas limit.
        let est = get_gas_estimate(&ctx.evidence)?;
        if est.from.as_slice() != sender || est.to.as_slice() != to || est.value.0 != value || est.data.as_slice() != data.as_slice() {
            return Err(OicError::stale_evidence("evidence gas estimate is not for this transfer's call"));
        }
        let gas_limit = gas_limit_for_estimate(est.gas).ok_or_else(|| OicError::budget("gas estimate overflows"))?;
        let tx = EvmTx::Type2(Eip1559Tx {
            chain_id,
            nonce,
            max_priority_fee_per_gas: priority,
            max_fee_per_gas,
            gas_limit,
            to,
            value,
            data,
            access_list: vec![],
        });
        self.candidate_for(ctx, &tx)
    }

    /// Same-nonce, higher-fee replacement (RFC 0001 §9.4): see the trait
    /// docs. The replacement keeps the replaced transaction's nonce, gas
    /// limit, target, value, and calldata, and pays at least 110% of both
    /// of its fee fields (the common mempool replacement threshold), or the
    /// fresh evidence fees when those are higher. Because it spends the same
    /// `(sender, nonce)`, at most one of the two can ever execute, and the
    /// authority treats them as mutually exclusive in one operation family.
    fn build_fee_replacement(&self, ctx: &BuildContext, replaced: &Candidate) -> OicResult<Candidate> {
        check_candidate_scope(replaced, &ctx.profile)?;
        if replaced.operation_family_id != ctx.operation_family_id || replaced.intent_id != ctx.intent.intent_id {
            return Err(OicError::scope("replaced candidate belongs to another intent or operation family"));
        }
        if ctx.candidate_revision <= replaced.candidate_revision || ctx.candidate_id == replaced.candidate_id {
            return Err(OicError::invalid_request("a replacement needs a new candidate id and a higher revision than the candidate it replaces"));
        }
        // A fresh build validates the intent, registry objects, and evidence,
        // and supplies the current fee market.
        let fresh = match EvmTx::decode_unsigned(self.build_candidate(ctx)?.native_unsigned_bytes.as_slice())? {
            EvmTx::Type2(t) => t,
            EvmTx::Legacy(_) => return Err(OicError::internal("builder produced a legacy transaction")),
        };
        let old = match parse_candidate_tx(replaced.native_unsigned_bytes.as_slice(), &ctx.profile)? {
            EvmTx::Type2(t) => t,
            EvmTx::Legacy(_) => return Err(OicError::unsupported("fee replacement of a legacy transaction is not supported")),
        };
        if old.to != fresh.to || old.value != fresh.value || old.data != fresh.data {
            return Err(OicError::unverifiable("replaced candidate is not the transfer this intent describes"));
        }
        let bump = |fee: u128| fee.checked_add(fee.div_ceil(10)).ok_or_else(|| OicError::budget("bumped fee overflows u128"));
        let priority = bump(old.max_priority_fee_per_gas)?.max(fresh.max_priority_fee_per_gas);
        let max_fee_per_gas = bump(old.max_fee_per_gas)?.max(fresh.max_fee_per_gas).max(priority);
        let fee_cap = (old.gas_limit as u128).checked_mul(max_fee_per_gas).ok_or_else(|| OicError::budget("gas_limit * max_fee_per_gas overflows u128"))?;
        if fee_cap > ctx.intent.constraints.max_network_fee_base_units.0 {
            return Err(OicError::budget(format!(
                "replacement worst-case fee {fee_cap} exceeds intent max network fee {}",
                ctx.intent.constraints.max_network_fee_base_units
            )));
        }
        let tx = EvmTx::Type2(Eip1559Tx { max_priority_fee_per_gas: priority, max_fee_per_gas, ..old });
        self.candidate_for(ctx, &tx)
    }

    /// Same-nonce cancellation (RFC 0001 §9.4, §12.2): see the trait docs.
    /// The cancellation is a type-2 transaction from the wallet to itself
    /// with zero value, no calldata and no access list, at the replaced
    /// nonce, with a gas limit of exactly 21,000 (a plain transfer's
    /// intrinsic gas, which a call to an account without code always uses).
    /// Both fee fields are at least 110% of the replaced transaction's, or
    /// the fresh evidence fees when those are higher, and the worst-case fee
    /// must stay within the intent's `max_network_fee_base_units`
    /// (`BudgetExceeded` otherwise). Refused with `UnsupportedCapability` on
    /// the Arbitrum fee model, whose L1 component is charged as extra gas a
    /// fixed 21,000 limit cannot cover, and for a legacy replaced
    /// transaction; with `UnverifiableTransaction` when the sender has code
    /// (an EIP-7702 delegate would run on the self-call).
    fn build_cancellation(&self, ctx: &BuildContext, replaced: &Candidate) -> OicResult<Candidate> {
        check_candidate_scope(replaced, &ctx.profile)?;
        if replaced.operation_family_id != ctx.operation_family_id || replaced.intent_id != ctx.intent.intent_id {
            return Err(OicError::scope("replaced candidate belongs to another intent or operation family"));
        }
        if ctx.candidate_revision <= replaced.candidate_revision || ctx.candidate_id == replaced.candidate_id {
            return Err(OicError::invalid_request("a cancellation needs a new candidate id and a higher revision than the candidate it replaces"));
        }
        let profile = &ctx.profile;
        let binding = check_profile(profile)?;
        if binding.fee_model == EvmFeeModel::Arbitrum {
            return Err(OicError::unsupported("cancellation is not built on the Arbitrum fee model: its L1 component is charged as gas above 21,000"));
        }
        if !version_enabled(profile, VERSION_TYPE2) {
            return Err(OicError::unsupported("building requires `eip1559-type2` to be enabled"));
        }
        check_evidence_scope(profile, &ctx.evidence, Some(ctx.built_at))?;
        check_network_evidence(&binding, &ctx.evidence)?;
        let sender = check_wallet_scope(profile, &ctx.wallet, &ctx.key)?;
        check_sender_has_no_code(&ctx.evidence, &sender)?;
        let intent = &ctx.intent;
        if intent.chain_profile_id != profile.chain_profile_id || intent.chain_wallet_id != ctx.wallet.chain_wallet_id {
            return Err(OicError::scope("intent wallet/profile does not match build context"));
        }
        let old = match parse_candidate_tx(replaced.native_unsigned_bytes.as_slice(), profile)? {
            EvmTx::Type2(t) => t,
            EvmTx::Legacy(_) => return Err(OicError::unsupported("cancellation of a legacy transaction is not supported")),
        };
        let (fresh_max, fresh_priority) = fee_cap_from_evidence(&ctx.evidence)?;
        let bump = |fee: u128| fee.checked_add(fee.div_ceil(10)).ok_or_else(|| OicError::budget("bumped fee overflows u128"));
        let priority = bump(old.max_priority_fee_per_gas)?.max(fresh_priority);
        let max_fee_per_gas = bump(old.max_fee_per_gas)?.max(fresh_max).max(priority);
        let tx = EvmTx::Type2(Eip1559Tx {
            chain_id: binding.chain_id,
            nonce: old.nonce,
            max_priority_fee_per_gas: priority,
            max_fee_per_gas,
            gas_limit: INTRINSIC_GAS,
            to: sender,
            value: 0,
            data: vec![],
            access_list: vec![],
        });
        self.candidate_checked(ctx, &tx, &AuthorizationTarget::Cancellation(intent))
    }

    fn decode_candidate(&self, candidate: &Candidate, ctx: &VerifyContext<'_>) -> OicResult<DecodedOperation> {
        check_candidate_scope(candidate, ctx.profile)?;
        let sender = check_key_scheme(ctx.key)?;
        let tx = parse_candidate_tx(candidate.native_unsigned_bytes.as_slice(), ctx.profile)?;
        decode_tx(&tx, ctx, &sender)
    }

    fn verify_candidate(&self, candidate: &Candidate, target: &AuthorizationTarget<'_>, ctx: &VerifyContext<'_>) -> OicResult<VerifiedOperation> {
        let profile = ctx.profile;
        let binding = check_profile(profile)?;
        check_evidence_scope(profile, ctx.evidence, None)?;
        check_network_evidence(&binding, ctx.evidence)?;
        check_candidate_scope(candidate, profile)?;
        let sender = check_wallet_scope(profile, ctx.wallet, ctx.key)?;
        let tx = parse_candidate_tx(candidate.native_unsigned_bytes.as_slice(), profile)?;
        let decoded = decode_tx(&tx, ctx, &sender)?;

        // The signer derives payloads itself; the candidate's array is only a comparison target.
        let payloads = payloads_for(&tx, ctx.key);
        if candidate.signing_payloads != payloads {
            return Err(OicError::unverifiable("candidate signing payloads differ from payloads derived from native bytes"));
        }
        match (target, decoded.is_cancellation()) {
            (AuthorizationTarget::Cancellation(intent), true) => {
                return verify_cancellation(candidate, intent, ctx, &binding, &tx, &sender, decoded, payloads)
            }
            (AuthorizationTarget::Cancellation(_), false) => {
                return Err(OicError::unverifiable("the cancellation target needs a zero-value, empty-calldata transaction to the sender itself"))
            }
            (_, true) => {
                return Err(OicError::unverifiable("candidate is a cancellation; verify it against the cancellation target, not a transfer"))
            }
            _ => {}
        }

        // Asset identity is network + contract, never symbol/decimals.
        if ctx.asset.network_id != profile.network_id {
            return Err(OicError::scope("registered asset belongs to a different network"));
        }
        if decoded.asset() != &ctx.asset.asset {
            return Err(OicError::scope("decoded asset identity does not match the registered asset"));
        }

        // Destination binding.
        let dest = ctx.destination;
        if dest.network_id != profile.network_id {
            return Err(OicError::scope("destination network does not match profile"));
        }
        if dest.address.as_slice() != decoded.recipient().as_slice() {
            return Err(OicError::scope("decoded recipient does not match the registered destination address"));
        }
        if !dest.allowed_assets.is_empty() && !dest.allowed_assets.contains(&ctx.asset.asset_id) {
            return Err(OicError::scope("destination does not allow this asset"));
        }

        // Authorization target binding.
        let (asset_id, amount, dest_id, dest_version, max_fee, wallet_id) = match target {
            AuthorizationTarget::Intent(intent) => {
                if intent.chain_profile_id != profile.chain_profile_id {
                    return Err(OicError::scope("intent chain_profile_id does not match profile"));
                }
                if candidate.intent_id != intent.intent_id {
                    return Err(OicError::scope("candidate intent_id does not match intent"));
                }
                let IntentOperation::AssetTransfer { asset_id, amount_base_units, destination_id, destination_version } = &intent.operation;
                (
                    asset_id,
                    *amount_base_units,
                    destination_id,
                    *destination_version,
                    intent.constraints.max_network_fee_base_units,
                    &intent.chain_wallet_id,
                )
            }
            AuthorizationTarget::Template(t) => {
                if t.network_id != profile.network_id {
                    return Err(OicError::scope("template network does not match profile"));
                }
                if t.destination_address != dest.address {
                    return Err(OicError::scope("template destination address does not match the registered destination"));
                }
                check_template_fill(&tx, t, ctx.evidence, &sender)?;
                (&t.asset_id, t.amount_base_units, &t.destination_id, t.destination_version, t.max_native_fee_base_units, &t.chain_wallet_id)
            }
            AuthorizationTarget::Cancellation(_) => return Err(OicError::internal("cancellation target handled above")),
        };
        if *wallet_id != ctx.wallet.chain_wallet_id {
            return Err(OicError::scope("authorization target is for a different chain wallet"));
        }
        if *asset_id != ctx.asset.asset_id {
            return Err(OicError::scope("authorization target asset_id does not match the registered asset"));
        }
        if *dest_id != dest.destination_id || dest_version != dest.version {
            return Err(OicError::scope("authorization target destination/version does not match the registered destination"));
        }
        if decoded.amount() != amount {
            return Err(OicError::unverifiable(format!("decoded amount {} differs from authorized amount {amount}", decoded.amount())));
        }
        if decoded.max_native_fee() > max_fee {
            return Err(OicError::budget(format!(
                "worst-case native fee {} exceeds authorized maximum {max_fee}",
                decoded.max_native_fee()
            )));
        }

        // Nonce freshness: evidence is required.
        let ev_nonce = get_u64(ctx.evidence, &nonce_key(&sender))?;
        if tx.nonce() < ev_nonce {
            return Err(OicError::resource_conflict(format!("nonce {} already consumed (account nonce {ev_nonce})", tx.nonce())));
        }
        if let AssetKind::Erc20 { contract } = decoded.asset() {
            check_code_evidence(ctx.evidence, contract.as_slice())?;
        }
        check_sender_has_no_code(ctx.evidence, &sender)?;
        check_allowances(ctx.evidence, &sender)?;
        check_gas_estimate(&tx, &sender, ctx.evidence)?;

        let claims = ResourceClaims {
            resources: vec![NativeResource::EvmNonce { network_id: profile.network_id.clone(), sender: Bytes(sender.to_vec()), nonce: tx.nonce() }],
            asset_outflows: vec![AssetOutflow { asset_id: ctx.asset.asset_id.clone(), amount_base_units: decoded.amount() }],
            native_fees: vec![NativeFee { network_id: profile.network_id.clone(), amount_base_units: decoded.max_native_fee() }],
        };
        Ok(VerifiedOperation {
            decoded_operation_hash: decoded_operation_hash(&decoded)?,
            decoded,
            signing_payloads: payloads,
            claims,
            adapter_id: AdapterId::unchecked(ADAPTER_ID),
            adapter_version: ADAPTER_VERSION.to_string(),
            verifier_build_hash: verifier_build_hash(),
        })
    }

    fn signing_payloads(&self, native_unsigned_bytes: &Bytes, key: &KeyDescriptor) -> OicResult<Vec<NativeSigningPayload>> {
        check_key_scheme(key)?;
        let tx = EvmTx::decode_unsigned(native_unsigned_bytes.as_slice())?;
        reject_access_list(&tx)?;
        Ok(payloads_for(&tx, key))
    }

    fn assemble_signed_transaction(&self, candidate: &Candidate, key: &KeyDescriptor, signatures: &[SignatureBytes]) -> OicResult<SignedTransaction> {
        let [sig] = signatures else {
            return Err(OicError::invalid_signature(format!("EVM transactions need exactly one signature, got {}", signatures.len())));
        };
        if sig.scheme != SchemeId::EcdsaSecp256k1Keccak256Prehashed {
            return Err(OicError::invalid_signature(format!("signature scheme {:?} is not secp256k1/keccak256", sig.scheme)));
        }
        let b = sig.bytes.as_slice();
        if b.len() != 65 {
            return Err(OicError::invalid_signature("signature must be 65 bytes r||s||v"));
        }
        if b[64] > 1 {
            return Err(OicError::invalid_signature("recovery id v must be 0 or 1"));
        }
        let raw = RawSignature { y_parity: b[64], r: b[..32].try_into().expect("32"), s: b[32..64].try_into().expect("32") };
        check_low_s(&raw.s)?;
        Signature::from_slice(&b[..64]).map_err(|_| OicError::invalid_signature("r or s out of range"))?;
        let tx = EvmTx::decode_unsigned(candidate.native_unsigned_bytes.as_slice())?;
        reject_access_list(&tx)?;
        let signed_bytes = tx.encode_signed(&raw);
        let signed = SignedTransaction {
            candidate_id: candidate.candidate_id.clone(),
            candidate_revision: candidate.candidate_revision,
            chain_tx_id: chain_tx_id(&tx::tx_hash(&signed_bytes)),
            signed_bytes: Bytes(signed_bytes),
        };
        self.verify_signed_transaction(&signed, candidate, key)?;
        Ok(signed)
    }

    fn verify_signed_transaction(&self, signed: &SignedTransaction, candidate: &Candidate, key: &KeyDescriptor) -> OicResult<VerifiedSignedTransaction> {
        if signed.candidate_id != candidate.candidate_id || signed.candidate_revision != candidate.candidate_revision {
            return Err(OicError::scope("signed transaction is for a different candidate/revision"));
        }
        let expected = check_key_scheme(key)?;
        let (tx, sig) = EvmTx::decode_signed(signed.signed_bytes.as_slice())?;
        if tx.encode_unsigned() != candidate.native_unsigned_bytes.as_slice() {
            return Err(OicError::unverifiable("signed transaction does not re-encode to the approved candidate bytes"));
        }
        if tx.encode_signed(&sig) != signed.signed_bytes.as_slice() {
            return Err(OicError::unverifiable("signed transaction bytes are not canonical"));
        }
        let hash = tx::tx_hash(signed.signed_bytes.as_slice());
        if parse_tx_id(&signed.chain_tx_id)? != hash {
            return Err(OicError::unverifiable("chain_tx_id is not keccak256 of the signed bytes"));
        }
        let recovered = recover_address(&tx.signing_digest(), &sig)?;
        if recovered != expected {
            return Err(OicError::invalid_signature("recovered signer does not match the registered key"));
        }
        Ok(VerifiedSignedTransaction { signed: signed.clone(), verified_signers: vec![Bytes(recovered.to_vec())] })
    }

    fn observe(&self, tx_id: &ChainTxId, profile: &ChainProfile, evidence: &EvidenceBundle) -> OicResult<ChainObservation> {
        check_evidence_scope(profile, evidence, None)?;
        let hash = parse_tx_id(tx_id)?;
        let obs = get_tx_observation(evidence, &hash)?;
        if !obs.included {
            let source = evidence.sources.first().cloned().ok_or_else(|| OicError::stale_evidence("evidence names no source"))?;
            return Ok(ChainObservation::Submitted { tx_id: tx_id.clone(), source, at: evidence.observed_at });
        }
        if obs.block_height > evidence.state.height {
            return Err(OicError::stale_evidence("inclusion height is above the evidence state height"));
        }
        let fee_paid = (obs.gas_used as u128)
            .checked_mul(obs.effective_gas_price.0)
            .and_then(|f| f.checked_add(obs.l1_fee.0))
            .and_then(|f| f.checked_add(obs.operator_fee.0))
            .ok_or_else(|| OicError::unverifiable("gas_used * effective_gas_price + l1_fee + operator_fee overflows u128"))?;
        // RFC 0001 §9.4: finality comes from the chain's own finalized view,
        // not from a confirmation count over the latest block. Evidence taken
        // at any other commitment can show inclusion at most. Inclusion at the
        // finalized view is already final: the view itself sits behind the head
        // by the finality depth, so counting confirmations again would demand
        // that depth twice. Inclusion with zero confirmations is inconsistent
        // evidence and is never final.
        let l2_settlement = settlement_of(profile, obs.block_height, evidence)?;
        if evidence.state.commitment == profile.finality_commitment && obs.confirmations >= 1 {
            // On a rollup the finalized view is the L1-finalized head; heads
            // that say otherwise contradict the evidence's own commitment.
            if l2_settlement.is_some_and(|s| s != L2Settlement::FinalizedOnL1) {
                return Err(OicError::stale_evidence("finalized-commitment evidence whose l2_safety_heads do not finalize the inclusion block"));
            }
            let raw = get_item(evidence, &tx_key(&hash))?;
            Ok(ChainObservation::Finalized { l2_settlement,
                tx_id: tx_id.clone(),
                state: StateReference { height: obs.block_height, hash: obs.block_hash, commitment: profile.finality_commitment.clone() },
                execution_success: obs.success,
                fee_paid: Amount(fee_paid),
                effects_hash: oic_canonical_encoding::sha256(raw),
            })
        } else {
            Ok(ChainObservation::Included { l2_settlement,
                tx_id: tx_id.clone(),
                state: StateReference { height: obs.block_height, hash: obs.block_hash, commitment: "included".to_string() },
                execution_success: obs.success,
                fee_paid: Amount(fee_paid),
            })
        }
    }

    fn prove_invalidation(
        &self,
        family: &OperationFamilyId,
        candidates: &[Candidate],
        profile: &ChainProfile,
        evidence: &EvidenceBundle,
    ) -> OicResult<InvalidationEvidence> {
        check_evidence_scope(profile, evidence, None)?;
        if candidates.is_empty() {
            return Ok(InvalidationEvidence::Unknown);
        }
        for c in candidates {
            if &c.operation_family_id != family {
                return Err(OicError::invalid_request("candidate does not belong to the operation family"));
            }
            check_candidate_scope(c, profile)?;
        }
        // The nonce must be consumed under the profile's finality commitment.
        if evidence.state.commitment != profile.finality_commitment {
            return Ok(InvalidationEvidence::Unknown);
        }
        // Every possibly-issued candidate must be accounted for by its signed bytes.
        let mut sender: Option<Address> = None;
        let mut family_txs: Vec<([u8; 32], u64)> = Vec::with_capacity(candidates.len());
        for c in candidates {
            let tx = EvmTx::decode_unsigned(c.native_unsigned_bytes.as_slice())?;
            let Some(signed) = evidence.items.get(&signed_tx_key(c.candidate_id.as_str(), c.candidate_revision)) else {
                return Ok(InvalidationEvidence::Unknown);
            };
            let (stx, sig) = EvmTx::decode_signed(signed.as_slice())?;
            if stx.encode_unsigned() != c.native_unsigned_bytes.as_slice() || stx != tx {
                return Err(OicError::unverifiable("signed_tx evidence does not match the candidate bytes"));
            }
            let who = recover_address(&stx.signing_digest(), &sig)?;
            match sender {
                None => sender = Some(who),
                Some(s) if s != who => return Err(OicError::unverifiable("operation family candidates have different senders")),
                _ => {}
            }
            family_txs.push((tx::tx_hash(signed.as_slice()), tx.nonce()));
        }
        let sender = sender.expect("non-empty");
        let Ok(account_nonce) = get_u64(evidence, &nonce_key(&sender)) else {
            return Ok(InvalidationEvidence::Unknown);
        };
        let mut consumers = Vec::new();
        for (hash, nonce) in &family_txs {
            if account_nonce <= *nonce {
                return Ok(InvalidationEvidence::Unknown);
            }
            let Ok(obs) = get_tx_observation(evidence, hash) else {
                return Ok(InvalidationEvidence::Unknown);
            };
            if obs.included {
                // It executed (success or revert): not an invalidation.
                return Ok(InvalidationEvidence::Unknown);
            }
            let Some(consumer) = obs.nonce_consumed_by else {
                return Ok(InvalidationEvidence::Unknown);
            };
            let consumer: [u8; 32] = consumer.as_slice().try_into().expect("validated length");
            if family_txs.iter().any(|(h, _)| *h == consumer) {
                // A family member consumed the nonce; a replacement landing is not invalidation of the family.
                return Ok(InvalidationEvidence::Unknown);
            }
            let Ok(cobs) = get_tx_observation(evidence, &consumer) else {
                return Ok(InvalidationEvidence::Unknown);
            };
            // Stricter than observe(): proving invalidation permits a
            // replacement payment, so the consuming transaction must also sit
            // finality_depth blocks inside the finalized view.
            if !cobs.included || cobs.confirmations < profile.finality_depth.max(1) {
                return Ok(InvalidationEvidence::Unknown);
            }
            consumers.push(hex::encode(consumer));
        }
        consumers.sort();
        consumers.dedup();
        Ok(InvalidationEvidence::Definitive {
            reason: format!(
                "sender {} nonce advanced to {account_nonce}; family nonce(s) consumed under `{}` by non-family tx(s) 0x{}",
                eip55(&sender),
                profile.finality_commitment,
                consumers.join(",0x")
            ),
            state: evidence.state.clone(),
        })
    }

    fn validity_constraints(&self, candidate: &Candidate, _evidence: &EvidenceBundle) -> OicResult<ChainValidityConstraints> {
        let tx = EvmTx::decode_unsigned(candidate.native_unsigned_bytes.as_slice())?;
        reject_access_list(&tx)?;
        Ok(ChainValidityConstraints { expires_at_height: None, replacement_rule: REPLACEMENT_RULE.to_string() })
    }

    fn derive_address(&self, key: &PublicKey) -> OicResult<(Bytes, String)> {
        let a = address_from_public_key(key)?;
        Ok((Bytes(a.to_vec()), eip55(&a)))
    }
}

/// Keccak-256 re-export for callers computing `code:` evidence values.
///
///
/// Use it when filling `code:<address>` evidence from `code_bytes:`; the
/// adapter refuses an ERC-20 whose code does not hash to the `code:` item.
pub fn code_hash(code: &[u8]) -> [u8; 32] {
    keccak256(code)
}
