//! Reviewed, versioned spot profiles (O03.01, 0xTheSingularity/uvm#2447).
//!
//! A [`SpotProfile`] names everything one spot route may touch on one
//! network: the executor key and epoch, the funded contract and its code
//! hash, the venue deployment, the permitted action kinds and the gas
//! bound. Its [`SpotProfile::digest`] is what a reservation pins.
//!
//! [`select_profile`] is the only way to obtain a profile for verification.
//! It needs the sidecar's enrolled configuration *and* the authenticated
//! reservation's [`SpotProfileRef`] to agree on id and digest, and the
//! profile to be enabled, at the current schema version, and to permit the
//! action. Without a reservation reference nothing but the existing
//! transfer path ([`crate::EvmAdapter`]) is available, so installing this
//! code or supplying a candidate grants no new authority.

use super::routers::RouterFamily;
use crate::address::Address;
use oic_domain_types::{Bytes, Hash32, NetworkId, OicError, OicResult};
use serde::{Deserialize, Serialize};

/// The only [`SpotProfile::schema_version`] this build accepts.
pub const SPOT_PROFILE_SCHEMA_VERSION: u32 = 1;

/// One kind of action a profile may permit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum SpotActionKind {
    /// Uniswap v3 SwapRouter02 `exactInputSingle`, wrapped in the K02 atomic
    /// allowance sequence (O03.06).
    UniswapV3ExactInputSingle,
    /// PancakeSwap v2 `swapExactTokensForTokens`, wrapped likewise (O03.07).
    PancakeV2ExactTokensForTokens,
    /// CCTP v2 TokenMessengerV2 `depositForBurn`, wrapped likewise (O03.08).
    CctpV2DepositForBurn,
    /// OP Stack portal `depositTransaction` carrying the Base payload (O03.10).
    OpPortalDeposit,
    /// The zero-value self-call that only consumes a Base nonce (O03.10).
    NonceBurnNoop,
    /// Aerodrome `swapExactTokensForTokens` on Base (D47).
    AerodromeExactTokensForTokens,
}

/// Where a profile's venue lives. Each network gets its own deployment
/// evidence even when venues share a family.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum VenueDeployment {
    /// Uniswap v3: SwapRouter02, factory and pool init code hash.
    UniswapV3 { router: Bytes, factory: Bytes, pool_init_code_hash: Hash32 },
    /// Uniswap v2 family (PancakeSwap v2): router, factory, pair init code
    /// hash and the pair's fixed swap fee in basis points (recorded policy).
    UniswapV2 { router: Bytes, factory: Bytes, pair_init_code_hash: Hash32, fee_bps: u32 },
    /// Circle CCTP v2: TokenMessengerV2 and the token it burns.
    CctpV2 { token_messenger: Bytes, burn_token: Bytes },
    /// Aerodrome on Base: router, pool factory, the pool implementation the
    /// factory clones, and whether the route uses the stable pool.
    Aerodrome { router: Bytes, factory: Bytes, pool_implementation: Bytes, stable: bool },
    /// OP Stack: the L1 portal and the L2 chain id it deposits into.
    OpPortal { portal: Bytes, l2_chain_id: u64 },
    /// No venue (nonce burn).
    None,
}

/// A reviewed spot profile.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpotProfile {
    /// Must equal [`SPOT_PROFILE_SCHEMA_VERSION`].
    pub schema_version: u32,
    /// Stable id the reservation names.
    pub profile_id: String,
    /// Network the profile is for; must equal the chain profile's.
    pub network_id: NetworkId,
    /// Chain id signed into the transaction.
    pub chain_id: u64,
    /// Executor EOA that signs the outer transaction (20 bytes).
    pub executor: Bytes,
    /// Executor key epoch; a rotation suspends the profile.
    pub executor_epoch: u64,
    /// The funded K02 contract the outer transaction calls (20 bytes).
    pub funded_contract: Bytes,
    /// keccak256 of the funded contract's runtime code at review time.
    pub funded_contract_code_hash: Hash32,
    /// Venue deployment on this network.
    pub venue: VenueDeployment,
    /// The ABI the venue's router speaks (D47); `None` for profiles that
    /// do not swap.
    pub router_family: Option<RouterFamily>,
    /// Permitted action kinds.
    pub actions: Vec<SpotActionKind>,
    /// Largest gas limit the outer transaction may carry.
    pub max_gas_limit: u64,
    /// Disabled profiles are refused; disabling is the rollback.
    pub enabled: bool,
    /// The reviewed source revision this profile was qualified against.
    pub reviewed_revision: String,
    /// The K02 order account's constructor record, needed under
    /// [`K02Abi::OrderAccountExecuteSwap`]. `None` for a legacy profile.
    #[serde(default)]
    pub order_account: Option<OrderAccountDeployment>,
}

/// One `OrderAccount.Venue` the account was constructed with.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrderAccountVenue {
    /// Venue kind 0 to 3 (`order_account::KIND_*`).
    pub kind: u8,
    /// Router the venue call goes to (20 bytes).
    pub router: Bytes,
    /// Spender the account approves (20 bytes).
    pub spender: Bytes,
    /// Pool (20 bytes); the pool factory for Aerodrome (kind 3).
    pub pool: Bytes,
    /// Input token (20 bytes).
    pub token_in: Bytes,
    /// Output token (20 bytes).
    pub token_out: Bytes,
    /// Fee tier; the stable flag (0 or 1) for Aerodrome.
    pub fee: u32,
    /// UTH mapping digest of this route.
    pub mapping_digest: Hash32,
}

/// One `OrderAccount.BurnRoute` the account was constructed with.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrderAccountBurnRoute {
    /// TokenMessengerV2 (20 bytes).
    pub messenger: Bytes,
    /// Burned token (20 bytes).
    pub burn_token: Bytes,
    /// CCTP destination domain.
    pub destination_domain: u32,
    /// Mint recipient.
    pub mint_recipient: Hash32,
    /// Destination caller: zero by default (D113 (c)), or a relay an order pins.
    pub destination_caller: Hash32,
}

/// One `OrderAccount.PortalRoute` the account was constructed with.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrderAccountPortalRoute {
    /// OptimismPortal (20 bytes).
    pub portal: Bytes,
    /// L2 target (20 bytes).
    pub to: Bytes,
    /// The reviewed `l1Counterpart` of the `OrderAccount` at `to`: the L1
    /// account whose OP alias it admits as a caller (D76). Not part of the
    /// route id. It lives here so [`SpotProfile::digest`], which the
    /// reservation pins, covers it. `None` refuses every deposit and is
    /// absent from the encoding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub l1_counterpart: Option<Bytes>,
}

/// The reviewed immutables of a K02 `OrderAccount`: who signs mandates,
/// where exits and proceeds may go, and the fixed venue set. The account
/// address is [`SpotProfile::funded_contract`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrderAccountDeployment {
    /// `owner`, the enrolled desk key that signs mandates (20 bytes).
    pub owner: Bytes,
    /// `destination`, the fixed exit (20 bytes).
    pub destination: Bytes,
    /// The constructor `l1Counterpart`: the L1 funded account whose OP
    /// alias may submit mandates on this L2 (D76). `None` on L1.
    #[serde(default)]
    pub l1_counterpart: Option<Bytes>,
    /// The constructor `venues`.
    pub venues: Vec<OrderAccountVenue>,
    /// The constructor `burns`.
    #[serde(default)]
    pub burns: Vec<OrderAccountBurnRoute>,
    /// The constructor `portals`.
    #[serde(default)]
    pub portals: Vec<OrderAccountPortalRoute>,
}

/// Which K02 funded-contract ABI the outer transaction calls (decision D75).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum K02Abi {
    /// K02's `OrderAccount` (uvm `contracts/evm/src/OrderAccount.sol` at
    /// `a9eff9757`): `executeSwap` over venue kinds 0 to 3, `executeBurn`
    /// and `executeDeposit`, each with an owner-signed `ExecutorOrder` naming its mandate (D97). The ruled
    /// default (D75).
    #[default]
    OrderAccountExecuteSwap,
    /// The earlier O03 fixture shape `execute(bytes32, uint256,
    /// (address,uint256,bytes)[])` with an explicit approve, use, clear
    /// batch. A rejected path (D75), kept off by default so its PancakeSwap
    /// v2, CCTP and fallback tests keep running.
    LegacyExecuteBatch,
}

impl SpotProfile {
    /// SHA-256 of the canonical encoding; what a reservation pins and W01
    /// records next to the reviewed revision.
    pub fn digest(&self) -> OicResult<Hash32> {
        Ok(oic_canonical_encoding::sha256(&oic_canonical_encoding::canonical_bytes(self)?))
    }

    /// [`Self::executor`] as an address.
    pub fn executor_address(&self) -> OicResult<Address> {
        crate::address::to_address(self.executor.as_slice(), "spot profile executor")
    }

    /// [`Self::funded_contract`] as an address.
    pub fn funded_contract_address(&self) -> OicResult<Address> {
        crate::address::to_address(self.funded_contract.as_slice(), "spot profile funded contract")
    }
}

/// What the authenticated reservation says about the profile.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpotProfileRef {
    /// [`SpotProfile::profile_id`].
    pub profile_id: String,
    /// [`SpotProfile::digest`] at reservation time.
    pub profile_digest: Hash32,
}

/// Choose the enrolled profile for `action`.
///
/// Refusals, all before any nonce claim: `UnsupportedCapability` with no
/// reservation reference (the transfer path stays the only path), an id the
/// sidecar does not enrol, a disabled profile, an unknown schema version or
/// an action the profile does not permit; `ScopeMismatch` when two enrolled
/// profiles share the id or the digest differs (a stale or edited profile).
pub fn select_profile<'a>(enrolled: &'a [SpotProfile], reserved: Option<&SpotProfileRef>, action: SpotActionKind) -> OicResult<&'a SpotProfile> {
    let reserved = reserved.ok_or_else(|| OicError::unsupported("no spot profile is reserved: only native and ERC-20 transfers are available"))?;
    let mut matching = enrolled.iter().filter(|p| p.profile_id == reserved.profile_id);
    let profile = matching.next().ok_or_else(|| OicError::unsupported(format!("spot profile `{}` is not enrolled in this sidecar", reserved.profile_id)))?;
    if matching.next().is_some() {
        return Err(OicError::scope(format!("spot profile `{}` is enrolled more than once", reserved.profile_id)));
    }
    if profile.schema_version != SPOT_PROFILE_SCHEMA_VERSION {
        return Err(OicError::unsupported(format!("spot profile schema version {} is not {SPOT_PROFILE_SCHEMA_VERSION}", profile.schema_version)));
    }
    if !profile.enabled {
        return Err(OicError::unsupported(format!("spot profile `{}` is disabled", profile.profile_id)));
    }
    if profile.digest()? != reserved.profile_digest {
        return Err(OicError::scope(format!("spot profile `{}` differs from the digest the reservation pinned", profile.profile_id)));
    }
    if !profile.actions.contains(&action) {
        return Err(OicError::unsupported(format!("spot profile `{}` does not permit {action:?}", profile.profile_id)));
    }
    Ok(profile)
}

/// Naman's rulings (D63, D73-D75, D113), on by default. Each non-default
/// setting is a rejected path kept only so its tests keep running. Every
/// verifier takes one; [`SpotPolicy::default`] is the reviewed setting.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpotPolicy {
    /// O03.08: refuse a CCTP burn whose `destinationCaller` is zero, as
    /// D14 did. Default `false`: D113 (c) replaces D14, so the caller is
    /// zero and anyone may mint to the fixed recipient. Kept only for its
    /// test.
    pub refuse_zero_cctp_caller: bool,
    /// O03.06/O03.07: accept a minimum output above the signed floor.
    /// Default `false`: the floor must equal the signed value exactly.
    pub allow_stricter_min_out: bool,
    /// O03.05: sign when the funded contract already has a non-zero
    /// allowance outstanding. Default `false`: refuse until the account
    /// policy defines safe handling.
    pub allow_starting_allowance: bool,
    /// O03.09: accept a paired-delivery credit split over several
    /// transfers. Default `false`: one exact credit per asset.
    pub allow_split_delivery_credits: bool,
    /// O03.05 / D75: the funded-contract ABI. Default: K02 `OrderAccount`.
    /// `allow_stricter_min_out` and `allow_starting_allowance` apply only
    /// to the legacy batch; `OrderAccount` reverts in both cases.
    pub k02_abi: K02Abi,
}
