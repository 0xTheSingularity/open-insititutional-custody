//! Spot-trade verification for the EVM calls release 0 needs
//! (0xTheSingularity/uvm#2146). **Not audited; never use with real funds.**
//!
//! This module is separate from [`crate::EvmAdapter`], whose
//! `ChainAdapter` path stays transfer-only: a contract call never passes
//! `verify_candidate`. Spot verification runs only through
//! [`verify_spot_action`], and only for a profile that the sidecar enrols
//! and the authenticated reservation pins ([`profile::select_profile`]).
//!
//! Order of checks in [`verify_spot_action`], every one before any nonce
//! claim:
//!
//! 1. profile selection: enrolled, enabled, current schema, digest pinned
//!    by the reservation, action permitted ([`profile`], O03.01);
//! 2. outer executor transaction: chain, type, executor key and epoch,
//!    funded contract and its code hash, value, nonce, gas, fees, native
//!    gas balance ([`envelope`], O03.03);
//! 3. input and output assets resolved under the authorized UTH manifest,
//!    with decimals checked against `decimals:` evidence, amounts in
//!    checked integer base units ([`assets`], O03.04);
//! 4. the K02 funded-contract call, per [`profile::K02Abi`] in the policy:
//!    * default, K02 `OrderAccount.executeSwap` ([`order_account`]): the
//!      desk-signed mandate (network, account, grant, entitlement, branch,
//!      order nonce, venue record, recipient, ceilings, floors, deadline)
//!      against the reservation and the profile's account record, the
//!      recovered desk owner, the enrolled venue id, and the account's own
//!      `exactInputSingle` check, from a zero starting allowance (O03.05,
//!      O03.06 on Ethereum and Base, O03.07 on BNB via PancakeSwap V3);
//!    * legacy `execute` batch ([`action`]): reservation id, deadline, and
//!      exactly approve, use, clear with one spender and exact units, then
//!      Uniswap v3, PancakeSwap v2 ([`swap`]) or the CCTP v2 burn
//!      ([`cctp`], O03.08), none of which `OrderAccount` calls.
//!
//! Paired delivery ([`delivery`], O03.09) and the Base fallback lanes
//! ([`fallback`], O03.10) are state checks around these calls. Choices
//! that wait on a decision are fields of [`profile::SpotPolicy`], whose
//! `Default` is the recommended setting.
//!
//! Evidence keys this module adds to the table in [`crate::evidence`]:
//! `balance:<address hex>` (16-byte big-endian native balance,
//! [`envelope::native_balance_key`]) and `decimals:<token hex>` (one byte,
//! the token's `decimals()` at the evidence block, [`token_decimals_key`]).
//!
//! Tests: `tests/spot_*.rs`; Solidity checks in
//! `contracts/test/OrderAccountCalldata.t.sol` (K02 ABI) and
//! `contracts/test/SpotExecutor.t.sol` (legacy batch).

pub mod abi;
pub mod action;
pub mod assets;
pub mod cctp;
pub mod delivery;
pub mod envelope;
pub mod fallback;
pub mod order_account;
pub mod profile;
pub mod routers;
pub mod swap;

use crate::address::Address;
use crate::evidence::get_item;
use action::{decode_k02_action, verify_atomic_sequence, AllowanceExpectation};
use assets::{resolve, uth_to_native, AssetExpectation, UthAssetEntry, UthManifest};
use cctp::{BurnTerms, DepositForBurn};
use envelope::{verify_envelope, EnvelopeExpectation};
use oic_adapter_api::ChainProfile;
use oic_domain_types::{EvidenceBundle, Hash32, KeyDescriptor, OicError, OicResult};
use routers::RouterFamily;
use profile::{select_profile, K02Abi, SpotActionKind, SpotPolicy, SpotProfile, SpotProfileRef, VenueDeployment};
use swap::SwapTerms;

/// Key `decimals:<token hex>` of a token's one-byte `decimals()` answer at
/// the evidence block.
pub fn token_decimals_key(token: &Address) -> String {
    format!("decimals:{}", hex::encode(token))
}

/// What the venue call must do, per action kind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SpotTerms {
    /// A swap into `output` (O03.06, O03.07).
    Swap {
        /// Output asset.
        output: AssetExpectation,
        /// Signed minimum output in UTH units.
        min_output_units: u64,
        /// Proceeds recipient.
        recipient: Address,
        /// Uniswap v3 fee tier; ignored on v2.
        fee_tier: u32,
        /// Uniswap v3 price limit word.
        sqrt_price_limit: [u8; 32],
    },
    /// A CCTP burn (O03.08). `amount` must equal the resolved input.
    Burn(BurnTerms),
}

/// One authorized spot order, as the finalized reservation states it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpotOrder {
    /// The profile the reservation pins; `None` keeps transfer-only behavior.
    pub profile_ref: Option<SpotProfileRef>,
    /// The action kind.
    pub action: SpotActionKind,
    /// Digest of the UTH manifest the order was authorized under.
    pub manifest_digest: Hash32,
    /// Outer transaction expectation.
    pub envelope: EnvelopeExpectation,
    /// Reservation id the K02 action must carry.
    pub reservation_id: [u8; 32],
    /// Signed execution deadline.
    pub deadline: u64,
    /// Input asset.
    pub input: AssetExpectation,
    /// Exact input in UTH units.
    pub input_units: u64,
    /// The venue terms.
    pub terms: SpotTerms,
    /// Mandate fields only the K02 `OrderAccount` call carries; required
    /// under [`K02Abi::OrderAccountExecuteSwap`].
    pub order_account: Option<OrderAccountTerms>,
}

/// What the reservation says about the K02 mandate, beyond [`SpotOrder`].
/// The mandate's `entitlement` must equal [`SpotOrder::reservation_id`],
/// `maxIn` the reserved input, `minOut` the signed floor and `deadline` the
/// signed deadline. Amounts are UTH units of the input (fees) or output
/// (floors) asset; zero is allowed here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrderAccountTerms {
    /// The grant the mandate was signed under.
    pub grant_id: u64,
    /// The X02 branch.
    pub branch: [u8; 32],
    /// The order nonce.
    pub order_nonce: u64,
    /// The route's UTH mapping digest.
    pub mapping_digest: [u8; 32],
    /// The quote fee actually withheld (outer `fee` argument), input units.
    pub fee_units: u64,
    /// The signed fee ceiling, input units.
    pub max_fee_units: u64,
    /// The signed fee recipient.
    pub fee_recipient: Address,
    /// The signed net floor, output units.
    pub net_min_out_units: u64,
    /// The signed outside-cost allowance, output units.
    pub max_outside_cost_units: u64,
}

/// What a verified spot candidate commits to; W01 records it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SpotEffect {
    /// A swap against `pool` with these native amounts.
    Swap {
        /// Pool or pair traded against.
        pool: Address,
        /// Exact input.
        amount_in: u128,
        /// Minimum output.
        min_amount_out: u128,
    },
    /// A burn.
    Burn(DepositForBurn),
    /// A K02 `OrderAccount.executeSwap`.
    OrderSwap {
        /// Pool traded against.
        pool: Address,
        /// Exact input.
        amount_in: u128,
        /// `amountOutMinimum`: the mandate's output floor.
        min_amount_out: u128,
        /// Quote fee paid in the input token.
        fee: u128,
        /// The EIP-712 mandate digest the account records as consumed.
        mandate_digest: [u8; 32],
    },
}

/// Result of [`verify_spot_action`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedSpot {
    /// Digest of the profile used.
    pub profile_digest: Hash32,
    /// SHA-256 of the unsigned candidate bytes (O03.02's candidate commitment).
    pub candidate_commitment: Hash32,
    /// The digest the executor signs.
    pub signing_digest: [u8; 32],
    /// Executor nonce spent.
    pub nonce: u64,
    /// Worst-case native fee.
    pub worst_case_fee: u128,
    /// The decoded effect.
    pub effect: SpotEffect,
}

fn resolve_checked<'m>(manifest: &'m UthManifest, digest: &Hash32, want: &AssetExpectation, evidence: &EvidenceBundle) -> OicResult<&'m UthAssetEntry> {
    let entry = resolve(manifest, digest, want)?;
    let raw = get_item(evidence, &token_decimals_key(&want.contract))?;
    match raw {
        [d] if *d == entry.decimals => Ok(entry),
        [d] => Err(OicError::scope(format!("token reports {d} decimals; the mapping assumes {}", entry.decimals))),
        _ => Err(OicError::stale_evidence("decimals evidence must be one byte")),
    }
}

/// Verify unsigned spot candidate `bytes` against `order`.
///
/// Every refusal happens before any nonce claim. See the module docs for
/// the order of checks.
#[allow(clippy::too_many_arguments)]
pub fn verify_spot_action(
    bytes: &[u8],
    chain: &ChainProfile,
    enrolled: &[SpotProfile],
    executor_key: &KeyDescriptor,
    manifest: &UthManifest,
    order: &SpotOrder,
    evidence: &EvidenceBundle,
    policy: &SpotPolicy,
) -> OicResult<VerifiedSpot> {
    let spot = select_profile(enrolled, order.profile_ref.as_ref(), order.action)?;
    // The evidence observation time is the only clock the verifier has.
    if order.deadline <= evidence.observed_at.0 {
        return Err(OicError::stale_evidence(format!("order deadline {} is not after the evidence time {}", order.deadline, evidence.observed_at.0)));
    }
    let env = verify_envelope(bytes, chain, spot, executor_key, &order.envelope, evidence)?;
    let input = resolve_checked(manifest, &order.manifest_digest, &order.input, evidence)?;
    let amount_in = uth_to_native(order.input_units, input)?;
    let effect = match policy.k02_abi {
        K02Abi::OrderAccountExecuteSwap => verify_order_account(&env.tx.data, spot, manifest, order, input, amount_in, evidence, policy)?,
        K02Abi::LegacyExecuteBatch => verify_legacy_batch(&env.tx.data, spot, manifest, order, amount_in, evidence, policy)?,
    };
    Ok(VerifiedSpot {
        profile_digest: spot.digest()?,
        candidate_commitment: oic_canonical_encoding::sha256(bytes),
        signing_digest: env.signing_digest,
        nonce: env.tx.nonce,
        worst_case_fee: env.worst_case_fee,
        effect,
    })
}

/// The legacy `execute` batch ([`K02Abi::LegacyExecuteBatch`]).
fn verify_legacy_batch(data: &[u8], spot: &SpotProfile, manifest: &UthManifest, order: &SpotOrder, amount_in: u128, evidence: &EvidenceBundle, policy: &SpotPolicy) -> OicResult<SpotEffect> {
    let action = decode_k02_action(data)?;
    let funded = spot.funded_contract_address()?;
    let spender = match (&spot.venue, order.action) {
        (VenueDeployment::UniswapV3 { router, .. }, SpotActionKind::UniswapV3ExactInputSingle)
        | (VenueDeployment::UniswapV2 { router, .. }, SpotActionKind::PancakeV2ExactTokensForTokens)
        | (VenueDeployment::Aerodrome { router, .. }, SpotActionKind::AerodromeExactTokensForTokens) => {
            if spot.router_family == Some(RouterFamily::UniversalRouter) {
                return Err(OicError::unsupported("the Universal Router pulls input through Permit2; the legacy batch grants no Permit2 allowance"));
            }
            router
        }
        (VenueDeployment::CctpV2 { token_messenger, .. }, SpotActionKind::CctpV2DepositForBurn) => token_messenger,
        _ => return Err(OicError::unsupported(format!("{:?} is not an allowance-wrapped action for this profile's venue", order.action))),
    };
    let allowance = AllowanceExpectation {
        reservation_id: order.reservation_id,
        deadline: order.deadline,
        token: order.input.contract,
        owner: funded,
        spender: crate::address::to_address(spender.as_slice(), "spender")?,
        amount: amount_in,
    };
    let use_call = verify_atomic_sequence(&action, &allowance, evidence, policy)?;
    let effect = match &order.terms {
        SpotTerms::Swap { output, min_output_units, recipient, fee_tier, sqrt_price_limit } => {
            let out = resolve_checked(manifest, &order.manifest_digest, output, evidence)?;
            let terms = SwapTerms {
                token_in: order.input.contract,
                token_out: output.contract,
                amount_in,
                min_amount_out: uth_to_native(*min_output_units, out)?,
                recipient: *recipient,
                deadline: order.deadline,
                fee_tier: *fee_tier,
                sqrt_price_limit: *sqrt_price_limit,
            };
            let family = spot.router_family.ok_or_else(|| OicError::unsupported("spot profile names no router family"))?;
            let pool = routers::verify_router_call(use_call, family, &spot.venue, &terms, evidence, policy)?;
            SpotEffect::Swap { pool, amount_in, min_amount_out: terms.min_amount_out }
        }
        SpotTerms::Burn(terms) => {
            if order.action != SpotActionKind::CctpV2DepositForBurn {
                return Err(OicError::invalid_request("burn terms need the CCTP action"));
            }
            if terms.amount != amount_in {
                return Err(OicError::invalid_request("burn terms amount differs from the reserved input"));
            }
            SpotEffect::Burn(cctp::verify_cctp_burn(use_call, &spot.venue, terms, policy)?)
        }
    };
    let swap_action = matches!(order.action, SpotActionKind::UniswapV3ExactInputSingle | SpotActionKind::PancakeV2ExactTokensForTokens | SpotActionKind::AerodromeExactTokensForTokens);
    if matches!(effect, SpotEffect::Swap { .. }) != swap_action {
        return Err(OicError::invalid_request("order terms do not match the order's action kind"));
    }
    Ok(effect)
}

fn units_or_zero(units: u64, entry: &UthAssetEntry) -> OicResult<u128> {
    if units == 0 {
        Ok(0)
    } else {
        uth_to_native(units, entry)
    }
}

fn require_field<T: PartialEq + std::fmt::Debug>(got: T, want: T, what: &str) -> OicResult<()> {
    if got != want {
        return Err(OicError::unverifiable(format!("mandate {what} {got:?} is not the reserved {want:?}")));
    }
    Ok(())
}

/// The K02 `OrderAccount.executeSwap` call ([`K02Abi::OrderAccountExecuteSwap`]).
///
/// Refuses: an action other than `exactInputSingle` or a profile without
/// an account record (`UnsupportedCapability`); a mandate for another
/// network, account, grant, deadline, entitlement, branch, order nonce,
/// route, recipient, ceiling or floor (`UnverifiableTransaction`); a
/// signature that does not recover the enrolled owner (`InvalidSignature`);
/// a route not in the account's constructor venues or whose pool is not
/// the derived pool with code; a venue call the account would revert; an
/// outer fee other than the reserved one; and an outstanding allowance.
#[allow(clippy::too_many_arguments)]
fn verify_order_account(
    data: &[u8],
    spot: &SpotProfile,
    manifest: &UthManifest,
    order: &SpotOrder,
    input: &UthAssetEntry,
    amount_in: u128,
    evidence: &EvidenceBundle,
    policy: &SpotPolicy,
) -> OicResult<SpotEffect> {
    use crate::address::to_address;
    use order_account::{check_venue_call, decode_execute_swap, recover_mandate_signer, venue_id, DESTINATION_MAY_RECEIVE};
    if order.action != SpotActionKind::UniswapV3ExactInputSingle {
        return Err(OicError::unsupported(format!(
            "K02 OrderAccount only calls exactInputSingle; {:?} needs K02Abi::LegacyExecuteBatch",
            order.action
        )));
    }
    let account = spot.order_account.as_ref().ok_or_else(|| OicError::unsupported("spot profile has no K02 OrderAccount record"))?;
    let terms = order.order_account.as_ref().ok_or_else(|| OicError::invalid_request("order has no K02 OrderAccount terms"))?;
    let SpotTerms::Swap { output, min_output_units, recipient, fee_tier, sqrt_price_limit } = &order.terms else {
        return Err(OicError::invalid_request("K02 OrderAccount orders are swaps"));
    };
    let VenueDeployment::UniswapV3 { router, factory, pool_init_code_hash } = &spot.venue else {
        return Err(OicError::scope("spot profile venue is not an exactInputSingle router"));
    };
    if spot.router_family != Some(RouterFamily::SwapRouter02) {
        return Err(OicError::unsupported(format!(
            "K02 OrderAccount calls only the SwapRouter02 exactInputSingle shape; {:?} needs a K02 call for it",
            spot.router_family
        )));
    }
    let router = to_address(router.as_slice(), "router")?;
    let funded = spot.funded_contract_address()?;
    let call = decode_execute_swap(data)?;
    let m = &call.mandate;

    // Authority, in the account's order: network, account, grant, deadline, desk key.
    require_field(m.network, spot.chain_id, "network")?;
    require_field(m.account, funded, "account")?;
    require_field(m.grant_id, terms.grant_id, "grant id")?;
    require_field(m.deadline, order.deadline, "deadline")?;
    let owner = to_address(account.owner.as_slice(), "order account owner")?;
    if recover_mandate_signer(m, &call.signature)? != owner {
        return Err(OicError::invalid_signature("mandate is not signed by the account's enrolled desk owner"));
    }

    // Consumption: the reservation is the entitlement.
    require_field(m.entitlement, order.reservation_id, "entitlement")?;
    require_field(m.branch, terms.branch, "branch")?;
    require_field(m.order_nonce, terms.order_nonce, "order nonce")?;

    // Route: the profile's router, the order's pair and tier, a constructor venue, the derived pool.
    require_field(m.router, router, "router")?;
    require_field(m.spender, router, "spender")?;
    require_field(m.token_in, order.input.contract, "tokenIn")?;
    require_field(m.token_out, output.contract, "tokenOut")?;
    require_field(m.fee, *fee_tier, "fee tier")?;
    require_field(m.mapping_digest, terms.mapping_digest, "mapping digest")?;
    let id = m.venue_id();
    let enrolled = account.venues.iter().try_fold(false, |found, v| -> OicResult<bool> {
        let a = |b: &oic_domain_types::Bytes, w: &str| to_address(b.as_slice(), w);
        let vid = venue_id(&a(&v.router, "venue router")?, &a(&v.spender, "venue spender")?, &a(&v.pool, "venue pool")?, &a(&v.token_in, "venue tokenIn")?, &a(&v.token_out, "venue tokenOut")?, v.fee, &v.mapping_digest.0);
        Ok(found || vid == id)
    })?;
    if !enrolled {
        return Err(OicError::scope(format!("route 0x{} is not one of the account's constructor venues", hex::encode(id))));
    }
    let pool = swap::uniswap_v3_pool(&to_address(factory.as_slice(), "factory")?, &pool_init_code_hash.0, &m.token_in, &m.token_out, m.fee)?;
    require_field(m.pool, pool, "pool")?;
    swap::require_code(evidence, &pool, "derived pool")?;

    // Recipient: the account, or its enrolled destination.
    require_field(m.recipient, *recipient, "recipient")?;
    let destination = to_address(account.destination.as_slice(), "order account destination")?;
    if m.recipient != funded && !(DESTINATION_MAY_RECEIVE && m.recipient == destination) {
        return Err(OicError::unverifiable("proceeds must go to the account or its enrolled destination"));
    }

    // Amounts: exact input, the signed floors, the account's venue-call check.
    let out = resolve_checked(manifest, &order.manifest_digest, output, evidence)?;
    require_field(m.max_in, amount_in, "maxIn")?;
    require_field(m.min_out, uth_to_native(*min_output_units, out)?, "minOut")?;
    require_field(m.net_min_out, units_or_zero(terms.net_min_out_units, out)?, "netMinOut")?;
    require_field(m.max_outside_cost, units_or_zero(terms.max_outside_cost_units, out)?, "maxOutsideCost")?;
    if *sqrt_price_limit != [0; 32] {
        return Err(OicError::unsupported("K02 OrderAccount requires a zero price limit"));
    }
    let floor = m.output_floor()?;
    let p = check_venue_call(m, floor, &call.venue_call, policy)?;
    if p.amount_in != amount_in {
        return Err(OicError::unverifiable(format!("venue call input {} is not the reserved {amount_in}", p.amount_in)));
    }

    // Fee: the reserved fee, within the signed ceiling, to the signed recipient.
    let fee = units_or_zero(terms.fee_units, input)?;
    require_field(m.max_fee, units_or_zero(terms.max_fee_units, input)?, "maxFee")?;
    require_field(m.fee_recipient, terms.fee_recipient, "fee recipient")?;
    if call.fee != fee {
        return Err(OicError::unverifiable(format!("outer fee {} is not the reserved {fee}", call.fee)));
    }
    if call.fee > m.max_fee {
        return Err(OicError::unverifiable(format!("outer fee {} is above maxFee {}", call.fee, m.max_fee)));
    }

    // The account reverts on any starting allowance; refuse it here first.
    crate::check_allowances(evidence, &funded)?;
    Ok(SpotEffect::OrderSwap { pool, amount_in, min_amount_out: floor, fee, mandate_digest: m.digest() })
}
