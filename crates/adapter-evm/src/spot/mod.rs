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
//!    * default, K02 `OrderAccount` ([`order_account`], D75):
//!      `executeSwap` on venue kinds 0 to 3 (Uniswap and PancakeSwap V3
//!      SwapRouter, SwapRouter02 and SmartRouter, the Universal Routers
//!      with `payerIsUser = false`, Aerodrome), or `executeBurn` for the
//!      CCTP v2 burn. The mandate and the owner-signed `ExecutorOrder`
//!      that names its digest (D97) are checked against the reservation
//!      and the profile's account record, the recovered owner, the enrolled venue or burn route, and the exact call the
//!      account makes, from a zero starting allowance (O03.05-O03.08). The
//!      L1 portal deposit is [`fallback::verify_k02_deposit`] (O03.10);
//!    * legacy `execute` batch ([`action`]), a rejected path kept for its
//!      tests: approve, use, clear around a [`routers`] call or the CCTP
//!      burn ([`cctp`]).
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
/// A burn uses only `order_digest`, `grant_id`, `branch` and `order_nonce`.
/// The mandate's `entitlement` must equal [`SpotOrder::reservation_id`] (D85),
/// `maxIn` the reserved input, `minOut` the signed floor and `deadline` the
/// signed deadline. Amounts are UTH units of the input (fees) or output
/// (floors) asset; zero is allowed here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrderAccountTerms {
    /// EIP-712 digest of the owner-signed `ExecutorOrder` the reservation
    /// authorizes (D97; `oic_cosign::release0::ExecutorOrder::digest`).
    pub order_digest: [u8; 32],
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
    /// A K02 `OrderAccount.executeBurn`.
    OrderBurn {
        /// The `depositForBurn` the account makes.
        burn: DepositForBurn,
        /// The EIP-712 burn mandate digest the account records as consumed.
        mandate_digest: [u8; 32],
    },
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
    /// [`candidate_digest`] of the unsigned candidate bytes, the digest
    /// O03.02's spot binding compares (D96).
    pub candidate_digest: Hash32,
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

/// Domain of [`candidate_digest`]; equals `oic_cosign::release0::CANDIDATE_DOMAIN`.
pub const CANDIDATE_DOMAIN: &str = "OIC/R0/CANDIDATE/v1";

/// `SHA256(u32be(len(CANDIDATE_DOMAIN)) || CANDIDATE_DOMAIN || bytes)`:
/// the release-0 candidate digest (D96), computed here because this crate
/// does not depend on `oic-cosign`. It equals
/// `oic_cosign::release0::candidate_digest` for a candidate with these
/// native unsigned bytes; `oic-cosign`'s `o03_spot_binding` test checks it.
pub fn candidate_digest(bytes: &[u8]) -> Hash32 {
    let mut buf = Vec::with_capacity(4 + CANDIDATE_DOMAIN.len() + bytes.len());
    buf.extend_from_slice(&(CANDIDATE_DOMAIN.len() as u32).to_be_bytes());
    buf.extend_from_slice(CANDIDATE_DOMAIN.as_bytes());
    buf.extend_from_slice(bytes);
    oic_canonical_encoding::sha256(&buf)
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
        candidate_digest: candidate_digest(bytes),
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
                return Err(OicError::unsupported("the legacy batch cannot transfer input to the Universal Router; only K02 OrderAccount (venue kind 2) signs it"));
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

/// The reservation's references for one K02 mandate: the signed order's
/// digest, grant, branch and order nonce.
pub(crate) struct MandateRefs {
    pub order_digest: [u8; 32],
    pub grant_id: u64,
    pub branch: [u8; 32],
    pub order_nonce: u64,
}

/// The account's `_authorize` and `_verifyOrder` checks the adapter can
/// make, in the account's order: network, account, grant and deadline
/// against the reservation; the owner's signature over the order (D97);
/// the order's `mandate` equal to `mandate_digest` (`MandateMismatch`).
/// Then, beyond the account: the order has exactly one EVM action and its
/// `payloadDigest` is `mandate_digest` too (D100: the executed mandate's
/// EIP-712 digest, not the outer transaction's payload digest); the order
/// is the one the reservation authorizes; and entitlement, branch and
/// order nonce match.
#[allow(clippy::too_many_arguments)]
pub(crate) fn check_mandate_authority(
    h: &order_account::MandateHeader,
    chain_id: u64,
    account: Address,
    record: &profile::OrderAccountDeployment,
    entitlement: [u8; 32],
    deadline: u64,
    refs: MandateRefs,
    order: &order_account::ExecutorOrder,
    mandate_digest: &[u8; 32],
    signature: &[u8],
) -> OicResult<()> {
    require_field(h.network, chain_id, "network")?;
    require_field(h.account, account, "account")?;
    require_field(h.grant_id, refs.grant_id, "grant id")?;
    require_field(h.deadline, deadline, "deadline")?;
    let owner = crate::address::to_address(record.owner.as_slice(), "order account owner")?;
    if order_account::recover_order_signer(order, signature)? != owner {
        return Err(OicError::invalid_signature("order is not signed by the account's enrolled owner"));
    }
    if order.mandate != *mandate_digest {
        return Err(OicError::unverifiable(format!("order names mandate 0x{}, not the executed 0x{} (K02 MandateMismatch)", hex::encode(order.mandate), hex::encode(mandate_digest))));
    }
    match order.actions.iter().filter(|a| a.role == order_account::ROLE_EVM).collect::<Vec<_>>().as_slice() {
        [one] if one.payload_digest == *mandate_digest => {}
        [one] => {
            return Err(OicError::unverifiable(format!(
                "order's EVM action payloadDigest 0x{} is not the executed mandate digest 0x{} (D100)",
                hex::encode(one.payload_digest),
                hex::encode(mandate_digest)
            )))
        }
        many => return Err(OicError::unverifiable(format!("order has {} EVM actions; exactly one must name the executed mandate (D100)", many.len()))),
    }
    if order.digest() != refs.order_digest {
        return Err(OicError::unverifiable(format!("order 0x{} is not the reserved signed order 0x{}", hex::encode(order.digest()), hex::encode(refs.order_digest))));
    }
    let (branch, order_nonce) = (refs.branch, refs.order_nonce);
    require_field(h.entitlement, entitlement, "entitlement")?;
    require_field(h.branch, branch, "branch")?;
    require_field(h.order_nonce, order_nonce, "order nonce")?;
    Ok(())
}

/// K02 `OrderAccount` ([`K02Abi::OrderAccountExecuteSwap`]): `executeSwap`
/// for the swap actions, `executeBurn` for the CCTP burn. The portal
/// deposit is [`fallback::verify_k02_deposit`]; PancakeSwap v2 dropped
/// (D75).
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
    if !matches!(order.action, SpotActionKind::UniswapV3ExactInputSingle | SpotActionKind::AerodromeExactTokensForTokens | SpotActionKind::CctpV2DepositForBurn) {
        return Err(OicError::unsupported(format!(
            "K02 OrderAccount has no {:?} call here: PancakeSwap v2 dropped from release 0 (D75) and only K02Abi::LegacyExecuteBatch decodes it; portal deposits go through fallback::verify_k02_deposit",
            order.action
        )));
    }
    let account = spot.order_account.as_ref().ok_or_else(|| OicError::unsupported("spot profile has no K02 OrderAccount record"))?;
    let terms = order.order_account.as_ref().ok_or_else(|| OicError::invalid_request("order has no K02 OrderAccount terms"))?;
    match order.action {
        SpotActionKind::UniswapV3ExactInputSingle | SpotActionKind::AerodromeExactTokensForTokens => verify_order_swap(data, spot, account, terms, manifest, order, input, amount_in, evidence),
        SpotActionKind::CctpV2DepositForBurn => verify_order_burn(data, spot, account, terms, order, amount_in, evidence, policy),
        _ => unreachable!("checked above"),
    }
}

/// `executeSwap` on venue kinds 0 to 3.
///
/// Refuses: a router family K02 does not call or an action that does not
/// match it (`UnsupportedCapability`); a mandate for another network,
/// account, grant, deadline, entitlement, branch, order nonce, venue kind,
/// route, recipient, ceiling or floor (`UnverifiableTransaction`); an
/// order signature that does not recover the enrolled owner
/// (`InvalidSignature`); an order that names another mandate or is not
/// the reserved order; a route not in the account's constructor venues
/// (`ScopeMismatch`) or whose pool is not the derived pool with code; a
/// venue call other than the one the mandate permits; an outer fee other
/// than the reserved one; and an outstanding allowance.
#[allow(clippy::too_many_arguments)]
fn verify_order_swap(
    data: &[u8],
    spot: &SpotProfile,
    account: &profile::OrderAccountDeployment,
    terms: &OrderAccountTerms,
    manifest: &UthManifest,
    order: &SpotOrder,
    input: &UthAssetEntry,
    amount_in: u128,
    evidence: &EvidenceBundle,
) -> OicResult<SpotEffect> {
    use crate::address::to_address;
    use order_account::{check_venue_call, decode_execute_swap, family_kind, venue_id, KIND_AERODROME};
    let family = spot.router_family.ok_or_else(|| OicError::unsupported("spot profile names no router family"))?;
    let kind = family_kind(family).ok_or_else(|| OicError::unsupported(format!("K02 OrderAccount never calls a {family:?} router (D75)")))?;
    if (kind == KIND_AERODROME) != (order.action == SpotActionKind::AerodromeExactTokensForTokens) {
        return Err(OicError::unsupported(format!("{:?} does not match the profile's {family:?} router", order.action)));
    }
    let SpotTerms::Swap { output, min_output_units, recipient, fee_tier, sqrt_price_limit } = &order.terms else {
        return Err(OicError::invalid_request("K02 swap orders carry swap terms"));
    };
    let router = routers::venue_router(&spot.venue)?;
    let funded = spot.funded_contract_address()?;
    let call = decode_execute_swap(data)?;
    let m = &call.mandate;
    check_mandate_authority(&m.header(), spot.chain_id, funded, account, order.reservation_id, order.deadline, MandateRefs { order_digest: terms.order_digest, grant_id: terms.grant_id, branch: terms.branch, order_nonce: terms.order_nonce }, &call.order, &m.digest(), &call.signature)?;

    // Route: the profile's kind and router, the order's pair and tier, a constructor venue, the derived pool.
    require_field(m.venue_kind, kind, "venue kind")?;
    order_account::check_aerodrome_fee(m)?;
    require_field(m.router, router, "router")?;
    require_field(m.spender, router, "spender")?;
    require_field(m.token_in, order.input.contract, "tokenIn")?;
    require_field(m.token_out, output.contract, "tokenOut")?;
    require_field(m.fee, *fee_tier, "fee tier")?;
    require_field(m.mapping_digest, terms.mapping_digest, "mapping digest")?;
    let id = m.venue_id();
    let enrolled = account.venues.iter().try_fold(false, |found, v| -> OicResult<bool> {
        let a = |b: &oic_domain_types::Bytes, w: &str| to_address(b.as_slice(), w);
        let vid = venue_id(v.kind, &a(&v.router, "venue router")?, &a(&v.spender, "venue spender")?, &a(&v.pool, "venue pool")?, &a(&v.token_in, "venue tokenIn")?, &a(&v.token_out, "venue tokenOut")?, v.fee, &v.mapping_digest.0);
        Ok(found || vid == id)
    })?;
    if !enrolled {
        return Err(OicError::scope(format!("route 0x{} is not one of the account's constructor venues", hex::encode(id))));
    }
    let pool = match &spot.venue {
        VenueDeployment::UniswapV3 { factory, pool_init_code_hash, .. } if kind != KIND_AERODROME => {
            let pool = swap::uniswap_v3_pool(&to_address(factory.as_slice(), "factory")?, &pool_init_code_hash.0, &m.token_in, &m.token_out, m.fee)?;
            require_field(m.pool, pool, "pool")?;
            pool
        }
        VenueDeployment::Aerodrome { factory, pool_implementation, stable, .. } if kind == KIND_AERODROME => {
            let factory = to_address(factory.as_slice(), "factory")?;
            require_field(m.pool, factory, "pool factory")?;
            require_field(m.fee, u32::from(*stable), "stable flag")?;
            routers::aerodrome_pool(&factory, &to_address(pool_implementation.as_slice(), "pool implementation")?, &m.token_in, &m.token_out, *stable)?
        }
        _ => return Err(OicError::scope("spot profile venue does not match its router family")),
    };
    swap::require_code(evidence, &pool, "derived pool")?;

    // Recipient: the account, or its enrolled destination.
    require_field(m.recipient, *recipient, "recipient")?;
    let destination = to_address(account.destination.as_slice(), "order account destination")?;
    if m.recipient != funded && m.recipient != destination {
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
    let p = check_venue_call(m, floor, &call.venue_call)?;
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

/// `executeBurn`: the mandate against the reservation, an enrolled burn
/// route, and the `depositForBurn` call the account builds, checked by
/// [`cctp::verify_cctp_burn`] against the order's burn terms.
#[allow(clippy::too_many_arguments)]
fn verify_order_burn(
    data: &[u8],
    spot: &SpotProfile,
    account: &profile::OrderAccountDeployment,
    terms: &OrderAccountTerms,
    order: &SpotOrder,
    amount_in: u128,
    evidence: &EvidenceBundle,
    policy: &SpotPolicy,
) -> OicResult<SpotEffect> {
    use crate::address::to_address;
    let SpotTerms::Burn(burn_terms) = &order.terms else {
        return Err(OicError::invalid_request("burn orders carry burn terms"));
    };
    if burn_terms.amount != amount_in {
        return Err(OicError::invalid_request("burn terms amount differs from the reserved input"));
    }
    let VenueDeployment::CctpV2 { token_messenger, .. } = &spot.venue else {
        return Err(OicError::scope("spot profile venue is not CCTP v2"));
    };
    let funded = spot.funded_contract_address()?;
    let call = order_account::decode_execute_burn(data)?;
    let m = &call.mandate;
    check_mandate_authority(&m.header(), spot.chain_id, funded, account, order.reservation_id, order.deadline, MandateRefs { order_digest: terms.order_digest, grant_id: terms.grant_id, branch: terms.branch, order_nonce: terms.order_nonce }, &call.order, &m.digest(), &call.signature)?;
    require_field(m.burn_token, order.input.contract, "burnToken")?;
    require_field(m.amount, amount_in, "amount")?;
    let id = m.route_id();
    let enrolled = account.burns.iter().try_fold(false, |found, r| -> OicResult<bool> {
        let rid = order_account::burn_route_id(&to_address(r.messenger.as_slice(), "route messenger")?, &to_address(r.burn_token.as_slice(), "route burn token")?, r.destination_domain, &r.mint_recipient.0, &r.destination_caller.0);
        Ok(found || rid == id)
    })?;
    if !enrolled {
        return Err(OicError::scope(format!("burn route 0x{} is not one of the account's constructor routes", hex::encode(id))));
    }
    let built = action::ExecutorCall { target: m.messenger, value: 0, data: order_account::burn_call(m) };
    if m.messenger != to_address(token_messenger.as_slice(), "token messenger")? {
        return Err(OicError::unverifiable("burn mandate names another messenger than the profile's TokenMessengerV2"));
    }
    let burn = cctp::verify_cctp_burn(&built, &spot.venue, burn_terms, policy)?;
    crate::check_allowances(evidence, &funded)?;
    Ok(SpotEffect::OrderBurn { burn, mandate_digest: m.digest() })
}
