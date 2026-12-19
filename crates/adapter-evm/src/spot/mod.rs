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
//! 3. the K02 `execute` call: reservation id, deadline, and exactly
//!    approve, use, clear with one spender and exact units, from a zero
//!    starting allowance ([`action`], O03.05);
//! 4. input and output assets resolved under the authorized UTH manifest,
//!    with decimals checked against `decimals:` evidence, amounts in
//!    checked integer base units ([`assets`], O03.04);
//! 5. the venue call: Uniswap v3 on Ethereum and Base, PancakeSwap v2 on
//!    BNB ([`swap`], O03.06, O03.07) or the CCTP v2 burn ([`cctp`], O03.08).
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
//! Tests: `tests/spot_*.rs`; Solidity fixtures in
//! `contracts/test/SpotExecutor.t.sol`.

pub mod abi;
pub mod action;
pub mod assets;
pub mod cctp;
pub mod delivery;
pub mod envelope;
pub mod fallback;
pub mod profile;
pub mod swap;

use crate::address::Address;
use crate::evidence::get_item;
use action::{decode_k02_action, verify_atomic_sequence, AllowanceExpectation};
use assets::{resolve, uth_to_native, AssetExpectation, UthAssetEntry, UthManifest};
use cctp::{BurnTerms, DepositForBurn};
use envelope::{verify_envelope, EnvelopeExpectation};
use oic_adapter_api::ChainProfile;
use oic_domain_types::{EvidenceBundle, Hash32, KeyDescriptor, OicError, OicResult};
use profile::{select_profile, SpotActionKind, SpotPolicy, SpotProfile, SpotProfileRef, VenueDeployment};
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
    let action = decode_k02_action(&env.tx.data)?;
    let input = resolve_checked(manifest, &order.manifest_digest, &order.input, evidence)?;
    let amount_in = uth_to_native(order.input_units, input)?;
    let funded = spot.funded_contract_address()?;
    let spender = match (&spot.venue, order.action) {
        (VenueDeployment::UniswapV3 { router, .. }, SpotActionKind::UniswapV3ExactInputSingle)
        | (VenueDeployment::UniswapV2 { router, .. }, SpotActionKind::PancakeV2ExactTokensForTokens) => router,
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
            let pool = match order.action {
                SpotActionKind::UniswapV3ExactInputSingle => swap::verify_uniswap_v3_call(use_call, &spot.venue, &terms, evidence, policy)?,
                _ => swap::verify_pancake_v2_call(use_call, &spot.venue, &terms, evidence, policy)?,
            };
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
    if matches!(effect, SpotEffect::Swap { .. }) != matches!(order.action, SpotActionKind::UniswapV3ExactInputSingle | SpotActionKind::PancakeV2ExactTokensForTokens) {
        return Err(OicError::invalid_request("order terms do not match the order's action kind"));
    }
    Ok(VerifiedSpot {
        profile_digest: spot.digest()?,
        candidate_commitment: oic_canonical_encoding::sha256(bytes),
        signing_digest: env.signing_digest,
        nonce: env.tx.nonce,
        worst_case_fee: env.worst_case_fee,
        effect,
    })
}
