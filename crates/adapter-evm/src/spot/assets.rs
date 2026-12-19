//! Exact UTH asset resolution (O03.04, 0xTheSingularity/uvm#2450).
//!
//! A [`UthManifest`] is the immutable D02 mapping a reservation was
//! authorized under; its [`UthManifest::digest`] travels with the
//! reservation. [`resolve`] finds the one entry for a decoded `(network,
//! contract)` and refuses it unless generation, representation, UTH mint
//! and decimals all match what the order expects. Symbols are never
//! compared. Amounts move between UTH units and native base units only
//! through [`uth_to_native`] and [`native_to_uth`], which use checked
//! integer arithmetic and refuse fractions and overflow.

use crate::address::Address;
use oic_domain_types::{Bytes, Hash32, NetworkId, OicError, OicResult};
use serde::{Deserialize, Serialize};

/// The only [`UthManifest::schema_version`] this build reads.
pub const UTH_MANIFEST_SCHEMA_VERSION: u32 = 1;
/// Largest UTH amount a reservation can carry: ETO amounts are `u64`.
pub const MAX_RESERVATION_UNITS: u64 = u64::MAX;

/// How a native token represents its UTH mint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Representation {
    /// Issued by the asset's issuer on this network (Base USDC, Ethereum
    /// USDC, BSC-USD).
    Native,
    /// A bridge's wrapped copy (Base USDbC); never a substitute for
    /// `Native`.
    Bridged {
        /// The bridge that issues it.
        bridge: String,
    },
    /// A wrapper around the network's gas token (WETH, WBNB).
    WrappedGas,
}

/// One mapping in a manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UthAssetEntry {
    /// Manifest generation the entry belongs to.
    pub generation: u32,
    /// Network of the native token.
    pub network_id: NetworkId,
    /// Native token contract (20 bytes).
    pub contract: Bytes,
    /// How the token represents the mint.
    pub representation: Representation,
    /// The UTH mint it maps to.
    pub uth_mint: String,
    /// The native token's `decimals()` as verified by asset evidence.
    pub decimals: u8,
    /// Decimals of the UTH mint's units.
    pub uth_decimals: u8,
    /// Who answers for the mapping (issuer or desk).
    pub accountable_owner: String,
}

/// An immutable D02 mapping.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UthManifest {
    /// Must equal [`UTH_MANIFEST_SCHEMA_VERSION`].
    pub schema_version: u32,
    /// Generation every entry must carry.
    pub generation: u32,
    /// The mappings.
    pub entries: Vec<UthAssetEntry>,
}

impl UthManifest {
    /// SHA-256 of the canonical encoding; the reservation pins it.
    pub fn digest(&self) -> OicResult<Hash32> {
        Ok(oic_canonical_encoding::sha256(&oic_canonical_encoding::canonical_bytes(self)?))
    }
}

/// What the order expects one decoded asset to be.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssetExpectation {
    /// Network the call runs on.
    pub network_id: NetworkId,
    /// Contract the calldata names.
    pub contract: Address,
    /// Generation the order was authorized under.
    pub generation: u32,
    /// Required representation.
    pub representation: Representation,
    /// UTH mint the order names.
    pub uth_mint: String,
    /// Decimals the order assumed.
    pub decimals: u8,
}

/// Resolve `want` in `manifest`, which must be the manifest the order was
/// authorized under (`authorized_digest`).
///
/// Refusals (`ScopeMismatch` unless noted): another manifest (a later
/// mapping cannot reinterpret an outstanding order), an unknown schema
/// version (`UnsupportedCapability`), a manifest or entry of another
/// generation, no entry (`StaleEvidence`), two entries for the same
/// contract (ambiguous), another representation (a bridged substitute),
/// another mint, or changed decimals.
pub fn resolve<'m>(manifest: &'m UthManifest, authorized_digest: &Hash32, want: &AssetExpectation) -> OicResult<&'m UthAssetEntry> {
    if manifest.digest()? != *authorized_digest {
        return Err(OicError::scope("UTH manifest differs from the one the order was authorized under"));
    }
    if manifest.schema_version != UTH_MANIFEST_SCHEMA_VERSION {
        return Err(OicError::unsupported(format!("UTH manifest schema version {} is not {UTH_MANIFEST_SCHEMA_VERSION}", manifest.schema_version)));
    }
    if manifest.generation != want.generation {
        return Err(OicError::scope(format!("UTH manifest generation {} is not the order's {}", manifest.generation, want.generation)));
    }
    let mut hits = manifest.entries.iter().filter(|e| e.network_id == want.network_id && e.contract.as_slice() == want.contract);
    let entry = hits.next().ok_or_else(|| OicError::stale_evidence(format!("no UTH mapping for 0x{} on {}", hex::encode(want.contract), want.network_id)))?;
    if hits.next().is_some() {
        return Err(OicError::scope(format!("UTH mapping for 0x{} on {} is ambiguous", hex::encode(want.contract), want.network_id)));
    }
    if entry.generation != want.generation {
        return Err(OicError::scope(format!("UTH entry generation {} is not the order's {}", entry.generation, want.generation)));
    }
    if entry.representation != want.representation {
        return Err(OicError::scope(format!("token is {:?}, not the required {:?}; substitutes are refused", entry.representation, want.representation)));
    }
    if entry.uth_mint != want.uth_mint {
        return Err(OicError::scope(format!("token maps to UTH mint `{}`, not `{}`", entry.uth_mint, want.uth_mint)));
    }
    if entry.decimals != want.decimals {
        return Err(OicError::scope(format!("token has {} decimals, not the assumed {}", entry.decimals, want.decimals)));
    }
    Ok(entry)
}

fn pow10(exp: u8) -> OicResult<u128> {
    10u128.checked_pow(u32::from(exp)).ok_or_else(|| OicError::unverifiable("decimal scale overflows u128"))
}

/// UTH units of a reservation to native base units of `entry`.
///
/// Refuses zero (`InvalidRequest`: a spot input must move something), a
/// fraction when native decimals are fewer than UTH decimals, and overflow
/// (`UnverifiableTransaction`).
pub fn uth_to_native(units: u64, entry: &UthAssetEntry) -> OicResult<u128> {
    if units == 0 {
        return Err(OicError::invalid_request("a spot amount of zero is refused"));
    }
    let units = u128::from(units);
    if entry.decimals >= entry.uth_decimals {
        units.checked_mul(pow10(entry.decimals - entry.uth_decimals)?).ok_or_else(|| OicError::unverifiable("UTH to native conversion overflows u128"))
    } else {
        let scale = pow10(entry.uth_decimals - entry.decimals)?;
        if !units.is_multiple_of(scale) {
            return Err(OicError::unverifiable("UTH amount has a fraction the native token cannot represent"));
        }
        Ok(units / scale)
    }
}

/// Native base units of `entry` to UTH units, exactly.
///
/// Refuses zero, a fraction of a UTH unit, and anything above
/// [`MAX_RESERVATION_UNITS`] (one above the supported reservation range).
pub fn native_to_uth(base_units: u128, entry: &UthAssetEntry) -> OicResult<u64> {
    if base_units == 0 {
        return Err(OicError::invalid_request("a spot amount of zero is refused"));
    }
    let units = if entry.uth_decimals >= entry.decimals {
        base_units.checked_mul(pow10(entry.uth_decimals - entry.decimals)?).ok_or_else(|| OicError::unverifiable("native to UTH conversion overflows u128"))?
    } else {
        let scale = pow10(entry.decimals - entry.uth_decimals)?;
        if !base_units.is_multiple_of(scale) {
            return Err(OicError::unverifiable("native amount has a fraction of a UTH unit"));
        }
        base_units / scale
    };
    u64::try_from(units).map_err(|_| OicError::unverifiable(format!("{units} UTH units is above the reservation range {MAX_RESERVATION_UNITS}")))
}

/// Require that a decoded native amount equals a reserved UTH amount.
pub fn require_amount(decoded_base_units: u128, reserved_units: u64, entry: &UthAssetEntry, what: &str) -> OicResult<()> {
    let want = uth_to_native(reserved_units, entry)?;
    if decoded_base_units != want {
        return Err(OicError::unverifiable(format!("{what} of {decoded_base_units} base units is not the reserved {want}")));
    }
    Ok(())
}
