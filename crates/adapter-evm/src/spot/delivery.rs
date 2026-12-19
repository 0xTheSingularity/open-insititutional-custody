//! Paired Ethereum delivery (O03.09, 0xTheSingularity/uvm#2455).
//!
//! X02 requires two credits under one claim before the destination swap:
//! the USDC principal and the ETH that pays its gas. A [`ClaimRecord`]
//! tracks one claim from staging to release. Each credit must come from
//! the claim's payer, for the claim, before the cutoff, from finalized
//! evidence, and (by default) as one exact transfer per asset. Staging is
//! provider inventory: [`ClaimRecord::spendable`] stays zero until a single
//! release event shows both claim-specific deltas exactly. Pre-existing
//! balances never enter the comparison, so they cannot hide a missing gas
//! contribution. The record survives restart through
//! [`ClaimRecord::to_bytes`] and [`ClaimRecord::from_bytes`], and every
//! applied event id is kept so replaying one is refused.

use super::profile::SpotPolicy;
use oic_domain_types::{Amount, Bytes, Hash32, OicError, OicResult};
use serde::{Deserialize, Serialize};

/// The only [`ClaimRecord::schema_version`] this build reads.
pub const CLAIM_RECORD_SCHEMA_VERSION: u32 = 1;
/// Largest number of applied events one record keeps.
pub const MAX_CLAIM_EVENTS: usize = 16;

/// The X02 claim, bound to the O02 claim identity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryClaim {
    /// O02 claim id.
    pub claim_id: Hash32,
    /// Provider that fulfils it.
    pub provider: Bytes,
    /// Commitment of the source-chain lock this delivery answers.
    pub source_lock_commitment: Hash32,
    /// The funded account that receives both credits (20 bytes).
    pub funded_account: Bytes,
    /// The only payer whose credits count (20 bytes).
    pub payer: Bytes,
    /// USDC contract on Ethereum (20 bytes).
    pub usdc: Bytes,
    /// Exact USDC principal in base units.
    pub usdc_units: Amount,
    /// Exact ETH gas contribution in wei.
    pub gas_wei: Amount,
    /// Unix time after which only refund remains.
    pub cutoff: u64,
}

/// Which credit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CreditAsset {
    /// The USDC principal.
    Usdc,
    /// Native ETH for gas.
    GasEth,
}

/// One authenticated staging credit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreditEvidence {
    /// Unique event id (transaction hash and log index, hashed).
    pub event_id: Hash32,
    /// Claim the credit names.
    pub claim_id: Hash32,
    /// Who paid.
    pub payer: Bytes,
    /// Token for a USDC credit; empty for ETH.
    pub token: Bytes,
    /// Which credit.
    pub asset: CreditAsset,
    /// Units credited.
    pub amount: u128,
    /// Block time of the credit.
    pub at: u64,
    /// Whether the block is finalized.
    pub finalized: bool,
}

/// The atomic release of both staged credits to the funded account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseEvidence {
    /// Unique event id.
    pub event_id: Hash32,
    /// Claim released.
    pub claim_id: Hash32,
    /// Account credited.
    pub funded_account: Bytes,
    /// USDC balance delta of the funded account in this release.
    pub usdc_delta: u128,
    /// ETH balance delta of the funded account in this release.
    pub gas_delta: u128,
    /// Block time.
    pub at: u64,
    /// Whether the block is finalized.
    pub finalized: bool,
}

/// Where a claim is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClaimState {
    /// Nothing staged.
    Open,
    /// USDC staged, gas missing.
    GasPending,
    /// Gas staged, USDC missing.
    DeliveryPartial,
    /// Both staged; release may follow.
    Staged,
    /// Released atomically: one eligible result.
    Complete,
    /// Cutoff passed before completion; only the fixed refund path remains.
    Expired,
}

/// Durable state of one claim.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimRecord {
    /// Must equal [`CLAIM_RECORD_SCHEMA_VERSION`].
    pub schema_version: u32,
    /// The claim.
    pub claim: DeliveryClaim,
    /// USDC staged so far.
    pub staged_usdc: Amount,
    /// ETH staged so far.
    pub staged_gas: Amount,
    /// Ids of every applied event.
    pub applied: Vec<Hash32>,
    /// Current state.
    pub state: ClaimState,
}

impl ClaimRecord {
    /// A fresh record for `claim`.
    pub fn new(claim: DeliveryClaim) -> Self {
        ClaimRecord { schema_version: CLAIM_RECORD_SCHEMA_VERSION, claim, staged_usdc: Amount(0), staged_gas: Amount(0), applied: vec![], state: ClaimState::Open }
    }

    /// Canonical bytes for durable storage.
    pub fn to_bytes(&self) -> OicResult<Vec<u8>> {
        oic_canonical_encoding::canonical_bytes(self)
    }

    /// Restore a record; refuses another schema version.
    pub fn from_bytes(b: &[u8]) -> OicResult<Self> {
        let r: ClaimRecord = oic_canonical_encoding::from_canonical_bytes(b)?;
        if r.schema_version != CLAIM_RECORD_SCHEMA_VERSION {
            return Err(OicError::unsupported(format!("claim record schema version {} is not {CLAIM_RECORD_SCHEMA_VERSION}", r.schema_version)));
        }
        Ok(r)
    }

    /// `(usdc, wei)` the successor may spend: zero until `Complete`.
    pub fn spendable(&self) -> (u128, u128) {
        if self.state == ClaimState::Complete {
            (self.claim.usdc_units.0, self.claim.gas_wei.0)
        } else {
            (0, 0)
        }
    }

    /// Move to `Expired` when `now` is past the cutoff and the claim is not
    /// complete. Returns the state.
    pub fn expire(&mut self, now: u64) -> ClaimState {
        if now > self.claim.cutoff && self.state != ClaimState::Complete {
            self.state = ClaimState::Expired;
        }
        self.state
    }

    fn admit(&self, event_id: &Hash32, claim_id: &Hash32, at: u64, finalized: bool) -> OicResult<()> {
        if self.applied.contains(event_id) {
            return Err(OicError::resource_conflict("event already applied to this claim (duplicate or replay)"));
        }
        if *claim_id != self.claim.claim_id {
            return Err(OicError::scope("event names another claim; evidence from separate claims never combines"));
        }
        if matches!(self.state, ClaimState::Complete | ClaimState::Expired) {
            return Err(OicError::resource_conflict(format!("claim is {:?}; a settled entitlement is never reopened", self.state)));
        }
        if at > self.claim.cutoff {
            return Err(OicError::stale_evidence("event is after the claim cutoff"));
        }
        if !finalized {
            return Err(OicError::stale_evidence("event is not finalized"));
        }
        if self.applied.len() >= MAX_CLAIM_EVENTS {
            return Err(OicError::budget("claim event bound reached"));
        }
        Ok(())
    }

    /// Apply one staging credit.
    ///
    /// Refuses a duplicate or replayed event, another claim, a settled or
    /// expired claim, a late or unfinalized credit, another payer, another
    /// token, a second credit for a staged asset, and (by default) any
    /// amount but the exact one; one wei short is refused and stages
    /// nothing.
    pub fn stage(&mut self, c: &CreditEvidence, policy: &SpotPolicy) -> OicResult<ClaimState> {
        self.admit(&c.event_id, &c.claim_id, c.at, c.finalized)?;
        if c.payer != self.claim.payer {
            return Err(OicError::scope("credit is from another payer"));
        }
        let (staged, want) = match c.asset {
            CreditAsset::Usdc if c.token == self.claim.usdc => (self.staged_usdc.0, self.claim.usdc_units.0),
            CreditAsset::Usdc => return Err(OicError::scope("USDC credit names another token")),
            CreditAsset::GasEth if c.token.0.is_empty() => (self.staged_gas.0, self.claim.gas_wei.0),
            CreditAsset::GasEth => return Err(OicError::scope("gas credit must be native ETH")),
        };
        let total = staged.checked_add(c.amount).ok_or_else(|| OicError::unverifiable("staged amount overflows"))?;
        if staged == want {
            return Err(OicError::resource_conflict(format!("{:?} is already staged; duplicate credit refused", c.asset)));
        }
        let exact = total == want && (staged == 0 || policy.allow_split_delivery_credits);
        let partial_ok = policy.allow_split_delivery_credits && total < want;
        if !exact && !partial_ok {
            return Err(OicError::unverifiable(format!("{:?} credit of {} is not the exact {want}", c.asset, c.amount)));
        }
        match c.asset {
            CreditAsset::Usdc => self.staged_usdc = Amount(total),
            CreditAsset::GasEth => self.staged_gas = Amount(total),
        }
        self.applied.push(c.event_id);
        self.state = match (self.staged_usdc == self.claim.usdc_units, self.staged_gas == self.claim.gas_wei) {
            (true, true) => ClaimState::Staged,
            (true, false) => ClaimState::GasPending,
            (false, true) => ClaimState::DeliveryPartial,
            (false, false) => ClaimState::Open,
        };
        Ok(self.state)
    }

    /// Apply the atomic release. Requires both credits staged and the
    /// release to show exactly both claim deltas on the funded account.
    pub fn release(&mut self, r: &ReleaseEvidence) -> OicResult<ClaimState> {
        self.admit(&r.event_id, &r.claim_id, r.at, r.finalized)?;
        if self.state != ClaimState::Staged {
            return Err(OicError::unverifiable(format!("claim is {:?}; both credits must be staged before release", self.state)));
        }
        if r.funded_account != self.claim.funded_account {
            return Err(OicError::scope("release credits another account"));
        }
        if r.usdc_delta != self.claim.usdc_units.0 || r.gas_delta != self.claim.gas_wei.0 {
            return Err(OicError::unverifiable(format!(
                "release deltas ({}, {}) are not exactly ({}, {})",
                r.usdc_delta, r.gas_delta, self.claim.usdc_units, self.claim.gas_wei
            )));
        }
        self.applied.push(r.event_id);
        self.state = ClaimState::Complete;
        Ok(self.state)
    }
}

/// Confirmation of the source-chain settlement the claim answers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceSettlement {
    /// The lock commitment settled.
    pub source_lock_commitment: Hash32,
    /// Whether it is final on the source chain.
    pub finalized: bool,
}

/// The successor swap may be authorized only against a complete claim and
/// a finalized source settlement of the same lock. Returns the claim id
/// the swap authorization must reference.
pub fn authorize_successor_swap(record: &ClaimRecord, settlement: &SourceSettlement) -> OicResult<Hash32> {
    if record.state != ClaimState::Complete {
        return Err(OicError::unverifiable(format!("claim is {:?}, not complete", record.state)));
    }
    if !settlement.finalized || settlement.source_lock_commitment != record.claim.source_lock_commitment {
        return Err(OicError::unverifiable("source settlement is not final or is for another lock"));
    }
    Ok(record.claim.claim_id)
}
