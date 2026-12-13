//! The authority's durable state and the accounting rule over it (§5.3).
//!
//! Everything here is plain data with canonical encoding so that the whole
//! state can be snapshotted, hashed into signed checkpoints, and compared.

use oic_domain_types::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Durable authority state. Mutated only inside [`crate::AuthorityStore::transact`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorityState {
    /// Authority epoch; bumped whenever a writer (re)opens the store (restore/failover).
    pub epoch: Epoch,
    /// Current writer generation. Writes from any other generation are fenced.
    pub fence_token: u64,
    /// Total order over every committed mutation (reserve, release, freeze...).
    pub commit_sequence: u64,
    /// Active administratively-signed policy bundle.
    pub policy: Option<PolicyBundle>,
    /// Epoch of the active policy.
    pub policy_epoch: Epoch,
    /// Hash of the active policy.
    pub policy_hash: Hash32,
    /// Vault and global freezes.
    pub freeze: FreezeState,
    /// Every reservation ever made, by id.
    pub reservations: BTreeMap<ReservationId, ReservationRecord>,
    /// Native resource -> family holding it. Replacement candidates in one family share a lock (§9.4).
    pub resource_locks: BTreeMap<NativeResource, OperationFamilyId>,
    /// Operation families, by id.
    pub families: BTreeMap<OperationFamilyId, FamilyRecord>,
    /// Candidate -> family; a candidate can never move between families.
    pub candidates: BTreeMap<CandidateId, OperationFamilyId>,
    /// Committed releases, by issuance id.
    pub issuance: BTreeMap<IssuanceId, IssuanceRecord>,
    /// Settled debits with settlement timestamps.
    pub ledger: Vec<LedgerEntry>,
    /// Idempotency records for intent registration.
    pub idempotency: BTreeMap<IdempotencyKey, IdempotencyRecord>,
    /// Registered intents, by id.
    pub intents: BTreeMap<IntentId, IntentRecord>,
    /// Enabled by the first admin-quorum credential enrollment. Absent legacy
    /// state retains its original encoding/hash and trusted-kernel contract.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ordered_approvals: Option<crate::OrderedApprovals>,
    /// External high-water marks of signer one-time-state ledgers, by ledger
    /// id (RFC 0001 §6.3). Raised only through
    /// [`crate::Authority::advance_ledger_mark`]; never lowered. Absent when
    /// no ledger reports here, so older state keeps its encoding and hash.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub ledger_marks: BTreeMap<String, u64>,
    /// A quorum-signed widening policy waiting out the active policy's
    /// privilege-expansion delay. Absent state keeps its original encoding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheduled_policy: Option<ScheduledPolicy>,
    /// Pre-sign check verdicts (screening, co-signer) per intent, recorded
    /// with [`crate::Authority::record_check`]. Absent when none were
    /// recorded, so older state keeps its encoding and hash.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub checks: BTreeMap<IntentId, BTreeMap<crate::CheckKind, crate::RecordedCheck>>,
    /// The administrative roster in force once one replaced the configured
    /// genesis roster (`AuthorityConfig::genesis_roster`); read it with
    /// `Authority::admin_roster`. Absent state keeps its original encoding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_roster: Option<oic_policy_kernel::AdminRoster>,
    /// A quorum-signed widening roster waiting out the active policy's
    /// privilege-expansion delay. Absent state keeps its original encoding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheduled_admin_roster: Option<ScheduledAdminRoster>,
}

/// A widening administrative roster the administrators in force signed,
/// held until `activates_at` (RFC 0001 §4.2).
///
/// How to use: created by `Authority::propose_admin_roster` when the roster
/// widens the one in force and the active policy sets
/// `privilege_expansion_delay_seconds`; activate it with
/// `Authority::activate_scheduled_admin_roster` once `activates_at` passed.
/// A roster put in force in the meantime discards it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledAdminRoster {
    /// The signed widening roster.
    pub roster: oic_policy_kernel::AdminRoster,
    /// Its roster hash.
    pub roster_hash: Hash32,
    /// When it was scheduled.
    pub scheduled_at: UnixSeconds,
    /// Earliest time it may be put in force.
    pub activates_at: UnixSeconds,
    /// Commit sequence of the scheduling transaction (its audit receipt).
    pub commit_sequence: u64,
}

/// A widening policy bundle the administrative quorum signed, held until
/// `activates_at` (RFC 0001 §4.2).
///
/// How to use: created by `Authority::propose_policy` when the bundle widens
/// the active policy and that policy sets `privilege_expansion_delay_seconds`;
/// read it with `Authority::scheduled_policy`; activate it with
/// `Authority::activate_scheduled_policy` once `activates_at` has passed. A
/// narrowing policy activated in the meantime discards it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledPolicy {
    /// The signed widening bundle.
    pub bundle: PolicyBundle,
    /// Its policy hash.
    pub policy_hash: Hash32,
    /// When it was scheduled.
    pub scheduled_at: UnixSeconds,
    /// Earliest time `Authority::activate_scheduled_policy` applies it.
    pub activates_at: UnixSeconds,
    /// Commit sequence of the scheduling transaction (its audit receipt).
    pub commit_sequence: u64,
}

/// What a freeze covers.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FreezeScope {
    /// One vault, `vault_id`.
    Vault { vault_id: VaultId },
    /// Every vault.
    Global,
}

/// One freeze in force: when, by whom, and why.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreezeRecord {
    /// The freeze's ordered commit point. Releases committed before it stand.
    pub at_commit_sequence: u64,
    /// The responder who froze.
    pub by: CredentialId,
    /// The responder's stated reason.
    pub reason: String,
}

/// All freezes in force. A vault is blocked by the global freeze or its own.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreezeState {
    /// Per-vault freezes.
    pub frozen_vaults: BTreeMap<VaultId, FreezeRecord>,
    /// The global freeze, if any.
    pub global_freeze: Option<FreezeRecord>,
    /// Bumped on every freeze/unfreeze; carried in receipts.
    pub freeze_epoch: Epoch,
}

impl FreezeState {
    /// The freeze (if any) that blocks issuance for `vault_id`.
    pub fn blocking(&self, vault_id: &VaultId) -> Option<&FreezeRecord> {
        self.global_freeze.as_ref().or_else(|| self.frozen_vaults.get(vault_id))
    }
    /// The freeze recorded for exactly `scope`, or `None`.
    pub fn record(&self, scope: &FreezeScope) -> Option<&FreezeRecord> {
        match scope {
            FreezeScope::Global => self.global_freeze.as_ref(),
            FreezeScope::Vault { vault_id } => self.frozen_vaults.get(vault_id),
        }
    }
}

/// Why a reservation was aborted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AbortReason {
    /// Aborted on request before any release.
    BeforeIssuance,
    /// Its approval deadline passed before release.
    ApprovalExpired,
}

/// Where a reservation is in its life: reserved, released, then settled or
/// invalidated, or aborted before release.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReservationState {
    /// Exposure and locks held; no signature-enabling output released.
    Reserved,
    /// Final release committed: a signature may exist (possibly issued).
    Released { issuance_id: IssuanceId },
    /// Aborted before issuance; exposure and locks released.
    Aborted { reason: AbortReason },
    /// Finalized on chain. Asset debit (success only) and fee moved to the ledger.
    Settled { issuance_id: IssuanceId, success: bool, fee_paid: Amount },
    /// Definitively cannot execute (chain invalidation evidence, or a
    /// mutually exclusive sibling finalized).
    Invalidated { issuance_id: Option<IssuanceId> },
}

impl ReservationState {
    /// Outstanding exposure is charged while active (§5.3).
    pub fn is_active(&self) -> bool {
        matches!(self, ReservationState::Reserved | ReservationState::Released { .. })
    }
    /// Whether a signature may exist: released, settled, or invalidated after
    /// release. Such a reservation cannot be aborted without chain evidence.
    pub fn possibly_issued(&self) -> bool {
        matches!(self, ReservationState::Released { .. } | ReservationState::Settled { .. } | ReservationState::Invalidated { issuance_id: Some(_) })
    }
}

/// How a reservation's exposure combines with its family siblings (§5.3).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExposureClaimMode {
    /// Summed with every other reservation.
    Additive,
    /// Same-family candidates claiming this exact EVM (sender, nonce) can
    /// never both execute; the group is charged its maximum, not its sum.
    MutuallyExclusiveWithFamily { resource: NativeResource },
    /// Same-family Bitcoin candidates spending exactly this set of UTXOs
    /// (sorted): each spends every input of the others, so the chain
    /// confirms at most one of them (a BIP-125 fee bump). The group is
    /// charged its maximum. A same-family candidate over another input set
    /// is not exclusive with them, so it is refused while one may be
    /// issued (the operation-level once-only rule).
    MutuallyExclusiveInputSet { inputs: Vec<NativeResource> },
}

impl ExposureClaimMode {
    /// The mode of a reservation claiming `resources`: exactly one EVM
    /// nonce is [`Self::MutuallyExclusiveWithFamily`], a non-empty set of
    /// only Bitcoin UTXOs is [`Self::MutuallyExclusiveInputSet`] (sorted,
    /// without duplicates), anything else is [`Self::Additive`].
    ///
    /// The authority derives the mode from a reservation's claims each time
    /// it compares siblings, so reservations persisted before a mode
    /// existed (Bitcoin claims stored as `Additive`) group the same way as
    /// new ones.
    pub fn for_resources(resources: &[NativeResource]) -> ExposureClaimMode {
        let set: BTreeSet<&NativeResource> = resources.iter().collect();
        let evm: Vec<&NativeResource> = set.iter().copied().filter(|r| matches!(r, NativeResource::EvmNonce { .. })).collect();
        match evm.as_slice() {
            [only] => ExposureClaimMode::MutuallyExclusiveWithFamily { resource: (*only).clone() },
            [] if !set.is_empty() && set.iter().all(|r| matches!(r, NativeResource::BitcoinUtxo { .. })) => {
                ExposureClaimMode::MutuallyExclusiveInputSet { inputs: set.into_iter().cloned().collect() }
            }
            _ => ExposureClaimMode::Additive,
        }
    }

    /// The mode to store in a new reservation record: [`Self::for_resources`],
    /// except that a Bitcoin input set is stored as [`Self::Additive`]. The
    /// authority reads the mode through
    /// [`ReservationRecord::effective_claim_mode`], which derives it from
    /// the claims, so nothing changes for this binary, and a binary from
    /// before [`Self::MutuallyExclusiveInputSet`] can still open the
    /// snapshot after a rollback.
    ///
    /// Verify: `cargo test --locked -p oic-authorization-state --test authority rbf_`
    pub fn stored_for_resources(resources: &[NativeResource]) -> ExposureClaimMode {
        match Self::for_resources(resources) {
            ExposureClaimMode::MutuallyExclusiveInputSet { .. } => ExposureClaimMode::Additive,
            mode => mode,
        }
    }

    /// Whether two reservations of one operation family can never both
    /// execute on chain: the same exclusive claim on both sides.
    pub fn excludes(&self, other: &ExposureClaimMode) -> bool {
        *self != ExposureClaimMode::Additive && self == other
    }
}

impl ReservationRecord {
    /// The claim mode derived from this reservation's claims (see
    /// [`ExposureClaimMode::for_resources`]); use it instead of the stored
    /// `claim_mode`, which records the mode at reserve time.
    pub fn effective_claim_mode(&self) -> ExposureClaimMode {
        ExposureClaimMode::for_resources(&self.reservation.claims.resources)
    }
}

/// Everything the authority keeps about one reservation. Read it with
/// `Authority::reservation`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReservationRecord {
    /// The reservation as returned to the caller.
    pub reservation: Reservation,
    /// Its current state.
    pub state: ReservationState,
    /// How its exposure combines with family siblings.
    pub claim_mode: ExposureClaimMode,
    /// The intent it executes.
    pub intent_id: IntentId,
    /// The policy rule that allowed it.
    pub rule_id: String,
    /// The envelope body it binds; release must name the same.
    pub envelope_body_hash: Hash32,
    /// The signing session it binds; release must name the same.
    pub signer_session_id: SigningSessionId,
    /// Latest chain-facing lifecycle for this candidate.
    pub candidate_lifecycle: LifecycleState,
    /// Recorded grants rechecked at release, including credential removal.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recorded_grants: Vec<ApprovalGrant>,
    /// Freeze epoch when this reservation was made. Release requires it to be
    /// current, as the signer does; omitted when zero, like an empty grant list.
    #[serde(default, skip_serializing_if = "is_initial_epoch")]
    pub reserved_freeze_epoch: Epoch,
    /// The signature a coordinator reported for this release, set by
    /// [`crate::AuthorityCommand::RecordSignature`]. Omitted until then, so
    /// state recorded before this field keeps its encoding and state hash.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_signature: Option<crate::SignatureObservation>,
}

fn is_initial_epoch(epoch: &Epoch) -> bool {
    *epoch == Epoch::default()
}

/// One candidate in an operation family.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FamilyCandidate {
    /// The candidate.
    pub candidate_id: CandidateId,
    /// Its revision.
    pub candidate_revision: u32,
    /// Its reservation.
    pub reservation_id: ReservationId,
    /// Whether a signature for it may exist.
    pub possibly_issued: bool,
}

/// One operation family: every candidate built for an intent and the
/// family's lifecycle. Read it with `Authority::family`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FamilyRecord {
    /// The intent.
    pub intent_id: IntentId,
    /// The intent's vault.
    pub vault_id: VaultId,
    /// Candidates in reservation order.
    pub candidates: Vec<FamilyCandidate>,
    /// The family's lifecycle state.
    pub lifecycle: LifecycleState,
    /// Set by conflicting chain evidence; nothing is released while quarantined.
    pub quarantined: bool,
}

/// Which budget an exposure charges: an asset's outflow or a network's native
/// fees.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BudgetKey {
    /// Outflow of one asset.
    Asset {
        /// The asset.
        asset_id: AssetId,
    },
    /// Fees are reserved and settled separately, in native units (§5.3).
    NativeFee {
        /// The fee network.
        network_id: NetworkId,
    },
}

/// One settled debit, counted in rolling windows by its settlement time.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerEntry {
    /// The vault debited.
    pub vault_id: VaultId,
    /// The budget charged.
    pub budget: BudgetKey,
    /// The settled amount.
    pub amount: Amount,
    /// Settlement time.
    pub at: UnixSeconds,
    /// The reservation that settled.
    pub reservation_id: ReservationId,
}

/// Idempotency scope (§13.3): institution, route, client-supplied key. The
/// canonical request body hash is stored alongside and compared.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct IdempotencyKey {
    /// The caller's institution.
    pub institution_id: InstitutionId,
    /// The API route, such as the intent registration route.
    pub route: String,
    /// The client-supplied idempotency key.
    pub key: String,
}

/// What an idempotency key was first used for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdempotencyRecord {
    /// Hash of the first request body; a different body conflicts.
    pub request_hash: Hash32,
    /// The intent it registered.
    pub intent_id: IntentId,
    /// That intent's family.
    pub operation_family_id: OperationFamilyId,
}

/// A registered intent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntentRecord {
    /// Its intent hash.
    pub intent_hash: Hash32,
    /// Its operation family.
    pub operation_family_id: OperationFamilyId,
    /// Its vault.
    pub vault_id: VaultId,
}

// ---------------------------------------------------------------------------
// Accounting
// ---------------------------------------------------------------------------

/// Network of a native resource (every resource names its network).
pub fn resource_network(r: &NativeResource) -> &NetworkId {
    match r {
        NativeResource::EvmNonce { network_id, .. }
        | NativeResource::SolanaBlockhash { network_id, .. }
        | NativeResource::SolanaDurableNonce { network_id, .. }
        | NativeResource::BitcoinUtxo { network_id, .. }
        | NativeResource::SuiObject { network_id, .. }
        | NativeResource::AptosSequence { network_id, .. }
        | NativeResource::CosmosSequence { network_id, .. }
        | NativeResource::XrplSequence { network_id, .. } => network_id,
    }
}

/// Worst-case charge of one claim set against one budget.
pub fn claim_charge(claims: &ResourceClaims, budget: &BudgetKey) -> Option<Amount> {
    let mut total = Amount::ZERO;
    match budget {
        BudgetKey::Asset { asset_id } => {
            for o in claims.asset_outflows.iter().filter(|o| &o.asset_id == asset_id) {
                total = total.checked_add(o.amount_base_units)?;
            }
        }
        BudgetKey::NativeFee { network_id } => {
            for f in claims.native_fees.iter().filter(|f| &f.network_id == network_id) {
                total = total.checked_add(f.amount_base_units)?;
            }
        }
    }
    Some(total)
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum GroupKey<'a> {
    Exclusive(&'a OperationFamilyId, ExposureClaimMode),
    Single(&'a ReservationId),
}

impl AuthorityState {
    /// Outstanding potential debits for (vault, budget) from every active
    /// reservation. Never expires by time. Provably mutually exclusive
    /// same-family replacements (one EVM nonce, or one Bitcoin input set)
    /// are charged their maximum; all
    /// other reservations are summed. `None` on overflow.
    pub fn outstanding(&self, vault_id: &VaultId, budget: &BudgetKey) -> Option<Amount> {
        self.outstanding_except(vault_id, budget, None)
    }

    /// [`Self::outstanding`] leaving out the active reservations of
    /// `family`, for previewing a replacement of one of its candidates.
    pub fn outstanding_except(&self, vault_id: &VaultId, budget: &BudgetKey, family: Option<&OperationFamilyId>) -> Option<Amount> {
        let mut groups: BTreeMap<GroupKey<'_>, Amount> = BTreeMap::new();
        for (id, rec) in &self.reservations {
            if !rec.state.is_active() || &rec.reservation.vault_id != vault_id || family == Some(&rec.reservation.operation_family_id) {
                continue;
            }
            let charge = claim_charge(&rec.reservation.claims, budget)?;
            let key = match rec.effective_claim_mode() {
                ExposureClaimMode::Additive => GroupKey::Single(id),
                exclusive => GroupKey::Exclusive(&rec.reservation.operation_family_id, exclusive),
            };
            let slot = groups.entry(key).or_insert(Amount::ZERO);
            *slot = (*slot).max(charge);
        }
        groups.values().try_fold(Amount::ZERO, |acc, a| acc.checked_add(*a))
    }

    /// Settled debits for (vault, budget) whose settlement time lies in the
    /// window `(now - window_seconds, now]` (and any future-dated entries).
    pub fn settled_in_window(&self, vault_id: &VaultId, budget: &BudgetKey, window_seconds: u64, now: UnixSeconds) -> Option<Amount> {
        self.ledger
            .iter()
            .filter(|e| &e.vault_id == vault_id && &e.budget == budget && e.at.0.saturating_add(window_seconds) > now.0)
            .try_fold(Amount::ZERO, |acc, e| acc.checked_add(e.amount))
    }

    /// Total exposure per §5.3 for one window.
    pub fn exposure(&self, vault_id: &VaultId, budget: &BudgetKey, window_seconds: u64, now: UnixSeconds) -> Option<Amount> {
        self.settled_in_window(vault_id, budget, window_seconds, now)?.checked_add(self.outstanding(vault_id, budget)?)
    }

    /// Drop locks of `family_id` that no active reservation of the family claims.
    pub fn refresh_family_locks(&mut self, family_id: &OperationFamilyId) {
        let active: BTreeSet<NativeResource> = self
            .reservations
            .values()
            .filter(|r| r.state.is_active() && &r.reservation.operation_family_id == family_id)
            .flat_map(|r| r.reservation.claims.resources.iter().cloned())
            .collect();
        self.resource_locks.retain(|res, fam| fam != family_id || active.contains(res));
    }

    /// Whether any reservation in the family is reserved or released.
    pub fn has_active_reservations(&self, family_id: &OperationFamilyId) -> bool {
        self.reservations.values().any(|r| r.state.is_active() && &r.reservation.operation_family_id == family_id)
    }

    /// Issuance records committed strictly before `commit_sequence`, in order.
    pub fn releases_before(&self, commit_sequence: u64) -> Vec<IssuanceRecord> {
        let mut v: Vec<_> = self.issuance.values().filter(|i| i.commit_sequence < commit_sequence).cloned().collect();
        v.sort_by_key(|i| i.commit_sequence);
        v
    }
}
