//! Deterministic authority transitions. No storage, clock reads, or signing keys.

use crate::authority_domains;
use crate::receipts::*;
use crate::state::*;
use ed25519_dalek::VerifyingKey;
use oic_canonical_encoding::domain_hash;
use oic_domain_types::*;
use oic_policy_kernel::{count_quorum_signatures, intent_hash, policy_hash, verify_policy_admin_signatures, Decision};
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

/// Static configuration of one authority deployment.
#[derive(Clone, Debug)]
pub struct AuthorityConfig {
    /// Institution every request must belong to.
    pub institution_id: InstitutionId,
    /// Environment every request must belong to.
    pub environment_id: EnvironmentId,
    /// Name of the receipt and checkpoint signing key.
    pub authority_key_id: KeyId,
    /// Administrative credentials (policy activation, unfreeze).
    pub admin_keys: Vec<(CredentialId, VerifyingKey)>,
    /// Distinct `admin_keys` signatures a policy, credential change, or unfreeze
    /// needs; at least 1.
    pub admin_quorum: u8,
    /// Designated emergency responders; any one may freeze (§4.2).
    pub freeze_responders: Vec<(CredentialId, VerifyingKey)>,
    /// Lifetime of a release receipt (§5.4 step 6).
    pub release_receipt_ttl_seconds: u64,
    /// Maximum difference between a caller's freshness context and the authority clock.
    pub max_clock_skew_seconds: u64,
}

impl AuthorityConfig {
    /// The first administrative roster: `admin_keys` and `admin_quorum` at
    /// `roster_epoch` 1, unsigned (the configuration is trusted). Its hash is
    /// the one a successor names, so the signers' signed genesis roster must
    /// hold the same keys, in the same order, and quorum.
    pub fn genesis_roster(&self) -> oic_policy_kernel::AdminRoster {
        oic_policy_kernel::admin_roster(self.institution_id.clone(), self.environment_id.clone(), self.admin_keys.clone(), self.admin_quorum)
    }
}

/// The administrative roster in force: the last one put in force through
/// `ProposeAdminRoster`, else the configured genesis roster. Every
/// administrative signature the authority checks counts against it.
pub fn admin_roster_in_force(config: &AuthorityConfig, state: &AuthorityState) -> oic_policy_kernel::AdminRoster {
    state.admin_roster.clone().unwrap_or_else(|| config.genesis_roster())
}

/// Audit events emitted after each committed configuration or issuance change.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorityEvent {
    /// A writer opened the store with `fence_token` at `authority_epoch`.
    Opened { fence_token: u64, authority_epoch: Epoch, commit_sequence: u64 },
    /// The policy `policy_hash` at `policy_epoch` became active.
    PolicyActivated { policy_epoch: Epoch, policy_hash: Hash32, commit_sequence: u64 },
    /// A widening policy was signed and is held until `activates_at`.
    PolicyScheduled { policy_epoch: Epoch, policy_hash: Hash32, activates_at: UnixSeconds, commit_sequence: u64 },
    /// A scheduled policy was dropped because a newer policy activated first.
    PolicyScheduleDiscarded { policy_epoch: Epoch, policy_hash: Hash32, commit_sequence: u64 },
    /// The administrative roster `roster_hash` at `roster_epoch` went in force.
    AdminRosterActivated { roster_epoch: Epoch, roster_hash: Hash32, commit_sequence: u64 },
    /// A widening roster was signed and is held until `activates_at`.
    AdminRosterScheduled { roster_epoch: Epoch, roster_hash: Hash32, activates_at: UnixSeconds, commit_sequence: u64 },
    /// A scheduled roster was dropped because another roster went in force first.
    AdminRosterScheduleDiscarded { roster_epoch: Epoch, roster_hash: Hash32, commit_sequence: u64 },
    /// An approver credential was enrolled (`active`) or retired.
    CredentialChanged { credential_id: CredentialId, active: bool, commit_sequence: u64 },
    /// A verified grant from `credential_id` was recorded for `intent_id`.
    ApprovalRecorded { intent_id: IntentId, credential_id: CredentialId, grant_id: GrantId, commit_sequence: u64 },
    /// A reservation was made.
    Reserved { reservation_id: ReservationId, commit_sequence: u64 },
    /// A reservation was released as `issuance_id`.
    Released { reservation_id: ReservationId, issuance_id: IssuanceId, commit_sequence: u64 },
    /// Responder `by` froze `scope`.
    Frozen { scope: FreezeScope, by: CredentialId, commit_sequence: u64 },
    /// The administrative quorum lifted the freeze on `scope`.
    Unfrozen { scope: FreezeScope, commit_sequence: u64 },
    /// A reservation was aborted for `reason`.
    Aborted { reservation_id: ReservationId, reason: AbortReason, commit_sequence: u64 },
    /// Chain evidence moved `candidate_id` in `family_id` to `lifecycle`.
    Observed { family_id: OperationFamilyId, candidate_id: CandidateId, lifecycle: LifecycleState, commit_sequence: u64 },
    /// A pre-sign check verdict (screening or co-signer) was recorded for
    /// `intent_id`; see [`crate::CheckVerdict`].
    CheckRecorded { intent_id: IntentId, kind: crate::CheckKind, outcome: crate::CheckOutcome, detail: String, commit_sequence: u64 },
}

/// Result of registering an intent: its id and operation family.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisteredIntent {
    /// The registered intent.
    pub intent_id: IntentId,
    /// Its operation family, from [`family_id_for`].
    pub operation_family_id: OperationFamilyId,
    /// False when an idempotent repeat returned the existing operation.
    pub created: bool,
}

/// The signature one released signing session produced (RFC 0003 §5 step 7).
///
/// Build it after the adapter verified the signed transaction natively, then
/// order it with [`crate::Authority::record_signature`] (D1, also reachable
/// over channel 12 as `AuthorityRequest::RecordSignature`). D2 replicas derive
/// it themselves from `oic_replicated_authority::Command::RecordSignature`,
/// which carries the raw signatures. `envelope_body_hash` and `signer_session_id`
/// must be the values the release was committed under; anything else is a
/// `Conflict`. `signed_transaction_hash` is `sha256` of the signed native
/// bytes. It is a record, not evidence: D1 does not hold the candidate bytes
/// and cannot check the signature, and the reservation's exposure is retained
/// whatever is recorded here.
///
/// See `signature_observation_is_ordered_once_per_release` in
/// `tests/authority.rs` for a full reserve, release, record sequence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignatureObservation {
    /// The envelope body the release was committed under.
    pub envelope_body_hash: Hash32,
    /// The signing session the release was committed under.
    pub signer_session_id: SigningSessionId,
    /// The chain transaction id of the signed transaction.
    pub signed_tx_id: ChainTxId,
    /// `sha256` of the signed native transaction bytes.
    pub signed_transaction_hash: Hash32,
}

/// Everything a coordinator supplies to reserve one candidate. Compute
/// `reservation_id_for` and the envelope body first, evaluate the kernel, then
/// pass this to `Authority::reserve`. Every field is rechecked against the
/// authority's state and active policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReserveRequest {
    /// The intent's operation family ([`family_id_for`]).
    pub family_id: OperationFamilyId,
    /// The candidate to reserve.
    pub candidate_id: CandidateId,
    /// Its revision.
    pub candidate_revision: u32,
    /// The intent's vault.
    pub vault_id: VaultId,
    /// The registered intent.
    pub intent_id: IntentId,
    /// The policy epoch the kernel evaluated under; must be current.
    pub policy_epoch: Epoch,
    /// The policy hash the kernel evaluated; must be current.
    pub policy_hash: Hash32,
    /// Asset outflows, fees, and native resources the candidate claims.
    pub claims: ResourceClaims,
    /// Approval grants the decision counted.
    pub grants: Vec<ApprovalGrant>,
    /// Hash of the envelope body that names this reservation.
    pub envelope_body_hash: Hash32,
    /// The signing session that will sign it.
    pub signer_session_id: SigningSessionId,
    /// Release must happen before this; afterwards the reservation can expire.
    pub issuance_deadline: UnixSeconds,
    /// The kernel's decision; must be `Allow`.
    pub policy_decision: Decision,
    /// Rolling limits of the matched rule per asset; must equal what the
    /// authority derives from its active policy.
    pub exposure_limits: Vec<(AssetId, ExposureLimit)>,
}

/// A request to release a reservation for signing. The authority commits the
/// issuance before signing a release receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseRequest {
    /// The reservation to release.
    pub reservation_id: ReservationId,
    /// The reservation version the caller holds.
    pub reservation_version: u32,
    /// Must equal the reservation's envelope body hash.
    pub envelope_body_hash: Hash32,
    /// Must equal the reservation's signing session.
    pub signer_session_id: SigningSessionId,
    /// The policy epoch the caller expects to be current.
    pub expected_policy_epoch: Epoch,
    /// The caller's clock; must be within `max_clock_skew_seconds` of the
    /// authority's.
    pub freshness: FreshnessContext,
}

/// Signed by one designated responder.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreezeProposal {
    /// Always `"freeze"`.
    pub action: String,
    /// The authority's institution.
    pub institution_id: InstitutionId,
    /// The authority's environment.
    pub environment_id: EnvironmentId,
    /// What to freeze.
    pub scope: FreezeScope,
    /// The responder signing the freeze.
    pub by: CredentialId,
    /// Why.
    pub reason: String,
}

impl FreezeProposal {
    /// Build a freeze proposal; the responder signs [`FreezeProposal::hash`].
    pub fn new(institution_id: InstitutionId, environment_id: EnvironmentId, scope: FreezeScope, by: CredentialId, reason: impl Into<String>) -> Self {
        FreezeProposal { action: "freeze".into(), institution_id, environment_id, scope, by, reason: reason.into() }
    }
    /// `SHA256("OIC/CONFIG_PROPOSAL/v1" || CanonicalEncode(self))`.
    pub fn hash(&self) -> OicResult<Hash32> {
        domain_hash(domains::CONFIG_PROPOSAL, self)
    }
}

/// Signed by the administrative quorum. Binds the specific freeze being
/// lifted, so an old unfreeze approval cannot lift a later freeze.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnfreezeProposal {
    /// Always `"unfreeze"`.
    pub action: String,
    /// The authority's institution.
    pub institution_id: InstitutionId,
    /// The authority's environment.
    pub environment_id: EnvironmentId,
    /// The scope to unfreeze.
    pub scope: FreezeScope,
    /// Commit sequence of the freeze being lifted.
    pub freeze_commit_sequence: u64,
}

impl UnfreezeProposal {
    /// Build an unfreeze proposal; the administrative quorum signs
    /// [`UnfreezeProposal::hash`].
    pub fn new(institution_id: InstitutionId, environment_id: EnvironmentId, scope: FreezeScope, freeze_commit_sequence: u64) -> Self {
        UnfreezeProposal { action: "unfreeze".into(), institution_id, environment_id, scope, freeze_commit_sequence }
    }
    /// `SHA256("OIC/CONFIG_PROPOSAL/v1" || CanonicalEncode(self))`.
    pub fn hash(&self) -> OicResult<Hash32> {
        domain_hash(domains::CONFIG_PROPOSAL, self)
    }
}

fn derive_id(prefix: &str, parts: &impl Serialize) -> OicResult<String> {
    let h = domain_hash(authority_domains::AUTHORITY_ID, &(prefix, parts))?;
    Ok(format!("{prefix}-{}", hex::encode(&h.0[..16])))
}

/// Deterministic reservation identifier, computable by the coordinator before
/// reserving so the envelope body (which names it) can be hashed up front.
pub fn reservation_id_for(family_id: &OperationFamilyId, candidate_id: &CandidateId, candidate_revision: u32) -> OicResult<ReservationId> {
    Ok(ReservationId::unchecked(derive_id("res", &(family_id, candidate_id, candidate_revision))?))
}

/// Deterministic operation-family identifier for an intent.
pub fn family_id_for(intent_id: &IntentId) -> OicResult<OperationFamilyId> {
    Ok(OperationFamilyId::unchecked(derive_id("fam", intent_id)?))
}

fn issuance_id_for(reservation_id: &ReservationId) -> OicResult<IssuanceId> {
    Ok(IssuanceId::unchecked(derive_id("iss", reservation_id)?))
}

fn err(code: ErrorCode, detail: impl Into<String>) -> OicError {
    OicError::new(code, detail)
}

/// Exposure limits the active policy imposes on `claims` under `rule`: every
/// asset outflow in the rule's asset scope gets every rolling limit.
fn derived_limits(rule: &PolicyRule, claims: &ResourceClaims) -> Vec<(AssetId, ExposureLimit)> {
    let assets: BTreeSet<&AssetId> = claims.asset_outflows.iter().map(|o| &o.asset_id).collect();
    let mut out = Vec::new();
    for a in assets {
        if rule.assets.is_empty() || rule.assets.contains(a) {
            for l in &rule.rolling_limits {
                out.push((a.clone(), l.clone()));
            }
        }
    }
    out
}

fn limit_sort_key(l: &(AssetId, ExposureLimit)) -> (AssetId, u64, Amount) {
    (l.0.clone(), l.1.window_seconds, l.1.max_outflow_base_units)
}

/// Commands accepted by the existing authority state machine. These are Class C
/// data, not authenticated network requests. In particular, `Reserve` retains
/// D1's trusted-kernel-decision contract. A replicated application must verify
/// candidate bytes, grants, evidence, and policy itself before applying it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorityCommand {
    /// `Authority::register_intent`.
    RegisterIntent { intent: Intent, intent_hash: Hash32, key: IdempotencyKey },
    /// `Authority::set_policy`.
    SetPolicy { bundle: PolicyBundle },
    /// `Authority::propose_policy`.
    ProposePolicy { bundle: PolicyBundle },
    /// `Authority::activate_scheduled_policy`.
    ActivateScheduledPolicy,
    /// `Authority::propose_admin_roster`.
    ProposeAdminRoster { roster: oic_policy_kernel::AdminRoster },
    /// `Authority::activate_scheduled_admin_roster`.
    ActivateScheduledAdminRoster,
    /// `Authority::discard_scheduled_admin_roster`.
    DiscardScheduledAdminRoster { roster_hash: Hash32 },
    /// `Authority::change_credential`.
    ChangeCredential { proposal: crate::CredentialChange, signatures: Vec<CredentialSignature> },
    /// `Authority::approve`.
    Approve { intent: Box<Intent>, grant: ApprovalGrant },
    /// `Authority::reserve`; trusts `policy_decision` (D1 contract).
    Reserve { request: ReserveRequest },
    /// `Authority::release`.
    Release { request: ReleaseRequest },
    /// `Authority::freeze`.
    Freeze { scope: FreezeScope, by: CredentialId, reason: String, signature: SignatureBytes },
    /// `Authority::unfreeze`.
    Unfreeze { scope: FreezeScope, signatures: Vec<CredentialSignature> },
    /// `Authority::abort_before_issuance`.
    AbortBeforeIssuance { reservation_id: ReservationId },
    /// `Authority::approval_expired`.
    ApprovalExpired { reservation_id: ReservationId },
    /// `Authority::expire_approvals`.
    ExpireApprovals,
    /// `Authority::record_observation`.
    RecordObservation { family_id: OperationFamilyId, candidate_id: CandidateId, observation: ChainObservation },
    /// Raise one signer ledger's external high-water mark (RFC 0001 §6.3).
    AdvanceLedgerMark { ledger_id: String, sequence: u64 },
    /// Order `SIGNATURE_OBSERVED` for a released reservation. Output is
    /// [`AuthorityOutput::Observed`]; see [`SignatureObservation`].
    RecordSignature { reservation_id: ReservationId, observation: SignatureObservation },
    /// `Authority::record_check`.
    RecordCheck { intent: Box<Intent>, verdict: crate::CheckVerdict },
}

impl std::fmt::Debug for AuthorityCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AuthorityCommand([REDACTED])")
    }
}

/// Unsigned transition results. A receipt body is not release evidence: D1
/// signs it only after durable commit; D2 needs finalized-log verification.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorityOutput {
    /// From `RegisterIntent`.
    Registered(RegisteredIntent),
    /// The commit sequence of a policy, credential, approval, freeze, abort,
    /// or ledger-mark command.
    Committed(u64),
    /// From `Reserve`: the reservation and its unsigned receipt body.
    Reserved { reservation: Reservation, receipt: AuthorityReceiptBody },
    /// From `Release`: the unsigned receipt body and the issuance record.
    Released { receipt: AuthorityReceiptBody, issuance: IssuanceRecord },
    /// From `ExpireApprovals`: the reservations aborted.
    Expired(Vec<ReservationId>),
    /// From `RecordObservation` or `RecordSignature`: the new lifecycle state.
    Observed(LifecycleState),
    /// From `ProposePolicy` and `ProposeAdminRoster`.
    PolicyChange(PolicyChangeOutcome),
}

/// Result of [`crate::Authority::propose_policy`] and
/// [`crate::Authority::propose_admin_roster`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyChangeOutcome {
    /// The bundle is now the active policy.
    Activated { commit_sequence: u64 },
    /// The bundle widens the active policy and waits until `activates_at`.
    Scheduled { activates_at: UnixSeconds, commit_sequence: u64 },
}

impl std::fmt::Debug for AuthorityOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AuthorityOutput([REDACTED])")
    }
}

/// Re-execute one command with explicit time. Consumes a private state value;
/// an error yields no successor or audit events. This function performs no I/O
/// and contains no receipt signing key. `config` must be trusted configuration.
pub fn apply(
    config: &AuthorityConfig,
    state: AuthorityState,
    command: AuthorityCommand,
    now: UnixSeconds,
) -> OicResult<(AuthorityState, AuthorityOutput, Vec<AuthorityEvent>)> {
    let transition = Transition { state: RefCell::new(state), config, now, events: RefCell::new(Vec::new()) };
    let output = match command {
        AuthorityCommand::RegisterIntent { intent, intent_hash, key } => AuthorityOutput::Registered(transition.register_intent(&intent, intent_hash, key)?),
        AuthorityCommand::SetPolicy { bundle } => AuthorityOutput::Committed(transition.set_policy(&bundle)?),
        AuthorityCommand::ProposePolicy { bundle } => AuthorityOutput::PolicyChange(transition.propose_policy(&bundle)?),
        AuthorityCommand::ActivateScheduledPolicy => AuthorityOutput::Committed(transition.activate_scheduled_policy()?),
        AuthorityCommand::ProposeAdminRoster { roster } => AuthorityOutput::PolicyChange(transition.propose_admin_roster(&roster)?),
        AuthorityCommand::ActivateScheduledAdminRoster => AuthorityOutput::Committed(transition.activate_scheduled_admin_roster()?),
        AuthorityCommand::DiscardScheduledAdminRoster { roster_hash } => AuthorityOutput::Committed(transition.discard_scheduled_admin_roster(roster_hash)?),
        AuthorityCommand::ChangeCredential { proposal, signatures } => {
            let (sequence, event) = transition.tx(|st, _| crate::approvals::change_credential(config, st, proposal, &signatures))?;
            transition.emit(event);
            AuthorityOutput::Committed(sequence)
        }
        AuthorityCommand::Approve { intent, grant } => {
            let (sequence, event) = transition.tx(|st, now| crate::approvals::approve(config, st, &intent, grant, now))?;
            transition.emit(event);
            AuthorityOutput::Committed(sequence)
        }
        AuthorityCommand::Reserve { request } => {
            let (reservation, receipt) = transition.reserve(request)?;
            AuthorityOutput::Reserved { reservation, receipt }
        }
        AuthorityCommand::Release { request } => {
            let (receipt, issuance) = transition.release(request)?;
            AuthorityOutput::Released { receipt, issuance }
        }
        AuthorityCommand::Freeze { scope, by, reason, signature } => AuthorityOutput::Committed(transition.freeze(scope, by, &reason, &signature)?),
        AuthorityCommand::Unfreeze { scope, signatures } => AuthorityOutput::Committed(transition.unfreeze(scope, &signatures)?),
        AuthorityCommand::AbortBeforeIssuance { reservation_id } => AuthorityOutput::Committed(transition.abort_before_issuance(&reservation_id)?),
        AuthorityCommand::ApprovalExpired { reservation_id } => AuthorityOutput::Committed(transition.approval_expired(&reservation_id)?),
        AuthorityCommand::ExpireApprovals => AuthorityOutput::Expired(transition.expire_approvals()?),
        AuthorityCommand::RecordObservation { family_id, candidate_id, observation } => {
            AuthorityOutput::Observed(transition.record_observation(&family_id, &candidate_id, observation)?)
        }
        AuthorityCommand::AdvanceLedgerMark { ledger_id, sequence } => AuthorityOutput::Committed(transition.advance_ledger_mark(ledger_id, sequence)?),
        AuthorityCommand::RecordSignature { reservation_id, observation } => {
            AuthorityOutput::Observed(transition.record_signature(&reservation_id, observation)?)
        }
        AuthorityCommand::RecordCheck { intent, verdict } => {
            let (sequence, event) = transition.tx(|st, now| crate::checks::record_check(config, st, &intent, verdict, now))?;
            transition.emit(event);
            AuthorityOutput::Committed(sequence)
        }
    };
    Ok((transition.state.into_inner(), output, transition.events.into_inner()))
}

// Interior mutability keeps validation/configuration reads separate from the
// one command's working state without a store or an externally visible mutation.
struct Transition<'a> {
    state: RefCell<AuthorityState>,
    config: &'a AuthorityConfig,
    now: UnixSeconds,
    events: RefCell<Vec<AuthorityEvent>>,
}

impl Transition<'_> {
    fn emit(&self, event: AuthorityEvent) {
        self.events.borrow_mut().push(event);
    }

    fn tx<R>(&self, f: impl FnOnce(&mut AuthorityState, UnixSeconds) -> OicResult<R>) -> OicResult<R> {
        f(&mut self.state.borrow_mut(), self.now)
    }

    fn commit(st: &mut AuthorityState) -> u64 {
        st.commit_sequence += 1;
        st.commit_sequence
    }

    fn receipt(
        &self,
        st: &AuthorityState,
        kind: ReceiptKind,
        rec: &ReservationRecord,
        issued_at: UnixSeconds,
        expires_at: UnixSeconds,
        commit_sequence: u64,
    ) -> OicResult<AuthorityReceiptBody> {
        let intent = st.intents.get(&rec.intent_id).ok_or_else(|| OicError::internal("reservation names an unregistered intent"))?;
        let body = AuthorityReceiptBody {
            kind,
            institution_id: self.config.institution_id.clone(),
            environment_id: self.config.environment_id.clone(),
            authority_epoch: st.epoch,
            reservation_id: rec.reservation.reservation_id.clone(),
            reservation_version: rec.reservation.reservation_version,
            candidate_id: rec.reservation.candidate_id.clone(),
            candidate_revision: rec.reservation.candidate_revision,
            envelope_body_hash: rec.envelope_body_hash,
            signer_session_id: rec.signer_session_id.clone(),
            intent_hash: intent.intent_hash,
            rule_id: rec.rule_id.clone(),
            claims_hash: claims_hash(&rec.reservation.claims)?,
            policy_epoch: rec.reservation.policy_epoch,
            // A Reserved receipt reports the reservation's own epoch, so an
            // idempotent repeat after a freeze cannot mask that freeze.
            freeze_epoch: match kind {
                ReceiptKind::Reserved => rec.reserved_freeze_epoch,
                ReceiptKind::Release => st.freeze.freeze_epoch,
            },
            issued_at,
            expires_at,
            commit_sequence,
        };
        // Fail canonical encoding before a caller commits the successor state.
        receipt_hash(&body)?;
        Ok(body)
    }

    // -----------------------------------------------------------------------
    // Intents and policy
    // -----------------------------------------------------------------------

    /// Register an intent under an idempotency key (A07). Same key and same
    /// canonical body returns the existing operation; same key with a
    /// different body is a `Conflict`.
    pub fn register_intent(&self, intent: &Intent, intent_hash_claimed: Hash32, key: IdempotencyKey) -> OicResult<RegisteredIntent> {
        let ih = intent_hash(intent)?;
        if ih != intent_hash_claimed {
            return Err(OicError::invalid_request("intent hash does not match canonical intent body"));
        }
        if intent.institution_id != self.config.institution_id || intent.environment_id != self.config.environment_id {
            return Err(OicError::scope("intent belongs to another institution or environment"));
        }
        if key.institution_id != intent.institution_id {
            return Err(OicError::invalid_request("idempotency key institution differs from intent"));
        }
        self.tx(|st, _now| {
            if let Some(rec) = st.idempotency.get(&key) {
                if rec.request_hash != ih {
                    return Err(err(ErrorCode::Conflict, "idempotency key reused with a different request body"));
                }
                return Ok(RegisteredIntent { intent_id: rec.intent_id.clone(), operation_family_id: rec.operation_family_id.clone(), created: false });
            }
            if let Some(existing) = st.intents.get(&intent.intent_id) {
                if existing.intent_hash != ih {
                    return Err(err(ErrorCode::Conflict, "intent id already registered with a different body"));
                }
                let out = RegisteredIntent { intent_id: intent.intent_id.clone(), operation_family_id: existing.operation_family_id.clone(), created: false };
                st.idempotency.insert(
                    key,
                    IdempotencyRecord { request_hash: ih, intent_id: out.intent_id.clone(), operation_family_id: out.operation_family_id.clone() },
                );
                Self::commit(st);
                return Ok(out);
            }
            let family_id = family_id_for(&intent.intent_id)?;
            st.families.insert(
                family_id.clone(),
                FamilyRecord {
                    intent_id: intent.intent_id.clone(),
                    vault_id: intent.vault_id.clone(),
                    candidates: vec![],
                    lifecycle: LifecycleState::Draft,
                    quarantined: false,
                },
            );
            st.intents
                .insert(intent.intent_id.clone(), IntentRecord { intent_hash: ih, operation_family_id: family_id.clone(), vault_id: intent.vault_id.clone() });
            st.idempotency.insert(key, IdempotencyRecord { request_hash: ih, intent_id: intent.intent_id.clone(), operation_family_id: family_id.clone() });
            Self::commit(st);
            Ok(RegisteredIntent { intent_id: intent.intent_id.clone(), operation_family_id: family_id, created: true })
        })
    }

    /// Activate a policy bundle: an ordered configuration change requiring
    /// the administrative quorum over `policy_hash(bundle)` and a strictly
    /// increasing policy epoch (I6: stale or rolled-back epochs fail closed).
    /// A bundle that widens the active policy while that policy sets a
    /// privilege-expansion delay is refused with `PolicyDenied`; use
    /// [`Self::propose_policy`] for it. Activating discards a scheduled policy
    /// whose epoch is no newer than this one.
    pub fn set_policy(&self, bundle: &PolicyBundle) -> OicResult<u64> {
        let h = self.check_policy(bundle)?;
        let delay = self.state.borrow().policy.as_ref().map_or(0, |p| p.privilege_expansion_delay_seconds);
        if delay > 0 && crate::policy_diff(self.state.borrow().policy.as_ref(), bundle).direction == crate::ChangeDirection::Widening {
            return Err(OicError::policy_denied(format!("policy widens the active policy and must wait {delay}s: schedule it with propose_policy")));
        }
        self.activate(bundle, h)
    }

    /// Signature, scope, and epoch checks shared by every policy change.
    fn check_policy(&self, bundle: &PolicyBundle) -> OicResult<Hash32> {
        let roster = self.roster();
        verify_policy_admin_signatures(bundle, &roster.admin_keys, roster.admin_quorum)?;
        if bundle.institution_id != self.config.institution_id || bundle.environment_id != self.config.environment_id {
            return Err(OicError::scope("policy belongs to another institution or environment"));
        }
        if bundle.activation_epoch > bundle.policy_epoch {
            return Err(OicError::invalid_request("policy activation epoch is after its own epoch"));
        }
        let active = self.state.borrow().policy_epoch;
        if bundle.policy_epoch <= active {
            return Err(err(ErrorCode::StalePolicy, format!("policy epoch {} is not newer than active {}", bundle.policy_epoch, active)));
        }
        policy_hash(bundle)
    }

    fn activate(&self, bundle: &PolicyBundle, h: Hash32) -> OicResult<u64> {
        let (seq, discarded) = self.tx(|st, _| {
            st.policy = Some(bundle.clone());
            st.policy_epoch = bundle.policy_epoch;
            st.policy_hash = h;
            let discarded = match &st.scheduled_policy {
                Some(s) if s.bundle.policy_epoch <= bundle.policy_epoch => st.scheduled_policy.take(),
                _ => None,
            };
            Ok((Self::commit(st), discarded))
        })?;
        if let Some(d) = discarded {
            if d.policy_hash != h {
                self.emit(AuthorityEvent::PolicyScheduleDiscarded { policy_epoch: d.bundle.policy_epoch, policy_hash: d.policy_hash, commit_sequence: seq });
            }
        }
        self.emit(AuthorityEvent::PolicyActivated { policy_epoch: bundle.policy_epoch, policy_hash: h, commit_sequence: seq });
        Ok(seq)
    }

    /// Apply a quorum-signed policy with the RFC 0001 §4.2 delay: activate it
    /// now when it narrows the active policy (or no delay is configured), or
    /// hold it as the scheduled policy until `now + delay` when it widens.
    /// A newer scheduled bundle replaces an older one and restarts the delay;
    /// a bundle whose epoch is not newer than the scheduled one is `StalePolicy`.
    pub fn propose_policy(&self, bundle: &PolicyBundle) -> OicResult<PolicyChangeOutcome> {
        let h = self.check_policy(bundle)?;
        let (delay, widening) = {
            let st = self.state.borrow();
            let delay = st.policy.as_ref().map_or(0, |p| p.privilege_expansion_delay_seconds);
            (delay, crate::policy_diff(st.policy.as_ref(), bundle).direction == crate::ChangeDirection::Widening)
        };
        if delay == 0 || !widening {
            return Ok(PolicyChangeOutcome::Activated { commit_sequence: self.activate(bundle, h)? });
        }
        let activates_at = UnixSeconds(self.now.0.checked_add(delay).ok_or_else(|| OicError::invalid_request("privilege expansion delay overflows"))?);
        let seq = self.tx(|st, now| {
            if let Some(s) = &st.scheduled_policy {
                if s.policy_hash == h {
                    return Ok(None);
                }
                if bundle.policy_epoch <= s.bundle.policy_epoch {
                    return Err(err(ErrorCode::StalePolicy, "a newer or equal policy epoch is already scheduled"));
                }
            }
            let seq = Self::commit(st);
            st.scheduled_policy = Some(crate::ScheduledPolicy { bundle: bundle.clone(), policy_hash: h, scheduled_at: now, activates_at, commit_sequence: seq });
            Ok(Some(seq))
        })?;
        let Some(seq) = seq else {
            // Idempotent repeat: report the existing schedule unchanged.
            let s = self.state.borrow().scheduled_policy.clone().ok_or_else(|| OicError::internal("scheduled policy vanished"))?;
            return Ok(PolicyChangeOutcome::Scheduled { activates_at: s.activates_at, commit_sequence: s.commit_sequence });
        };
        self.emit(AuthorityEvent::PolicyScheduled { policy_epoch: bundle.policy_epoch, policy_hash: h, activates_at, commit_sequence: seq });
        Ok(PolicyChangeOutcome::Scheduled { activates_at, commit_sequence: seq })
    }

    /// Activate the scheduled policy once its delay has passed. Returns
    /// `NotFound` when nothing is scheduled and `PolicyDenied` before
    /// `activates_at`. Signatures were verified when it was scheduled and are
    /// verified again here against the current administrative keys.
    pub fn activate_scheduled_policy(&self) -> OicResult<u64> {
        let scheduled = self.state.borrow().scheduled_policy.clone().ok_or_else(|| err(ErrorCode::NotFound, "no scheduled policy"))?;
        if self.now < scheduled.activates_at {
            return Err(OicError::policy_denied(format!("scheduled policy activates at {}", scheduled.activates_at.0)));
        }
        let h = self.check_policy(&scheduled.bundle)?;
        self.activate(&scheduled.bundle, h)
    }

    fn roster(&self) -> oic_policy_kernel::AdminRoster {
        admin_roster_in_force(self.config, &self.state.borrow())
    }

    /// Checks shared by every roster change: this scope, a quorum of the
    /// roster's own administrators, succession from the roster in force
    /// (one epoch up, naming its hash, signed by a quorum of its
    /// administrators), and a quorum of its administrators on the active and
    /// any scheduled policy.
    fn check_admin_roster(&self, roster: &oic_policy_kernel::AdminRoster) -> OicResult<Hash32> {
        oic_policy_kernel::verify_admin_roster(roster, &self.config.institution_id, &self.config.environment_id)?;
        oic_policy_kernel::verify_admin_roster_succession(&self.roster(), roster)?;
        // Administrators stay separate from approval credentials (any id ever
        // enrolled, any key in force) and freeze responders, whichever was
        // enrolled first.
        let st = self.state.borrow();
        for (id, key) in &roster.admin_keys {
            let approver = st.ordered_approvals.as_ref().is_some_and(|a| {
                a.credentials.contains_key(id)
                    || a.credentials.values().any(|r| r.credential.as_ref().is_some_and(|c| c.verifying_key == oic_policy_kernel::ApproverKey::Ed25519(*key)))
            });
            if approver || self.config.freeze_responders.iter().any(|(rid, rk)| rid == id || rk == key) {
                return Err(OicError::invalid_request(format!("administrator {id} must be separate from approval credentials and freeze responders")));
            }
        }
        // Signers verify the active policy, and a scheduled one, against the
        // roster they hold: a roster under which either lacks a quorum would
        // leave them unable to sign. Re-sign the policy first.
        for bundle in st.policy.iter().chain(st.scheduled_policy.as_ref().map(|s| &s.bundle)) {
            oic_policy_kernel::verify_policy_admin_signatures(bundle, &roster.admin_keys, roster.admin_quorum).map_err(|e| {
                OicError::invalid_signature(format!("policy epoch {} lacks the proposed roster's quorum; re-sign it first: {}", bundle.policy_epoch.0, e.detail))
            })?;
        }
        drop(st);
        oic_policy_kernel::admin_roster_hash(roster)
    }

    fn put_roster_in_force(&self, roster: &oic_policy_kernel::AdminRoster, h: Hash32) -> OicResult<u64> {
        let (seq, discarded) = self.tx(|st, _| {
            st.admin_roster = Some(roster.clone());
            let discarded = st.scheduled_admin_roster.take();
            Ok((Self::commit(st), discarded))
        })?;
        if let Some(d) = discarded.filter(|d| d.roster_hash != h) {
            self.emit(AuthorityEvent::AdminRosterScheduleDiscarded { roster_epoch: d.roster.roster_epoch, roster_hash: d.roster_hash, commit_sequence: seq });
        }
        self.emit(AuthorityEvent::AdminRosterActivated { roster_epoch: roster.roster_epoch, roster_hash: h, commit_sequence: seq });
        Ok(seq)
    }

    /// Replace the administrative roster with the RFC 0001 §4.2 delay: put it
    /// in force now when it narrows the roster in force (see
    /// [`crate::admin_roster_diff`]) or the active policy sets no delay, or
    /// hold it until `now + delay` when it widens. A newer roster replaces a
    /// scheduled one; repeating the scheduled one returns its schedule.
    pub fn propose_admin_roster(&self, roster: &oic_policy_kernel::AdminRoster) -> OicResult<PolicyChangeOutcome> {
        let h = self.check_admin_roster(roster)?;
        let delay = self.state.borrow().policy.as_ref().map_or(0, |p| p.privilege_expansion_delay_seconds);
        let widening = crate::admin_roster_diff(&self.roster(), roster).direction == crate::ChangeDirection::Widening;
        if delay == 0 || !widening {
            return Ok(PolicyChangeOutcome::Activated { commit_sequence: self.put_roster_in_force(roster, h)? });
        }
        if let Some(s) = self.state.borrow().scheduled_admin_roster.as_ref().filter(|s| s.roster_hash == h) {
            return Ok(PolicyChangeOutcome::Scheduled { activates_at: s.activates_at, commit_sequence: s.commit_sequence });
        }
        let activates_at = UnixSeconds(self.now.0.checked_add(delay).ok_or_else(|| OicError::invalid_request("privilege expansion delay overflows"))?);
        let (seq, replaced) = self.tx(|st, now| {
            let seq = Self::commit(st);
            let replaced = st.scheduled_admin_roster.replace(crate::ScheduledAdminRoster { roster: roster.clone(), roster_hash: h, scheduled_at: now, activates_at, commit_sequence: seq });
            Ok((seq, replaced))
        })?;
        if let Some(d) = replaced {
            self.emit(AuthorityEvent::AdminRosterScheduleDiscarded { roster_epoch: d.roster.roster_epoch, roster_hash: d.roster_hash, commit_sequence: seq });
        }
        self.emit(AuthorityEvent::AdminRosterScheduled { roster_epoch: roster.roster_epoch, roster_hash: h, activates_at, commit_sequence: seq });
        Ok(PolicyChangeOutcome::Scheduled { activates_at, commit_sequence: seq })
    }

    /// Put the scheduled roster in force once its delay has passed: `NotFound`
    /// when nothing is scheduled, `PolicyDenied` before `activates_at`. Its
    /// signatures and succession are checked again against the roster in force.
    pub fn activate_scheduled_admin_roster(&self) -> OicResult<u64> {
        let scheduled = self.state.borrow().scheduled_admin_roster.clone().ok_or_else(|| err(ErrorCode::NotFound, "no scheduled admin roster"))?;
        if self.now < scheduled.activates_at {
            return Err(OicError::policy_denied(format!("scheduled admin roster activates at {}", scheduled.activates_at.0)));
        }
        let h = self.check_admin_roster(&scheduled.roster)?;
        self.put_roster_in_force(&scheduled.roster, h)
    }

    /// Drop the scheduled roster whose hash is `roster_hash`, one the
    /// administrators' proposal rejected when it fell due. `NotFound` when
    /// no roster or another one is scheduled: a replacement stays.
    pub fn discard_scheduled_admin_roster(&self, roster_hash: Hash32) -> OicResult<u64> {
        let (seq, d) = self.tx(|st, _| {
            if st.scheduled_admin_roster.as_ref().map(|s| s.roster_hash) != Some(roster_hash) {
                return Err(err(ErrorCode::NotFound, "this admin roster is not scheduled"));
            }
            let d = st.scheduled_admin_roster.take();
            Ok((Self::commit(st), d))
        })?;
        if let Some(d) = d {
            self.emit(AuthorityEvent::AdminRosterScheduleDiscarded { roster_epoch: d.roster.roster_epoch, roster_hash: d.roster_hash, commit_sequence: seq });
        }
        Ok(seq)
    }

    // -----------------------------------------------------------------------
    // Reserve (§5.4 steps 1–4)
    // -----------------------------------------------------------------------

    pub fn reserve(&self, req: ReserveRequest) -> OicResult<(Reservation, AuthorityReceiptBody)> {
        let reservation_id = reservation_id_for(&req.family_id, &req.candidate_id, req.candidate_revision)?;
        let (reservation, receipt, fresh) = self.tx(|st, now| {
            // 1. validation: freeze, policy epoch, decision, intent/family, grants, candidate.
            if st.freeze.blocking(&req.vault_id).is_some() {
                return Err(err(ErrorCode::Frozen, "vault or institution is frozen"));
            }
            let policy = st.policy.as_ref().ok_or_else(|| err(ErrorCode::StalePolicy, "no active policy"))?;
            if req.policy_epoch != st.policy_epoch || req.policy_hash != st.policy_hash {
                return Err(err(ErrorCode::StalePolicy, "request policy epoch/hash is not the active policy"));
            }
            let rule_id = match &req.policy_decision {
                Decision::Allow { rule_id } => rule_id.clone(),
                Decision::RequireApprovals { .. } => return Err(err(ErrorCode::ApprovalRequired, "policy decision requires approvals")),
                Decision::Deny { .. } => return Err(OicError::policy_denied("policy decision is deny")),
            };
            let rule =
                policy.rules.iter().find(|r| r.rule_id == rule_id).ok_or_else(|| OicError::policy_denied("decision names a rule not in the active policy"))?;
            let intent = st.intents.get(&req.intent_id).ok_or_else(|| err(ErrorCode::NotFound, "intent not registered"))?;
            if intent.operation_family_id != req.family_id {
                return Err(err(ErrorCode::Conflict, "operation family does not belong to intent"));
            }
            let family = st.families.get(&req.family_id).ok_or_else(|| err(ErrorCode::NotFound, "operation family not found"))?;
            if family.vault_id != req.vault_id || intent.vault_id != req.vault_id {
                return Err(OicError::scope("vault does not match intent"));
            }
            if family.quarantined {
                return Err(err(ErrorCode::IssuanceUncertain, "operation family quarantined by conflicting chain evidence"));
            }
            // Pre-sign checks run before any grant counts: screening must
            // pass and no check may have failed. A cancellation (no asset
            // outflow) pays no one, so screening does not apply to it.
            crate::checks::require_checks(st, policy, &req.intent_id, &req.vault_id, !req.claims.asset_outflows.is_empty())?;
            crate::approvals::require_recorded_grants(st, &req.grants, now)?;
            let mut approvers: Vec<&CredentialId> = Vec::new();
            let mut cosigned = rule.cosigner.is_none();
            for g in &req.grants {
                let b = &g.body;
                if b.intent_id != req.intent_id
                    || b.intent_hash != intent.intent_hash
                    || b.vault_id != req.vault_id
                    || b.policy_epoch != st.policy_epoch
                    || b.policy_id != policy.policy_id
                {
                    return Err(OicError::scope("grant not bound to this intent, vault, and policy epoch"));
                }
                // The rule's co-signer signs as `Automated` and never counts
                // toward the human quorum below.
                if st.ordered_approvals.is_some() {
                    if let GrantScope::ExactCandidate { candidate_id, candidate_revision, .. } = &b.scope {
                        if candidate_id != &req.candidate_id || *candidate_revision != req.candidate_revision {
                            return Err(OicError::scope("recorded approval names a different candidate"));
                        }
                    }
                }
                if rule.cosigner.as_ref() == Some(&b.approver_credential_id) {
                    if b.approver_role != ApprovalRole::Automated {
                        return Err(OicError::policy_denied("co-signer grant must use the Automated role"));
                    }
                    cosigned = true;
                    continue;
                }
                if st.ordered_approvals.is_some() && !rule.approval_roles.contains(&b.approver_role) {
                    return Err(OicError::policy_denied("approval role is not permitted by the matched rule"));
                }
                if !approvers.contains(&&b.approver_credential_id) {
                    approvers.push(&b.approver_credential_id);
                }
            }
            // Larger outflows may need a higher tier's quorum
            // (`PolicyRule::approval_tiers`). Sum the entries per asset, as
            // the kernel's `operation_outflow` does, so splitting one transfer
            // into several claimed outflows cannot stay under a tier.
            let mut per_asset: BTreeMap<&AssetId, Amount> = BTreeMap::new();
            for o in &req.claims.asset_outflows {
                let total = per_asset.entry(&o.asset_id).or_insert(Amount::ZERO);
                *total = total.checked_add(o.amount_base_units).ok_or_else(|| OicError::invalid_request("claimed outflows overflow"))?;
            }
            let largest_outflow = per_asset.into_values().max().unwrap_or(Amount::ZERO);
            if approvers.len() < usize::from(rule.required_approvals_for(largest_outflow)) {
                return Err(err(ErrorCode::ApprovalRequired, "fewer distinct approvers than the rule requires"));
            }
            if !cosigned {
                return Err(err(ErrorCode::ApprovalRequired, "the matched rule requires its co-signer's grant"));
            }
            if req.issuance_deadline <= now {
                return Err(OicError::invalid_request("issuance deadline already passed"));
            }
            let resources: BTreeSet<&NativeResource> = req.claims.resources.iter().collect();
            if resources.len() != req.claims.resources.len() {
                return Err(OicError::invalid_request("duplicate native resource claim"));
            }
            for o in &req.claims.asset_outflows {
                if !(rule.assets.is_empty() || rule.assets.contains(&o.asset_id)) {
                    return Err(OicError::policy_denied("asset outflow outside the matched rule's scope"));
                }
                if o.amount_base_units > rule.max_amount_per_operation {
                    return Err(OicError::policy_denied("asset outflow exceeds rule per-operation maximum"));
                }
            }
            for f in &req.claims.native_fees {
                if f.amount_base_units > rule.max_native_fee_per_operation {
                    return Err(OicError::policy_denied("native fee exceeds rule per-operation maximum"));
                }
            }
            let mut derived = derived_limits(rule, &req.claims);
            let mut claimed = req.exposure_limits.clone();
            derived.sort_by_key(limit_sort_key);
            claimed.sort_by_key(limit_sort_key);
            if derived != claimed {
                return Err(OicError::invalid_request("exposure limits do not match the active policy rule"));
            }

            // Idempotent repeat of the same reservation.
            if let Some(existing) = st.reservations.get(&reservation_id) {
                let same = existing.reservation.claims == req.claims
                    && existing.envelope_body_hash == req.envelope_body_hash
                    && existing.signer_session_id == req.signer_session_id
                    && existing.reservation.issuance_deadline == req.issuance_deadline;
                if same && existing.state == ReservationState::Reserved {
                    let r = self.receipt(
                        st,
                        ReceiptKind::Reserved,
                        existing,
                        existing.reservation.created_at,
                        existing.reservation.issuance_deadline,
                        st.commit_sequence,
                    )?;
                    return Ok((existing.reservation.clone(), r, false));
                }
                return Err(err(ErrorCode::Conflict, "reservation for this candidate revision already exists with different content or state"));
            }
            if let Some(f) = st.candidates.get(&req.candidate_id) {
                if f != &req.family_id {
                    return Err(err(ErrorCode::Conflict, "candidate already reserved under a different operation family"));
                }
            }

            // 2. acquire native resource locks in the defined (sorted) order.
            for r in &resources {
                match st.resource_locks.get(*r) {
                    Some(holder) if holder != &req.family_id => {
                        return Err(OicError::resource_conflict("native resource held by another operation family"));
                    }
                    _ => {}
                }
            }
            for r in &resources {
                st.resource_locks.insert((*r).clone(), req.family_id.clone());
            }

            let claim_mode = ExposureClaimMode::stored_for_resources(&req.claims.resources);
            let reservation = Reservation {
                reservation_id: reservation_id.clone(),
                reservation_version: 1,
                operation_family_id: req.family_id.clone(),
                candidate_id: req.candidate_id.clone(),
                candidate_revision: req.candidate_revision,
                vault_id: req.vault_id.clone(),
                claims: req.claims.clone(),
                policy_epoch: st.policy_epoch,
                created_at: now,
                issuance_deadline: req.issuance_deadline,
            };
            let record = ReservationRecord {
                reservation: reservation.clone(),
                state: ReservationState::Reserved,
                claim_mode,
                intent_id: req.intent_id.clone(),
                rule_id,
                envelope_body_hash: req.envelope_body_hash,
                signer_session_id: req.signer_session_id.clone(),
                candidate_lifecycle: LifecycleState::Reserved,
                observed_signature: None,
                recorded_grants: if st.ordered_approvals.is_some() { req.grants.clone() } else { Vec::new() },
                reserved_freeze_epoch: st.freeze.freeze_epoch,
            };
            st.reservations.insert(reservation_id.clone(), record);
            st.candidates.insert(req.candidate_id.clone(), req.family_id.clone());

            // 3. confirm maximum possible exposure stays inside every limit.
            for (asset_id, limit) in &derived {
                let budget = BudgetKey::Asset { asset_id: asset_id.clone() };
                let total = st.exposure(&req.vault_id, &budget, limit.window_seconds, now).ok_or_else(|| OicError::budget("exposure arithmetic overflow"))?;
                if total > limit.max_outflow_base_units {
                    return Err(OicError::budget(format!(
                        "exposure {total} would exceed limit {} over {}s for {asset_id}",
                        limit.max_outflow_base_units, limit.window_seconds
                    )));
                }
            }
            // Native-fee budgets (§5.3): derived from the active rule, not the
            // request, so the reserve wire format and receipt are unchanged.
            let fee_networks: BTreeSet<&NetworkId> = req.claims.native_fees.iter().map(|f| &f.network_id).collect();
            for limit in &rule.rolling_native_fee_limits {
                for network_id in &fee_networks {
                    let budget = BudgetKey::NativeFee { network_id: (*network_id).clone() };
                    let total = st.exposure(&req.vault_id, &budget, limit.window_seconds, now).ok_or_else(|| OicError::budget("fee exposure arithmetic overflow"))?;
                    if total > limit.max_outflow_base_units {
                        return Err(OicError::budget(format!(
                            "native fee exposure {total} would exceed limit {} over {}s on {network_id}",
                            limit.max_outflow_base_units, limit.window_seconds
                        )));
                    }
                }
            }

            // 4. persist reservation and family state.
            let family = st.families.get_mut(&req.family_id).ok_or_else(|| err(ErrorCode::NotFound, "operation family not found"))?;
            let any_issued = family.candidates.iter().any(|c| c.possibly_issued);
            family.candidates.push(FamilyCandidate {
                candidate_id: req.candidate_id.clone(),
                candidate_revision: req.candidate_revision,
                reservation_id: reservation_id.clone(),
                possibly_issued: false,
            });
            family.lifecycle = if any_issued { LifecycleState::ReplacementPending } else { LifecycleState::Reserved };
            let seq = Self::commit(st);
            let rec = &st.reservations[&reservation_id];
            let receipt = self.receipt(st, ReceiptKind::Reserved, rec, now, req.issuance_deadline, seq)?;
            Ok((reservation, receipt, true))
        })?;
        if fresh {
            self.emit(AuthorityEvent::Reserved { reservation_id, commit_sequence: receipt.commit_sequence });
        }
        Ok((reservation, receipt))
    }

    // -----------------------------------------------------------------------
    // Release (§5.4 steps 5–6)
    // -----------------------------------------------------------------------

    pub fn release(&self, req: ReleaseRequest) -> OicResult<(AuthorityReceiptBody, IssuanceRecord)> {
        let ttl = self.config.release_receipt_ttl_seconds;
        let skew = self.config.max_clock_skew_seconds;
        let (receipt, issuance, fresh) = self.tx(|st, now| {
            let rec = st.reservations.get(&req.reservation_id).ok_or_else(|| err(ErrorCode::NotFound, "reservation not found"))?;
            if rec.reservation.reservation_version != req.reservation_version {
                return Err(err(ErrorCode::Conflict, "reservation version mismatch"));
            }
            if rec.envelope_body_hash != req.envelope_body_hash || rec.signer_session_id != req.signer_session_id {
                return Err(err(ErrorCode::Conflict, "release bound to a different envelope or signing session"));
            }
            match &rec.state {
                ReservationState::Reserved => {}
                ReservationState::Released { issuance_id } => {
                    // Idempotent: the issuance stands; re-issue a fresh receipt for the same envelope/session.
                    let issuance = st.issuance.get(issuance_id).cloned().ok_or_else(|| OicError::internal("issuance record missing"))?;
                    let r = self.receipt(st, ReceiptKind::Release, rec, now, now.saturating_add(ttl), issuance.commit_sequence)?;
                    return Ok((r, issuance, false));
                }
                ReservationState::Aborted { .. } => return Err(err(ErrorCode::Conflict, "reservation was aborted")),
                ReservationState::Settled { .. } | ReservationState::Invalidated { .. } => {
                    return Err(err(ErrorCode::Conflict, "reservation already resolved on chain"));
                }
            }
            // Recheck freeze, policy, deadline, and freshness at the release point.
            if st.freeze.blocking(&rec.reservation.vault_id).is_some() {
                return Err(err(ErrorCode::Frozen, "frozen after reservation; no new issuance"));
            }
            // Signers refuse a release receipt from another freeze epoch than
            // their reserved receipt. Committing issuance here would leave the
            // payment stuck as possibly issued with no signer able to finish it.
            if rec.reserved_freeze_epoch != st.freeze.freeze_epoch {
                return Err(err(ErrorCode::Frozen, "a freeze or unfreeze was committed after this reservation; abort it and reserve again"));
            }
            if req.expected_policy_epoch != st.policy_epoch || rec.reservation.policy_epoch != st.policy_epoch {
                return Err(err(ErrorCode::StalePolicy, "policy epoch changed since reservation"));
            }
            if rec.reservation.issuance_deadline < now || rec.reservation.issuance_deadline < req.freshness.now {
                return Err(OicError::policy_denied("issuance deadline passed"));
            }
            if req.freshness.now.0.abs_diff(now.0) > skew {
                return Err(OicError::stale_evidence("caller freshness context disagrees with authority clock"));
            }
            crate::approvals::require_recorded_grants(st, &rec.recorded_grants, now)?;
            // A screening or co-signer `Fail` recorded after the reservation
            // (a concurrent screening request) still stops the first issuance.
            let policy = st.policy.as_ref().ok_or_else(|| err(ErrorCode::StalePolicy, "no active policy"))?;
            crate::checks::require_checks(st, policy, &rec.intent_id, &rec.reservation.vault_id, !rec.reservation.claims.asset_outflows.is_empty())?;
            // A replacement that is not provably mutually exclusive with a
            // possibly issued sibling could be a second live payment (§3.4).
            let fam_id = rec.reservation.operation_family_id.clone();
            for (id, other) in &st.reservations {
                if id == &req.reservation_id || other.reservation.operation_family_id != fam_id {
                    continue;
                }
                let mode = rec.effective_claim_mode();
                let exclusive = mode.excludes(&other.effective_claim_mode());
                match &other.state {
                    ReservationState::Released { .. } if !exclusive => {
                        return Err(err(ErrorCode::IssuanceUncertain, "a non-exclusive sibling may already be issued; invalidation evidence required"));
                    }
                    // Settlement finds the issued candidate by its id, so two
                    // possibly issued fee bumps must not share one.
                    ReservationState::Released { .. }
                        if matches!(mode, ExposureClaimMode::MutuallyExclusiveInputSet { .. }) && other.reservation.candidate_id == rec.reservation.candidate_id =>
                    {
                        return Err(err(ErrorCode::Conflict, "a possibly issued sibling has the same candidate id; build the fee bump under a new candidate id"));
                    }
                    ReservationState::Settled { success: true, .. } => {
                        return Err(err(ErrorCode::Conflict, "operation already finalized successfully"));
                    }
                    _ => {}
                }
            }
            let issuance_id = issuance_id_for(&req.reservation_id)?;
            let (candidate_id, candidate_revision) = (rec.reservation.candidate_id.clone(), rec.reservation.candidate_revision);
            let seq = Self::commit(st);
            let issuance = IssuanceRecord {
                issuance_id: issuance_id.clone(),
                operation_family_id: fam_id.clone(),
                candidate_id,
                candidate_revision,
                envelope_hash: req.envelope_body_hash,
                signer_session_id: req.signer_session_id.clone(),
                commit_sequence: seq,
                committed_at: now,
            };
            st.issuance.insert(issuance_id.clone(), issuance.clone());
            let rec = st.reservations.get_mut(&req.reservation_id).ok_or_else(|| OicError::internal("reservation vanished"))?;
            rec.state = ReservationState::Released { issuance_id };
            rec.candidate_lifecycle = LifecycleState::IssuanceCommitted;
            let family = st.families.get_mut(&fam_id).ok_or_else(|| OicError::internal("family missing"))?;
            for c in family.candidates.iter_mut().filter(|c| c.reservation_id == req.reservation_id) {
                c.possibly_issued = true;
            }
            family.lifecycle = LifecycleState::IssuanceCommitted;
            let rec = &st.reservations[&req.reservation_id];
            let r = self.receipt(st, ReceiptKind::Release, rec, now, now.saturating_add(ttl), seq)?;
            Ok((r, issuance, true))
        })?;
        if fresh {
            self.emit(AuthorityEvent::Released {
                reservation_id: req.reservation_id,
                issuance_id: issuance.issuance_id.clone(),
                commit_sequence: issuance.commit_sequence,
            });
        }
        Ok((receipt, issuance))
    }

    // -----------------------------------------------------------------------
    // Freeze / unfreeze
    // -----------------------------------------------------------------------

    /// Emergency freeze by one designated responder. Stops new reserve and
    /// release after its commit point; prior releases stand (A16).
    pub fn freeze(&self, scope: FreezeScope, by: CredentialId, reason: &str, signature: &SignatureBytes) -> OicResult<u64> {
        let key = self
            .config
            .freeze_responders
            .iter()
            .find(|(id, _)| id == &by)
            .map(|(_, k)| *k)
            .ok_or_else(|| OicError::invalid_signature("not a designated freeze responder"))?;
        let proposal = FreezeProposal::new(self.config.institution_id.clone(), self.config.environment_id.clone(), scope.clone(), by.clone(), reason);
        let h = proposal.hash()?;
        crate::receipts::verify_hash(&key, &h, signature)?;
        let seq = self.tx(|st, _| {
            let seq = Self::commit(st);
            let record = FreezeRecord { at_commit_sequence: seq, by: by.clone(), reason: reason.to_string() };
            match &scope {
                FreezeScope::Global => st.freeze.global_freeze = Some(record),
                FreezeScope::Vault { vault_id } => {
                    st.freeze.frozen_vaults.insert(vault_id.clone(), record);
                }
            }
            st.freeze.freeze_epoch = st.freeze.freeze_epoch.next();
            Ok(seq)
        })?;
        self.emit(AuthorityEvent::Frozen { scope, by, commit_sequence: seq });
        Ok(seq)
    }

    /// Lift a freeze. Requires the administrative quorum over the
    /// [`UnfreezeProposal`] naming the freeze's commit sequence.
    pub fn unfreeze(&self, scope: FreezeScope, signatures: &[CredentialSignature]) -> OicResult<u64> {
        let seq = self.tx(|st, _| {
            let record = st.freeze.record(&scope).ok_or_else(|| err(ErrorCode::NotFound, "scope is not frozen"))?;
            let proposal =
                UnfreezeProposal::new(self.config.institution_id.clone(), self.config.environment_id.clone(), scope.clone(), record.at_commit_sequence);
            let h = proposal.hash()?;
            let roster = admin_roster_in_force(self.config, st);
            let n = count_quorum_signatures(&h.0, signatures, &roster.admin_keys);
            if n < usize::from(roster.admin_quorum) {
                return Err(OicError::invalid_signature(format!("unfreeze quorum not met: {n} of {}", roster.admin_quorum)));
            }
            match &scope {
                FreezeScope::Global => st.freeze.global_freeze = None,
                FreezeScope::Vault { vault_id } => {
                    st.freeze.frozen_vaults.remove(vault_id);
                }
            }
            st.freeze.freeze_epoch = st.freeze.freeze_epoch.next();
            Ok(Self::commit(st))
        })?;
        self.emit(AuthorityEvent::Unfrozen { scope, commit_sequence: seq });
        Ok(seq)
    }

    // -----------------------------------------------------------------------
    // Signer ledger marks (§6.3)
    // -----------------------------------------------------------------------

    /// Raise `ledger_id`'s mark to `sequence`. A mark at or above `sequence`
    /// is left alone without a commit, so retries and late reports are
    /// no-ops and the mark never moves backwards.
    pub fn advance_ledger_mark(&self, ledger_id: String, sequence: u64) -> OicResult<u64> {
        if ledger_id.is_empty() || ledger_id.len() > 128 {
            return Err(OicError::invalid_request("ledger id must be 1 through 128 bytes"));
        }
        self.tx(|st, _| {
            if st.ledger_marks.get(&ledger_id).is_some_and(|m| *m >= sequence) {
                return Ok(st.commit_sequence);
            }
            st.ledger_marks.insert(ledger_id, sequence);
            Ok(Self::commit(st))
        })
    }

    // -----------------------------------------------------------------------
    // Abort / expiry
    // -----------------------------------------------------------------------

    fn abort_in(st: &mut AuthorityState, reservation_id: &ReservationId, reason: AbortReason) -> OicResult<()> {
        let rec = st.reservations.get_mut(reservation_id).ok_or_else(|| err(ErrorCode::NotFound, "reservation not found"))?;
        rec.state = ReservationState::Aborted { reason };
        rec.candidate_lifecycle = match reason {
            AbortReason::BeforeIssuance => LifecycleState::AbortedBeforeIssuance,
            AbortReason::ApprovalExpired => LifecycleState::ApprovalExpired,
        };
        let fam_id = rec.reservation.operation_family_id.clone();
        let lifecycle = rec.candidate_lifecycle;
        st.refresh_family_locks(&fam_id);
        let active = st.has_active_reservations(&fam_id);
        if let Some(f) = st.families.get_mut(&fam_id) {
            if !active && !f.lifecycle.terminal_released() {
                f.lifecycle = lifecycle;
            }
        }
        Ok(())
    }

    /// Abort a reservation that was never released. After release the
    /// signature may exist; this returns `IssuanceUncertain` (I5).
    pub fn abort_before_issuance(&self, reservation_id: &ReservationId) -> OicResult<u64> {
        let seq = self.tx(|st, _| {
            let rec = st.reservations.get(reservation_id).ok_or_else(|| err(ErrorCode::NotFound, "reservation not found"))?;
            match rec.state {
                ReservationState::Reserved => {}
                ReservationState::Aborted { .. } => return Err(err(ErrorCode::Conflict, "reservation already aborted")),
                _ => return Err(err(ErrorCode::IssuanceUncertain, "reservation possibly issued; abort impossible, invalidation evidence required")),
            }
            Self::abort_in(st, reservation_id, AbortReason::BeforeIssuance)?;
            Ok(Self::commit(st))
        })?;
        self.emit(AuthorityEvent::Aborted { reservation_id: reservation_id.clone(), reason: AbortReason::BeforeIssuance, commit_sequence: seq });
        Ok(seq)
    }

    /// Approval/issuance deadline passed for one reservation: aborts only if
    /// never released. A possibly issued reservation keeps its exposure (A17).
    pub fn approval_expired(&self, reservation_id: &ReservationId) -> OicResult<u64> {
        let seq = self.tx(|st, now| {
            let rec = st.reservations.get(reservation_id).ok_or_else(|| err(ErrorCode::NotFound, "reservation not found"))?;
            match rec.state {
                ReservationState::Reserved if rec.reservation.issuance_deadline < now => {}
                ReservationState::Reserved => return Err(OicError::invalid_request("issuance deadline not yet passed")),
                ReservationState::Aborted { .. } => return Err(err(ErrorCode::Conflict, "reservation already aborted")),
                _ => return Err(err(ErrorCode::IssuanceUncertain, "approval expiry does not cancel a possibly issued signature")),
            }
            Self::abort_in(st, reservation_id, AbortReason::ApprovalExpired)?;
            Ok(Self::commit(st))
        })?;
        self.emit(AuthorityEvent::Aborted { reservation_id: reservation_id.clone(), reason: AbortReason::ApprovalExpired, commit_sequence: seq });
        Ok(seq)
    }

    /// Abort every never-released reservation whose deadline has passed.
    /// Possibly issued reservations are untouched (A17).
    pub fn expire_approvals(&self) -> OicResult<Vec<ReservationId>> {
        let (ids, seq) = self.tx(|st, now| {
            let ids: Vec<ReservationId> = st
                .reservations
                .iter()
                .filter(|(_, r)| r.state == ReservationState::Reserved && r.reservation.issuance_deadline < now)
                .map(|(id, _)| id.clone())
                .collect();
            for id in &ids {
                Self::abort_in(st, id, AbortReason::ApprovalExpired)?;
            }
            let seq = if ids.is_empty() { st.commit_sequence } else { Self::commit(st) };
            Ok((ids, seq))
        })?;
        for id in &ids {
            self.emit(AuthorityEvent::Aborted { reservation_id: id.clone(), reason: AbortReason::ApprovalExpired, commit_sequence: seq });
        }
        Ok(ids)
    }

    // -----------------------------------------------------------------------
    // Chain observations (§12)
    // -----------------------------------------------------------------------

    /// Apply reconciled chain evidence for a possibly issued candidate.
    pub fn record_observation(&self, family_id: &OperationFamilyId, candidate_id: &CandidateId, observation: ChainObservation) -> OicResult<LifecycleState> {
        let (lifecycle, seq) = self.tx(|st, now| {
            let family = st.families.get(family_id).ok_or_else(|| err(ErrorCode::NotFound, "operation family not found"))?;
            // Latest possibly issued revision of this candidate.
            let rid = family
                .candidates
                .iter()
                .rev()
                .find(|c| &c.candidate_id == candidate_id && c.possibly_issued)
                .map(|c| c.reservation_id.clone())
                .ok_or_else(|| err(ErrorCode::NotFound, "no possibly issued candidate with this id in the family"))?;
            let rec = st.reservations.get(&rid).ok_or_else(|| OicError::internal("reservation missing"))?.clone();
            let vault_id = rec.reservation.vault_id.clone();

            let lifecycle = match observation {
                ChainObservation::Conflict { .. } => {
                    let f = st.families.get_mut(family_id).ok_or_else(|| OicError::internal("family missing"))?;
                    f.quarantined = true;
                    f.lifecycle
                }
                ChainObservation::Submitted { .. } | ChainObservation::Included { .. } => {
                    let ReservationState::Released { .. } = rec.state else {
                        return Err(err(ErrorCode::Conflict, "observation for a candidate that is no longer outstanding"));
                    };
                    let l = if matches!(observation, ChainObservation::Submitted { .. }) { LifecycleState::Submitted } else { LifecycleState::Included };
                    Self::set_candidate_lifecycle(st, &rid, family_id, l)?;
                    l
                }
                ChainObservation::Reorged { .. } => match rec.state {
                    ReservationState::Released { .. } => {
                        Self::set_candidate_lifecycle(st, &rid, family_id, LifecycleState::Reorged)?;
                        LifecycleState::Reorged
                    }
                    _ => {
                        return Err(err(ErrorCode::RecoveryRequired, "reorg of a resolved candidate exceeds profile finality; manual reconciliation required"))
                    }
                },
                ChainObservation::Finalized { execution_success, fee_paid, .. } => {
                    let issuance_id = match &rec.state {
                        ReservationState::Released { issuance_id } => issuance_id.clone(),
                        ReservationState::Settled { success, fee_paid: f, .. } if *success == execution_success && *f == fee_paid => {
                            return Ok((st.families[family_id].lifecycle, None));
                        }
                        _ => return Err(err(ErrorCode::Conflict, "finality evidence conflicts with recorded state")),
                    };
                    if execution_success {
                        for o in &rec.reservation.claims.asset_outflows {
                            st.ledger.push(LedgerEntry {
                                vault_id: vault_id.clone(),
                                budget: BudgetKey::Asset { asset_id: o.asset_id.clone() },
                                amount: o.amount_base_units,
                                at: now,
                                reservation_id: rid.clone(),
                            });
                        }
                    }
                    if !fee_paid.is_zero() {
                        let network_id = rec
                            .reservation
                            .claims
                            .native_fees
                            .first()
                            .map(|f| f.network_id.clone())
                            .or_else(|| rec.reservation.claims.resources.first().map(|r| resource_network(r).clone()))
                            .ok_or_else(|| OicError::invalid_request("cannot attribute fee: reservation names no network"))?;
                        st.ledger.push(LedgerEntry {
                            vault_id: vault_id.clone(),
                            budget: BudgetKey::NativeFee { network_id },
                            amount: fee_paid,
                            at: now,
                            reservation_id: rid.clone(),
                        });
                    }
                    let l = if execution_success { LifecycleState::FinalizedSuccess } else { LifecycleState::FinalizedFailure };
                    {
                        let r = st.reservations.get_mut(&rid).ok_or_else(|| OicError::internal("reservation missing"))?;
                        r.state = ReservationState::Settled { issuance_id, success: execution_success, fee_paid };
                        r.candidate_lifecycle = l;
                    }
                    // The nonce or the inputs are consumed: mutually exclusive siblings can never execute.
                    let mode = rec.effective_claim_mode();
                    if mode != ExposureClaimMode::Additive {
                        for (id, other) in st.reservations.iter_mut() {
                            if id == &rid || &other.reservation.operation_family_id != family_id || !other.state.is_active() {
                                continue;
                            }
                            if mode.excludes(&other.effective_claim_mode()) {
                                let issued = match &other.state {
                                    ReservationState::Released { issuance_id } => Some(issuance_id.clone()),
                                    _ => None,
                                };
                                other.state = ReservationState::Invalidated { issuance_id: issued };
                                other.candidate_lifecycle = LifecycleState::DefinitivelyInvalidated;
                            }
                        }
                    }
                    st.refresh_family_locks(family_id);
                    // A candidate that claims no asset outflow is a fee-only
                    // cancellation (RFC 0001 §12.2): its inclusion consumed
                    // the resource of every sibling, so the operation's
                    // payment definitively did not happen. Only its fee was
                    // charged above.
                    let family_state = if rec.reservation.claims.asset_outflows.is_empty() { LifecycleState::DefinitivelyInvalidated } else { l };
                    let f = st.families.get_mut(family_id).ok_or_else(|| OicError::internal("family missing"))?;
                    f.lifecycle = family_state;
                    family_state
                }
                ChainObservation::DefinitivelyInvalidated { .. } => {
                    let issuance_id = match &rec.state {
                        ReservationState::Released { issuance_id } => issuance_id.clone(),
                        ReservationState::Invalidated { .. } => return Ok((st.families[family_id].lifecycle, None)),
                        _ => return Err(err(ErrorCode::Conflict, "invalidation evidence conflicts with recorded state")),
                    };
                    {
                        let r = st.reservations.get_mut(&rid).ok_or_else(|| OicError::internal("reservation missing"))?;
                        r.state = ReservationState::Invalidated { issuance_id: Some(issuance_id) };
                        r.candidate_lifecycle = LifecycleState::DefinitivelyInvalidated;
                    }
                    st.refresh_family_locks(family_id);
                    let active = st.has_active_reservations(family_id);
                    let l = if active { LifecycleState::ReplacementPending } else { LifecycleState::DefinitivelyInvalidated };
                    let f = st.families.get_mut(family_id).ok_or_else(|| OicError::internal("family missing"))?;
                    f.lifecycle = l;
                    l
                }
            };
            Ok((lifecycle, Some(Self::commit(st))))
        })?;
        if let Some(seq) = seq {
            self.emit(AuthorityEvent::Observed { family_id: family_id.clone(), candidate_id: candidate_id.clone(), lifecycle, commit_sequence: seq });
        }
        Ok(lifecycle)
    }

    /// Order the signature a released session produced: `ISSUANCE_COMMITTED`
    /// becomes `SIGNATURE_OBSERVED` for the candidate and its family.
    ///
    /// The reservation must be released and `observation` must name the
    /// envelope and session of that release (`Conflict` otherwise, `NotFound`
    /// for an unknown reservation). Repeating the same observation returns the
    /// current lifecycle without a new commit; a different signature for the
    /// same release is a `Conflict`. A lifecycle already past
    /// `SIGNATURE_OBSERVED` (for example `SUBMITTED`) is not moved back.
    pub fn record_signature(&self, reservation_id: &ReservationId, observation: SignatureObservation) -> OicResult<LifecycleState> {
        let (lifecycle, committed) = self.tx(|st, _| {
            let rec = st.reservations.get(reservation_id).ok_or_else(|| err(ErrorCode::NotFound, "reservation not found"))?;
            if rec.envelope_body_hash != observation.envelope_body_hash || rec.signer_session_id != observation.signer_session_id {
                return Err(err(ErrorCode::Conflict, "signature observation names a different envelope or signing session"));
            }
            if let Some(prior) = &rec.observed_signature {
                if *prior != observation {
                    return Err(err(ErrorCode::Conflict, "a different signature is already recorded for this release"));
                }
                return Ok((rec.candidate_lifecycle, None));
            }
            let ReservationState::Released { .. } = rec.state else {
                return Err(err(ErrorCode::Conflict, "signature observation for a reservation that is not released and outstanding"));
            };
            let family_id = rec.reservation.operation_family_id.clone();
            let candidate_id = rec.reservation.candidate_id.clone();
            let current = rec.candidate_lifecycle;
            st.reservations.get_mut(reservation_id).ok_or_else(|| OicError::internal("reservation vanished"))?.observed_signature = Some(observation);
            let lifecycle = if current == LifecycleState::IssuanceCommitted {
                Self::set_candidate_lifecycle(st, reservation_id, &family_id, LifecycleState::SignatureObserved)?;
                LifecycleState::SignatureObserved
            } else {
                current
            };
            Ok((lifecycle, Some((family_id, candidate_id, Self::commit(st)))))
        })?;
        if let Some((family_id, candidate_id, commit_sequence)) = committed {
            self.emit(AuthorityEvent::Observed { family_id, candidate_id, lifecycle, commit_sequence });
        }
        Ok(lifecycle)
    }

    fn set_candidate_lifecycle(st: &mut AuthorityState, rid: &ReservationId, family_id: &OperationFamilyId, l: LifecycleState) -> OicResult<()> {
        st.reservations.get_mut(rid).ok_or_else(|| OicError::internal("reservation missing"))?.candidate_lifecycle = l;
        st.families.get_mut(family_id).ok_or_else(|| OicError::internal("family missing"))?.lifecycle = l;
        Ok(())
    }
}
