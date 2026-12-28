//! D1 storage, writer fencing, receipt signing, and post-commit audit delivery.

use crate::clock::Clock;
use crate::receipts::*;
use crate::state::*;
use crate::store::AuthorityStore;
use crate::transition::*;
use ed25519_dalek::{SigningKey, VerifyingKey};
use oic_domain_types::*;
use oic_policy_kernel::{ExposureView, NativeFeeWindowExposure, WindowExposure};
use std::sync::Arc;

/// Receives every [`AuthorityEvent`] after its change commits. Attach one with
/// [`Authority::with_audit`]; `oic_audit::AuthorityAuditSink` writes them to a
/// signed audit log and [`MemoryAuditSink`] keeps them in memory. The change is
/// already committed, so a sink cannot refuse it.
pub trait AuditSink: Send + Sync {
    /// Record one committed event. Must not panic; report failures out of band.
    fn record(&self, event: &AuthorityEvent);
}

/// Audit sink that keeps events in memory (tests, embedding).
#[derive(Default)]
pub struct MemoryAuditSink(parking_lot::Mutex<Vec<AuthorityEvent>>);

impl MemoryAuditSink {
    /// Every event recorded so far, in commit order.
    pub fn events(&self) -> Vec<AuthorityEvent> {
        self.0.lock().clone()
    }
}

impl AuditSink for MemoryAuditSink {
    fn record(&self, event: &AuthorityEvent) {
        self.0.lock().push(event.clone());
    }
}

/// Trusted single-writer authority. Every command uses the same deterministic
/// transition available to log followers, within a fenced store transaction.
pub struct Authority<S: AuthorityStore> {
    store: Arc<S>,
    config: AuthorityConfig,
    signing_key: SigningKey,
    clock: Arc<dyn Clock>,
    fence_token: u64,
    audit: Option<Arc<dyn AuditSink>>,
}

impl<S: AuthorityStore> Authority<S> {
    /// Take the next writer fence and authority epoch. Earlier instances can
    /// neither write nor read through this API after the fence moves.
    pub fn open(store: Arc<S>, expected_fence_token: u64, config: AuthorityConfig, signing_key: SigningKey, clock: Arc<dyn Clock>) -> OicResult<Self> {
        if config.admin_quorum == 0 || config.admin_keys.len() < usize::from(config.admin_quorum) {
            return Err(OicError::invalid_request("administrative quorum must be satisfiable and at least 1"));
        }
        let fence_token = store.transact(|st| {
            if st.fence_token != expected_fence_token {
                return Err(OicError::new(ErrorCode::AuthorityUnavailable, "fenced: store fence token moved; another writer opened"));
            }
            st.fence_token = st.fence_token.checked_add(1).ok_or_else(|| OicError::internal("fence token exhausted"))?;
            st.epoch = st.epoch.next();
            st.commit_sequence += 1;
            Ok(st.fence_token)
        })?;
        let a = Authority { store, config, signing_key, clock, fence_token, audit: None };
        let (epoch, seq) = a.store.read(|st| (st.epoch, st.commit_sequence))?;
        a.emit(AuthorityEvent::Opened { fence_token, authority_epoch: epoch, commit_sequence: seq });
        Ok(a)
    }

    /// Deliver every later event to `sink`. Events before this call, such as
    /// `Opened`, are not replayed.
    pub fn with_audit(mut self, sink: Arc<dyn AuditSink>) -> Self {
        self.audit = Some(sink);
        self
    }

    /// The writer fence this instance holds; pass it to the next
    /// [`Authority::open`] on failover.
    pub fn fence_token(&self) -> u64 {
        self.fence_token
    }

    /// The receipt and checkpoint public key; give it to signers and witnesses for
    /// [`verify_receipt`] and [`verify_checkpoint`].
    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    /// The configuration this authority was opened with.
    pub fn config(&self) -> &AuthorityConfig {
        &self.config
    }

    /// The underlying store.
    pub fn store(&self) -> &Arc<S> {
        &self.store
    }

    fn emit(&self, event: AuthorityEvent) {
        if let Some(audit) = &self.audit {
            audit.record(&event);
        }
    }

    fn check_fence(&self, state: &AuthorityState) -> OicResult<()> {
        if state.fence_token != self.fence_token {
            return Err(OicError::new(ErrorCode::AuthorityUnavailable, "fenced: stale writer"));
        }
        Ok(())
    }

    fn execute(&self, command: AuthorityCommand) -> OicResult<AuthorityOutput> {
        let now = self.clock.now();
        let (output, events) = self.store.transact(|state| {
            self.check_fence(state)?;
            // The store already owns a private transaction copy. An error
            // discards it; no state, receipt, or event escapes a failed commit.
            let (successor, output, events) = apply(&self.config, std::mem::take(state), command, now)?;
            *state = successor;
            Ok((output, events))
        })?;
        for event in events {
            self.emit(event);
        }
        Ok(output)
    }

    fn view<R>(&self, f: impl FnOnce(&AuthorityState) -> OicResult<R>) -> OicResult<R> {
        self.store.read(|state| {
            self.check_fence(state)?;
            f(state)
        })?
    }

    /// Same canonical body and idempotency key returns the existing operation;
    /// a different body conflicts.
    pub fn register_intent(&self, intent: &Intent, intent_hash_claimed: Hash32, key: IdempotencyKey) -> OicResult<RegisteredIntent> {
        let AuthorityOutput::Registered(result) =
            self.execute(AuthorityCommand::RegisterIntent { intent: intent.clone(), intent_hash: intent_hash_claimed, key })?
        else {
            unreachable!()
        };
        Ok(result)
    }

    /// Activate an admin-quorum-signed, strictly newer policy epoch at once.
    ///
    /// Refuses with `PolicyDenied` a bundle that widens the active policy
    /// while that policy sets `privilege_expansion_delay_seconds`; send such
    /// a bundle through [`Self::propose_policy`]. Returns the commit sequence.
    pub fn set_policy(&self, bundle: &PolicyBundle) -> OicResult<u64> {
        let AuthorityOutput::Committed(sequence) = self.execute(AuthorityCommand::SetPolicy { bundle: bundle.clone() })? else { unreachable!() };
        Ok(sequence)
    }

    /// Submit an admin-quorum-signed policy as a delayed configuration change
    /// (RFC 0001 §4.2).
    ///
    /// How to use: sign `policy_hash(bundle)` with the administrative quorum,
    /// call this, and read the outcome. A narrowing bundle (see
    /// [`crate::policy_diff`]) or any bundle under a zero delay is
    /// `Activated` now. A widening bundle is `Scheduled` until `activates_at`
    /// (now plus the active policy's delay); call
    /// [`Self::activate_scheduled_policy`] after that time. Repeating the same
    /// bundle returns the same schedule. Fails with `InvalidSignature` below
    /// quorum, `ScopeMismatch` for another institution, and `StalePolicy` for
    /// an epoch not newer than the active or scheduled one. See the
    /// `widening_policy_waits_for_delay_and_narrowing_is_immediate` test.
    pub fn propose_policy(&self, bundle: &PolicyBundle) -> OicResult<PolicyChangeOutcome> {
        let AuthorityOutput::PolicyChange(outcome) = self.execute(AuthorityCommand::ProposePolicy { bundle: bundle.clone() })? else { unreachable!() };
        Ok(outcome)
    }

    /// Activate the scheduled widening policy once its delay has passed.
    /// Returns the commit sequence, `NotFound` when nothing is scheduled, and
    /// `PolicyDenied` before `activates_at`.
    pub fn activate_scheduled_policy(&self) -> OicResult<u64> {
        let AuthorityOutput::Committed(sequence) = self.execute(AuthorityCommand::ActivateScheduledPolicy)? else { unreachable!() };
        Ok(sequence)
    }

    /// The widening policy currently waiting out its delay, if any.
    pub fn scheduled_policy(&self) -> OicResult<Option<ScheduledPolicy>> {
        self.view(|state| Ok(state.scheduled_policy.clone()))
    }

    /// Propose the next administrative roster (RFC 0001 §4.2). It must be
    /// one epoch above the roster in force, name its hash, and carry a quorum
    /// of the administrators in force and of its own. A narrowing roster, or
    /// any roster while the active policy sets no delay, goes in force at
    /// once; a widening one is scheduled for the policy's
    /// `privilege_expansion_delay_seconds`.
    pub fn propose_admin_roster(&self, roster: &oic_policy_kernel::AdminRoster) -> OicResult<PolicyChangeOutcome> {
        self.check_roster_receipt_key(roster)?;
        let AuthorityOutput::PolicyChange(outcome) = self.execute(AuthorityCommand::ProposeAdminRoster { roster: roster.clone() })? else { unreachable!() };
        Ok(outcome)
    }

    /// Put the scheduled roster in force once its delay has passed. Returns
    /// the commit sequence, `NotFound` when nothing is scheduled, and
    /// `PolicyDenied` before `activates_at`. `InvalidRequest` when the
    /// receipt key this authority reopened with is one of its
    /// administrators.
    pub fn activate_scheduled_admin_roster(&self) -> OicResult<u64> {
        if let Some(scheduled) = self.scheduled_admin_roster()? {
            self.check_roster_receipt_key(&scheduled.roster)?;
        }
        let AuthorityOutput::Committed(sequence) = self.execute(AuthorityCommand::ActivateScheduledAdminRoster)? else { unreachable!() };
        Ok(sequence)
    }

    // The authority RPC server refuses to serve under a roster holding the
    // receipt key, so no such roster goes in force.
    fn check_roster_receipt_key(&self, roster: &oic_policy_kernel::AdminRoster) -> OicResult<()> {
        if roster.admin_keys.iter().any(|(_, k)| *k == self.verifying_key().into()) {
            return Err(OicError::invalid_request("administrative and authority signing keys must be separate"));
        }
        Ok(())
    }

    /// Drop the scheduled roster whose hash is `roster_hash` without putting
    /// it in force. Returns the commit sequence; `NotFound` when no roster
    /// or another roster is scheduled, which then stays.
    pub fn discard_scheduled_admin_roster(&self, roster_hash: Hash32) -> OicResult<u64> {
        let AuthorityOutput::Committed(sequence) = self.execute(AuthorityCommand::DiscardScheduledAdminRoster { roster_hash })? else { unreachable!() };
        Ok(sequence)
    }

    /// The administrative roster in force: every administrative signature
    /// this authority checks counts against it.
    pub fn admin_roster(&self) -> OicResult<oic_policy_kernel::AdminRoster> {
        let config = self.config().clone();
        self.view(move |state| Ok(crate::admin_roster_in_force(&config, state)))
    }

    /// The widening roster currently waiting out its delay, if any.
    pub fn scheduled_admin_roster(&self) -> OicResult<Option<crate::ScheduledAdminRoster>> {
        self.view(|state| Ok(state.scheduled_admin_roster.clone()))
    }

    /// The active policy bundle, if one has been activated.
    pub fn active_policy(&self) -> OicResult<Option<PolicyBundle>> {
        self.view(|state| Ok(state.policy.clone()))
    }

    /// The active policy epoch and hash. Fails with `AuthorityUnavailable` once
    /// this instance is fenced.
    pub fn current_policy(&self) -> OicResult<(Epoch, Hash32)> {
        self.view(|state| Ok((state.policy_epoch, state.policy_hash)))
    }

    /// Enable ordered approvals by enrolling the first approval-only key, or
    /// permanently retire an enrolled identity. Every change requires the
    /// configured admin quorum and emits an ordered audit event.
    pub fn change_credential(&self, proposal: crate::CredentialChange, signatures: Vec<CredentialSignature>) -> OicResult<u64> {
        if proposal.credential.as_ref().is_some_and(|c| c.verifying_key == oic_policy_kernel::ApproverKey::Ed25519(self.verifying_key())) {
            return Err(OicError::invalid_request("approval and authority signing keys must be separate"));
        }
        let AuthorityOutput::Committed(sequence) = self.execute(AuthorityCommand::ChangeCredential { proposal, signatures })? else { unreachable!() };
        Ok(sequence)
    }

    /// Verify a grant against ordered enrollment and the registered intent;
    /// record it once per credential, before it can authorize a reservation.
    pub fn approve(&self, intent: &Intent, grant: ApprovalGrant) -> OicResult<u64> {
        let AuthorityOutput::Committed(sequence) = self.execute(AuthorityCommand::Approve { intent: Box::new(intent.clone()), grant })? else { unreachable!() };
        Ok(sequence)
    }

    /// `None` is the legacy trusted-kernel profile; `Some([])` means ordered
    /// enrollment is enabled with no active credentials, not a fallback.
    pub fn approval_credentials(&self) -> OicResult<Option<Vec<oic_policy_kernel::ApproverCredential>>> {
        self.view(|state| Ok(state.ordered_approvals.as_ref().map(|a| a.credentials.values().filter_map(|r| r.credential.clone()).collect())))
    }

    /// Every approver identity the authority has enrolled, including retired
    /// ones (`credential: None`), with the commit sequence a retirement must
    /// name as `CredentialChange::previous_change`. Empty before ordered
    /// approvals are enabled.
    pub fn approval_enrollments(&self) -> OicResult<std::collections::BTreeMap<CredentialId, crate::EnrolledApprover>> {
        self.view(|state| Ok(state.ordered_approvals.as_ref().map(|a| a.credentials.clone()).unwrap_or_default()))
    }

    /// Historical approvals, including removed/expired credentials. Consumers
    /// must verify them against the current enrollment before counting them.
    pub fn recorded_approvals(&self, intent_id: &IntentId) -> OicResult<Vec<crate::RecordedApproval>> {
        self.view(|state| Ok(state.ordered_approvals.as_ref().and_then(|a| a.grants.get(intent_id)).into_iter().flat_map(|g| g.values().cloned()).collect()))
    }

    /// Record a pre-sign check verdict (screening or co-signer) for a
    /// registered intent and return the commit sequence.
    ///
    /// How to use: screen the destination, then call this before collecting
    /// approvals; see [`crate::CheckVerdict`] for the fields. From then on
    /// [`Self::approve`] and [`Self::reserve`] refuse with `PolicyDenied` an
    /// intent in a screened vault without a `Pass` verdict, and any intent
    /// with a `Fail` verdict. Fails with `NotFound` for an unregistered
    /// intent, `StalePolicy` when `config_hash` is not in the active policy,
    /// and `Conflict` when a `Fail` verdict of that kind is already recorded.
    /// Emits [`AuthorityEvent::CheckRecorded`] to the audit sink.
    ///
    /// Verify: `cargo test -p oic-authorization-state --test checks`.
    pub fn record_check(&self, intent: &Intent, verdict: crate::CheckVerdict) -> OicResult<u64> {
        let AuthorityOutput::Committed(sequence) = self.execute(AuthorityCommand::RecordCheck { intent: Box::new(intent.clone()), verdict })? else {
            unreachable!()
        };
        Ok(sequence)
    }

    /// Check verdicts recorded for `intent_id`, by kind.
    ///
    /// How to use: show them next to an intent's approvals.
    ///
    /// Verify: `cargo test -p oic-authorization-state --test checks`.
    pub fn checks(&self, intent_id: &IntentId) -> OicResult<Vec<crate::RecordedCheck>> {
        self.view(|state| Ok(state.checks.get(intent_id).into_iter().flat_map(|c| c.values().cloned()).collect()))
    }

    /// Reserve exposure and native resource locks for one candidate and return
    /// the reservation with a signed reserve receipt. Refuses with the transition's
    /// error, such as `StalePolicy` for a stale epoch, `Frozen`, `BudgetExceeded`
    /// when limits would be exceeded, `Conflict` or a resource conflict for a held
    /// lock, and `ApprovalRequired` when the decision is not `Allow` or too few
    /// distinct approvers are recorded. See
    /// `reserve_release_receipts_verify`, `a08_concurrent_reserves_cannot_overspend`,
    /// and `reserve_validation_fails_closed` in `tests/authority.rs`.
    pub fn reserve(&self, request: ReserveRequest) -> OicResult<(Reservation, AuthorityReceipt)> {
        let AuthorityOutput::Reserved { reservation, receipt } = self.execute(AuthorityCommand::Reserve { request })? else { unreachable!() };
        Ok((reservation, sign_receipt(&self.signing_key, &self.config.authority_key_id, receipt)?))
    }

    /// Per-window settled and outstanding exposure for kernel evaluation.
    pub fn exposure_view(&self, vault_id: &VaultId, asset_ids: &[AssetId], windows: &[u64], now: UnixSeconds) -> OicResult<ExposureView> {
        self.exposure_view_except(vault_id, asset_ids, windows, None, now)
    }

    fn exposure_view_except(&self, vault_id: &VaultId, asset_ids: &[AssetId], windows: &[u64], replacing: Option<&OperationFamilyId>, now: UnixSeconds) -> OicResult<ExposureView> {
        self.view(|state| {
            let mut out = Vec::with_capacity(asset_ids.len().saturating_mul(windows.len()));
            for asset in asset_ids {
                let budget = BudgetKey::Asset { asset_id: asset.clone() };
                let outstanding = state.outstanding_except(vault_id, &budget, replacing).ok_or_else(|| OicError::budget("exposure arithmetic overflow"))?;
                for window in windows {
                    let settled = state.settled_in_window(vault_id, &budget, *window, now).ok_or_else(|| OicError::budget("exposure arithmetic overflow"))?;
                    out.push(WindowExposure { asset_id: asset.clone(), window_seconds: *window, settled, outstanding });
                }
            }
            Ok(ExposureView { windows: out, native_fee_windows: Vec::new() })
        })
    }

    /// Exposure for every rolling window `policy` declares, ready to pass to
    /// the policy kernel's `evaluate`.
    ///
    /// How to use: pass the active policy, the asset ids of the candidate's
    /// outflows, and the networks it pays fees on (the asset's network and any
    /// `claims.native_fees` network). The view holds one asset window per
    /// (asset, `rolling_limits` window) and one fee window per (network,
    /// `rolling_native_fee_limits` window) across all rules, so whichever rule
    /// matches finds its data. Returns `BudgetExceeded` on arithmetic
    /// overflow and `AuthorityUnavailable` when this writer is fenced. Used by
    /// `oic_service_api::Api::submit`; see the
    /// `native_fee_budget_counts_outstanding_reservations` test.
    pub fn policy_exposure_view(
        &self,
        vault_id: &VaultId,
        policy: &PolicyBundle,
        asset_ids: &[AssetId],
        fee_networks: &[NetworkId],
        now: UnixSeconds,
    ) -> OicResult<ExposureView> {
        self.policy_exposure_view_except(vault_id, policy, asset_ids, fee_networks, None, now)
    }

    /// [`Self::policy_exposure_view`] for a same-resource replacement of a
    /// candidate of `family` (RFC 0001 §9.4): outstanding exposure leaves
    /// out that family's active reservations, because the authority charges
    /// a replacement and the candidates it replaces once, at their maximum,
    /// and the kernel adds the replacement's own claim. A replacement claims
    /// the same asset outflow and a higher fee, so the preview matches what
    /// `reserve` then charges; `reserve` recomputes it either way. Used by
    /// `oic_service_api::Api::submit` for a replacement revision. Test:
    /// `replacement_exposure_view_charges_the_family_once`.
    pub fn replacement_exposure_view(
        &self,
        vault_id: &VaultId,
        policy: &PolicyBundle,
        asset_ids: &[AssetId],
        fee_networks: &[NetworkId],
        family: &OperationFamilyId,
        now: UnixSeconds,
    ) -> OicResult<ExposureView> {
        self.policy_exposure_view_except(vault_id, policy, asset_ids, fee_networks, Some(family), now)
    }

    fn policy_exposure_view_except(
        &self,
        vault_id: &VaultId,
        policy: &PolicyBundle,
        asset_ids: &[AssetId],
        fee_networks: &[NetworkId],
        replacing: Option<&OperationFamilyId>,
        now: UnixSeconds,
    ) -> OicResult<ExposureView> {
        let windows = |f: fn(&PolicyRule) -> &[ExposureLimit]| -> Vec<u64> {
            let set: std::collections::BTreeSet<u64> = policy.rules.iter().flat_map(|r| f(r).iter().map(|l| l.window_seconds)).collect();
            set.into_iter().collect()
        };
        let mut view = self.exposure_view_except(vault_id, asset_ids, &windows(|r| &r.rolling_limits), replacing, now)?;
        let fee_windows = windows(|r| &r.rolling_native_fee_limits);
        view.native_fee_windows = self.view(|state| {
            let mut out = Vec::new();
            for network_id in fee_networks {
                let budget = BudgetKey::NativeFee { network_id: network_id.clone() };
                let outstanding = state.outstanding_except(vault_id, &budget, replacing).ok_or_else(|| OicError::budget("exposure arithmetic overflow"))?;
                for window in &fee_windows {
                    let settled = state.settled_in_window(vault_id, &budget, *window, now).ok_or_else(|| OicError::budget("exposure arithmetic overflow"))?;
                    out.push(NativeFeeWindowExposure { network_id: network_id.clone(), window_seconds: *window, settled, outstanding });
                }
            }
            Ok(out)
        })?;
        Ok(view)
    }

    /// Settled plus outstanding exposure for one vault and budget over one window,
    /// at the authority clock's now. Overflow is `BudgetExceeded`.
    pub fn exposure(&self, vault_id: &VaultId, budget: &BudgetKey, window_seconds: u64) -> OicResult<Amount> {
        let now = self.clock.now();
        self.view(|state| state.exposure(vault_id, budget, window_seconds, now).ok_or_else(|| OicError::budget("exposure arithmetic overflow")))
    }

    /// Commit issuance before signing a receipt. Repeated release returns the
    /// original issuance; it does not authorize a new envelope or session.
    pub fn release(&self, request: ReleaseRequest) -> OicResult<(AuthorityReceipt, IssuanceRecord)> {
        let AuthorityOutput::Released { receipt, issuance } = self.execute(AuthorityCommand::Release { request })? else { unreachable!() };
        Ok((sign_receipt(&self.signing_key, &self.config.authority_key_id, receipt)?, issuance))
    }

    /// Issuance records committed strictly before `commit_sequence`, in order;
    /// use a freeze's commit sequence to list the releases that still stand.
    pub fn releases_before(&self, commit_sequence: u64) -> OicResult<Vec<IssuanceRecord>> {
        self.view(|state| Ok(state.releases_before(commit_sequence)))
    }

    /// One designated responder may freeze. Earlier releases still stand.
    pub fn freeze(&self, scope: FreezeScope, by: CredentialId, reason: &str, signature: &SignatureBytes) -> OicResult<u64> {
        let AuthorityOutput::Committed(sequence) =
            self.execute(AuthorityCommand::Freeze { scope, by, reason: reason.to_owned(), signature: signature.clone() })?
        else {
            unreachable!()
        };
        Ok(sequence)
    }

    /// Administrative quorum binds the exact freeze commit being lifted.
    pub fn unfreeze(&self, scope: FreezeScope, signatures: &[CredentialSignature]) -> OicResult<u64> {
        let AuthorityOutput::Committed(sequence) = self.execute(AuthorityCommand::Unfreeze { scope, signatures: signatures.to_vec() })? else { unreachable!() };
        Ok(sequence)
    }

    /// The freeze in force for `scope`, or `None`.
    pub fn freeze_record(&self, scope: &FreezeScope) -> OicResult<Option<FreezeRecord>> {
        self.view(|state| Ok(state.freeze.record(scope).cloned()))
    }

    /// Possibly issued reservations cannot be aborted without chain evidence.
    pub fn abort_before_issuance(&self, reservation_id: &ReservationId) -> OicResult<u64> {
        let AuthorityOutput::Committed(sequence) = self.execute(AuthorityCommand::AbortBeforeIssuance { reservation_id: reservation_id.clone() })? else {
            unreachable!()
        };
        Ok(sequence)
    }

    /// Abort one never-released reservation whose approval deadline passed and
    /// return the commit sequence. A released reservation keeps its exposure. See
    /// `a17_approval_expiry_after_issuance_keeps_exposure`.
    pub fn approval_expired(&self, reservation_id: &ReservationId) -> OicResult<u64> {
        let AuthorityOutput::Committed(sequence) = self.execute(AuthorityCommand::ApprovalExpired { reservation_id: reservation_id.clone() })? else {
            unreachable!()
        };
        Ok(sequence)
    }

    /// Abort every never-released reservation past its deadline and return their
    /// ids. Always commits; use [`Self::expire_due_approvals`] for a periodic sweep.
    pub fn expire_approvals(&self) -> OicResult<Vec<ReservationId>> {
        let AuthorityOutput::Expired(ids) = self.execute(AuthorityCommand::ExpireApprovals)? else { unreachable!() };
        Ok(ids)
    }

    /// [`Self::expire_approvals`], but commits only when a never-released
    /// reservation is past its deadline; an idle check is a read, not a
    /// store write.
    pub fn expire_due_approvals(&self) -> OicResult<Vec<ReservationId>> {
        let now = self.clock.now();
        let due = self.view(|st| {
            Ok(st.reservations.values().any(|r| r.state == ReservationState::Reserved && r.reservation.issuance_deadline < now))
        })?;
        if due { self.expire_approvals() } else { Ok(Vec::new()) }
    }

    /// Durably raise the external high-water mark of signer ledger
    /// `ledger_id` to at least `sequence` (RFC 0001 §6.3: one-time-state
    /// freshness fenced under the authorization-state boundary).
    ///
    /// A signer process keeps its one-time-state ledger on its own disk;
    /// adapt this method and [`Self::ledger_mark`] to
    /// `oic_one_time_state_ledger::ExternalHighWater` and open the ledger
    /// with `FileLedger::open_fenced`, so a disk snapshot restore of the
    /// signer cannot reopen below what the authority recorded. A lower or
    /// equal `sequence` is a no-op that commits nothing. Ids must be 1
    /// through 128 bytes (`InvalidRequest` otherwise); a fenced writer gets
    /// `AuthorityUnavailable`. Returns the commit sequence. Test:
    /// `ledger_marks_only_rise_and_survive_reopen` in `tests/authority.rs`.
    pub fn advance_ledger_mark(&self, ledger_id: &str, sequence: u64) -> OicResult<u64> {
        let AuthorityOutput::Committed(seq) = self.execute(AuthorityCommand::AdvanceLedgerMark { ledger_id: ledger_id.to_owned(), sequence })? else {
            unreachable!()
        };
        Ok(seq)
    }

    /// The external high-water mark recorded for `ledger_id`; `0` if none.
    pub fn ledger_mark(&self, ledger_id: &str) -> OicResult<u64> {
        self.view(|state| Ok(state.ledger_marks.get(ledger_id).copied().unwrap_or(0)))
    }

    /// Order chain evidence for a candidate (submitted, included, finalized,
    /// reorged, invalidated, or conflicting sources) and return the candidate's new lifecycle state. Finality
    /// settles exposure into the ledger. See `reorg_and_invalidation` and
    /// `finalized_failure_settles_fee_only`.
    pub fn record_observation(&self, family_id: &OperationFamilyId, candidate_id: &CandidateId, observation: ChainObservation) -> OicResult<LifecycleState> {
        let command = AuthorityCommand::RecordObservation { family_id: family_id.clone(), candidate_id: candidate_id.clone(), observation };
        let AuthorityOutput::Observed(lifecycle) = self.execute(command)? else { unreachable!() };
        Ok(lifecycle)
    }

    /// Order `SIGNATURE_OBSERVED` for a released reservation (RFC 0003 §5
    /// step 7) and return the candidate's lifecycle.
    ///
    /// Call it once the signed transaction verified natively, with the
    /// envelope hash and session of the release. `NotFound` for an unknown
    /// reservation; `Conflict` when the reservation is not released, the
    /// binding differs, or a different signature is already recorded. An
    /// identical repeat commits nothing. See [`SignatureObservation`].
    pub fn record_signature(&self, reservation_id: &ReservationId, observation: SignatureObservation) -> OicResult<LifecycleState> {
        let command = AuthorityCommand::RecordSignature { reservation_id: reservation_id.clone(), observation };
        let AuthorityOutput::Observed(lifecycle) = self.execute(command)? else { unreachable!() };
        Ok(lifecycle)
    }

    /// One reservation record, or `NotFound`.
    pub fn reservation(&self, id: &ReservationId) -> OicResult<ReservationRecord> {
        self.view(|state| state.reservations.get(id).cloned().ok_or_else(|| OicError::new(ErrorCode::NotFound, "reservation not found")))
    }

    /// One operation family record, or `NotFound`.
    pub fn family(&self, id: &OperationFamilyId) -> OicResult<FamilyRecord> {
        self.view(|state| state.families.get(id).cloned().ok_or_else(|| OicError::new(ErrorCode::NotFound, "family not found")))
    }

    /// Sign a checkpoint over the current state hash and commit sequence. Hand it
    /// to independent witnesses; a store reopened with it refuses older snapshots.
    /// See `checkpoints_sign_state`.
    pub fn checkpoint(&self) -> OicResult<SignedCheckpoint> {
        let body = self.view(|state| {
            Ok(CheckpointBody {
                institution_id: self.config.institution_id.clone(),
                environment_id: self.config.environment_id.clone(),
                authority_epoch: state.epoch,
                commit_sequence: state.commit_sequence,
                state_hash: state_hash(state)?,
            })
        })?;
        sign_checkpoint(&self.signing_key, &self.config.authority_key_id, body)
    }
}

/// Run [`Authority::expire_due_approvals`] every `every` on a background
/// thread until the authority is dropped, so reserved exposure whose
/// approvals expired is released even if the coordinator that reserved it
/// crashed (RFC 0003 §10). Errors are retried on the next tick.
pub fn spawn_approval_expiry_sweep<S: AuthorityStore + Send + Sync + 'static>(
    authority: &Arc<Authority<S>>,
    every: std::time::Duration,
) -> std::thread::JoinHandle<()> {
    let weak = Arc::downgrade(authority);
    std::thread::spawn(move || loop {
        std::thread::sleep(every);
        let Some(authority) = weak.upgrade() else { return };
        let _ = authority.expire_due_approvals();
    })
}
