//! Signer roster, domain-local halt status and recovery drills (RFC 004
//! S20 and S22, F8; RFC 0003 §10.1).
//!
//! How to use: a deployment that runs signers gives the API a
//! [`SignerDomains`] in [`Api::signer_domains`]. `GET /v1/signers` then
//! reports each participant's generation, backend capabilities, measured
//! verifier builds, ledger high-water mark and domain-local halt state. The
//! API never halts a signer: a halt is issued on the signer's own domain by
//! its operator (RFC 004 §3.3: the central console shows request and status
//! only). When a participant is halted, dispatch signs with another
//! threshold subset of the key, or refuses while fewer than the threshold
//! remain (see [`Api::participants`]).
//!
//! A recovery drill (`POST /v1/recovery-drills`) is recorded only from
//! evidence the API checks itself: a transfer that finalized on chain, was
//! released while one participant of its key was halted by its domain, and
//! whose envelope excludes that participant. Only the "one permitted signer
//! loss" class has such evidence; the other F8 classes are refused as
//! unsupported rather than recorded from a checkbox. See
//! `services/local-stack/tests/money_loop.rs::halting_one_frost_signer_still_signs_and_records_a_drill`.

use crate::*;
use oic_authorization_state::ReservationState;
use oic_crypto_provider::BackendDescriptor;
use oic_canonical_encoding::domain_hash;

/// A signer's domain-local halt, as its domain reports it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum DomainHalt {
    /// Contributing to sessions. `sequence` counts the halts and resumes
    /// recorded so far.
    Running {
        /// Halt and resume count so far.
        sequence: u64,
    },
    /// Halted by its domain operator: it refuses to open or release any
    /// session until that domain resumes it.
    Halted {
        /// Halt and resume count, this halt included.
        sequence: u64,
        /// When the domain recorded the halt.
        at: UnixSeconds,
        /// The domain credential that issued it.
        by: String,
        /// Why, as the operator gave it.
        reason: String,
    },
}

/// One signing participant as its domain reports it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignerStatus {
    /// The participant.
    pub participant_id: ParticipantId,
    /// The key it holds a share of.
    pub key_id: KeyId,
    /// That key's epoch.
    pub key_epoch: Epoch,
    /// How many of the key's participants must sign.
    pub key_threshold: u16,
    /// How many participants hold a share of the key.
    pub key_participants: u16,
    /// The signer instance's generation (RFC 0001 §6.3); it advances each
    /// time the instance opens.
    pub generation: Epoch,
    /// When this generation opened. Signing evidence released before it
    /// came from an earlier generation.
    pub generation_since: UnixSeconds,
    /// What the backend declares it supports. Absence is denial.
    pub backend: BackendDescriptor,
    /// The verifier build this process actually runs, per adapter.
    pub verifier_builds: Vec<(AdapterId, Hash32)>,
    /// The external one-time-state ledger fence, when one is configured.
    pub ledger_id: Option<String>,
    /// That ledger's high-water mark at the authority.
    pub ledger_mark: Option<u64>,
    /// The trust domain administering it; `None` when the deployment runs
    /// no roster of independent domains (see [`SignerRoster::deployment`]).
    pub domain_id: Option<String>,
    /// The domain-local halt.
    pub halt: DomainHalt,
}

/// Where the API reads the signers a deployment runs.
///
/// How to use: implement it in the process that owns the signers (the local
/// stack implements it over its in-process signers) and set
/// [`Api::signer_domains`]. Report only what the domain itself holds; a
/// field the deployment cannot observe stays `None`.
pub trait SignerDomains: Send + Sync {
    /// Every signing participant, as its domain reports it now.
    fn signers(&self) -> OicResult<Vec<SignerStatus>>;
    /// How domains are deployed, shown with the roster (for example that
    /// every signer is co-resident in one development process).
    fn deployment(&self) -> String;
}

/// `GET /v1/signers`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignerRoster {
    /// How domains are deployed.
    pub deployment: String,
    /// Every participant.
    pub signers: Vec<SignerStatus>,
}

/// The F8 recovery classes. A drill must name the class it demonstrates.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryFailureClass {
    /// Losing one participant the key's threshold permits.
    OnePermittedSignerLoss,
    /// Restoring the authorization-state authority.
    AuthorityRestore,
    /// Losing an approver's device.
    LostApproverDevice,
    /// Losing more than the recovery profile covers.
    BeyondProfileLoss,
}

/// `POST /v1/recovery-drills`: the evidence of one drill.
///
/// How to use: have the lost participant's domain halt it, sign and
/// finalize an ordinary transfer from a wallet of that key, then post the
/// transfer's intent id and the halted participant before the domain
/// resumes it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DrillRequest {
    /// Only `one_permitted_signer_loss` can be checked by this API.
    pub failure_class: RecoveryFailureClass,
    /// The finalized test transfer.
    pub intent_id: IntentId,
    /// The participant that was lost (halted by its domain).
    pub lost_participant: ParticipantId,
    /// What the drill tested, recorded with it.
    pub note: String,
}

/// A recorded drill and the evidence the API checked.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryDrill {
    /// `drill-<hex>`, derived from the class, transfer and lost participant.
    pub drill_id: String,
    /// The class demonstrated.
    pub failure_class: RecoveryFailureClass,
    /// The key drilled.
    pub key_id: KeyId,
    /// Its epoch when drilled.
    pub key_epoch: Epoch,
    /// The participant that was halted.
    pub lost_participant: ParticipantId,
    /// The halt it was under (its sequence and time).
    pub halt_sequence: u64,
    /// When the domain halted it.
    pub halted_at: UnixSeconds,
    /// The test transfer.
    pub intent_id: IntentId,
    /// Its operation family.
    pub operation_family_id: OperationFamilyId,
    /// When the authority released it for signing.
    pub released_at: UnixSeconds,
    /// The participants that signed it.
    pub participant_set: Vec<ParticipantId>,
    /// Each participant's generation, backend version and verifier builds
    /// when recorded; the drill goes stale when any of them changes.
    pub signers: Vec<DrilledSigner>,
    /// The credential that recorded it.
    pub recorded_by: CredentialId,
    /// When.
    pub recorded_at: UnixSeconds,
    /// The note from the request.
    pub note: String,
}

/// One participant of a drilled key as it was when the drill was recorded.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DrilledSigner {
    /// The participant.
    pub participant_id: ParticipantId,
    /// Its generation then.
    pub generation: Epoch,
    /// `backend_id` and `pinned_version` then.
    pub backend: String,
    /// Its verifier builds then.
    pub verifier_builds: Vec<(AdapterId, Hash32)>,
}

/// `GET /v1/recovery-drills`: a drill and whether it still describes the
/// key as deployed now.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DrillView {
    /// The drill.
    #[serde(flatten)]
    pub drill: RecoveryDrill,
    /// Why it no longer demonstrates the current deployment; `None` when it
    /// still does.
    pub stale_reason: Option<String>,
}

fn backend_label(b: &BackendDescriptor) -> String {
    format!("{} {}", b.backend_id, b.pinned_version)
}

impl<S: AuthorityStore> Api<S> {
    fn domains(&self) -> OicResult<&Arc<dyn SignerDomains>> {
        self.signer_domains
            .as_ref()
            .ok_or_else(|| OicError::unsupported("this deployment reports no signer roster"))
    }

    /// Read the signer roster (`GET /v1/signers`), requiring `read` on every
    /// vault. `UnsupportedCapability` when the deployment reports none.
    pub fn signer_roster(&self, principal: &ApiCredential) -> OicResult<SignerRoster> {
        self.authorize_institution(principal, Scope::Read)?;
        let domains = self.domains()?;
        Ok(SignerRoster { deployment: domains.deployment(), signers: domains.signers()? })
    }

    /// Participants halted by their domains now; empty without a roster.
    pub(crate) fn halted_participants(&self) -> OicResult<std::collections::BTreeSet<ParticipantId>> {
        let Some(domains) = &self.signer_domains else { return Ok(Default::default()) };
        Ok(domains.signers()?.into_iter().filter(|s| matches!(s.halt, DomainHalt::Halted { .. })).map(|s| s.participant_id).collect())
    }

    /// Record a recovery drill (`POST /v1/recovery-drills`), requiring
    /// `recover` on the transfer's vault, from evidence the API checks: the
    /// transfer finalized successfully, its key permits losing a participant,
    /// the named participant is halted by its domain since before the
    /// authority released the transfer, and the envelope excludes it.
    ///
    /// Returns the stored drill; posting the same evidence again returns it
    /// unchanged. Other failure classes are `UnsupportedCapability`; failed
    /// checks are `PolicyDenied` (or `NotFound` for an unknown transfer).
    pub fn record_drill(&self, principal: &ApiCredential, request: DrillRequest) -> OicResult<RecoveryDrill> {
        if request.failure_class != RecoveryFailureClass::OnePermittedSignerLoss {
            return Err(OicError::unsupported(
                "this API can verify only a one-permitted-signer-loss drill; authority restore, lost approver device and beyond-profile loss have no evidence it can check",
            ));
        }
        if request.note.trim().is_empty() {
            return Err(OicError::invalid_request("a drill needs a note saying what was tested"));
        }
        let record = self.get(principal, &request.intent_id, Scope::Recover)?;
        let issuance = record.issuance.as_ref().ok_or_else(|| OicError::policy_denied("the transfer was never signed"))?;
        let key = &record.built.package.key;
        let envelope = &issuance.envelope.body;
        if !key.participants.contains(&request.lost_participant) {
            return Err(OicError::policy_denied("the lost participant does not hold a share of the transfer's key"));
        }
        if key.participants.len() <= usize::from(key.threshold) {
            return Err(OicError::policy_denied("the key's threshold permits no participant loss"));
        }
        if envelope.participant_set.contains(&request.lost_participant) {
            return Err(OicError::policy_denied("the lost participant signed this transfer"));
        }
        let family = envelope.operation_family_id.clone();
        // The exact candidate this envelope released must be the one that
        // finalized: when an earlier candidate of the family finalizes
        // instead, the family succeeds but this candidate is invalidated,
        // and the transaction on chain may carry the halted signer.
        let candidate = self.coordinator.authority().store().read(|s| {
            s.reservations.get(&envelope.budget_reservation_id).map(|r| (r.state.clone(), r.candidate_lifecycle))
        })?;
        match candidate {
            Some((ReservationState::Settled { success: true, .. }, _)) => {}
            other => {
                let lifecycle = other.map(|(_, l)| l);
                return Err(OicError::policy_denied(format!(
                    "the candidate this release signed has not finalized successfully on chain (lifecycle {lifecycle:?})"
                )));
            }
        }
        let released_at = issuance.release_receipt.body.issued_at;
        let signers = self.domains()?.signers()?;
        let lost = signers
            .iter()
            .find(|s| s.participant_id == request.lost_participant)
            .ok_or_else(|| missing("lost participant in the signer roster"))?;
        let DomainHalt::Halted { sequence, at, .. } = &lost.halt else {
            return Err(OicError::policy_denied("the lost participant is not halted by its domain; record the drill before resuming it"));
        };
        // Times are whole seconds: a halt in the release's second may have
        // come after it, so only a strictly earlier halt is evidence.
        if *at >= released_at {
            return Err(OicError::policy_denied("the participant was not halted before the transfer was released (a halt in the same second cannot be ordered); sign a new test transfer"));
        }
        // The drill records the signers as deployed now, so they must be the
        // generations that were running when the transfer was released; a
        // restart (and with it any backend or verifier change) since then
        // leaves the evidence about signers that no longer run. A start in
        // the release's second cannot be ordered against it, so it counts
        // as after.
        if let Some(s) = signers.iter().find(|s| key.participants.contains(&s.participant_id) && s.generation_since >= released_at) {
            return Err(OicError::policy_denied(format!(
                "{} restarted as generation {} after the transfer was released; sign a new test transfer and record the drill again",
                s.participant_id, s.generation.0
            )));
        }
        let drilled = signers
            .iter()
            .filter(|s| key.participants.contains(&s.participant_id))
            .map(|s| DrilledSigner {
                participant_id: s.participant_id.clone(),
                generation: s.generation,
                backend: backend_label(&s.backend),
                verifier_builds: s.verifier_builds.clone(),
            })
            .collect();
        let hash = domain_hash(domains::CONFIG_PROPOSAL, &("recovery-drill", request.failure_class, &request.intent_id, &request.lost_participant))?;
        let drill = RecoveryDrill {
            drill_id: format!("drill-{}", &hash.to_hex()[..32]),
            failure_class: request.failure_class,
            key_id: key.key_id.clone(),
            key_epoch: key.key_epoch,
            lost_participant: request.lost_participant,
            halt_sequence: *sequence,
            halted_at: *at,
            intent_id: request.intent_id,
            operation_family_id: family,
            released_at,
            participant_set: envelope.participant_set.clone(),
            signers: drilled,
            recorded_by: principal.credential_id.clone(),
            recorded_at: self.clock.now(),
            note: request.note.trim().to_string(),
        };
        let stored = self.store.insert_record("recovery_drill", &drill.drill_id, &drill)?;
        Ok(stored)
    }

    /// List recorded drills (`GET /v1/recovery-drills`), requiring `read` on
    /// every vault, newest first, each with why it is stale: the key's
    /// epoch, a participant's generation, backend version or verifier build
    /// changed since, or the roster is unavailable.
    pub fn recovery_drills(&self, principal: &ApiCredential) -> OicResult<Vec<DrillView>> {
        self.authorize_institution(principal, Scope::Read)?;
        let current = match &self.signer_domains {
            Some(d) => Some(d.signers()?),
            None => None,
        };
        let mut drills: Vec<DrillView> = self
            .store
            .records::<RecoveryDrill>("recovery_drill")?
            .into_iter()
            .map(|drill| {
                let stale_reason = match &current {
                    None => Some("this deployment reports no signer roster to compare against".to_string()),
                    Some(now) => drill.signers.iter().find_map(|then| match now.iter().find(|s| s.participant_id == then.participant_id) {
                        None => Some(format!("{} is no longer in the roster", then.participant_id)),
                        Some(s) if s.key_epoch != drill.key_epoch => Some(format!("key {} moved to epoch {}", drill.key_id, s.key_epoch.0)),
                        Some(s) if s.generation != then.generation => Some(format!("{} restarted as generation {} (drilled at {})", s.participant_id, s.generation.0, then.generation.0)),
                        Some(s) if backend_label(&s.backend) != then.backend => Some(format!("{} now runs {}", s.participant_id, backend_label(&s.backend))),
                        Some(s) if s.verifier_builds != then.verifier_builds => Some(format!("{} runs a different verifier build", s.participant_id)),
                        Some(_) => None,
                    }),
                };
                DrillView { drill, stale_reason }
            })
            .collect();
        drills.sort_by(|a, b| b.drill.recorded_at.cmp(&a.drill.recorded_at).then_with(|| a.drill.drill_id.cmp(&b.drill.drill_id)));
        Ok(drills)
    }
}
