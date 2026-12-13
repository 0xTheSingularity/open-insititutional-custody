//! The institution's administrative roster over the API (RFC 0001 §4.2):
//! the admin keys and quorum that sign policies, destinations, enrollments,
//! credential changes, signer trust configurations and the next roster.
//!
//! How to use: the D1 authority holds the roster in force (its configured
//! admins until a roster change goes in force). An `administer` credential
//! posts the next roster, unsigned, to `POST /v1/admin-roster/proposals`
//! ([`Api::propose_admin_roster`]): one epoch above the roster in force and
//! naming its hash. The proposal records the before/after diff
//! (`admin_roster_diff`: a new admin key or a lower quorum widens, a removed
//! admin or a higher quorum narrows). Administrators sign `signed_hash`
//! (`admin_roster_hash`) through
//! `POST /v1/configuration-proposals/{id}/approvals`; a signature counts when
//! it verifies under an administrator in force or one the proposal names.
//! The quorum is met when a quorum of the administrators in force and a
//! quorum of the proposal's own administrators signed. The authority then
//! puts a narrowing roster in force at once and schedules a widening one for
//! the active policy's `privilege_expansion_delay_seconds`; it goes in force
//! through `POST /v1/configuration-proposals/{id}/activate` when due. From
//! then on a removed administrator's signature counts for nothing.
//!
//! The material enrollment in force must keep a quorum under the proposed
//! roster, since signers refuse a roster under which it lacks one: have the
//! remaining administrators sign a newer enrollment first.
//!
//! Signers hold the same roster and are separate processes: hand a
//! quorum-signed roster ([`ConfigurationProposal::signed_admin_roster`]) to
//! every signer with `Signer::propose_trust_change`. Each signer checks the
//! quorums and order again and applies its own signer trust delay to a
//! widening roster, so removing an administrator takes effect at once on
//! both sides and adding one waits on each. `GET /v1/admin-roster` returns
//! the roster in force, the authority's scheduled one and the pending
//! proposals; `GET /v1/admin-roster/proposals` lists every roster proposal.
//!
//! Verify: `cargo test -p oic-service-api --test governance admin_roster`

use crate::*;
use crate::governance::is_final;
use oic_authorization_state::{admin_roster_diff, PolicyChangeOutcome, ScheduledAdminRoster};
use oic_signer::{admin_roster_hash, check_admin_roster_order, check_admin_roster_shape, verify_admin_roster, verify_admin_roster_succession, AdminRoster};

/// Serializes roster changes with the writes they depend on. A roster is
/// checked against the enrollment, signer trust configuration and
/// destinations in the API store and then written to the authority; every
/// write of those objects takes this lock, so none lands between the check
/// and the authority write (guards checked after the authority committed
/// would be too late). It also keeps the authority's scheduled roster and
/// the store's scheduled proposal the same. The authority is a single fenced
/// writer in this process, so a process-wide lock covers every writer.
/// Whoever holds both takes [`crate::governance::GOVERNANCE_WRITES`] first.
pub(crate) static ROSTER_WRITES: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

/// Body of `GET /v1/admin-roster`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminRosterStatus {
    /// The roster the authority holds in force.
    pub current: AdminRoster,
    /// The widening roster the authority holds until its delay passes.
    pub scheduled: Option<ScheduledAdminRoster>,
    /// Roster proposals collecting signatures or waiting for their delay,
    /// oldest first.
    pub pending: Vec<ConfigurationProposal>,
}

impl ConfigurationProposal {
    /// A roster proposal's roster with the collected signatures, once its
    /// quorum is met (`scheduled` or `active`); hand it to every signer with
    /// `Signer::propose_trust_change`. `None` for other proposals and before
    /// the quorum.
    pub fn signed_admin_roster(&self) -> Option<AdminRoster> {
        match (&self.change, &self.state) {
            (ConfigurationChange::AdminRoster { roster }, ProposalState::Scheduled { .. } | ProposalState::Active { .. }) => {
                let mut signed = AdminRoster::clone(roster);
                signed.administrative_signatures = self.signatures.clone();
                Some(signed)
            }
            _ => None,
        }
    }
}

impl<S: AuthorityStore> Api<S> {
    /// `GET /v1/admin-roster`, requiring `read` on every vault.
    pub fn admin_roster(&self, principal: &ApiCredential) -> OicResult<AdminRosterStatus> {
        self.authorize_institution(principal, Scope::Read)?;
        let authority = self.coordinator.authority();
        let pending = self
            .admin_roster_proposal_records()?
            .into_iter()
            .filter(|p| matches!(p.state, ProposalState::PendingApprovals | ProposalState::Scheduled { .. }))
            .collect();
        Ok(AdminRosterStatus { current: authority.admin_roster()?, scheduled: authority.scheduled_admin_roster()?, pending })
    }

    /// `GET /v1/admin-roster/proposals`, requiring `read` on every vault:
    /// every roster proposal in any state, oldest first.
    pub fn admin_roster_proposals(&self, principal: &ApiCredential) -> OicResult<Vec<ConfigurationProposal>> {
        self.authorize_institution(principal, Scope::Read)?;
        self.admin_roster_proposal_records()
    }

    /// Every roster proposal, oldest first, without an access check: for a
    /// deployment that hands quorum-signed rosters
    /// ([`ConfigurationProposal::signed_admin_roster`]) to its signers.
    pub fn admin_roster_proposal_records(&self) -> OicResult<Vec<ConfigurationProposal>> {
        self.store.admin_roster_proposal_records()
    }

    /// Propose the next administrative roster
    /// (`POST /v1/admin-roster/proposals`), requiring `administer` on every
    /// vault.
    ///
    /// The roster must carry no signatures, name this institution and
    /// environment, list each credential once with a satisfiable quorum
    /// (`InvalidRequest`), and follow the roster in force: exactly one epoch
    /// above it and naming its hash (`Conflict`), keeping the key of every
    /// credential it keeps (`InvalidRequest`; rotate a key under a new
    /// credential id, then remove the old one). The material enrollment in
    /// force must carry a quorum of the proposed administrators
    /// (`InvalidSignature`). Administrators sign `admin_roster_hash`.
    pub fn propose_admin_roster(&self, principal: &ApiCredential, roster: AdminRoster) -> OicResult<ConfigurationProposal> {
        self.authorize_institution(principal, Scope::Administer)?;
        if !roster.administrative_signatures.is_empty() {
            return Err(OicError::invalid_request("a proposed admin roster must be unsigned; administrators sign it through approvals"));
        }
        let authority = self.coordinator.authority();
        check_admin_roster_shape(&roster, &authority.config().institution_id, &authority.config().environment_id)?;
        let current = authority.admin_roster()?;
        check_admin_roster_order(&current, &roster)?;
        self.check_trust_under(&roster)?;
        let diff = admin_roster_diff(&current, &roster);
        let hash = admin_roster_hash(&roster)?;
        self.new_proposal(principal, ConfigurationChange::AdminRoster { roster: Box::new(roster) }, hash, diff)
    }

    /// The administrators whose signatures count toward a roster proposal:
    /// those in force and those the proposal names.
    pub(crate) fn admin_roster_signers(&self, roster: &AdminRoster) -> OicResult<Vec<(CredentialId, ed25519_dalek::VerifyingKey)>> {
        let mut keys = self.coordinator.authority().admin_roster()?.admin_keys;
        keys.extend(roster.admin_keys.iter().filter(|k| !keys.contains(k)).cloned().collect::<Vec<_>>());
        Ok(keys)
    }

    /// Refuse (`InvalidSignature`) a roster under which the installed
    /// material enrollment, the signer trust configuration in force or a
    /// scheduled one, the active or a scheduled policy, or an enrolled
    /// destination lacks an administrative quorum: signers check each against the roster they
    /// hold and would refuse it, leaving them on another roster than the
    /// authority or unable to sign. Else guards that what was checked is
    /// still stored, for the write that relies on the check. Prepare a
    /// higher quorum by re-signing first (`POST /v1/material-enrollment/proposals`,
    /// `POST /v1/signer-trust/resign`, `POST /v1/policies/resign`,
    /// `POST /v1/destinations/resign`).
    fn check_trust_under(&self, roster: &AdminRoster) -> OicResult<Vec<Guard>> {
        let enrollment = self.store.material_enrollment()?;
        if let Some(e) = &enrollment {
            oic_policy_kernel::verify_material_enrollment_admin_signatures(e, &roster.admin_keys, roster.admin_quorum)?;
        }
        let current: Option<oic_signer::SignerTrustConfig> = self.store.record(crate::signer_trust::SIGNER_TRUST.0, crate::signer_trust::SIGNER_TRUST.1)?;
        let proposals = self.signer_trust_proposal_records()?;
        let scheduled: Vec<_> = proposals.iter().filter(|p| matches!(p.state, ProposalState::Scheduled { .. })).filter_map(ConfigurationProposal::signed_signer_trust).collect();
        for c in current.iter().chain(&scheduled) {
            let n = oic_policy_kernel::count_quorum_signatures(&oic_signer::signer_trust_hash(c)?.0, &c.administrative_signatures, &roster.admin_keys);
            if n < usize::from(roster.admin_quorum) {
                return Err(OicError::invalid_signature(format!(
                    "signer trust configuration epoch {} carries {n} of the {} signatures the proposed roster needs; re-sign it first",
                    c.config_epoch.0, roster.admin_quorum
                )));
            }
        }
        // The authority checks the policies again in the transaction that
        // schedules or activates the roster.
        let authority = self.coordinator.authority();
        for bundle in authority.active_policy()?.iter().chain(authority.scheduled_policy()?.map(|s| s.bundle).as_ref()) {
            oic_policy_kernel::verify_policy_admin_signatures(bundle, &roster.admin_keys, roster.admin_quorum).map_err(|e| {
                OicError::invalid_signature(format!("policy epoch {} lacks the proposed roster's quorum; re-sign it first: {}", bundle.policy_epoch.0, e.detail))
            })?;
        }
        // Signers verify every destination they sign to against the roster
        // too. Re-signing only adds signatures, so no guard is needed.
        for d in self.enrolled_destinations()? {
            oic_policy_kernel::verify_destination_admin_signatures(&d, &roster.admin_keys, roster.admin_quorum).map_err(|e| {
                OicError::invalid_signature(format!(
                    "destination {} version {} lacks the proposed roster's quorum; re-sign it first: {}",
                    d.destination_id, d.version, e.detail
                ))
            })?;
        }
        fn signer_trust_proposal(body: &str) -> bool {
            serde_json::from_str::<ConfigurationProposal>(body).is_ok_and(|p| matches!(p.change, ConfigurationChange::SignerTrust { .. }))
        }
        let records: Vec<(&str, &ConfigurationProposal)> = proposals.iter().map(|p| (p.proposal_id.as_str(), p)).collect();
        Ok(vec![
            Guard::new(crate::assets::ENROLLMENT.0, crate::assets::ENROLLMENT.1, enrollment.as_ref())?,
            Guard::new(crate::signer_trust::SIGNER_TRUST.0, crate::signer_trust::SIGNER_TRUST.1, current.as_ref())?,
            Guard::matching("proposal", signer_trust_proposal, &records)?,
        ])
    }

    /// The administrators whose signatures count toward an enrollment: the
    /// roster in force and every scheduled roster.
    pub(crate) fn enrollment_signers(&self) -> OicResult<Vec<(CredentialId, ed25519_dalek::VerifyingKey)>> {
        let authority = self.coordinator.authority();
        let mut keys = authority.admin_roster()?.admin_keys;
        let scheduled = authority.scheduled_admin_roster()?.map(|s| s.roster).into_iter();
        let proposed = self.admin_roster_proposal_records()?.into_iter().filter(|p| matches!(p.state, ProposalState::Scheduled { .. })).filter_map(|p| p.signed_admin_roster());
        for r in scheduled.chain(proposed) {
            keys.extend(r.admin_keys.iter().filter(|k| !keys.contains(*k)).cloned().collect::<Vec<_>>());
        }
        Ok(keys)
    }

    /// Whether `signatures` over `hash` carry a quorum of every scheduled
    /// roster (the quorum in force is counted by the caller): signers verify
    /// policies and destinations against the roster they will hold too.
    pub(crate) fn signer_quorums_met(&self, hash: &Hash32, signatures: &[CredentialSignature]) -> OicResult<bool> {
        let authority = self.coordinator.authority();
        let scheduled = authority.scheduled_admin_roster()?.map(|s| s.roster).into_iter();
        let proposed = self.admin_roster_proposal_records()?.into_iter().filter(|p| matches!(p.state, ProposalState::Scheduled { .. })).filter_map(|p| p.signed_admin_roster());
        Ok(scheduled.chain(proposed).all(|r| oic_policy_kernel::count_quorum_signatures(&hash.0, signatures, &r.admin_keys) >= usize::from(r.admin_quorum)))
    }

    /// Refuse (`InvalidSignature`) `enrollment` unless a quorum of the
    /// roster in force, and of every scheduled roster, signed it: the
    /// signers would refuse it, or later put a roster in force that the API
    /// rejects against it. Else the guards (every roster proposal, as read)
    /// for the write that puts it in force, so a roster scheduled meanwhile
    /// sends that write back to check again.
    pub(crate) fn check_signer_quorums_for(&self, enrollment: &MaterialEnrollment) -> OicResult<Vec<Guard>> {
        let authority = self.coordinator.authority();
        let proposals = self.admin_roster_proposal_records()?;
        let mut rosters = vec![authority.admin_roster()?];
        rosters.extend(authority.scheduled_admin_roster()?.map(|s| s.roster));
        rosters.extend(proposals.iter().filter(|p| matches!(p.state, ProposalState::Scheduled { .. })).filter_map(ConfigurationProposal::signed_admin_roster));
        for r in &rosters {
            oic_policy_kernel::verify_material_enrollment_admin_signatures(enrollment, &r.admin_keys, r.admin_quorum).map_err(|e| {
                OicError::invalid_signature(format!("admin roster epoch {} needs its own administrative quorum on the enrollment: {}", r.roster_epoch.0, e.detail))
            })?;
        }
        fn roster_proposal(body: &str) -> bool {
            serde_json::from_str::<ConfigurationProposal>(body).is_ok_and(|p| matches!(p.change, ConfigurationChange::AdminRoster { .. }))
        }
        let records: Vec<(&str, &ConfigurationProposal)> = proposals.iter().map(|p| (p.proposal_id.as_str(), p)).collect();
        Ok(vec![Guard::matching("proposal", roster_proposal, &records)?])
    }

    /// `InvalidSignature` when `enrollment`'s signatures lack the quorum of
    /// the admin roster in force or of a scheduled one; stores nothing. A
    /// caller checks before steps that would be left half done if
    /// [`Api::advance_signed_material_enrollment`] refused later.
    pub fn check_signer_quorums(&self, enrollment: &MaterialEnrollment) -> OicResult<()> {
        self.check_signer_quorums_for(enrollment).map(|_| ())
    }

    /// Move a roster proposal collecting signatures forward and persist it:
    /// unchanged below either quorum; rejected once the roster in force moved
    /// past its predecessor or when the enrollment in force lacks a quorum of
    /// its administrators; else handed to the authority, which puts it in
    /// force or schedules it. Scheduling one rejects every other scheduled
    /// roster proposal in the same transaction, as the authority keeps only
    /// the newest scheduled roster.
    pub(crate) fn advance_admin_roster(&self, proposal: ConfigurationProposal, roster: &AdminRoster, now: UnixSeconds) -> OicResult<ConfigurationProposal> {
        let authority = self.coordinator.authority();
        let current = authority.admin_roster()?;
        let mut signed = roster.clone();
        signed.administrative_signatures = proposal.signatures.clone();
        // Put in force by an earlier attempt whose state write was lost.
        if current == signed {
            return self.settle(proposal, ProposalState::Active { at: now, commit_sequence: None });
        }
        let (inst, env) = (&authority.config().institution_id, &authority.config().environment_id);
        for check in [verify_admin_roster_succession(&current, &signed), verify_admin_roster(&signed, inst, env)] {
            match check {
                Ok(()) => {}
                Err(e) if e.code == ErrorCode::InvalidSignature => return Ok(proposal),
                Err(e) => return self.settle(proposal, ProposalState::Rejected { reason: e.detail }),
            }
        }
        let _serial = ROSTER_WRITES.lock();
        let guards = match self.check_trust_under(&signed) {
            Ok(guards) => guards,
            Err(e) => return self.settle(proposal, ProposalState::Rejected { reason: e.detail }),
        };
        let state = match authority.propose_admin_roster(&signed) {
            Ok(PolicyChangeOutcome::Activated { commit_sequence }) => {
                // Putting it in force cleared the authority's schedule:
                // scheduled roster proposals are obsolete, or their quorum
                // would keep gating other changes.
                let active = ConfigurationProposal { state: ProposalState::Active { at: now, commit_sequence: Some(commit_sequence) }, ..proposal.clone() };
                let reason = format!("admin roster proposal {} went in force first", proposal.proposal_id);
                let swap = ("proposal", proposal.proposal_id.as_str(), &proposal, &active);
                self.store.replace_record_and_update_others(swap, &[], |other: ConfigurationProposal| {
                    (matches!(other.change, ConfigurationChange::AdminRoster { .. }) && matches!(other.state, ProposalState::Scheduled { .. }))
                        .then(|| ConfigurationProposal { state: ProposalState::Rejected { reason: reason.clone() }, ..other })
                })?;
                return Ok(active);
            }
            Ok(PolicyChangeOutcome::Scheduled { activates_at, .. }) => {
                let scheduled = ConfigurationProposal { state: ProposalState::Scheduled { activates_at }, ..proposal.clone() };
                let reason = format!("superseded by admin roster proposal {}", proposal.proposal_id);
                // The authority checked the roster's succession atomically.
                // An enrollment activated since the check fails the guard;
                // the next approval or activation decides again.
                let swap = ("proposal", proposal.proposal_id.as_str(), &proposal, &scheduled);
                self.store.replace_record_and_update_others(swap, &guards, |other: ConfigurationProposal| {
                    (matches!(other.change, ConfigurationChange::AdminRoster { .. }) && matches!(other.state, ProposalState::Scheduled { .. }))
                        .then(|| ConfigurationProposal { state: ProposalState::Rejected { reason: reason.clone() }, ..other })
                })?;
                return Ok(scheduled);
            }
            Err(e) if is_final(&e) => ProposalState::Rejected { reason: e.to_string() },
            Err(e) => return Err(e),
        };
        self.settle(proposal, state)
    }

    /// Put a scheduled roster proposal in force once its delay has passed:
    /// rejected when the authority now schedules another roster or the
    /// enrollment in force lacks a quorum of its administrators.
    pub(crate) fn activate_admin_roster(&self, proposal: ConfigurationProposal, roster: &AdminRoster, now: UnixSeconds) -> OicResult<ConfigurationProposal> {
        let _serial = ROSTER_WRITES.lock();
        let authority = self.coordinator.authority();
        let state = if admin_roster_hash(&authority.admin_roster()?)? == proposal.signed_hash {
            // Put in force by an earlier attempt whose state write was lost.
            ProposalState::Active { at: now, commit_sequence: None }
        } else if authority.scheduled_admin_roster()?.map(|s| s.roster_hash) != Some(proposal.signed_hash) {
            ProposalState::Rejected { reason: "a newer admin roster superseded this scheduled change".into() }
        } else if let Err(e) = self.check_trust_under(roster) {
            ProposalState::Rejected { reason: e.detail }
        } else {
            match authority.activate_scheduled_admin_roster() {
                Ok(seq) => ProposalState::Active { at: now, commit_sequence: Some(seq) },
                Err(e) if is_final(&e) => ProposalState::Rejected { reason: e.to_string() },
                Err(e) => return Err(e),
            }
        };
        // A rejected roster must not stay scheduled in the authority: the
        // quorum checks of later proposals read that schedule. Only this
        // roster is dropped; a replacement stays (`NotFound`).
        if matches!(state, ProposalState::Rejected { .. }) {
            match authority.discard_scheduled_admin_roster(proposal.signed_hash) {
                Ok(_) => {}
                Err(e) if e.code == ErrorCode::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        self.settle(proposal, state)
    }
}

impl crate::ApiStore {
    /// Every admin roster proposal, oldest first.
    pub fn admin_roster_proposal_records(&self) -> OicResult<Vec<ConfigurationProposal>> {
        let mut out: Vec<ConfigurationProposal> =
            self.records::<ConfigurationProposal>("proposal")?.into_iter().filter(|p| matches!(p.change, ConfigurationChange::AdminRoster { .. })).collect();
        out.sort_by(|a, b| (a.proposed_at, &a.proposal_id).cmp(&(b.proposed_at, &b.proposal_id)));
        Ok(out)
    }
}
