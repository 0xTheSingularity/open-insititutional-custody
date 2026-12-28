//! People as the administrators, each with their own passkey or security
//! key, instead of the keys bootstrap generated on this host.
//!
//! How to use it: `POST /local/v1/admin-people` with
//! `{"people":[[credential_id, key], ...]}`, one key per person. The change
//! then runs by itself after every request, one step at a time:
//! 1. a roster that adds the people beside whoever is on it now. While this
//!    host's keys are on the roster they sign it;
//! 2. the signer trust, enrollment, policy and destinations signed again, by
//!    the people, wherever they do not carry a quorum of the people yet;
//! 3. a roster of exactly the people, signed by them. This host's keys then
//!    sign nothing, and are deleted from its disk.
//!
//! People sign on the approver page: `GET /local/v1/admin-changes` lists what
//! waits, `GET /local/v1/admin-changes/{id}` is one of them, and
//! `POST /local/v1/admin-changes/{id}/signatures` takes a signature. Lifting
//! a freeze and correcting the books are not configuration proposals, so a
//! request for each is kept here until it has its quorum.
//!
//! One key per person: a quorum counts keys, so a backup key would let one
//! person sign twice. At least one more person than the quorum is needed, so
//! that one lost key can be replaced by the others.
//!
//! Limit: super wallet enrollment (`users.rs`) and
//! `OIC_SIGNER_NETWORK=commonware` still sign with this host's keys. The
//! first is refused once people hold the roster; an install running the
//! second refuses this change.
//!
//! Verify: `cargo test -p oic-service-local-stack --test money_loop people_take_over`
use crate::storage::{read, replace};
use crate::Stack;
use oic_authorization_state::UnfreezeProposal;
use oic_domain_types::*;
use oic_policy_kernel::{
    count_quorum_signatures, destination_hash, material_enrollment_hash, policy_hash, AdminKey, AdminRoster, JournalCorrection,
};
use oic_service_api::{ApiCredential, ConfigurationChange, ConfigurationProposal, DestinationResign, EnrollmentResign, ProposalState};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

/// The administrators an unfinished change is moving to.
const TARGET_FILE: &str = "admin-people.json";
const REQUESTS_FILE: &str = "admin-requests.json";

/// Body of `POST /local/v1/admin-people`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct People {
    pub people: Vec<(CredentialId, AdminKey)>,
}

/// An administrative act that is not a configuration proposal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Act {
    Unfreeze { proposal: UnfreezeProposal },
    Correction { correction: JournalCorrection },
}

/// One thing waiting for administrators, in the shape a proposal has.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Request {
    pub proposal_id: String,
    pub change: Act,
    pub signed_hash: Hash32,
    pub signatures: Vec<CredentialSignature>,
    pub state: ProposalState,
}

/// What this module keeps between requests.
pub(crate) struct AdminPeople {
    dir: PathBuf,
    target: Mutex<Option<People>>,
    requests: Mutex<Vec<Request>>,
}

fn lock<T>(m: &Mutex<T>) -> OicResult<MutexGuard<'_, T>> {
    m.lock().map_err(|_| OicError::internal("administrators lock poisoned"))
}

impl AdminPeople {
    pub(crate) fn open(state: &Path) -> OicResult<Self> {
        let (target, requests) = (state.join(TARGET_FILE), state.join(REQUESTS_FILE));
        Ok(AdminPeople {
            dir: state.into(),
            target: Mutex::new(if target.exists() { Some(read(&target)?) } else { None }),
            requests: Mutex::new(if requests.exists() { read(&requests)? } else { vec![] }),
        })
    }
}

/// Whether a proposal can still go in force: an older one than what is in
/// force now would only be rejected after people signed it.
fn is_next(s: &Stack, p: &ConfigurationProposal) -> OicResult<bool> {
    let authority = s.api.coordinator.authority();
    let next = |held: Epoch, epoch: Epoch| held.0.checked_add(1) == Some(epoch.0);
    Ok(p.state == ProposalState::PendingApprovals
        && match &p.change {
            ConfigurationChange::AdminRoster { roster } => next(authority.admin_roster()?.roster_epoch, roster.roster_epoch),
            ConfigurationChange::SignerTrust { config, .. } => next(s.api.current_signer_trust()?.config_epoch, config.config_epoch),
            ConfigurationChange::Asset { enrollment, .. } | ConfigurationChange::Enrollment { enrollment, .. } | ConfigurationChange::KeyEnrollment { enrollment, .. } => {
                next(s.api.material_enrollment()?.enrollment_epoch, enrollment.enrollment_epoch)
            }
            ConfigurationChange::Policy { bundle, .. } => authority.active_policy()?.is_none_or(|a| bundle.policy_epoch > a.policy_epoch),
            _ => true,
        })
}

impl Stack {
    /// Whether this host still holds enough keys on the roster in force to
    /// sign an administrative act by itself.
    pub(crate) fn server_signs(&self) -> OicResult<bool> {
        let roster = self.api.coordinator.authority().admin_roster()?;
        Ok(match &self.dev_admin {
            Some(keys) => keys.on_roster(&roster).len() >= usize::from(roster.admin_quorum) && lock(&self.admin_people.target)?.is_none(),
            None => false,
        })
    }

    /// Whether people have taken over, or are taking over, the administrator
    /// keys. A host that merely holds too few keys for a quorum is not that
    /// case: the authority and the signers refuse it themselves.
    pub(crate) fn people_sign(&self) -> OicResult<bool> {
        let roster = self.api.coordinator.authority().admin_roster()?;
        Ok(lock(&self.admin_people.target)?.is_some() || self.dev_admin.as_ref().is_none_or(|keys| keys.on_roster(&roster).is_empty()))
    }

    /// Start moving the administrators to `people`.
    pub(crate) fn set_admin_people(&self, p: &ApiCredential, people: People) -> OicResult<()> {
        self.api.authorize_institution(p, oic_service_api::Scope::Administer)?;
        if self._signer_network.is_some() {
            return Err(OicError::new(ErrorCode::Conflict, "OIC_SIGNER_NETWORK=commonware signs its node roster with this host's administrator keys at every start; people cannot take over while it is on"));
        }
        let quorum = self.api.coordinator.authority().admin_roster()?.admin_quorum;
        if people.people.len() <= usize::from(quorum) {
            return Err(OicError::invalid_request(format!("{} people are needed, so that one lost key can be replaced by the others", u32::from(quorum) + 1)));
        }
        for (i, (_, key)) in people.people.iter().enumerate() {
            if !matches!(key, AdminKey::Passkey(_)) {
                return Err(OicError::invalid_request("a person's administrator key is a passkey or security key"));
            }
            key.validate()?;
            if people.people[..i].iter().any(|(_, other)| other.public_key_hex() == key.public_key_hex()) {
                return Err(OicError::invalid_request("two people cannot share one administrator key"));
            }
        }
        let mut target = lock(&self.admin_people.target)?;
        replace(&self.admin_people.dir.join(TARGET_FILE), &people)?;
        *target = Some(people);
        drop(target);
        self.sync_admin_people()
    }

    /// Take the change to [`People`] as far as it goes without a signature
    /// that is still missing. Does nothing when no change is under way;
    /// repeating it proposes nothing twice.
    pub(crate) fn sync_admin_people(&self) -> OicResult<()> {
        let mut target = lock(&self.admin_people.target)?;
        let Some(People { people }) = target.as_ref() else {
            return Ok(());
        };
        let p = self.administrator()?;
        let roster = self.api.coordinator.authority().admin_roster()?;
        if roster.admin_keys.len() == people.len() && people.iter().all(|k| roster.admin_keys.contains(k)) {
            crate::dev_admin::DevelopmentAdminKeys::forget_admins(&self.admin_people.dir)?;
            let file = self.admin_people.dir.join(TARGET_FILE);
            std::fs::remove_file(&file).or_else(|e| if e.kind() == std::io::ErrorKind::NotFound { Ok(()) } else { Err(crate::storage::io(e)) })?;
            *target = None;
            return Ok(());
        }
        let missing: Vec<_> = people.iter().filter(|k| !roster.admin_keys.contains(k)).cloned().collect();
        if !missing.is_empty() {
            let mut next = roster.successor()?;
            next.admin_keys.extend(missing);
            let mut proposal = self.api.propose_admin_roster(&p, next)?;
            if let Some(keys) = &self.dev_admin {
                for signature in keys.roster_sign(&roster, &proposal.signed_hash)? {
                    if proposal.state == ProposalState::PendingApprovals {
                        proposal = self.api.approve_configuration(&p, &proposal.proposal_id, signature)?;
                    }
                }
            }
            return Ok(());
        }
        let mut last = roster.successor()?;
        last.admin_keys = people.clone();
        if !self.sign_again_for(&p, &last)? {
            self.api.propose_admin_roster(&p, last)?;
        }
        Ok(())
    }

    /// Propose signing again whatever carries no quorum of `roster`'s
    /// administrators. Returns whether anything still waits.
    fn sign_again_for(&self, p: &ApiCredential, roster: &AdminRoster) -> OicResult<bool> {
        let min_signatures = roster.admin_quorum;
        let lacks = |hash: Hash32, signatures: &[CredentialSignature]| count_quorum_signatures(&hash.0, signatures, &roster.admin_keys) < usize::from(min_signatures);
        let mut waiting = false;
        let trust = self.api.current_signer_trust()?;
        if lacks(oic_signer::signer_trust_hash(&trust)?, &trust.administrative_signatures) {
            self.api.propose_signer_trust_resign(p, EnrollmentResign { min_signatures })?;
            waiting = true;
        }
        let enrollment = self.api.material_enrollment()?;
        if lacks(material_enrollment_hash(&enrollment)?, &enrollment.administrative_signatures) {
            self.api.propose_enrollment_resign(p, EnrollmentResign { min_signatures })?;
            waiting = true;
        }
        if let Some(policy) = self.api.coordinator.authority().active_policy()? {
            if lacks(policy_hash(&policy)?, &policy.administrative_signatures) {
                self.api.propose_policy_resign(p, EnrollmentResign { min_signatures })?;
                waiting = true;
            }
        }
        for d in self.api.enrolled_destinations()? {
            if lacks(destination_hash(&d)?, &d.administrative_signatures) {
                self.api.propose_destination_resign(p, DestinationResign { destination_id: d.destination_id, version: Some(d.version), min_signatures })?;
                waiting = true;
            }
        }
        Ok(waiting)
    }

    fn administrator(&self) -> OicResult<ApiCredential> {
        let id = crate::provision::administrator();
        self.api.credentials.iter().find(|c| c.credential_id == id).cloned().ok_or_else(|| OicError::new(ErrorCode::Conflict, "this install has no administrator credential"))
    }

    /// Everything waiting for administrator signatures, oldest first.
    pub(crate) fn admin_changes(&self, p: &ApiCredential) -> OicResult<Vec<serde_json::Value>> {
        self.api.authorize_institution(p, oic_service_api::Scope::Read)?;
        let mut out = vec![];
        for proposal in self.api.configuration_proposal_records()? {
            if is_next(self, &proposal)? {
                out.push(serde_json::to_value(proposal).map_err(crate::storage::io)?);
            }
        }
        for request in lock(&self.admin_people.requests)?.iter() {
            out.push(serde_json::to_value(request).map_err(crate::storage::io)?);
        }
        Ok(out)
    }

    /// One of [`Stack::admin_changes`], or a proposal in any later state.
    pub(crate) fn admin_change(&self, p: &ApiCredential, id: &str) -> OicResult<serde_json::Value> {
        self.api.authorize_institution(p, oic_service_api::Scope::Read)?;
        if let Some(request) = lock(&self.admin_people.requests)?.iter().find(|r| r.proposal_id == id) {
            return serde_json::to_value(request).map_err(crate::storage::io);
        }
        serde_json::to_value(self.api.configuration_proposal(p, id)?).map_err(crate::storage::io)
    }

    /// Keep `change` until the administrators signed it. Repeating it
    /// returns the request already kept.
    pub(crate) fn request_signatures(&self, change: Act) -> OicResult<Request> {
        let signed_hash = match &change {
            Act::Unfreeze { proposal } => proposal.hash()?,
            Act::Correction { correction } => correction.hash()?,
        };
        let mut requests = lock(&self.admin_people.requests)?;
        if let Some(kept) = requests.iter().find(|r| r.signed_hash == signed_hash) {
            return Ok(kept.clone());
        }
        let request = Request { proposal_id: format!("req-{}", hex::encode(&signed_hash.0[..16])), change, signed_hash, signatures: vec![], state: ProposalState::PendingApprovals };
        requests.push(request.clone());
        replace(&self.admin_people.dir.join(REQUESTS_FILE), &*requests)?;
        Ok(request)
    }

    /// Record one administrator's signature and, at the quorum, carry the
    /// change out.
    pub(crate) fn sign_admin_change(&self, p: &ApiCredential, id: &str, signature: CredentialSignature) -> OicResult<serde_json::Value> {
        self.api.authorize_institution(p, oic_service_api::Scope::Administer)?;
        let mut requests = lock(&self.admin_people.requests)?;
        let Some(at) = requests.iter().position(|r| r.proposal_id == id) else {
            drop(requests);
            let proposal = self.api.approve_configuration(p, id, signature)?;
            // Signers pay an approved address only once their enrollment lists
            // it, which the same people sign as the next change.
            if matches!((&proposal.change, &proposal.state), (ConfigurationChange::Destination { min_signatures: None, .. }, ProposalState::Active { .. })) {
                let min_signatures = self.api.coordinator.authority().admin_roster()?.admin_quorum;
                self.api.propose_enrollment_resign(p, EnrollmentResign { min_signatures })?;
            }
            return serde_json::to_value(proposal).map_err(crate::storage::io);
        };
        let authority = self.api.coordinator.authority();
        let roster = authority.admin_roster()?;
        let mut request = requests[at].clone();
        if count_quorum_signatures(&request.signed_hash.0, std::slice::from_ref(&signature), &roster.admin_keys) != 1 {
            return Err(OicError::invalid_signature("not a valid administrator signature over this request"));
        }
        if !request.signatures.iter().any(|s| s.credential_id == signature.credential_id) {
            request.signatures.push(signature);
        }
        if count_quorum_signatures(&request.signed_hash.0, &request.signatures, &roster.admin_keys) < usize::from(roster.admin_quorum) {
            requests[at] = request.clone();
            replace(&self.admin_people.dir.join(REQUESTS_FILE), &*requests)?;
            return serde_json::to_value(request).map_err(crate::storage::io);
        }
        let now = self.api.clock.now();
        let done = match &request.change {
            Act::Unfreeze { proposal } => self.api.unfreeze(p, proposal.scope.clone(), request.signatures.clone()).map(|_| ()),
            Act::Correction { correction } => self.api.reconciler.resolve_difference(correction, &request.signatures, authority, now).map(|_| ()),
        };
        request.state = match done {
            Ok(()) => ProposalState::Active { at: now, commit_sequence: None },
            // What it was for is gone: another freeze, a settled case.
            Err(e) if matches!(e.code, ErrorCode::NotFound | ErrorCode::Conflict | ErrorCode::InvalidRequest | ErrorCode::InvalidSignature) => {
                ProposalState::Rejected { reason: e.detail }
            }
            Err(e) => return Err(e),
        };
        requests.remove(at);
        replace(&self.admin_people.dir.join(REQUESTS_FILE), &*requests)?;
        serde_json::to_value(request).map_err(crate::storage::io)
    }
}
