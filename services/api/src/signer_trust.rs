//! Signer trust and signer governance proposals over the API (RFC 0001
//! §4.2): the admin keys and quorum, D1 authority key, approvers, verifier
//! builds, chain profiles and expansion delay every signer accepts.
//!
//! How to use: the deployment installs the configuration its signers opened
//! with at every start ([`Api::install_signer_trust`]). An `administer`
//! credential posts the next configuration, unsigned, to
//! `POST /v1/signer-trust/proposals` ([`Api::propose_signer_trust`]): one
//! epoch above the configuration in force and naming its hash. The proposal
//! records the before/after diff, with governance changes under
//! `governance.*`. Administrators sign `signed_hash` (`signer_trust_hash`)
//! through `POST /v1/configuration-proposals/{id}/approvals`; a signature
//! counts when it verifies under an administrator in force or one the
//! proposed governance names. The quorum is met when a quorum of the
//! administrators in force and a quorum of the proposal's own
//! administrators signed, the same checks a signer makes. A narrowing change
//! then goes in force at once; a widening one is scheduled for the
//! configuration in force's `privilege_expansion_delay_seconds` and goes in
//! force through `POST /v1/configuration-proposals/{id}/activate` when due.
//! A signer keeps only the newest scheduled configuration, so scheduling one
//! rejects every other scheduled signer trust proposal, and a proposal whose
//! predecessor is no longer in force is rejected when it would apply.
//!
//! Signers are separate processes and the API does not sign for them: hand
//! a quorum-signed configuration ([`ConfigurationProposal::signed_signer_trust`])
//! to every signer with `Signer::propose_trust_change` as soon as the quorum
//! is met. Each signer checks the quorum and order again and enforces the
//! delay on its own clock, so the API's schedule is the view an operator
//! reads, not an authorization. `GET /v1/signer-trust` returns the
//! configuration in force and the pending proposals;
//! `GET /v1/signer-trust/proposals` lists every signer trust proposal.
//!
//! Verify: `cargo test -p oic-service-api --test governance signer_trust`

use crate::*;
use oic_authorization_state::ChangeDirection;
use oic_signer::{check_signer_trust_order, check_signer_trust_shape, signer_trust_diff, signer_trust_hash, verify_signer_trust_config, verify_signer_trust_succession, SignerTrustConfig};

const SIGNER_TRUST: (&str, &str) = ("signer_trust", "current");

/// Body of `GET /v1/signer-trust`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignerTrustStatus {
    /// The quorum-signed configuration in force.
    pub current: SignerTrustConfig,
    /// Signer trust proposals collecting signatures or waiting for their
    /// delay, oldest first.
    pub pending: Vec<ConfigurationProposal>,
}

impl ConfigurationProposal {
    /// A signer trust proposal's configuration with the collected
    /// signatures, once its quorum is met (`scheduled` or `active`); hand it
    /// to every signer with `Signer::propose_trust_change`. `None` for other
    /// proposals and before the quorum.
    pub fn signed_signer_trust(&self) -> Option<SignerTrustConfig> {
        match (&self.change, &self.state) {
            (ConfigurationChange::SignerTrust { config }, ProposalState::Scheduled { .. } | ProposalState::Active { .. }) => {
                let mut signed = SignerTrustConfig::clone(config);
                signed.administrative_signatures = self.signatures.clone();
                Some(signed)
            }
            _ => None,
        }
    }
}

impl<S: AuthorityStore> Api<S> {
    /// Install the signer trust configuration the deployment's signers
    /// opened with. Call it at every start; one at or below the stored epoch
    /// leaves the stored one (an API-activated successor stays), except that
    /// a different configuration at the stored epoch is `Conflict`. Refuses
    /// one for another institution or environment, or without its own
    /// administrative quorum (`InvalidRequest`, `InvalidSignature`).
    pub fn install_signer_trust(&self, config: &SignerTrustConfig) -> OicResult<SignerTrustConfig> {
        let authority = self.coordinator.authority().config();
        verify_signer_trust_config(config, &authority.institution_id, &authority.environment_id)?;
        self.check_admin_ids(config)?;
        let _serial = crate::governance::GOVERNANCE_WRITES.lock();
        loop {
            match self.store.record::<SignerTrustConfig>(SIGNER_TRUST.0, SIGNER_TRUST.1)? {
                None => {
                    if self.store.insert_record(SIGNER_TRUST.0, SIGNER_TRUST.1, config)? == *config {
                        return Ok(config.clone());
                    }
                }
                Some(c) if c.config_epoch == config.config_epoch && c != *config => {
                    return Err(OicError::new(ErrorCode::Conflict, "a different signer trust configuration is stored at this epoch"));
                }
                Some(c) if c.config_epoch >= config.config_epoch => return Ok(c),
                Some(c) => match self.store.replace_record(SIGNER_TRUST.0, SIGNER_TRUST.1, &c, config) {
                    Ok(()) => return Ok(config.clone()),
                    Err(e) if e.code == ErrorCode::Conflict => {}
                    Err(e) => return Err(e),
                },
            }
        }
    }

    /// The signer trust configuration in force; `UnsupportedCapability`
    /// before [`Self::install_signer_trust`].
    pub fn current_signer_trust(&self) -> OicResult<SignerTrustConfig> {
        self.store
            .record(SIGNER_TRUST.0, SIGNER_TRUST.1)?
            .ok_or_else(|| OicError::unsupported("no signer trust configuration is installed; the deployment installs it at start"))
    }

    /// `GET /v1/signer-trust`, requiring `read` on every vault.
    pub fn signer_trust(&self, principal: &ApiCredential) -> OicResult<SignerTrustStatus> {
        self.authorize_institution(principal, Scope::Read)?;
        let pending = self
            .signer_trust_proposal_records()?
            .into_iter()
            .filter(|p| matches!(p.state, ProposalState::PendingApprovals | ProposalState::Scheduled { .. }))
            .collect();
        Ok(SignerTrustStatus { current: self.current_signer_trust()?, pending })
    }

    /// `GET /v1/signer-trust/proposals`, requiring `read` on every vault:
    /// every signer trust proposal in any state, oldest first.
    pub fn signer_trust_proposals(&self, principal: &ApiCredential) -> OicResult<Vec<ConfigurationProposal>> {
        self.authorize_institution(principal, Scope::Read)?;
        self.signer_trust_proposal_records()
    }

    /// Every signer trust proposal, oldest first, without an access check:
    /// for a deployment that hands quorum-signed configurations
    /// ([`ConfigurationProposal::signed_signer_trust`]) to its signers.
    pub fn signer_trust_proposal_records(&self) -> OicResult<Vec<ConfigurationProposal>> {
        self.store.signer_trust_proposal_records()
    }

    /// Propose the next signer trust configuration
    /// (`POST /v1/signer-trust/proposals`), requiring `administer` on every
    /// vault.
    ///
    /// The configuration must carry no signatures, name this institution and
    /// environment, pass the signers' content checks, and follow the
    /// configuration in force: exactly one epoch above it and naming its hash
    /// (`Conflict` otherwise), and an administrator it keeps keeps its key
    /// (`InvalidRequest`; rotate a key under a new credential id). The material enrollment in force must carry a
    /// quorum of the proposed administrators, as signers require
    /// (`InvalidSignature`; have the remaining administrators sign a newer
    /// enrollment first). Administrators sign `signer_trust_hash`. The diff
    /// is `signer_trust_diff` against the configuration in force.
    pub fn propose_signer_trust(&self, principal: &ApiCredential, config: SignerTrustConfig) -> OicResult<ConfigurationProposal> {
        self.authorize_institution(principal, Scope::Administer)?;
        if !config.administrative_signatures.is_empty() {
            return Err(OicError::invalid_request("a proposed signer trust configuration must be unsigned; administrators sign it through approvals"));
        }
        let authority = self.coordinator.authority().config();
        check_signer_trust_shape(&config, &authority.institution_id, &authority.environment_id)?;
        let current = self.current_signer_trust()?;
        check_signer_trust_order(&current, &config)?;
        self.check_admin_ids(&config)?;
        self.check_enrollment_under(&config)?;
        let diff = signer_trust_diff(Some(&current), &config);
        let hash = signer_trust_hash(&config)?;
        self.new_proposal(principal, ConfigurationChange::SignerTrust { config: Box::new(config) }, hash, diff)
    }

    /// The administrators whose signatures count toward a signer trust
    /// proposal: those in force and those the proposal names.
    pub(crate) fn signer_trust_admin_keys(&self, config: &SignerTrustConfig) -> OicResult<Vec<(CredentialId, ed25519_dalek::VerifyingKey)>> {
        let mut keys = self.current_signer_trust()?.governance.admin_keys;
        keys.extend(config.governance.admin_keys.iter().filter(|k| !keys.contains(k)).cloned().collect::<Vec<_>>());
        Ok(keys)
    }

    /// Refuse (`InvalidSignature`) governance under which the installed
    /// material enrollment or the active policy lacks an administrative
    /// quorum: signers check both against the governance they hold, so they
    /// would refuse every envelope under it. (A scheduled policy is checked
    /// again when it falls due.) Else a guard that
    /// the enrollment checked is still the one stored, for the write that
    /// relies on the check (proposal steps hold `GOVERNANCE_WRITES`, so no
    /// policy goes in force meanwhile). Other errors, such as a storage
    /// failure, are returned as they are.
    fn check_enrollment_under(&self, config: &SignerTrustConfig) -> OicResult<Guard> {
        let (keys, quorum) = (&config.governance.admin_keys, config.governance.admin_quorum);
        if let Some(policy) = self.coordinator.authority().active_policy()? {
            oic_policy_kernel::verify_policy_admin_signatures(&policy, keys, quorum).map_err(|e| {
                OicError::invalid_signature(format!("policy epoch {} lacks this governance's administrative quorum; sign a policy with more administrators first: {}", policy.policy_epoch.0, e.detail))
            })?;
        }
        let enrollment = self.store.material_enrollment()?;
        if let Some(e) = &enrollment {
            oic_policy_kernel::verify_material_enrollment_admin_signatures(e, keys, quorum)?;
        }
        Guard::new(ENROLLMENT.0, ENROLLMENT.1, enrollment.as_ref())
    }

    /// Refuse (`InvalidRequest`) governance naming an administrator
    /// credential id the authority holds under another key, or the reverse:
    /// a policy or destination needs both quorums, and one credential's
    /// single signature cannot verify under both keys.
    fn check_admin_ids(&self, config: &SignerTrustConfig) -> OicResult<()> {
        let authority = self.coordinator.authority().config();
        for (id, key) in &config.governance.admin_keys {
            if authority.admin_keys.iter().any(|(a, k)| a == id && k != key) {
                return Err(OicError::invalid_request(format!("administrator {id} is the authority's under another key; use another credential id")));
            }
        }
        Ok(())
    }

    /// The administrators of the signer governance in force and of every
    /// scheduled signer trust configuration: whose signatures an enrollment
    /// needs besides the authority's (empty before a configuration is
    /// installed).
    pub(crate) fn signer_admin_keys(&self) -> OicResult<Vec<(CredentialId, ed25519_dalek::VerifyingKey)>> {
        let current: Option<SignerTrustConfig> = self.store.record(SIGNER_TRUST.0, SIGNER_TRUST.1)?;
        let proposals = self.signer_trust_proposal_records()?;
        let scheduled = proposals.iter().filter(|p| matches!(p.state, ProposalState::Scheduled { .. })).filter_map(|p| match &p.change {
            ConfigurationChange::SignerTrust { config } => Some(config.as_ref()),
            _ => None,
        });
        let mut keys = Vec::new();
        for c in current.iter().chain(scheduled) {
            keys.extend(c.governance.admin_keys.iter().filter(|k| !keys.contains(*k)).cloned().collect::<Vec<_>>());
        }
        Ok(keys)
    }

    /// Every administrator whose signature counts toward an enrollment,
    /// policy or destination: the authority's and the signers' (in force
    /// and scheduled).
    pub(crate) fn enrollment_signers(&self) -> OicResult<Vec<(CredentialId, ed25519_dalek::VerifyingKey)>> {
        let mut keys = self.coordinator.authority().config().admin_keys.clone();
        for k in self.signer_admin_keys()? {
            if !keys.contains(&k) {
                keys.push(k);
            }
        }
        Ok(keys)
    }

    /// Whether `signatures` over `hash` carry a quorum of the signer
    /// administrators in force and of every scheduled signer trust
    /// configuration: signers verify policies and destinations against their
    /// own governance (true before a configuration is installed).
    pub(crate) fn signer_quorums_met(&self, hash: &Hash32, signatures: &[CredentialSignature]) -> OicResult<bool> {
        let current: Option<SignerTrustConfig> = self.store.record(SIGNER_TRUST.0, SIGNER_TRUST.1)?;
        let proposals = self.signer_trust_proposal_records()?;
        let scheduled = proposals.iter().filter(|p| matches!(p.state, ProposalState::Scheduled { .. })).filter_map(|p| match &p.change {
            ConfigurationChange::SignerTrust { config } => Some(config.as_ref()),
            _ => None,
        });
        Ok(current.iter().chain(scheduled).all(|c| {
            oic_policy_kernel::count_quorum_signatures(&hash.0, signatures, &c.governance.admin_keys) >= usize::from(c.governance.admin_quorum)
        }))
    }

    /// Move a signer trust proposal collecting signatures forward and
    /// persist it: unchanged below either quorum, rejected once the
    /// configuration in force moved past its predecessor or when the
    /// material enrollment in force lacks a quorum of its administrators,
    /// else in force now (narrowing or no delay) or scheduled. A signer keeps
    /// only the newest scheduled configuration, so scheduling one rejects
    /// every other scheduled signer trust proposal in the same transaction:
    /// two proposals reaching quorum together leave one scheduled.
    pub(crate) fn advance_signer_trust(&self, proposal: ConfigurationProposal, config: &SignerTrustConfig, now: UnixSeconds) -> OicResult<ConfigurationProposal> {
        let current = self.current_signer_trust()?;
        let mut signed = config.clone();
        signed.administrative_signatures = proposal.signatures.clone();
        // Installed by an earlier attempt whose state write was lost.
        if current == signed {
            return self.settle(proposal, ProposalState::Active { at: now, commit_sequence: None });
        }
        let authority = self.coordinator.authority().config();
        for check in [verify_signer_trust_succession(&current, &signed), verify_signer_trust_config(&signed, &authority.institution_id, &authority.environment_id)] {
            match check {
                Ok(()) => {}
                Err(e) if e.code == ErrorCode::InvalidSignature => return Ok(proposal),
                Err(e) => return self.settle(proposal, ProposalState::Rejected { reason: e.detail }),
            }
        }
        let delay = current.privilege_expansion_delay_seconds;
        if proposal.diff.direction == ChangeDirection::Narrowing || delay == 0 {
            return self.apply_signer_trust(proposal, now);
        }
        let activates_at = UnixSeconds(now.0.checked_add(delay).ok_or_else(|| OicError::invalid_request("delay overflows"))?);
        let mut scheduled = proposal.clone();
        scheduled.state = ProposalState::Scheduled { activates_at };
        let reason = format!("superseded by signer trust proposal {}", proposal.proposal_id);
        // The predecessor is part of the transaction: a proposal validated
        // against a configuration since replaced must not supersede schedules
        // built on the newer one.
        // So is the enrollment checked above: one activated meanwhile is
        // checked against this configuration again.
        let enrollment = match self.check_enrollment_under(&signed) {
            Ok(guard) => guard,
            Err(e) if e.code == ErrorCode::InvalidSignature => return self.settle(proposal, ProposalState::Rejected { reason: e.detail }),
            Err(e) => return Err(e),
        };
        let swap = ("proposal", proposal.proposal_id.as_str(), &proposal, &scheduled);
        let guards = [Guard::new(SIGNER_TRUST.0, SIGNER_TRUST.1, Some(&current))?, enrollment];
        let result = self.store.replace_record_and_update_others(swap, &guards, |other: ConfigurationProposal| {
            (matches!(other.change, ConfigurationChange::SignerTrust { .. }) && matches!(other.state, ProposalState::Scheduled { .. }))
                .then(|| ConfigurationProposal { state: ProposalState::Rejected { reason: reason.clone() }, ..other })
        });
        match result {
            Ok(()) => Ok(scheduled),
            // The proposal or the configuration moved: decide again from
            // what is stored now (a moved predecessor rejects it).
            Err(e) if e.code == ErrorCode::Conflict => {
                let stored: ConfigurationProposal = self.store.record("proposal", &proposal.proposal_id)?.ok_or_else(|| OicError::internal("signer trust proposal vanished"))?;
                if stored != proposal {
                    return Ok(stored);
                }
                self.advance_signer_trust(stored, config, now)
            }
            Err(e) => Err(e),
        }
    }

    /// Put a quorum-signed signer trust proposal in force and persist it as
    /// `Active`, in one transaction that also checks the stored proposal is
    /// still `proposal` and the stored configuration is still its
    /// predecessor. So a proposal another request rejected meanwhile (say a
    /// competing one was scheduled) never goes in force, and an installed
    /// configuration always has an `Active` proposal that local stacks hand
    /// to signers. Rejected instead when the configuration in force moved
    /// past its predecessor, or when the material enrollment in force no
    /// longer carries a quorum of its administrators (it may have changed
    /// during a delay; signers would refuse it). A repeat after a lost
    /// acknowledgement finds it in force and completes.
    pub(crate) fn apply_signer_trust(&self, proposal: ConfigurationProposal, now: UnixSeconds) -> OicResult<ConfigurationProposal> {
        let ConfigurationChange::SignerTrust { config } = &proposal.change else {
            return Err(OicError::internal("not a signer trust proposal"));
        };
        let mut signed = SignerTrustConfig::clone(config);
        signed.administrative_signatures = proposal.signatures.clone();
        let current = self.current_signer_trust()?;
        let active = ProposalState::Active { at: now, commit_sequence: None };
        if current == signed {
            return self.settle(proposal, active);
        }
        if signed.previous_config_hash != Some(signer_trust_hash(&current)?) {
            let reason = format!("signer trust configuration epoch {} went in force first", current.config_epoch.0);
            return self.settle(proposal, ProposalState::Rejected { reason });
        }
        let enrollment = match self.check_enrollment_under(&signed) {
            Ok(guard) => guard,
            Err(e) if e.code == ErrorCode::InvalidSignature => return self.settle(proposal, ProposalState::Rejected { reason: e.detail }),
            Err(e) => return Err(e),
        };
        let settled = ConfigurationProposal { state: active, ..proposal.clone() };
        // The enrollment checked is part of the transaction too, and so is
        // rejecting every other scheduled configuration: built on the
        // predecessor this one replaces, it can never go in force, and its
        // quorum would keep gating policies, destinations and enrollments.
        let reason = format!("signer trust proposal {} went in force first", proposal.proposal_id);
        let displaced = |other: ConfigurationProposal| {
            (matches!(other.change, ConfigurationChange::SignerTrust { .. }) && matches!(other.state, ProposalState::Scheduled { .. }))
                .then(|| ConfigurationProposal { state: ProposalState::Rejected { reason: reason.clone() }, ..other })
        };
        match self.store.replace_two(("proposal", &proposal.proposal_id, &proposal, &settled), (SIGNER_TRUST.0, SIGNER_TRUST.1, &current, &signed), &[enrollment], displaced) {
            Ok(()) => Ok(settled),
            // The proposal or the configuration moved: decide again from
            // what is stored now.
            Err(e) if e.code == ErrorCode::Conflict => {
                let stored: ConfigurationProposal = self.store.record("proposal", &proposal.proposal_id)?.ok_or_else(|| OicError::internal("signer trust proposal vanished"))?;
                if stored != proposal {
                    return Ok(stored);
                }
                self.apply_signer_trust(stored, now)
            }
            Err(e) => Err(e),
        }
    }
}

impl ApiStore {
    /// Every signer trust proposal, oldest first.
    pub fn signer_trust_proposal_records(&self) -> OicResult<Vec<ConfigurationProposal>> {
        let mut out: Vec<ConfigurationProposal> =
            self.records::<ConfigurationProposal>("proposal")?.into_iter().filter(|p| matches!(p.change, ConfigurationChange::SignerTrust { .. })).collect();
        out.sort_by(|a, b| (a.proposed_at, &a.proposal_id).cmp(&(b.proposed_at, &b.proposal_id)));
        Ok(out)
    }

    /// Refuse (`InvalidSignature`) `enrollment` unless a quorum of the
    /// signer administrators in force, and of every scheduled signer trust
    /// configuration, signed it: the signers would refuse it, or later put
    /// a configuration in force that the API rejects against it. Else the
    /// guards (the configuration in force and every signer trust proposal,
    /// as read) for the write that puts it in force, so a configuration
    /// installed or scheduled meanwhile sends that write back to check again.
    pub(crate) fn check_signer_quorums_for(&self, enrollment: &MaterialEnrollment) -> OicResult<Vec<Guard>> {
        let current: Option<SignerTrustConfig> = self.record(SIGNER_TRUST.0, SIGNER_TRUST.1)?;
        let proposals = self.signer_trust_proposal_records()?;
        let scheduled = proposals.iter().filter(|p| matches!(p.state, ProposalState::Scheduled { .. }));
        let configs = current.iter().chain(scheduled.filter_map(|p| match &p.change {
            ConfigurationChange::SignerTrust { config } => Some(config.as_ref()),
            _ => None,
        }));
        for c in configs {
            oic_policy_kernel::verify_material_enrollment_admin_signatures(enrollment, &c.governance.admin_keys, c.governance.admin_quorum).map_err(|e| {
                OicError::invalid_signature(format!("signer trust configuration epoch {} needs its own administrative quorum on the enrollment: {}", c.config_epoch.0, e.detail))
            })?;
        }
        fn signer_trust_proposal(body: &str) -> bool {
            serde_json::from_str::<ConfigurationProposal>(body).is_ok_and(|p| matches!(p.change, ConfigurationChange::SignerTrust { .. }))
        }
        let records: Vec<(&str, &ConfigurationProposal)> = proposals.iter().map(|p| (p.proposal_id.as_str(), p)).collect();
        Ok(vec![Guard::new(SIGNER_TRUST.0, SIGNER_TRUST.1, current.as_ref())?, Guard::matching("proposal", signer_trust_proposal, &records)?])
    }

    /// `InvalidSignature` when `enrollment`'s signatures lack the
    /// administrative quorum of the signer trust configuration in force or
    /// of one scheduled; stores nothing. A caller checks before steps that
    /// would be left half done if [`ApiStore::advance_signed_material_enrollment`]
    /// refused later.
    pub fn check_signer_quorums(&self, enrollment: &MaterialEnrollment) -> OicResult<()> {
        self.check_signer_quorums_for(enrollment).map(|_| ())
    }
}
