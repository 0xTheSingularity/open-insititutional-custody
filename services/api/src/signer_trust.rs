//! Signer trust and signer governance proposals over the API (RFC 0001
//! §4.2): the D1 authority key, approvers, verifier builds, chain profiles
//! and expansion delay every signer accepts. The administrators who sign it
//! are the institution's admin roster (`admin_roster.rs`).
//!
//! How to use: the deployment installs the configuration its signers opened
//! with at every start ([`Api::install_signer_trust`]). An `administer`
//! credential posts the next configuration, unsigned, to
//! `POST /v1/signer-trust/proposals` ([`Api::propose_signer_trust`]): one
//! epoch above the configuration in force and naming its hash. The proposal
//! records the before/after diff, with governance changes under
//! `governance.*`. Administrators sign `signed_hash` (`signer_trust_hash`)
//! through `POST /v1/configuration-proposals/{id}/approvals`; a signature
//! counts when it verifies under the admin roster in force, and the quorum
//! is that roster's, the same check a signer makes. A narrowing change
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
use oic_authorization_state::{ChangeDirection, ConfigDiff, DiffEntry};
use oic_signer::{check_signer_trust_order, check_signer_trust_shape, signer_trust_diff, signer_trust_hash, verify_signer_trust_config, verify_signer_trust_succession, SignerTrustConfig};

pub(crate) const SIGNER_TRUST: (&str, &str) = ("signer_trust", "current");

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
            (ConfigurationChange::SignerTrust { config, .. }, ProposalState::Scheduled { .. } | ProposalState::Active { .. }) => {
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
    /// one for another institution or environment (`InvalidRequest`), and
    /// (`InvalidSignature`) when the configuration it keeps lacks the
    /// administrative quorum of the roster in force: a provisioned one the
    /// roster no longer accepts is fine once a re-signed one is stored above
    /// it.
    pub fn install_signer_trust(&self, config: &SignerTrustConfig) -> OicResult<SignerTrustConfig> {
        // Taken in this order everywhere: a proposal step holds the first
        // when it writes under the second.
        let _governance = crate::governance::GOVERNANCE_WRITES.lock();
        let _roster = crate::admin_roster::ROSTER_WRITES.lock();
        let authority = self.coordinator.authority();
        let (inst, env) = (&authority.config().institution_id, &authority.config().environment_id);
        check_signer_trust_shape(config, inst, env)?;
        let roster = authority.admin_roster()?;
        loop {
            let stored = self.store.record::<SignerTrustConfig>(SIGNER_TRUST.0, SIGNER_TRUST.1)?;
            match &stored {
                Some(c) if c.config_epoch == config.config_epoch && c != config => {
                    return Err(OicError::new(ErrorCode::Conflict, "a different signer trust configuration is stored at this epoch"));
                }
                Some(c) if c.config_epoch >= config.config_epoch => {
                    verify_signer_trust_config(c, &roster, inst, env)?;
                    return Ok(c.clone());
                }
                _ => verify_signer_trust_config(config, &roster, inst, env)?,
            }
            let written = match stored {
                None => self.store.insert_record(SIGNER_TRUST.0, SIGNER_TRUST.1, config)? == *config,
                Some(c) => match self.store.replace_record(SIGNER_TRUST.0, SIGNER_TRUST.1, &c, config) {
                    Ok(()) => true,
                    Err(e) if e.code == ErrorCode::Conflict => false,
                    Err(e) => return Err(e),
                },
            };
            if written {
                return Ok(config.clone());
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
    /// Administrators of the roster in force sign `signer_trust_hash`. The diff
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
        let diff = signer_trust_diff(Some(&current), &config);
        let hash = signer_trust_hash(&config)?;
        self.new_proposal(principal, ConfigurationChange::SignerTrust { config: Box::new(config), min_signatures: None }, hash, diff)
    }

    /// Propose signing the signer trust configuration in force again, one
    /// epoch up and otherwise unchanged (`POST /v1/signer-trust/resign`, body
    /// `{"min_signatures": n}`), requiring `administer` on every vault. It
    /// collects administrator signatures through approvals and stays
    /// `pending_approvals` until at least `min_signatures` of the roster in
    /// force count, then goes in force at once: nothing widens. Use it, with
    /// the enrollment re-signing, before raising the roster's quorum, which
    /// signers accept only when the configuration they hold carries it.
    /// `InvalidRequest` for `min_signatures` 0 or above the roster's size.
    ///
    /// Verify: `cargo test -p oic-service-api --test governance roster_quorum_rise`
    pub fn propose_signer_trust_resign(&self, principal: &ApiCredential, request: crate::assets::EnrollmentResign) -> OicResult<ConfigurationProposal> {
        self.authorize_institution(principal, Scope::Administer)?;
        let admins = self.coordinator.authority().admin_roster()?.admin_keys.len();
        if request.min_signatures == 0 || usize::from(request.min_signatures) > admins {
            return Err(OicError::invalid_request(format!("min_signatures must be between 1 and the {admins} administrators in force")));
        }
        let current = self.current_signer_trust()?;
        let next = current.successor()?;
        let diff = ConfigDiff::from_entries(vec![DiffEntry {
            path: "administrative_signatures".into(),
            before: Some(format!("{} signatures", current.administrative_signatures.len())),
            after: Some(format!("at least {} signatures", request.min_signatures)),
            widens: false,
        }]);
        let hash = signer_trust_hash(&next)?;
        self.new_proposal(principal, ConfigurationChange::SignerTrust { config: Box::new(next), min_signatures: Some(request.min_signatures) }, hash, diff)
    }

    /// Move a signer trust proposal collecting signatures forward and
    /// persist it: unchanged below the roster's quorum, rejected once the
    /// configuration in force moved past its predecessor, else in force now (narrowing or no delay) or scheduled. A signer keeps
    /// only the newest scheduled configuration, so scheduling one rejects
    /// every other scheduled signer trust proposal in the same transaction:
    /// two proposals reaching quorum together leave one scheduled.
    pub(crate) fn advance_signer_trust(&self, proposal: ConfigurationProposal, config: &SignerTrustConfig, min_signatures: Option<u8>, now: UnixSeconds) -> OicResult<ConfigurationProposal> {
        let current = self.current_signer_trust()?;
        let mut signed = config.clone();
        signed.administrative_signatures = proposal.signatures.clone();
        // Installed by an earlier attempt whose state write was lost.
        if current == signed {
            return self.settle(proposal, ProposalState::Active { at: now, commit_sequence: None });
        }
        let authority = self.coordinator.authority();
        let roster = authority.admin_roster()?;
        let (inst, env) = (&authority.config().institution_id, &authority.config().environment_id);
        for check in [verify_signer_trust_succession(&current, &signed, &roster), verify_signer_trust_config(&signed, &roster, inst, env)] {
            match check {
                Ok(()) => {}
                Err(e) if e.code == ErrorCode::InvalidSignature => return Ok(proposal),
                Err(e) => return self.settle(proposal, ProposalState::Rejected { reason: e.detail }),
            }
        }
        // A re-signing waits for every signature it asked for.
        if min_signatures.is_some_and(|n| oic_policy_kernel::count_quorum_signatures(&proposal.signed_hash.0, &proposal.signatures, &roster.admin_keys) < usize::from(n)) {
            return Ok(proposal);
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
        let swap = ("proposal", proposal.proposal_id.as_str(), &proposal, &scheduled);
        let guards = [Guard::new(SIGNER_TRUST.0, SIGNER_TRUST.1, Some(&current))?];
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
                self.advance_signer_trust(stored, config, min_signatures, now)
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
    /// past its predecessor, or when its signatures no longer meet the quorum
    /// of the admin roster in force (a roster change during the delay may
    /// have removed a signer; signers would refuse it). A repeat after a lost
    /// acknowledgement finds it in force and completes.
    pub(crate) fn apply_signer_trust(&self, proposal: ConfigurationProposal, now: UnixSeconds) -> OicResult<ConfigurationProposal> {
        let ConfigurationChange::SignerTrust { config, .. } = &proposal.change else {
            return Err(OicError::internal("not a signer trust proposal"));
        };
        // Held until the write, released before a retry (not reentrant).
        let serial = crate::admin_roster::ROSTER_WRITES.lock();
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
        if let Err(e) = verify_signer_trust_succession(&current, &signed, &self.coordinator.authority().admin_roster()?) {
            return self.settle(proposal, ProposalState::Rejected { reason: e.detail });
        }
        let settled = ConfigurationProposal { state: active, ..proposal.clone() };
        // Rejecting every other scheduled configuration is part of the
        // transaction: built on the predecessor this one replaces, it can
        // never go in force, and its quorum would keep gating other changes.
        let reason = format!("signer trust proposal {} went in force first", proposal.proposal_id);
        let displaced = |other: ConfigurationProposal| {
            (matches!(other.change, ConfigurationChange::SignerTrust { .. }) && matches!(other.state, ProposalState::Scheduled { .. }))
                .then(|| ConfigurationProposal { state: ProposalState::Rejected { reason: reason.clone() }, ..other })
        };
        match self.store.replace_two(("proposal", &proposal.proposal_id, &proposal, &settled), (SIGNER_TRUST.0, SIGNER_TRUST.1, &current, &signed), &[], displaced) {
            Ok(()) => Ok(settled),
            // The proposal or the configuration moved: decide again from
            // what is stored now.
            Err(e) if e.code == ErrorCode::Conflict => {
                let stored: ConfigurationProposal = self.store.record("proposal", &proposal.proposal_id)?.ok_or_else(|| OicError::internal("signer trust proposal vanished"))?;
                if stored != proposal {
                    return Ok(stored);
                }
                drop(serial);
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
}
