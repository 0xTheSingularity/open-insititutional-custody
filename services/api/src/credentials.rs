//! Governed, expiring and revocable API credentials (RFC 004 S23, §3.3 and
//! F11: "Create scoped expiring API credentials through governed
//! enrollment").
//!
//! How to use: the caller generates a random bearer token itself and sends
//! only its SHA-256 to `POST /v1/api-credentials/proposals` with the
//! credential id, vaults, scopes, expiry and reason. That records an
//! ordinary configuration proposal: the administrative quorum signs its
//! hash, and because enrollment widens access it waits the active policy's
//! `privilege_expansion_delay_seconds` before it activates. From then
//! [`Api::authenticate`] accepts the token until `expires_at`.
//! `POST /v1/api-credentials/{id}/revocations` narrows: it applies as soon
//! as the quorum signs, and the next request with the token is refused.
//! The token never reaches the API, its store, proposals or exports.
//! A credential's scopes gate routes only; it never counts as an
//! administrator or approver signature. See `tests/governance.rs`
//! `governed_api_credential_activates_after_quorum_and_delay_then_revokes`.

use crate::*;
use oic_authorization_state::{ChangeDirection, ConfigDiff, DiffEntry};
use oic_canonical_encoding::domain_hash;

/// One enrollment or revocation of a governed API credential; what the
/// administrators sign is its hash.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiCredentialChange {
    /// Stable id, recorded as proposer or actor. Never reused.
    pub credential_id: CredentialId,
    /// SHA-256 of the bearer token the caller generated.
    pub token_hash: Hash32,
    /// Vaults it covers.
    pub vaults: Vec<VaultId>,
    /// Scopes it holds on them.
    pub scopes: Vec<Scope>,
    /// It stops authenticating at this time.
    pub expires_at: UnixSeconds,
    /// Why, as the proposer gave it.
    pub reason: String,
    /// `true` revokes the enrolled credential with these fields.
    pub revoke: bool,
}

impl ApiCredentialChange {
    /// What the administrators sign.
    pub fn hash(&self) -> OicResult<Hash32> {
        domain_hash(domains::CONFIG_PROPOSAL, &("api-credential", self))
    }
}

/// `POST /v1/api-credentials/proposals`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiCredentialRequest {
    /// The new credential's id.
    pub credential_id: CredentialId,
    /// SHA-256 of a random token the caller generated and keeps.
    pub token_hash: Hash32,
    /// Vaults it covers; every one must exist.
    pub vaults: Vec<VaultId>,
    /// Scopes it holds on them.
    pub scopes: Vec<Scope>,
    /// When it stops authenticating; must be in the future.
    pub expires_at: UnixSeconds,
    /// Why it is needed.
    pub reason: String,
}

/// `POST /v1/api-credentials/{id}/revocations`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiCredentialRevocation {
    /// Why it is revoked.
    pub reason: String,
}

/// A governed credential the administrative quorum activated.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GovernedCredential {
    /// The enrollment the quorum signed.
    pub change: ApiCredentialChange,
    /// Its proposal.
    pub proposal_id: String,
    /// When it came into force.
    pub active_at: UnixSeconds,
    /// Its revocation, once in force.
    pub revoked: Option<CredentialRevoked>,
}

/// When and why a governed credential was revoked.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialRevoked {
    /// When the revocation came into force.
    pub at: UnixSeconds,
    /// Its proposal.
    pub proposal_id: String,
    /// Why.
    pub reason: String,
}

/// Where a credential in the inventory stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialState {
    /// Proposed; waiting for the administrative quorum.
    PendingApproval,
    /// Quorum met; waiting for the expansion delay.
    Scheduled,
    /// Authenticates now.
    Active,
    /// Past `expires_at`.
    Expired,
    /// Revoked by the quorum.
    Revoked,
    /// Its proposal could not apply.
    Rejected,
}

/// One row of `GET /v1/api-credentials`. Never carries a token or its hash.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialView {
    /// The credential.
    pub credential_id: CredentialId,
    /// `roster` for credentials the deployment provisions itself (they
    /// change only by redeploying), `governed` for proposals and
    /// enrollments through this API.
    pub source: String,
    /// Vaults it covers.
    pub vaults: Vec<VaultId>,
    /// Scopes it holds.
    pub scopes: Vec<Scope>,
    /// Expiry of a governed credential; roster credentials have none.
    pub expires_at: Option<UnixSeconds>,
    /// Where it stands now.
    pub state: CredentialState,
    /// The enrollment's reason.
    pub reason: Option<String>,
    /// The enrollment proposal.
    pub proposal_id: Option<String>,
    /// A revocation proposal not yet in force, if any.
    pub revocation_proposal_id: Option<String>,
    /// When it came into force.
    pub active_at: Option<UnixSeconds>,
    /// Its revocation, once in force.
    pub revoked: Option<CredentialRevoked>,
}

const KIND: &str = "api_credential";
/// Record kind that claims a governed credential's token hash for one proposal.
const TOKEN_CLAIM: &str = "api_credential_token";
/// The scopes a governed credential may hold.
const SERVICE_SCOPES: [Scope; 7] = [Scope::Read, Scope::Propose, Scope::Submit, Scope::Broadcast, Scope::Approve, Scope::Audit, Scope::Reconcile];

impl<S: AuthorityStore> Api<S> {
    /// A governed credential that authenticates now: activated, not revoked,
    /// not expired.
    ///
    /// Keyed lookups only: the token-hash claim names the enrolling
    /// proposal, whose change names the credential id. A bearer that is not
    /// enrolled costs one missing-key read, not a scan of the history.
    pub(crate) fn governed_credential(&self, token_hash: &Hash32) -> OicResult<Option<ApiCredential>> {
        let now = self.clock.now();
        let Some(proposal_id) = self.store.record::<String>(TOKEN_CLAIM, &token_hash.to_hex())? else {
            return Ok(None);
        };
        let Some(proposal) = self.store.record::<ConfigurationProposal>("proposal", &proposal_id)? else {
            return Ok(None);
        };
        let ConfigurationChange::ApiCredential { change } = &proposal.change else {
            return Ok(None);
        };
        let enrolled = self.store.record::<GovernedCredential>(KIND, change.credential_id.as_str())?;
        Ok(enrolled.filter(|g| g.proposal_id == proposal_id && &g.change.token_hash == token_hash && g.revoked.is_none() && now < g.change.expires_at).map(|g| ApiCredential {
            token_hash: g.change.token_hash,
            credential_id: g.change.credential_id,
            vaults: g.change.vaults,
            scopes: g.change.scopes,
        }))
    }

    fn credential_id_taken(&self, id: &CredentialId, token_hash: &Hash32) -> OicResult<bool> {
        if self.credentials.iter().any(|c| &c.credential_id == id || &c.token_hash == token_hash) {
            return Ok(true);
        }
        if self.store.records::<GovernedCredential>(KIND)?.iter().any(|g| &g.change.credential_id == id || &g.change.token_hash == token_hash) {
            return Ok(true);
        }
        Ok(false)
    }

    /// Propose a new governed credential
    /// (`POST /v1/api-credentials/proposals`), requiring `administer` on
    /// every vault. `InvalidRequest` for a blank reason, no scopes or vaults,
    /// or a past expiry; `NotFound` for an unknown vault; `Conflict` when
    /// the id or token hash is already in use. Proposing the same request
    /// again returns the same proposal.
    pub fn propose_api_credential(&self, principal: &ApiCredential, request: ApiCredentialRequest) -> OicResult<ConfigurationProposal> {
        self.authorize_institution(principal, Scope::Administer)?;
        let now = self.clock.now();
        if request.reason.trim().is_empty() {
            return Err(OicError::invalid_request("a credential needs a reason"));
        }
        // The same check the revocation route applies to its path, so every
        // enrolled credential can be revoked.
        // "." and ".." are removed as path segments before any route sees
        // them, so a credential with either id could never be revoked.
        if CredentialId::new(request.credential_id.as_str()).is_none() || matches!(request.credential_id.as_str(), "." | "..") {
            return Err(OicError::invalid_request("a credential id is 1 to 128 printable ASCII characters without spaces, other than . and .."));
        }
        if request.vaults.is_empty() || request.scopes.is_empty() {
            return Err(OicError::invalid_request("a credential needs at least one vault and one scope"));
        }
        // Governed credentials are service credentials: administer, recover
        // and the gateway-only member scopes stay with deployment credentials.
        if let Some(s) = request.scopes.iter().find(|s| !SERVICE_SCOPES.contains(s)) {
            return Err(OicError::invalid_request(format!("scope {s:?} is not granted to governed credentials; only read, propose, submit, broadcast, approve, audit and reconcile are")));
        }
        let known = self.vaults()?;
        if let Some(v) = request.vaults.iter().find(|v| !known.contains_key(*v)) {
            return Err(missing(&format!("vault {v}")));
        }
        let mut vaults = request.vaults;
        vaults.sort();
        vaults.dedup();
        let mut scopes = request.scopes;
        scopes.sort();
        scopes.dedup();
        let change = ApiCredentialChange {
            credential_id: request.credential_id,
            token_hash: request.token_hash,
            vaults,
            scopes,
            expires_at: request.expires_at,
            reason: request.reason.trim().to_string(),
            revoke: false,
        };
        let hash = change.hash()?;
        if let Some(existing) = self.store.record::<ConfigurationProposal>("proposal", &crate::governance::proposal_id_for(&hash))? {
            return Ok(existing);
        }
        // Checked after the lookup, so a retry that lost its response
        // after the expiry still gets its proposal back.
        if change.expires_at <= now {
            return Err(OicError::invalid_request("the expiry must be in the future"));
        }
        if self.credential_id_taken(&change.credential_id, &change.token_hash)? {
            return Err(OicError::new(ErrorCode::Conflict, "credential id or token hash already in use"));
        }
        let scope_list: Vec<String> = change.scopes.iter().map(|s| serde_json::to_value(s).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default()).collect();
        let vault_list: Vec<String> = change.vaults.iter().map(|v| v.to_string()).collect();
        let diff = ConfigDiff {
            entries: vec![DiffEntry {
                path: format!("api_credentials[{}]", change.credential_id),
                before: None,
                after: Some(format!("scopes {} on {} until {}", scope_list.join(", "), vault_list.join(", "), change.expires_at.0)),
                widens: true,
            }],
            direction: ChangeDirection::Widening,
        };
        self.new_proposal(principal, ConfigurationChange::ApiCredential { change }, hash, diff)
    }

    /// Propose revoking an active governed credential
    /// (`POST /v1/api-credentials/{id}/revocations`), requiring
    /// `administer` on every vault. It narrows, so it applies as soon as the
    /// quorum signs. `NotFound` unless the credential is governed and not
    /// already revoked.
    pub fn propose_api_credential_revocation(&self, principal: &ApiCredential, id: &CredentialId, request: ApiCredentialRevocation) -> OicResult<ConfigurationProposal> {
        self.authorize_institution(principal, Scope::Administer)?;
        if request.reason.trim().is_empty() {
            return Err(OicError::invalid_request("a revocation needs a reason"));
        }
        let active: GovernedCredential = self.store.record(KIND, id.as_str())?.filter(|g: &GovernedCredential| g.revoked.is_none()).ok_or_else(|| missing("governed credential"))?;
        let change = ApiCredentialChange { revoke: true, reason: request.reason.trim().to_string(), ..active.change };
        let diff = ConfigDiff {
            entries: vec![DiffEntry {
                path: format!("api_credentials[{id}]"),
                before: Some(format!("active until {}", change.expires_at.0)),
                after: Some(format!("revoked: {}", change.reason)),
                widens: false,
            }],
            direction: ChangeDirection::Narrowing,
        };
        let hash = change.hash()?;
        self.new_proposal(principal, ConfigurationChange::ApiCredential { change }, hash, diff)
    }

    /// Put a credential change in force; the caller persists the state.
    pub(crate) fn apply_api_credential(&self, proposal: &ConfigurationProposal, change: &ApiCredentialChange, now: UnixSeconds) -> OicResult<ProposalState> {
        let id = change.credential_id.as_str();
        if change.revoke {
            let Some(old) = self.store.record::<GovernedCredential>(KIND, id)? else {
                return Ok(ProposalState::Rejected { reason: "no governed credential to revoke".into() });
            };
            if old.revoked.is_some() {
                return Ok(ProposalState::Active { at: now, commit_sequence: None });
            }
            let mut new = old.clone();
            new.revoked = Some(CredentialRevoked { at: now, proposal_id: proposal.proposal_id.clone(), reason: change.reason.clone() });
            self.store.replace_record(KIND, id, &old, &new)?;
        } else {
            // A retry after the enrollment was written keeps its receipt.
            if let Some(existing) = self.store.record::<GovernedCredential>(KIND, id)?.filter(|g| g.proposal_id == proposal.proposal_id) {
                return Ok(ProposalState::Active { at: existing.active_at, commit_sequence: None });
            }
            // A credential that expired while it waited for quorum or the
            // widening delay would activate without ever authenticating.
            if now >= change.expires_at {
                return Ok(ProposalState::Rejected { reason: "the credential expired before it could activate".into() });
            }
            let record = GovernedCredential { change: change.clone(), proposal_id: proposal.proposal_id.clone(), active_at: now, revoked: None };
            if self.credentials.iter().any(|c| c.credential_id == change.credential_id || c.token_hash == change.token_hash) {
                return Ok(ProposalState::Rejected { reason: "the deployment roster now uses this credential id or token".into() });
            }
            // Claim the token hash in one insert, so two proposals naming
            // the same hash cannot both activate even when applied at once.
            // A claim stays with its proposal; a rejected enrollment's token
            // is never reused because the console generates a new one.
            if self.store.insert_record(TOKEN_CLAIM, &change.token_hash.to_hex(), &proposal.proposal_id)? != proposal.proposal_id {
                return Ok(ProposalState::Rejected { reason: "another governed credential uses this token".into() });
            }
            if self.store.insert_record(KIND, id, &record)?.proposal_id != proposal.proposal_id {
                return Ok(ProposalState::Rejected { reason: "another proposal enrolled this credential id".into() });
            }
        }
        Ok(ProposalState::Active { at: now, commit_sequence: None })
    }

    /// The credential inventory (`GET /v1/api-credentials`), requiring
    /// `administer` or `audit` on every vault: the deployment's roster, then
    /// every governed proposal and enrollment with its state. Never returns
    /// a token or token hash.
    pub fn api_credentials(&self, principal: &ApiCredential) -> OicResult<Vec<CredentialView>> {
        if self.authorize_institution(principal, Scope::Administer).is_err() {
            self.authorize_institution(principal, Scope::Audit)?;
        }
        let now = self.clock.now();
        let mut out: Vec<CredentialView> = self
            .credentials
            .iter()
            .map(|c| CredentialView {
                credential_id: c.credential_id.clone(),
                source: "roster".into(),
                vaults: c.vaults.clone(),
                scopes: c.scopes.clone(),
                expires_at: None,
                state: CredentialState::Active,
                reason: None,
                proposal_id: None,
                revocation_proposal_id: None,
                active_at: None,
                revoked: None,
            })
            .collect();
        let governed = self.store.records::<GovernedCredential>(KIND)?;
        let proposals: Vec<ConfigurationProposal> = self.store.records::<ConfigurationProposal>("proposal")?;
        for g in &governed {
            let revocation = proposals.iter().find(|p| matches!(&p.change, ConfigurationChange::ApiCredential { change } if change.revoke && change.credential_id == g.change.credential_id) && !matches!(p.state, ProposalState::Active { .. } | ProposalState::Rejected { .. }));
            out.push(CredentialView {
                credential_id: g.change.credential_id.clone(),
                source: "governed".into(),
                vaults: g.change.vaults.clone(),
                scopes: g.change.scopes.clone(),
                expires_at: Some(g.change.expires_at),
                state: if g.revoked.is_some() {
                    CredentialState::Revoked
                } else if now >= g.change.expires_at {
                    CredentialState::Expired
                } else {
                    CredentialState::Active
                },
                reason: Some(g.change.reason.clone()),
                proposal_id: Some(g.proposal_id.clone()),
                revocation_proposal_id: revocation.map(|p| p.proposal_id.clone()),
                active_at: Some(g.active_at),
                revoked: g.revoked.clone(),
            });
        }
        for p in &proposals {
            let ConfigurationChange::ApiCredential { change } = &p.change else { continue };
            if change.revoke || governed.iter().any(|g| g.proposal_id == p.proposal_id) {
                continue;
            }
            let state = match p.state {
                ProposalState::PendingApprovals => CredentialState::PendingApproval,
                ProposalState::Scheduled { .. } => CredentialState::Scheduled,
                ProposalState::Rejected { .. } => CredentialState::Rejected,
                // Active without a record cannot happen: apply stores it.
                ProposalState::Active { .. } => continue,
            };
            out.push(CredentialView {
                credential_id: change.credential_id.clone(),
                source: "governed".into(),
                vaults: change.vaults.clone(),
                scopes: change.scopes.clone(),
                expires_at: Some(change.expires_at),
                state,
                reason: Some(change.reason.clone()),
                proposal_id: Some(p.proposal_id.clone()),
                revocation_proposal_id: None,
                active_at: None,
                revoked: None,
            });
        }
        Ok(out)
    }
}
