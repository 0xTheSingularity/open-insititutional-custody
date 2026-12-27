//! Token registry over the API: look a token up on chain, propose enrolling
//! it, and list what is enrolled, with chain balances per wallet.
//!
//! How to use: give [`Api::tokens`] one [`TokenDirectory`] per network and
//! install the deployment's admin-signed [`MaterialEnrollment`] once with
//! [`Api::install_material_enrollment`]. An `administer` credential then
//! calls `POST /v1/assets/lookup` with a mint or contract address, shows the
//! decimals and symbol the chain returned, and posts the same address to
//! `POST /v1/assets/proposals`. The proposal's `signed_hash` is the hash of
//! the next material enrollment (one epoch up, plus this asset), so the
//! administrative quorum's signatures enroll the asset at the signers too.
//! When the quorum signs, the asset is usable for new intents, the
//! reconciler journals it, and `GET /v1/material-enrollment` returns the
//! signed enrollment the signers load on their next start. Signers keep
//! refusing envelopes for the asset until they restart with it.
//!
//! Verify: `cargo test -p oic-service-api --test governance token`.

use crate::*;
use oic_authorization_state::{ChangeDirection, ConfigDiff, DiffEntry};
use oic_canonical_encoding::domain_hash;
use oic_policy_kernel::{asset_hash, chain_wallet_hash, destination_hash, key_descriptor_hash, material_enrollment_hash, verify_material_enrollment_admin_signatures};
pub use oic_service_chain_rpc::tokens::{TokenDirectory, TokenFacts};

/// Body of `POST /v1/assets/lookup` and `POST /v1/assets/proposals`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenAddress {
    /// Network the token lives on, such as `solana-devnet`.
    pub network_id: NetworkId,
    /// SPL mint (base58) or ERC-20 contract (0x hex).
    pub address: String,
    /// Registry id to enroll it under (proposals only), such as `meme-devnet`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset_id: Option<AssetId>,
    /// Ticker to show when the chain has none (proposals only); ignored when
    /// the chain returns one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
}

/// What `POST /v1/assets/lookup` returns: the chain's facts and, when the
/// same token is already enrolled, its registry id.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenLookup {
    /// Facts read from the network's node just now.
    pub facts: TokenFacts,
    /// The enrolled asset with this chain identity, if any.
    pub enrolled_as: Option<AssetId>,
}

/// One entry of `GET /v1/assets`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetEntry {
    /// The registry entry.
    pub asset: Asset,
    /// `active` when intents may use it, `pending` while its proposal
    /// collects signatures or waits for its delay.
    pub state: String,
    /// The configuration proposal that enrolled it; `None` for assets the
    /// deployment was provisioned with.
    pub proposal_id: Option<String>,
}

/// Body of `POST /v1/material-enrollment/proposals`,
/// `POST /v1/signer-trust/resign` and `POST /v1/policies/resign`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentResign {
    /// Administrator signatures the re-signed enrollment must carry before
    /// it goes in force.
    pub min_signatures: u8,
}

/// An asset enrolled through the API and the material enrollment that
/// enrolled it. Stored under kind `asset` when its proposal activates.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct EnrolledAsset {
    pub asset: Asset,
    pub proposal_id: String,
}

pub(crate) const ENROLLMENT: (&str, &str) = ("material_enrollment", "current");

impl ApiStore {
    /// The newest material enrollment installed with
    /// [`Api::install_material_enrollment`], or `None`. A stack opens its
    /// signers with the newer of this and its provisioned enrollment, so a
    /// token enrolled by an asset proposal signs after a restart.
    pub fn material_enrollment(&self) -> OicResult<Option<MaterialEnrollment>> {
        self.record(ENROLLMENT.0, ENROLLMENT.1)
    }

    /// Store `enrollment` as the newest material enrollment unless one at
    /// or above its epoch is stored; returns the stored one. It does not
    /// check admin signatures: call it only with an enrollment the caller
    /// signed or checked, such as from [`Api::install_material_enrollment`]
    /// or a stack whose development admins just signed it.
    ///
    /// Verify: `cargo test -p oic-service-api --test governance token_enrollment`
    pub fn advance_material_enrollment(&self, enrollment: &MaterialEnrollment) -> OicResult<MaterialEnrollment> {
        loop {
            let current: Option<MaterialEnrollment> = self.record(ENROLLMENT.0, ENROLLMENT.1)?;
            match current {
                None => {
                    if self.insert_record(ENROLLMENT.0, ENROLLMENT.1, enrollment)? == *enrollment {
                        return Ok(enrollment.clone());
                    }
                }
                Some(c) if c.enrollment_epoch >= enrollment.enrollment_epoch => return Ok(c),
                Some(c) => match self.replace_record(ENROLLMENT.0, ENROLLMENT.1, &c, enrollment) {
                    Ok(()) => return Ok(enrollment.clone()),
                    // Another writer moved it first: read it again.
                    Err(e) if e.code == ErrorCode::Conflict => {}
                    Err(e) => return Err(e),
                },
            }
        }
    }
}

impl<S: AuthorityStore> Api<S> {
    /// Put `enrollment`, signed one epoch above the stored enrollment, in
    /// force for a deployment that signs it itself (the local stack's super
    /// wallet users). Before anything is written it refuses
    /// (`InvalidSignature`) an enrollment that a quorum of the
    /// administrators of the admin roster in force or a scheduled one
    /// ([`Api::check_signer_quorums_for`]) did not sign, which the signers
    /// would refuse; the write is guarded by what that check read. `Conflict` when the stored
    /// enrollment is no longer its predecessor; `UnsupportedCapability`
    /// before one is installed.
    ///
    /// Verify: `cargo test -p oic-service-api --test governance signed_enrollment`
    pub fn advance_signed_material_enrollment(&self, enrollment: &MaterialEnrollment) -> OicResult<()> {
        let _serial = crate::admin_roster::ROSTER_WRITES.lock();
        loop {
            let current = self.store.material_enrollment()?.ok_or_else(|| OicError::unsupported("no material enrollment is installed"))?;
            if current.enrollment_epoch.0.checked_add(1) != Some(enrollment.enrollment_epoch.0) {
                return Err(OicError::new(ErrorCode::Conflict, format!("the material enrollment moved to epoch {}; sign the next one again", current.enrollment_epoch.0)));
            }
            let guards = self.check_signer_quorums_for(enrollment)?;
            match self.store.replace_record_and_update_others((ENROLLMENT.0, ENROLLMENT.1, &current, enrollment), &guards, |_: MaterialEnrollment| None) {
                Ok(()) => return Ok(()),
                // A roster proposal or the enrollment moved: check again against what is stored now.
                Err(e) if e.code == ErrorCode::Conflict => {}
                Err(e) => return Err(e),
            }
        }
    }

    /// A registry asset from the catalog or an activated asset proposal;
    /// `NotFound` otherwise (a pending proposal is not usable yet).
    pub fn asset(&self, id: &AssetId) -> OicResult<Asset> {
        if let Some(a) = self.catalog.assets.get(id) {
            return Ok(a.clone());
        }
        let e: EnrolledAsset = self.store.record("asset", id.as_str())?.ok_or_else(|| OicError::new(ErrorCode::NotFound, "asset"))?;
        Ok(e.asset)
    }

    /// Every asset (`GET /v1/assets`): the catalog, activated asset
    /// proposals, and asset proposals still collecting signatures. Requires
    /// `read` on at least one vault: a proposer limited to one vault still
    /// picks tokens from this list.
    pub fn list_assets(&self, principal: &ApiCredential) -> OicResult<Vec<AssetEntry>> {
        self.authorize_any_vault(principal, Scope::Read)?;
        self.asset_entries()
    }

    /// Read a token's decimals, symbol and program from its network
    /// (`POST /v1/assets/lookup`), requiring `administer` on every vault.
    /// `UnsupportedCapability` when no [`TokenDirectory`] serves the network.
    pub fn lookup_token(&self, principal: &ApiCredential, request: TokenAddress) -> OicResult<TokenLookup> {
        self.authorize_institution(principal, Scope::Administer)?;
        let facts = self.directory(&request.network_id)?.token_facts(request.address.trim())?;
        let enrolled_as = self.enrolled_identity(&facts.network_id, &facts.asset)?;
        Ok(TokenLookup { facts, enrolled_as })
    }

    /// Propose enrolling a token (`POST /v1/assets/proposals`), requiring
    /// `administer` on every vault.
    ///
    /// Reads the token from chain again (the request's decimals or program
    /// are never trusted) and refuses a watch-only token (Token-2022,
    /// `Nonstandard`), a token already enrolled or proposed, an id in use,
    /// a network no chain profile serves, and a token without a symbol when
    /// none was typed, and (on a mainnet network) a token the active policy
    /// would cover below the mainnet floor. The change always widens, so it
    /// waits for the active policy's `privilege_expansion_delay_seconds`
    /// after the quorum signs.
    pub fn propose_asset(&self, principal: &ApiCredential, request: TokenAddress) -> OicResult<ConfigurationProposal> {
        self.authorize_institution(principal, Scope::Administer)?;
        if !self.catalog.profiles.values().any(|p| p.network_id == request.network_id) {
            return Err(OicError::invalid_request("no chain profile serves this network"));
        }
        let asset_id = request.asset_id.clone().filter(|id| AssetId::new(id.to_string()).is_some()).ok_or_else(|| OicError::invalid_request("asset_id is required"))?;
        let facts = self.directory(&request.network_id)?.token_facts(request.address.trim())?;
        if facts.behavior != AssetBehaviorProfile::Standard {
            return Err(OicError::policy_denied(format!(
                "this token is watch only and cannot be sent: {}",
                facts.note.as_deref().unwrap_or("nonstandard transfer behavior")
            )));
        }
        let symbol = match facts.symbol.clone().or_else(|| request.symbol.as_ref().map(|s| s.trim().to_string())) {
            Some(s) if !s.is_empty() && s.len() <= 32 && !s.chars().any(char::is_control) => s,
            _ => return Err(OicError::invalid_request("the chain has no symbol for this token; type one (1 to 32 characters)")),
        };
        let asset = Asset { asset_id: asset_id.clone(), network_id: facts.network_id.clone(), asset: facts.asset.clone(), decimals: facts.decimals, symbol, behavior: facts.behavior };
        if let Some(active) = self.coordinator.authority().active_policy()? {
            self.check_mainnet_floor(&active, Some(&asset))?;
        }
        // Read the enrollment before the uniqueness checks: an asset that
        // activates after this read moves the epoch, so this proposal is
        // rejected at activation instead of enrolling a duplicate.
        let mut next = self.material_enrollment()?;
        if let Some(existing) = self.enrolled_identity(&asset.network_id, &asset.asset)? {
            return Err(OicError::new(ErrorCode::Conflict, format!("this token is already enrolled as {existing}")));
        }
        if self.asset_entries()?.iter().any(|e| e.asset.asset_id == asset_id || (e.asset.network_id == asset.network_id && e.asset.asset == asset.asset)) {
            return Err(OicError::new(ErrorCode::Conflict, "an asset with this id or chain identity is enrolled or proposed"));
        }
        next.enrollment_epoch = Epoch(next.enrollment_epoch.0.checked_add(1).ok_or_else(|| OicError::internal("enrollment epoch exhausted"))?);
        next.assets.insert(asset_hash(&asset)?);
        next.administrative_signatures.clear();
        let diff = ConfigDiff {
            entries: vec![DiffEntry {
                path: format!("assets[{asset_id}]"),
                before: None,
                after: Some(format!("{} on {} ({} decimals, {})", asset.symbol, asset.network_id, asset.decimals, request.address.trim())),
                widens: true,
            }],
            direction: ChangeDirection::Widening,
        };
        let hash = material_enrollment_hash(&next)?;
        self.new_proposal(principal, ConfigurationChange::Asset { asset, enrollment: next }, hash, diff)
    }

    /// Propose signing the material enrollment in force again, one epoch up
    /// (`POST /v1/material-enrollment/proposals`,
    /// body `{"min_signatures": n}`), requiring `administer` on every vault.
    /// It also enrolls every activated destination version the signers do not
    /// hold yet (and drops the versions it replaces): a destination proposal
    /// alone does not let signers pay it. Adding one widens, so it waits for
    /// the active policy's `privilege_expansion_delay_seconds`.
    /// The proposal collects administrator signatures through
    /// `POST /v1/configuration-proposals/{id}/approvals` and stays
    /// `pending_approvals` until at least `min_signatures` count (and every
    /// quorum an asset enrollment needs is met), then goes in force: at once
    /// when no destination is added. Use it to prepare an enrollment that a higher
    /// administrator quorum accepts before proposing that quorum.
    /// `InvalidRequest` for `min_signatures` 0 or above the number of
    /// administrators who could sign.
    ///
    /// Verify: `cargo test -p oic-service-api --test governance enrollment_resign`
    pub fn propose_enrollment_resign(&self, principal: &ApiCredential, request: EnrollmentResign) -> OicResult<ConfigurationProposal> {
        self.authorize_institution(principal, Scope::Administer)?;
        let signers = self.enrollment_signers()?.len();
        if request.min_signatures == 0 || usize::from(request.min_signatures) > signers {
            return Err(OicError::invalid_request(format!("min_signatures must be between 1 and the {signers} administrators who can sign")));
        }
        let mut next = self.material_enrollment()?;
        let before = next.administrative_signatures.len();
        next.enrollment_epoch = Epoch(next.enrollment_epoch.0.checked_add(1).ok_or_else(|| OicError::internal("enrollment epoch exhausted"))?);
        next.administrative_signatures.clear();
        let mut entries = vec![DiffEntry {
            path: "administrative_signatures".into(),
            before: Some(format!("{before} signatures")),
            after: Some(format!("at least {} signatures", request.min_signatures)),
            widens: false,
        }];
        for destination in self.destinations()? {
            if !next.destinations.insert(destination_hash(&destination)?) {
                continue;
            }
            for old in self.destination_versions(&destination.destination_id)? {
                if old.version < destination.version {
                    next.destinations.remove(&destination_hash(&old)?);
                }
            }
            entries.push(DiffEntry {
                path: format!("destinations[{}]", destination.destination_id),
                before: None,
                after: Some(format!("{} version {} at {}", destination.display_name, destination.version, destination.address_display)),
                widens: true,
            });
        }
        let diff = ConfigDiff::from_entries(entries);
        let hash = material_enrollment_hash(&next)?;
        // The hash names only the content, so the id also names the
        // requirement: a request asking for more signatures is its own
        // proposal, and an exact repeat returns the first.
        let round = domain_hash(domains::CONFIG_PROPOSAL, &("enrollment-resign", &hash, request.min_signatures))?;
        self.new_proposal_with_id(principal, crate::governance::proposal_id_for(&round), ConfigurationChange::Enrollment { enrollment: next, min_signatures: request.min_signatures }, hash, diff)
    }

    /// Put a re-signed enrollment in force and persist its proposal as
    /// `Active` in one store transaction, guarded as an asset activation is:
    /// a stop between the two can never leave the enrollment in force with
    /// its proposal pending. A repeat after a lost acknowledgement finds it
    /// in force and completes; one built on an enrollment that has since
    /// moved is rejected.
    pub(crate) fn activate_enrollment(&self, proposal: ConfigurationProposal, enrollment: &MaterialEnrollment, now: UnixSeconds) -> OicResult<ConfigurationProposal> {
        let _serial = crate::admin_roster::ROSTER_WRITES.lock();
        let mut signed = enrollment.clone();
        signed.administrative_signatures = proposal.signatures.clone();
        let active = ConfigurationProposal { state: ProposalState::Active { at: now, commit_sequence: None }, ..proposal.clone() };
        loop {
            let current = self.material_enrollment()?;
            if current == signed {
                return self.settle(proposal, active.state);
            }
            let mut base = current.clone();
            base.enrollment_epoch = enrollment.enrollment_epoch;
            // The destinations are the change itself (`propose_enrollment_resign`).
            base.destinations = enrollment.destinations.clone();
            base.administrative_signatures.clear();
            if current.enrollment_epoch.0.checked_add(1) != Some(enrollment.enrollment_epoch.0) || base != *enrollment {
                let reason = format!("the material enrollment moved to epoch {} after this proposal; propose again", current.enrollment_epoch.0);
                return self.settle(proposal, ProposalState::Rejected { reason });
            }
            let guards = match self.check_signer_quorums_for(&signed) {
                Ok(guards) => guards,
                Err(e) if e.code == ErrorCode::InvalidSignature => return self.settle(proposal, ProposalState::Rejected { reason: e.detail }),
                Err(e) => return Err(e),
            };
            let swap = ("proposal", proposal.proposal_id.as_str(), &proposal, &active);
            match self.store.replace_two(swap, (ENROLLMENT.0, ENROLLMENT.1, &current, &signed), &guards, |_: ConfigurationProposal| None) {
                Ok(()) => return Ok(active),
                // The proposal or the enrollment moved: decide again from
                // what is stored now.
                Err(e) if e.code == ErrorCode::Conflict => {
                    let stored: ConfigurationProposal = self.store.record("proposal", &proposal.proposal_id)?.ok_or_else(|| OicError::internal("enrollment proposal vanished"))?;
                    if stored != proposal {
                        return Ok(stored);
                    }
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// Install the deployment's admin-signed material enrollment, the one its
    /// signers load. Call it at every start with the provisioned enrollment;
    /// an enrollment at or below the stored epoch is ignored, so a newer one
    /// an asset proposal produced stays. Refuses (`InvalidSignature`) when
    /// the enrollment it keeps lacks the administrative quorum of the roster
    /// in force, and (`ScopeMismatch`) one for another institution or
    /// environment. A provisioned enrollment the roster no longer accepts is
    /// fine once a re-signed one is stored above it.
    pub fn install_material_enrollment(&self, enrollment: &MaterialEnrollment) -> OicResult<MaterialEnrollment> {
        let _serial = crate::admin_roster::ROSTER_WRITES.lock();
        let config = self.coordinator.authority().config();
        if enrollment.institution_id != config.institution_id || enrollment.environment_id != config.environment_id {
            return Err(OicError::scope("material enrollment belongs to another institution or environment"));
        }
        let kept = match self.store.material_enrollment()? {
            Some(stored) if stored.enrollment_epoch >= enrollment.enrollment_epoch => stored,
            _ => enrollment.clone(),
        };
        let roster = self.coordinator.authority().admin_roster()?;
        verify_material_enrollment_admin_signatures(&kept, &roster.admin_keys, roster.admin_quorum)?;
        self.store.advance_material_enrollment(&kept)
    }

    /// The newest admin-signed material enrollment
    /// (`GET /v1/material-enrollment`, `administer` on every vault through
    /// the route). Restart signers with it after an asset proposal activates.
    /// `UnsupportedCapability` before one is installed.
    pub fn material_enrollment(&self) -> OicResult<MaterialEnrollment> {
        self.store
            .material_enrollment()?
            .ok_or_else(|| OicError::unsupported("no material enrollment is installed; the stack installs it at start"))
    }

    /// Chain balances of every active asset on a wallet's network
    /// (`GET /v1/wallets/{id}/chain-balances`), read from the node now,
    /// requiring `read` on the wallet's vault. Journal holdings stay at
    /// `GET /v1/wallets/{id}/balances`; this view also covers a token the
    /// reconciler started watching only recently. `UnsupportedCapability`
    /// when no [`TokenDirectory`] serves the network.
    pub fn chain_balances(&self, principal: &ApiCredential, wallet_id: &ChainWalletId) -> OicResult<serde_json::Value> {
        let (wallet, _) = self.wallet(wallet_id)?;
        self.authorize(principal, &wallet.vault_id, Scope::Read)?;
        let directory = self.directory(&wallet.network_id)?;
        let mut balances = Vec::new();
        for e in self.asset_entries()? {
            if e.asset.network_id != wallet.network_id || e.state != "active" {
                continue;
            }
            let amount = directory.balance(&wallet.address, &e.asset.asset)?;
            balances.push(serde_json::json!({ "asset_id": e.asset.asset_id, "amount_base_units": amount }));
        }
        Ok(serde_json::json!({ "chain_wallet_id": wallet.chain_wallet_id, "network_id": wallet.network_id, "balances": balances }))
    }

    /// Put an activated asset proposal in force. In one store transaction it
    /// extends the stored enrollment to this proposal's signed one and
    /// records the asset, so the signers' asset set and the registry never
    /// disagree; then the reconciler journals the asset. A repeat after a
    /// lost acknowledgement finds the asset recorded by this proposal and
    /// completes; a proposal built on an enrollment that has since moved is
    /// rejected (propose the asset again), as is one whose token is already
    /// enrolled under another asset id, one whose asset the active policy
    /// would cover below the mainnet floor, and one a quorum of the signer
    /// administrators in force or of a scheduled signer trust configuration
    /// did not sign ([`Api::check_signer_quorums_for`]). The caller persists
    /// the returned state.
    pub(crate) fn activate_asset(&self, proposal: &ConfigurationProposal, asset: &Asset, enrollment: &MaterialEnrollment, now: UnixSeconds) -> OicResult<ProposalState> {
        let _serial = crate::admin_roster::ROSTER_WRITES.lock();
        let mut signed = enrollment.clone();
        signed.administrative_signatures = proposal.signatures.clone();
        let record = EnrolledAsset { asset: asset.clone(), proposal_id: proposal.proposal_id.clone() };
        loop {
            match self.store.record::<EnrolledAsset>("asset", asset.asset_id.as_str())? {
                Some(done) if done == record => break,
                Some(_) => return Ok(ProposalState::Rejected { reason: "another proposal enrolled this asset id".into() }),
                None => {}
            }
            let current = self.material_enrollment()?;
            if current.enrollment_epoch.0.checked_add(1) != Some(enrollment.enrollment_epoch.0) || !current.assets.is_subset(&enrollment.assets) {
                return Ok(ProposalState::Rejected { reason: format!("the material enrollment moved to epoch {} after this proposal; propose the asset again", current.enrollment_epoch.0) });
            }
            // Every activation replaces the enrollment in the same commit as
            // its asset record, so the records read after `current` are the
            // ones the conditional commit below is checked against.
            if let Some(existing) = self.enrolled_identity(&asset.network_id, &asset.asset)? {
                return Ok(ProposalState::Rejected { reason: format!("this token is already enrolled as {existing}") });
            }
            if let Some(active) = self.coordinator.authority().active_policy()? {
                if let Err(e) = self.check_mainnet_floor(&active, Some(asset)) {
                    return Ok(ProposalState::Rejected { reason: e.detail });
                }
            }
            // The signers' governance, and any configuration scheduled for
            // them, must accept it too; they are part of the transaction.
            let guards = match self.check_signer_quorums_for(&signed) {
                Ok(guards) => guards,
                Err(e) if e.code == ErrorCode::InvalidSignature => return Ok(ProposalState::Rejected { reason: e.detail }),
                Err(e) => return Err(e),
            };
            match self.store.replace_and_insert((ENROLLMENT.0, ENROLLMENT.1, &current, &signed), ("asset", asset.asset_id.as_str(), &record), &guards) {
                Ok(()) => break,
                // A concurrent writer moved one of them: look again.
                Err(e) if e.code == ErrorCode::Conflict => continue,
                Err(e) => return Err(e),
            }
        }
        self.reconciler.support_asset(asset)?;
        Ok(ProposalState::Active { at: now, commit_sequence: None })
    }

    /// Propose enrolling the key epoch an active recovery-ceremony proposal
    /// produced (`POST /v1/recovery-ceremonies/{id}/enrollment`), requiring
    /// `recover` on every vault with a wallet on the key. Not audited; never
    /// use with real funds.
    ///
    /// Reads the completed ceremony `recovery-{id}` from the signer cores
    /// and proposes the next material enrollment with the new descriptor's
    /// hash in place of the retired one, and likewise for each enrolled
    /// super wallet user key on it (`user_key_descriptor` at the new epoch)
    /// and every wallet on those keys. Signer cores retire the old shares
    /// as the ceremony completes, so the key cannot sign again until this
    /// activates; it narrows (applies at quorum) unless the ceremony added
    /// participants or lowered the threshold. Activation records the epoch
    /// in the API only: the signer cores sign at it once each takes the
    /// signed enrollment (`advance_material_enrollment`). Refusals: no signer cores
    /// (`UnsupportedCapability`); `id` is not an active recovery-ceremony
    /// proposal (`InvalidRequest`); the ceremony still runs (`Conflict`) or
    /// aborted (`SessionRejected`); its descriptor is not a newer epoch of
    /// the same group key (`InvalidRequest`, which covers a FROST repair,
    /// whose descriptor stays enrolled).
    pub fn propose_key_enrollment(&self, principal: &ApiCredential, id: &str) -> OicResult<ConfigurationProposal> {
        let runner = self.ceremonies.as_ref().ok_or_else(|| OicError::unsupported("this API runs no signer cores"))?;
        let proposal: ConfigurationProposal = self.store.record("proposal", id)?.ok_or_else(|| OicError::new(ErrorCode::NotFound, "configuration proposal"))?;
        let (ConfigurationChange::RecoveryCeremony { ceremony }, ProposalState::Active { .. }) = (&proposal.change, &proposal.state) else {
            return Err(OicError::invalid_request("only an active recovery-ceremony proposal produces a key to enroll"));
        };
        for vault in &self.key_vaults(&ceremony.key_id)? {
            self.authorize(principal, vault, Scope::Recover)?;
        }
        let old = self.key(&ceremony.key_id)?;
        let ceremony_id = oic_domain_types::SigningSessionId::unchecked(format!("recovery-{id}"));
        // The core answers by ceremony id, from its durable record once the
        // status is swept, so another ceremony's output (even at the same
        // epoch) is never enrolled under this proposal.
        let key = runner.completed(&ceremony_id)?.ok_or_else(|| OicError::new(ErrorCode::Conflict, "the ceremony is still running"))?;
        if key.key_id != old.key_id || key.public_key != old.public_key || key.key_epoch <= old.key_epoch {
            return Err(OicError::invalid_request("the ceremony produced no newer epoch of the enrolled key"));
        }
        let mut next = self.material_enrollment()?;
        next.enrollment_epoch = Epoch(next.enrollment_epoch.0.checked_add(1).ok_or_else(|| OicError::internal("enrollment epoch exhausted"))?);
        // The super wallet user keys on the network key move with it: the
        // signer cores reload them at the new epoch as the ceremony installs.
        let mut moves = vec![(old.clone(), key.clone())];
        for user in self.user_keys_on(&key.key_id)? {
            if user.key_epoch == old.key_epoch && next.keys.contains(&key_descriptor_hash(&user)?) {
                let moved = moved_user_key(&user, &key)?;
                moves.push((user, moved));
            }
        }
        // Each wallet with the key it was enrolled on: only a wallet on the
        // same key ID and group public key moves with the refresh.
        let wallets = self.wallets()?.into_iter().map(|w| Ok((self.wallet(&w.chain_wallet_id)?.1.public_key, w))).collect::<OicResult<Vec<_>>>()?;
        for (from, to) in &moves {
            next.keys.remove(&key_descriptor_hash(from)?);
            next.keys.insert(key_descriptor_hash(to)?);
            // Wallets on the key sign at its new epoch from activation on, so
            // their enrolled hashes (which bind the key epoch) move with it.
            for (_, wallet) in wallets.iter().filter(|(public_key, w)| w.key_id == to.key_id && *public_key == to.public_key) {
                if next.wallets.remove(&chain_wallet_hash(&ChainWallet { key_epoch: from.key_epoch, ..wallet.clone() })?) {
                    next.wallets.insert(chain_wallet_hash(&ChainWallet { key_epoch: to.key_epoch, ..wallet.clone() })?);
                }
            }
        }
        next.administrative_signatures.clear();
        let widens = !key.participants.iter().all(|p| old.participants.contains(p)) || key.threshold < old.threshold;
        let diff = ConfigDiff {
            entries: moves
                .iter()
                .map(|(from, to)| DiffEntry {
                    path: format!("keys[{}].epoch", to.key_id),
                    before: Some(format!("{} ({}-of-{})", from.key_epoch.0, from.threshold, from.participants.len())),
                    after: Some(format!("{} ({}-of-{})", to.key_epoch.0, to.threshold, to.participants.len())),
                    widens,
                })
                .collect(),
            direction: if widens { ChangeDirection::Widening } else { ChangeDirection::Narrowing },
        };
        let hash = material_enrollment_hash(&next)?;
        self.new_proposal(principal, ConfigurationChange::KeyEnrollment { key: Box::new(key), enrollment: next, ceremony_id }, hash, diff)
    }

    /// Put an activated key-enrollment proposal in force: in one store
    /// transaction, extend the stored enrollment to its signed one and
    /// record the new key epoch, which wallets on the key then sign with.
    /// A repeat after a lost acknowledgement completes; a proposal built on
    /// an enrollment that has since moved, or superseded by a newer epoch,
    /// is rejected. The caller persists the returned state.
    pub(crate) fn activate_key(
        &self,
        proposal: &ConfigurationProposal,
        key: &KeyDescriptor,
        enrollment: &MaterialEnrollment,
        ceremony_id: &oic_domain_types::SigningSessionId,
        now: UnixSeconds,
    ) -> OicResult<ProposalState> {
        let mut signed = enrollment.clone();
        signed.administrative_signatures = proposal.signatures.clone();
        let record_id = format!("{}@{}", key.key_id, key.key_epoch.0);
        // A repeat after the record was committed (a lost acknowledgement):
        // the stored record decides, before the current user set, which a
        // later enrollment may have moved on.
        if let Some(done) = self.store.record::<EnrolledKey>("key", &record_id)? {
            return Ok(if done.proposal_id == proposal.proposal_id && done.key == *key {
                ProposalState::Active { at: now, commit_sequence: None }
            } else {
                ProposalState::Rejected { reason: "another proposal enrolled this key epoch".into() }
            });
        }
        // The signer cores must still hold the share set the ceremony
        // produced: they answer by ceremony id only while they do, so an
        // epoch a later refresh or repair replaced is not enrolled. An
        // unreachable core is an error to retry, not a rejection.
        let runner = self.ceremonies.as_ref().ok_or_else(|| OicError::unsupported("this API runs no signer cores"))?;
        match runner.completed(ceremony_id) {
            Ok(Some(held)) if held == *key => {}
            Ok(_) => return Ok(ProposalState::Rejected { reason: "the signer cores no longer hold this key epoch".into() }),
            Err(e) if matches!(e.code, ErrorCode::NotFound | ErrorCode::SessionRejected) => {
                return Ok(ProposalState::Rejected { reason: "the signer cores no longer hold this key epoch".into() });
            }
            Err(e) => return Err(e),
        }
        // The enrolled user keys on the network key, at its new epoch (a
        // repeat finds them there already). One still enrolled at the
        // retired epoch was enrolled after this proposal and would stop
        // signing, so the proposal is rejected.
        let mut users = Vec::new();
        for user in self.user_keys_on(&key.key_id)?.into_iter().filter(|u| u.key_epoch <= key.key_epoch) {
            let moved = moved_user_key(&user, key)?;
            if enrollment.keys.contains(&key_descriptor_hash(&moved)?) {
                users.push(moved);
            } else if enrollment.keys.contains(&key_descriptor_hash(&user)?) {
                return Ok(ProposalState::Rejected { reason: format!("user key {} is still at epoch {} in this enrollment; propose the key again", user.key_id, user.key_epoch.0) });
            }
        }
        let record = EnrolledKey { key: key.clone(), users, proposal_id: proposal.proposal_id.clone() };
        // Whether this proposal's record is committed: a concurrent
        // activation of the same proposal may commit it between this
        // request's reads, which then see the epochs it moved.
        let committed = || -> OicResult<bool> {
            Ok(self.store.record::<EnrolledKey>("key", &record_id)?.is_some_and(|done| done.proposal_id == proposal.proposal_id && done.key == *key))
        };
        loop {
            match self.store.record::<EnrolledKey>("key", &record_id)? {
                Some(done) if done == record => break,
                Some(_) => return Ok(ProposalState::Rejected { reason: "another proposal enrolled this key epoch".into() }),
                None => {}
            }
            if self.key(&key.key_id)?.key_epoch >= key.key_epoch {
                if committed()? {
                    break;
                }
                return Ok(ProposalState::Rejected { reason: "a newer epoch of this key is enrolled".into() });
            }
            let current = self.material_enrollment()?;
            if current.enrollment_epoch.0.checked_add(1) != Some(enrollment.enrollment_epoch.0) {
                if committed()? {
                    break;
                }
                return Ok(ProposalState::Rejected { reason: format!("the material enrollment moved to epoch {} after this proposal; propose the key again", current.enrollment_epoch.0) });
            }
            // The signers' governance, and any configuration scheduled for
            // them, must accept it too; they are part of the transaction.
            let guards = match self.check_signer_quorums_for(&signed) {
                Ok(guards) => guards,
                Err(e) if e.code == ErrorCode::InvalidSignature => return Ok(ProposalState::Rejected { reason: e.detail }),
                Err(e) => return Err(e),
            };
            match self.store.replace_and_insert((ENROLLMENT.0, ENROLLMENT.1, &current, &signed), ("key", &record_id, &record), &guards) {
                Ok(()) => break,
                Err(e) if e.code == ErrorCode::Conflict => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(ProposalState::Active { at: now, commit_sequence: None })
    }

    /// The super wallet user keys on network key `network`, each at its
    /// newest enrolled epoch: from the catalog and from enrolled wallets.
    pub(crate) fn user_keys_on(&self, network: &KeyId) -> OicResult<Vec<KeyDescriptor>> {
        let mut out: BTreeMap<KeyId, KeyDescriptor> = BTreeMap::new();
        let enrolled = self.store.records::<EnrolledWallet>("wallet")?.into_iter().map(|e| e.key);
        for user in self.catalog.keys.values().cloned().chain(enrolled) {
            if oic_crypto_provider::user_key_network(&user).as_ref() == Some(network) && !out.contains_key(&user.key_id) {
                out.insert(user.key_id.clone(), self.newest_epoch(user)?);
            }
        }
        Ok(out.into_values().collect())
    }

    /// Refuse (`PolicyDenied`) `bundle` when it is weaker than the mainnet
    /// floor for this deployment's mainnet assets, plus `adding` when it is
    /// on a mainnet network. While any mainnet network is configured, an
    /// asset id a rule names that this deployment does not know counts as a
    /// mainnet asset, so a weak rule cannot wait for its token to be enrolled.
    pub(crate) fn check_mainnet_floor(&self, bundle: &PolicyBundle, adding: Option<&Asset>) -> OicResult<()> {
        if self.catalog.mainnet_networks.is_empty() {
            return Ok(());
        }
        let entries = self.asset_entries()?;
        let mut mainnet: Vec<AssetId> = entries.iter().filter(|e| self.catalog.mainnet_networks.contains(&e.asset.network_id)).map(|e| e.asset.asset_id.clone()).collect();
        mainnet.extend(adding.filter(|a| self.catalog.mainnet_networks.contains(&a.network_id)).map(|a| a.asset_id.clone()));
        mainnet.extend(bundle.rules.iter().flat_map(|r| &r.assets).filter(|id| !entries.iter().any(|e| &e.asset.asset_id == *id) && adding.is_none_or(|a| &a.asset_id != *id)).cloned());
        let weaker = oic_policy_kernel::mainnet_floor_violations(bundle, &mainnet);
        if weaker.is_empty() {
            Ok(())
        } else {
            Err(OicError::policy_denied(format!("policy is weaker than the mainnet floor: {}", weaker.join("; "))))
        }
    }

    fn directory(&self, network: &NetworkId) -> OicResult<Arc<dyn TokenDirectory>> {
        self.tokens.get(network).cloned().ok_or_else(|| OicError::unsupported(format!("no token directory serves {network}")))
    }

    fn enrolled_identity(&self, network: &NetworkId, kind: &AssetKind) -> OicResult<Option<AssetId>> {
        Ok(self
            .asset_entries()?
            .into_iter()
            .find(|e| e.state == "active" && &e.asset.network_id == network && &e.asset.asset == kind)
            .map(|e| e.asset.asset_id))
    }

    pub(crate) fn asset_entries(&self) -> OicResult<Vec<AssetEntry>> {
        let mut out: BTreeMap<AssetId, AssetEntry> = self
            .catalog
            .assets
            .values()
            .map(|a| (a.asset_id.clone(), AssetEntry { asset: a.clone(), state: "active".into(), proposal_id: None }))
            .collect();
        for e in self.store.records::<EnrolledAsset>("asset")? {
            out.entry(e.asset.asset_id.clone()).or_insert(AssetEntry { asset: e.asset, state: "active".into(), proposal_id: Some(e.proposal_id) });
        }
        for p in self.store.records::<ConfigurationProposal>("proposal")? {
            if let (ConfigurationChange::Asset { asset, .. }, ProposalState::PendingApprovals | ProposalState::Scheduled { .. }) = (&p.change, &p.state) {
                out.entry(asset.asset_id.clone()).or_insert(AssetEntry { asset: asset.clone(), state: "pending".into(), proposal_id: Some(p.proposal_id.clone()) });
            }
        }
        Ok(out.into_values().collect())
    }

    fn authorize_any_vault(&self, principal: &ApiCredential, scope: Scope) -> OicResult<()> {
        let vaults = self.vaults()?;
        if vaults.keys().any(|v| self.authorize(principal, v, scope).is_ok()) {
            Ok(())
        } else {
            Err(OicError::scope("no vault access"))
        }
    }
}

/// `user` (a super wallet user key) at `network`'s epoch, as the signer
/// reloads it after a refresh or repair of `network`.
pub(crate) fn moved_user_key(user: &KeyDescriptor, network: &KeyDescriptor) -> OicResult<KeyDescriptor> {
    oic_crypto_provider::user_key_descriptor(network, &oic_crypto_provider::UserKeyId::parse(&user.key_id)?, user.public_key.clone())
}
