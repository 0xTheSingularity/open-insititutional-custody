//! Administrator-signed re-anchor of a chain scan.
//!
//! A wallet that was stopped for longer than its endpoint keeps history
//! cannot resume: the scan refuses blocks it can no longer verify. The only
//! way on is for the administrator quorum to sign that the scan restarts at a
//! recent finalized block ([`ScanReanchor`]). The journal is not rewritten:
//! money that moved in the skipped range shows as a reconciliation
//! difference, spendable only after the usual signed journal correction.
//!
//! How to use: `POST /v1/reconciliation/reanchor`, then collect the quorum on
//! the returned proposal. Nothing calls this automatically.

use crate::*;
use oic_canonical_encoding::domain_hash;
use oic_domain_types::*;
use oic_authorization_state::{AuthorityStore, ChangeDirection, ConfigDiff, DiffEntry, ReservationState};
use serde::{Deserialize, Serialize};

/// Chain access for one profile whose scan can be re-anchored.
pub trait ScanMover: Send + Sync {
    /// The endpoint's genesis hash; an error when it is not this profile's network.
    fn genesis(&self) -> OicResult<Bytes>;
    /// A finalized block recent enough to be verified as real.
    fn recent(&self) -> OicResult<StateReference>;
    /// Refuses unless the block at `at.height` is finalized, has `at.hash`,
    /// and that hash is verifiably a real, recent one.
    fn verify(&self, at: &StateReference) -> OicResult<()>;
    /// The on-chain balance at `at`.
    fn balance(&self, at: &StateReference, address: &Bytes, asset: &AssetKind) -> OicResult<Amount>;
    /// Run `commit` with scanning stopped and, when it succeeds, restart the
    /// scan after `at`.
    fn restart_at(&self, at: &StateReference, commit: &mut dyn FnMut() -> OicResult<()>) -> OicResult<()>;
}

/// One wallet's holdings of one asset when a re-anchor was proposed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReanchorBalance {
    /// Custody wallet.
    pub chain_wallet_id: ChainWalletId,
    /// Its address.
    pub address: Bytes,
    /// Watched asset.
    pub asset_id: AssetId,
    /// Balance on chain at the new anchor.
    pub chain_balance: Amount,
    /// Balance the journal holds; all that stays spendable.
    pub journal_balance: Amount,
}

/// Exactly what administrators sign to move a scan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanReanchor {
    /// Institution of this install.
    pub institution_id: InstitutionId,
    /// Environment of this install.
    pub environment_id: EnvironmentId,
    /// Profile whose scan moves.
    pub chain_profile_id: ChainProfileId,
    /// Genesis hash the endpoint reported.
    pub genesis_hash: Bytes,
    /// Scan anchor being replaced, when the profile had one.
    pub old_anchor: Option<(u64, Bytes)>,
    /// Last block scanned; nothing after it up to the new anchor will be.
    pub last_scanned: (u64, Bytes),
    /// Block the scan restarts after.
    pub new_anchor: (u64, Bytes),
    /// Every watched wallet and asset.
    pub balances: Vec<ReanchorBalance>,
    /// Why, as the proposer stated it.
    pub reason: String,
}

impl ScanReanchor {
    /// The hash administrators sign.
    pub fn hash(&self) -> OicResult<Hash32> {
        domain_hash(domains::CONFIG_PROPOSAL, &("scan-reanchor", self))
    }
}

/// Body of `POST /v1/reconciliation/reanchor`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReanchorRequest {
    /// Profile whose scan is stuck.
    pub chain_profile_id: ChainProfileId,
    /// Why history is being skipped.
    pub reason: String,
}

impl<S: AuthorityStore> Api<S> {
    /// Propose restarting a profile's scan at a recent finalized block
    /// (`POST /v1/reconciliation/reanchor`, administer on every vault).
    /// Nothing moves until the administrator quorum approves the proposal.
    pub fn propose_reanchor(&self, principal: &ApiCredential, request: ReanchorRequest) -> OicResult<ConfigurationProposal> {
        self.authorize_institution(principal, Scope::Administer)?;
        if request.reason.trim().is_empty() {
            return Err(OicError::invalid_request("a re-anchor needs a reason"));
        }
        self.refuse_in_flight()?;
        let mover = self.scan_mover(&request.chain_profile_id)?;
        let genesis_hash = mover.genesis()?;
        let at = mover.recent()?;
        mover.verify(&at)?;
        let export = self.reconciler.export()?;
        let profile = request.chain_profile_id;
        let last_scanned = export
            .scanned_blocks
            .get(&profile)
            .and_then(|b| b.last_key_value())
            .map(|(h, hash)| (*h, hash.clone()))
            .ok_or_else(|| OicError::invalid_request("this profile has not been scanned; there is nothing to move"))?;
        if at.height <= last_scanned.0 {
            return Err(OicError::invalid_request("the finalized block is not past what was already scanned"));
        }
        let config = self.coordinator.authority().config();
        let reanchor = ScanReanchor {
            institution_id: config.institution_id.clone(),
            environment_id: config.environment_id.clone(),
            old_anchor: export.anchors.get(&profile).cloned(),
            balances: self.reanchor_balances(mover.as_ref(), &profile, &at)?,
            chain_profile_id: profile,
            genesis_hash,
            last_scanned,
            new_anchor: (at.height, at.hash),
            reason: request.reason,
        };
        let entry = |path: &str, before: Option<String>, after: String| DiffEntry { path: path.into(), before, after: Some(after), widens: false };
        let mut entries = vec![entry(
            "scan.anchor",
            reanchor.old_anchor.as_ref().map(|(h, _)| h.to_string()),
            reanchor.new_anchor.0.to_string(),
        )];
        entries.extend(reanchor.balances.iter().map(|b| {
            entry(&format!("balance.{}.{}", b.chain_wallet_id, b.asset_id), Some(format!("journal {}", b.journal_balance)), format!("chain {}", b.chain_balance))
        }));
        // Narrowing: it grants no capability (spendable funds do not change),
        // and the anchor's hash would age out during an expansion delay.
        let diff = ConfigDiff { entries, direction: ChangeDirection::Narrowing };
        let hash = reanchor.hash()?;
        self.new_proposal(principal, ConfigurationChange::Reanchor { reanchor: Box::new(reanchor) }, hash, diff)
    }

    fn scan_mover(&self, profile: &ChainProfileId) -> OicResult<std::sync::Arc<dyn ScanMover>> {
        self.scan_movers
            .get(profile)
            .cloned()
            .ok_or_else(|| OicError::new(ErrorCode::UnsupportedCapability, "this chain profile's scan cannot be re-anchored"))
    }

    fn reanchor_balances(&self, mover: &dyn ScanMover, profile: &ChainProfileId, at: &StateReference) -> OicResult<Vec<ReanchorBalance>> {
        let export = self.reconciler.export()?;
        let mut balances = Vec::new();
        for e in export.enrollments.values().filter(|e| &e.address.chain_profile_id == profile) {
            let Some(wallet) = &e.address.chain_wallet_id else { continue };
            for asset_id in &e.address.supported_assets {
                let asset = export.assets.get(asset_id).ok_or_else(|| OicError::internal("enrolled asset is unknown"))?;
                balances.push(ReanchorBalance {
                    chain_wallet_id: wallet.clone(),
                    address: e.address.address.clone(),
                    asset_id: asset_id.clone(),
                    chain_balance: mover.balance(at, &e.address.address, &asset.asset)?,
                    journal_balance: self.reconciler.holdings(wallet, asset_id, Amount::ZERO)?.settled,
                });
            }
        }
        Ok(balances)
    }

    /// A reservation still held or released means a signature exists or is
    /// being made; its movement must settle before history may be skipped.
    /// An aborted reservation never released one.
    fn refuse_in_flight(&self) -> OicResult<()> {
        let open = self.coordinator.authority().store().read(|s| {
            s.reservations
                .values()
                .filter(|r| matches!(r.state, ReservationState::Reserved | ReservationState::Released { .. }))
                .map(|r| r.intent_id.to_string())
                .collect::<Vec<_>>()
        })?;
        if open.is_empty() {
            Ok(())
        } else {
            Err(OicError::resource_conflict(format!("operations are signing or awaiting finality: {}", open.join(", "))))
        }
    }

    /// Re-check everything the administrators signed and move the scan.
    /// Called with the quorum already verified. A state that differs from
    /// the signed one rejects the proposal; an endpoint or in-flight
    /// failure leaves it to be activated again.
    pub(crate) fn activate_reanchor(&self, signed: &ScanReanchor, now: UnixSeconds) -> OicResult<ProposalState> {
        let rejected = |reason: &str| Ok(ProposalState::Rejected { reason: format!("{reason}; propose the re-anchor again") });
        let profile = &signed.chain_profile_id;
        let config = self.coordinator.authority().config();
        if signed.institution_id != config.institution_id || signed.environment_id != config.environment_id {
            return rejected("signed for another install");
        }
        let mover = self.scan_mover(profile)?;
        // No submit is between its funds check and its reservation.
        let mut wallets: Vec<&ChainWalletId> = signed.balances.iter().map(|b| &b.chain_wallet_id).collect();
        wallets.sort();
        wallets.dedup();
        let locks = wallets.iter().map(|w| self.wallet_locks.get(w)).collect::<OicResult<Vec<_>>>()?;
        let _held = locks.iter().map(|l| l.lock().map_err(|_| OicError::internal("wallet lock poisoned"))).collect::<OicResult<Vec<_>>>()?;
        let export = self.reconciler.export()?;
        // Applied before a crash could record the proposal as active.
        if export.anchors.get(profile) == Some(&signed.new_anchor) {
            return Ok(ProposalState::Active { at: now, commit_sequence: None });
        }
        self.refuse_in_flight()?;
        if mover.genesis()? != signed.genesis_hash {
            return rejected("the endpoint is another network");
        }
        let at = StateReference { height: signed.new_anchor.0, hash: signed.new_anchor.1.clone(), commitment: "finalized".into() };
        mover.verify(&at)?;
        if export.anchors.get(profile) != signed.old_anchor.as_ref() {
            return rejected("the scan anchor changed");
        }
        if self.reanchor_balances(mover.as_ref(), profile, &mover.recent()?)? != signed.balances {
            return rejected("a balance changed since this was signed");
        }
        let moved = mover.restart_at(&at, &mut || self.reconciler.reanchor(profile, signed.last_scanned.clone(), signed.new_anchor.clone(), now));
        match moved {
            Ok(()) => Ok(ProposalState::Active { at: now, commit_sequence: None }),
            Err(e) if e.code == ErrorCode::StaleEvidence => rejected(&e.detail),
            Err(e) => Err(e),
        }
    }
}
