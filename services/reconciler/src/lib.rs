//! # oic-service-reconciler
//!
//! RFC 0002 operational records. This service observes and proposes; it has
//! no chain keys and no signing entry point. Availability is not policy allowance.
//!
//! How to use it: open an [`OperationsStore`] (`open(path)` for a file,
//! `memory()` in tests) and a [`Reconciler`] over it with the service's
//! event-signing key. [`Reconciler::enroll`] and [`Reconciler::activate`]
//! each deposit address, then call [`Reconciler::sync`] with a
//! [`BlockSource`] (a simulator source from this crate or an
//! `oic-service-chain-rpc` client) to index movements into the journal.
//! [`Reconciler::link_operation`] ties a broadcast transaction to its
//! operation family. [`Reconciler::reconcile`] compares the journal with
//! on-chain balances at a finalized checkpoint; a difference opens a case
//! that only [`Reconciler::resolve_difference`] with an administrative
//! quorum closes. A detected gap is repaired with [`Reconciler::backfill`].
//!
//! Tests: `tests/money_loop.rs` (EVM, Solana SPL, gas funding and sweeps,
//! reorgs, missed effects, quarantine, store fencing), `tests/bitcoin_xrpl.rs`
//! and `tests/cosmos_move.rs`.
mod source;
mod store;
mod workflow;
pub use source::*;
pub use store::{Enrollment, OperationsExport, OperationsStore, SEALED_OPERATIONS_SNAPSHOT_PURPOSE, verify_signature};

use ed25519_dalek::{Signer as _, SigningKey};
use oic_adapter_api::ChainProfile;
use oic_authorization_state::AuthorityStore;
use oic_canonical_encoding::domain_hash;
use oic_domain_types::*;
use std::{collections::BTreeMap, sync::Arc};
use store::{MovementRecord, StoredEffectKind};

/// An administrator-authorized journal entry that closes one reconciliation
/// difference case.
///
/// Build it to match the case's checkpoint difference exactly, have the
/// administrative quorum sign [`JournalCorrection::hash`], and pass both to
/// [`Reconciler::resolve_difference`] (over HTTP:
/// `POST /v1/reconciliation/corrections`). Shown by
/// `tests/money_loop.rs::unknown_token_is_quarantined_and_differences_need_unique_admin_quorum`.
/// Version of the allowance log parsing in `oic_adapter_evm::evidence::parse_approval_log`
/// that an EVM profile's indexed history must have been scanned with: 1
/// adds Permit2 `Approval`, `Permit` and `Lockdown`. A profile indexed with
/// an older version is rescanned from genesis by the next `sync`, and its
/// allowance queries are `StaleEvidence` until then.
pub const ALLOWANCE_INDEX_VERSION: u32 = 1;

/// The allowance pairs an owner's indexed logs ever named, from
/// [`Reconciler::allowance_pairs`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AllowancePairs {
    /// Last scanned block height; the set is complete only up to it.
    pub as_of_height: u64,
    /// Hash of that block.
    pub as_of_hash: Bytes,
    /// Sorted by `(token, spender, permit2)`.
    pub pairs: Vec<AllowancePair>,
}

/// One `(token, spender, permit2)` an owner's indexed logs named.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AllowancePair {
    /// Contract that emitted the log (20 bytes); for Permit2 pairs, the token.
    pub token: Bytes,
    /// Spender the log named (20 bytes).
    pub spender: Bytes,
    /// Named by a Permit2 log, not a token `Approval`.
    pub permit2: bool,
    /// The value the last such log set, 32 bytes; zero after a revocation.
    pub last_logged: Bytes,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct JournalCorrection {
    /// Must be the reconciler's institution.
    pub institution_id: InstitutionId,
    /// Must be the reconciler's environment.
    pub environment_id: EnvironmentId,
    /// The open difference case it resolves.
    pub case_id: CaseId,
    /// The checkpoint whose difference it posts.
    pub checkpoint_id: CheckpointId,
    /// The wallet whose holdings it adjusts.
    pub chain_wallet_id: ChainWalletId,
    /// The asset it adjusts.
    pub asset_id: AssetId,
    /// Credit or debit.
    pub side: EntrySide,
    /// Exactly the checkpoint difference, in base units.
    pub amount: Amount,
    /// Why, recorded with the entry.
    pub reason: String,
}

impl JournalCorrection {
    /// Return the domain-separated hash administrators sign to authorize this
    /// exact correction. Canonical encoding errors propagate.
    pub fn hash(&self) -> OicResult<Hash32> {
        domain_hash(domains::CONFIG_PROPOSAL, &("journal-correction", self))
    }
}

/// The reconciler service: indexes chain movements into a signed journal,
/// publishes lifecycle events and checkpoints, and opens cases for
/// differences. Open it with [`Reconciler::open`]; see the crate docs.
pub struct Reconciler {
    pub(crate) store: Arc<OperationsStore>,
    pub(crate) institution: InstitutionId,
    pub(crate) environment: EnvironmentId,
    pub(crate) key_id: KeyId,
    pub(crate) key: SigningKey,
}

impl Reconciler {
    /// Verify stored journal, event, and checkpoint evidence with the service key,
    /// then bind an unscoped store to this institution and environment.
    /// Returns `ScopeMismatch` for a different stored binding; integrity,
    /// signature, and store errors propagate. The supplied key signs future
    /// operational events and checkpoints.
    pub fn open(
        store: Arc<OperationsStore>,
        institution: InstitutionId,
        environment: EnvironmentId,
        key_id: KeyId,
        key: SigningKey,
    ) -> OicResult<Self> {
        let data = store.export()?;
        data.verify(&key.verifying_key())?;
        store.transact(|s| {
            if s.institution_id
                .as_ref()
                .is_some_and(|id| id != &institution)
                || s.environment_id
                    .as_ref()
                    .is_some_and(|id| id != &environment)
            {
                return Err(OicError::scope(
                    "operations store belongs to another institution/environment",
                ));
            }
            s.institution_id = Some(institution.clone());
            s.environment_id = Some(environment.clone());
            Ok(())
        })?;
        Ok(Self {
            store,
            institution,
            environment,
            key_id,
            key,
        })
    }

    /// Return a snapshot of operational records, propagating store recovery errors.
    pub fn export(&self) -> OicResult<OperationsExport> {
        self.store.export()
    }

    /// Trusted domain-local enrollment, not a custody activation shortcut.
    /// Callers must commit independent key/recovery/monitoring evidence before
    /// `activate`. Signer verification remains the authority over chain output.
    ///
    /// New addresses start inactive. `dust_threshold` is in each supported
    /// asset's base units; inbound amounts strictly below it are quarantined at
    /// acceptance. Rejects scope or asset mismatches and conflicting address,
    /// wallet, or asset identities. A retry under an existing ID is idempotent
    /// only when every operational field matches, including the vault, network,
    /// profile, custody, routing reference, and dust threshold; any difference
    /// is a conflict rather than a silent no-op. Store errors propagate.
    pub fn enroll(
        &self,
        mut address: DepositAddress,
        assets: &[Asset],
        dust_threshold: Amount,
    ) -> OicResult<()> {
        if address.institution_id != self.institution || address.environment_id != self.environment
        {
            return Err(OicError::scope("deposit enrollment scope"));
        }
        if (address.custody == AddressCustody::Controlled) != address.chain_wallet_id.is_some() {
            return Err(OicError::invalid_request(
                "watch-only addresses cannot claim a controlled wallet",
            ));
        }
        if assets.iter().any(|a| a.network_id != address.network_id)
            || address
                .supported_assets
                .iter()
                .any(|id| !assets.iter().any(|a| &a.asset_id == id))
        {
            return Err(OicError::scope("asset/network enrollment mismatch"));
        }
        address.state = DepositAddressState::Inactive;
        self.store.transact(|s| {
            if let Some(old) = s.enrollments.get(&address.deposit_address_id) {
                // A retry is idempotent only when nothing operational changed;
                // a differing configuration must never silently keep the old one.
                if old.address.address == address.address
                    && old.address.address_display == address.address_display
                    && old.address.chain_wallet_id == address.chain_wallet_id
                    // Restarts re-enroll from provisioning, which predates
                    // tokens added later by `support_asset`: a stored set that
                    // contains every requested asset is the same enrollment.
                    && address.supported_assets.iter().all(|a| old.address.supported_assets.contains(a))
                    && old.address.vault_id == address.vault_id
                    && old.address.chain_profile_id == address.chain_profile_id
                    && old.address.network_id == address.network_id
                    && old.address.custody == address.custody
                    && old.address.routing_reference == address.routing_reference
                    && old.dust_threshold == dust_threshold
                {
                    return Ok(());
                }
                return Err(OicError::resource_conflict(
                    "enrollment configuration is immutable under an existing identity",
                ));
            }
            // Addresses are unique per network; a controlled wallet identity is
            // unique across every network so journal postings cannot pick the
            // wrong enrollment by iteration order.
            if s.enrollments.values().any(|e| {
                e.address.network_id == address.network_id && e.address.address == address.address
                    || address.chain_wallet_id.is_some()
                        && e.address.chain_wallet_id == address.chain_wallet_id
            }) {
                return Err(OicError::resource_conflict(
                    "address or wallet already enrolled",
                ));
            }
            for a in assets {
                if s.assets.get(&a.asset_id).is_some_and(|old| old != a)
                    || s.assets.values().any(|old| {
                        old.asset_id != a.asset_id
                            && old.network_id == a.network_id
                            && old.asset == a.asset
                    })
                {
                    return Err(OicError::resource_conflict(
                        "asset identity is immutable and unique",
                    ));
                }
                s.assets.insert(a.asset_id.clone(), a.clone());
            }
            let id = address.deposit_address_id.clone();
            s.enrollments.insert(
                id.clone(),
                Enrollment {
                    address,
                    activation: AddressActivation::new(id),
                    dust_threshold,
                },
            );
            Ok(())
        })
    }

    /// Watch and journal a token added after enrollment: register `asset`
    /// and add it to `supported_assets` of every controlled wallet enrolled
    /// on its network, so later movements post to the journal instead of
    /// opening `UnknownAsset` cases. Call it only after the administrative
    /// quorum enrolled the asset (the API does so when an asset proposal
    /// activates). Idempotent; returns the wallets that now support it.
    /// Refuses (`ResourceConflict`) a different asset under the same id, or
    /// the same chain identity under another id. Movements observed before
    /// this call keep their cases, and a balance held before it shows as a
    /// checkpoint difference until a signed correction posts it.
    ///
    /// Verify: `cargo test -p oic-service-reconciler support_asset`.
    pub fn support_asset(&self, asset: &Asset) -> OicResult<Vec<ChainWalletId>> {
        self.store.transact(|s| {
            if s.assets.get(&asset.asset_id).is_some_and(|old| old != asset)
                || s.assets.values().any(|old| old.asset_id != asset.asset_id && old.network_id == asset.network_id && old.asset == asset.asset)
            {
                return Err(OicError::resource_conflict("asset identity is immutable and unique"));
            }
            s.assets.insert(asset.asset_id.clone(), asset.clone());
            let mut wallets = Vec::new();
            for e in s.enrollments.values_mut() {
                if e.address.network_id != asset.network_id || e.address.custody != AddressCustody::Controlled {
                    continue;
                }
                if !e.address.supported_assets.contains(&asset.asset_id) {
                    e.address.supported_assets.push(asset.asset_id.clone());
                }
                wallets.extend(e.address.chain_wallet_id.clone());
            }
            Ok(wallets)
        })
    }

    /// Persist activation evidence and return active only when every step is
    /// present; partial evidence leaves the address inactive. Supplied steps need
    /// nonzero commitments and nonempty actors. Returns `NotFound` for an unknown
    /// address, `InvalidRequest` for invalid steps, or `ResourceConflict` for a
    /// retired address or changes to completed activation. Store errors propagate.
    pub fn activate(&self, activation: AddressActivation) -> OicResult<DepositAddressState> {
        self.store.transact(|s| {
            let e = s
                .enrollments
                .get_mut(&activation.deposit_address_id)
                .ok_or_else(|| OicError::new(ErrorCode::NotFound, "deposit address"))?;
            if e.address.state == DepositAddressState::Retired {
                return Err(OicError::resource_conflict("retired address"));
            }
            if [
                &activation.public_key_agreement,
                &activation.asset_network_configuration,
                &activation.recovery_metadata,
                &activation.monitoring_registration,
            ]
            .into_iter()
            .flatten()
            .any(|step| step.commitment == Hash32::ZERO || step.actor.is_empty())
            {
                return Err(OicError::invalid_request(
                    "activation needs nonempty commitments and actors",
                ));
            }
            if e.activation.is_complete() && e.activation != activation {
                return Err(OicError::resource_conflict(
                    "activation commitments are immutable",
                ));
            }
            e.address.state = if activation.is_complete() {
                DepositAddressState::Active
            } else {
                DepositAddressState::Inactive
            };
            e.activation = activation;
            Ok(e.address.state)
        })
    }

    /// Mark an enrolled address retired at `at` and retain its monitoring history.
    /// Returns `NotFound` for an unknown address; store errors propagate. Later
    /// retirement calls replace the retirement timestamp.
    pub fn retire(&self, id: &DepositAddressId, at: UnixSeconds) -> OicResult<()> {
        self.store.transact(|s| {
            let e = s
                .enrollments
                .get_mut(id)
                .ok_or_else(|| OicError::new(ErrorCode::NotFound, "deposit address"))?;
            e.address.state = DepositAddressState::Retired;
            e.address.retired_at = Some(at);
            Ok(())
        })
    }

    /// Bind a transaction to an operation before accepting its indexed effects.
    /// Repeating the same binding is allowed. A late link also attaches the
    /// family to canonical movements that were already observed but not yet
    /// accepted, so acceptance classifies them as the operation's own legs.
    /// Returns `ResourceConflict` if the transaction or an accepted movement is
    /// already associated differently; store errors propagate.
    pub fn link_operation(&self, tx: ChainTxId, family: OperationFamilyId) -> OicResult<()> {
        self.store.transact(|s| {
            if s.operations.get(&tx).is_some_and(|f| f != &family) {
                return Err(OicError::resource_conflict(
                    "transaction already bound to another operation",
                ));
            }
            if s.movements.values().any(|m| {
                m.movement.tx_id == tx
                    && m.movement.acceptance == MovementAcceptance::Accepted
                    && m.movement.operation_family_id.as_ref() != Some(&family)
            }) {
                return Err(OicError::resource_conflict(
                    "link issued operation before indexing finality",
                ));
            }
            for r in s.movements.values_mut().filter(|r| {
                r.movement.tx_id == tx
                    && r.movement.acceptance == MovementAcceptance::Observed
                    && r.movement.canonicality == Canonicality::Canonical
            }) {
                r.movement.operation_family_id = Some(family.clone());
            }
            s.operations.insert(tx, family);
            Ok(())
        })
    }

    /// Start a live chain profile's scan after the block at `height` with
    /// `hash`, instead of at genesis.
    ///
    /// How to use it: record the chain's head when the wallet keys are
    /// generated, before any funding, and anchor each profile once before its
    /// first [`Self::sync`]. Every later scan, rescan and backfill stays above
    /// the anchor, and the next block must name `hash` as its parent, so a
    /// source on another chain fails closed with `StaleEvidence`. Movements
    /// before the anchor are never observed: anchor only addresses that held
    /// nothing at that block. Repeating the same anchor is a no-op; another
    /// anchor, or one after scanning began, is `ResourceConflict`.
    ///
    /// Verify: `cargo test -p oic-service-reconciler --test bitcoin_xrpl anchored_scan_skips_history_and_refuses_a_foreign_anchor`.
    pub fn anchor(&self, chain_profile_id: &ChainProfileId, height: u64, hash: Bytes) -> OicResult<()> {
        self.store.transact(|s| {
            match s.anchors.get(chain_profile_id) {
                Some(existing) if *existing == (height, hash.clone()) => return Ok(()),
                Some(_) => return Err(OicError::resource_conflict("chain profile already has another scan anchor")),
                None => {}
            }
            if s.scanned_blocks.get(chain_profile_id).is_some_and(|b| !b.is_empty()) {
                return Err(OicError::resource_conflict("chain profile was scanned before it was anchored"));
            }
            s.anchors.insert(chain_profile_id.clone(), (height, hash.clone()));
            s.scanned_blocks.entry(chain_profile_id.clone()).or_default().insert(height, hash);
            Ok(())
        })
    }

    /// Move a profile's scan start forward to `to`, a finalized block the
    /// caller has verified, when the history between is gone. Only an
    /// administrator-signed action may call this (the API's re-anchor).
    ///
    /// `from` is the last block scanned when the move was approved; the move
    /// is `StaleEvidence` once the index has advanced past it. The journal,
    /// movements and cases are untouched: whatever happened at or below `to`
    /// and was not scanned is never discovered, and shows as a difference at
    /// the next [`Reconciler::reconcile`].
    pub fn reanchor(&self, chain_profile_id: &ChainProfileId, from: (u64, Bytes), to: (u64, Bytes), now: UnixSeconds) -> OicResult<()> {
        self.store.transact(|s| {
            let recorded = s.scanned_blocks.get(chain_profile_id).and_then(|b| b.last_key_value());
            if recorded.map(|(h, hash)| (*h, hash)) != Some((from.0, &from.1)) {
                return Err(OicError::stale_evidence("the index moved since this re-anchor was proposed"));
            }
            if to.0 <= from.0 {
                return Err(OicError::invalid_request("a re-anchor moves the scan forward"));
            }
            let pending = s.movements.values().any(|r| {
                &r.movement.chain_profile_id == chain_profile_id
                    && r.movement.acceptance == MovementAcceptance::Observed
                    && r.movement.canonicality == Canonicality::Canonical
            });
            if pending {
                return Err(OicError::resource_conflict("a movement is observed but not final; let it settle first"));
            }
            s.anchors.insert(chain_profile_id.clone(), to.clone());
            s.scanned_blocks.insert(chain_profile_id.clone(), BTreeMap::from([to.clone()]));
            let cursor = s.cursors.get_mut(chain_profile_id).ok_or_else(|| OicError::internal("scanned profile without a cursor"))?;
            cursor.last_scanned_height = Some(to.0);
            cursor.last_scanned_hash = Some(to.1.clone());
            cursor.finalized_height = to.0;
            cursor.updated_at = now;
            Ok(())
        })
    }

    /// Scan all missed heights in one atomic commit. Re-check the source's
    /// head before commit, so a moving fork cannot splice two histories.
    ///
    /// Deduplicates effects, reverses removed canonical movements, and accepts or
    /// quarantines observations through source finality. New address enrollments
    /// trigger a historical rescan. Returns the committed cursor; discontinuous
    /// or changing history returns `StaleEvidence`. Source, effect-validation,
    /// and hashing errors abort the scan. Store errors propagate and can leave
    /// persistence uncertain.
    pub fn sync(&self, source: &dyn BlockSource) -> OicResult<IndexCursor> {
        self.sync_from(source, None)
    }

    /// Start indexing `source`'s profile at `height` instead of at genesis,
    /// for a live network with a long history: the block at `height` is
    /// recorded as scanned (its hash is the durable anchor that later scans
    /// must descend from), so the next [`Reconciler::sync`] scans from
    /// `height + 1`. Effects at or below `height` are never discovered, so
    /// anchor before the wallet's first deposit.
    ///
    /// The anchor must be the source's finalized checkpoint itself, so its
    /// hash is checked against finality: a closed but unfinalized block can
    /// be replaced (XRPL allows competing closed ledgers), and a lower
    /// height served by number has no proven ancestry. Pass
    /// `source.finalized().height`; when finality moved on meanwhile the
    /// call is `StaleEvidence` and the profile stays fresh, so read it again
    /// and retry.
    ///
    /// Enroll every address first: enrolling another address later makes
    /// `sync` rescan from genesis, which a pruned public node refuses. Refused
    /// (`InvalidRequest`) once the profile has scanned blocks, above the
    /// source's finalized height, and for an EVM profile, whose allowance
    /// inventory needs every `Approval` log from genesis. Test: `xrpl_sync_starts_at_an_anchor_and_tolerates_a_moving_head`
    /// in `tests/bitcoin_xrpl.rs`.
    ///
    /// Verify: `cargo test -p oic-service-reconciler --test bitcoin_xrpl xrpl_sync_starts_at_an_anchor`
    pub fn start_at(&self, source: &dyn BlockSource, height: u64) -> OicResult<IndexCursor> {
        let profile = source.profile();
        if profile.adapter_id.as_str() == oic_adapter_evm::ADAPTER_ID {
            return Err(OicError::invalid_request(
                "an EVM profile scans from genesis: its allowance inventory is complete only with every Approval log",
            ));
        }
        // One finality snapshot for the check and the cursor.
        let finality = source.finalized();
        if finality.hash.is_empty() {
            return Err(OicError::stale_evidence("source finality is unavailable; retry"));
        }
        if height > finality.height {
            return Err(OicError::invalid_request("anchor is above the finalized height; a non-final anchor can be replaced"));
        }
        if height < finality.height {
            return Err(OicError::stale_evidence(format!("anchor {height} is below the finalized checkpoint {}; anchor at the checkpoint", finality.height)));
        }
        let block = source.block(height)?;
        // The anchor must be the finalized block, not a competing closed one
        // the source served by number.
        if block.state.hash != finality.hash {
            return Err(OicError::stale_evidence("anchor block is not the finalized block at that height; retry"));
        }
        let now = source.now();
        self.store.transact(|s| {
            if s.scanned_blocks.get(&profile.chain_profile_id).is_some_and(|b| !b.is_empty()) {
                return Err(OicError::invalid_request("chain profile already has scanned blocks; anchor only a fresh profile"));
            }
            s.scanned_blocks.entry(profile.chain_profile_id.clone()).or_default().insert(height, block.state.hash.clone());
            let cursor = IndexCursor {
                cursor_id: CursorId::unchecked(profile.chain_profile_id.to_string()),
                chain_profile_id: profile.chain_profile_id.clone(),
                network_id: profile.network_id.clone(),
                last_scanned_height: Some(height),
                last_scanned_hash: Some(block.state.hash.clone()),
                finalized_height: finality.height,
                monitored_addresses: s.enrollments.values().filter(|e| e.address.chain_profile_id == profile.chain_profile_id).count() as u64,
                updated_at: now,
            };
            s.cursors.insert(profile.chain_profile_id.clone(), cursor.clone());
            Ok(cursor)
        })
    }

    /// Catch up to the source head, or rescan exactly the supplied inclusive
    /// backfill range. Reconcile forks and finality in the same store
    /// transaction as the cursor; propagate scan or persistence errors.
    fn sync_from(
        &self,
        source: &dyn BlockSource,
        backfill: Option<(u64, u64)>,
    ) -> OicResult<IndexCursor> {
        let profile = source.profile();
        let now = source.now();
        self.store.transact(|s| {
            // Read head and finality under the store lock: a head read
            // before another scan committed a higher tip would make that
            // scan's progress look like a fork and reverse its movements.
            let head = source.head();
            let finality = source.finalized();
            // A live client reports an empty hash when it cannot read its
            // head; treating that as height 0 would look like a rewind and
            // reverse canonical movements.
            if head.hash.is_empty() || finality.hash.is_empty() {
                return Err(OicError::stale_evidence("source head or finality is unavailable; retry"));
            }
            // A head below finality comes from a lagging backend, not a
            // rewind: finalized blocks are never replaced.
            if head.height < finality.height {
                return Err(OicError::stale_evidence("source head is below its finalized height; retry"));
            }
            // Check the source against the durable anchor before fork
            // cleanup can prune it: a source below the anchor, or one that
            // disagrees at the anchor height, changes nothing.
            if let Some((height, hash)) = s.anchors.get(&profile.chain_profile_id) {
                if head.height < *height || source.block_hash(*height)? != *hash {
                    return Err(OicError::stale_evidence(
                        "the source does not contain this profile's scan anchor",
                    ));
                }
            }
            let previous = s
                .scanned_blocks
                .get(&profile.chain_profile_id)
                .cloned()
                .unwrap_or_default();
            // Any ancestor change also changes every descendant hash, so an
            // unchanged scanned tip proves the whole retained range unchanged.
            // Only a diverging or vanished tip triggers the ascending walk for
            // the first replaced height; a wrong finality assumption is still
            // detected rather than trusted.
            let tip_changed = match previous.last_key_value() {
                None => false,
                Some((height, hash)) => {
                    *height > head.height || source.block_hash(*height)? != *hash
                }
            };
            let mut fork = None;
            if tip_changed {
                for (height, hash) in &previous {
                    if *height > head.height || source.block_hash(*height)? != *hash {
                        fork = Some(*height);
                        break;
                    }
                }
            }
            if let Some(height) = fork {
                let ids: Vec<_> = s
                    .movements
                    .values()
                    .filter(|r| {
                        r.movement.chain_profile_id == profile.chain_profile_id
                            && r.movement.observed_state.height >= height
                            && r.movement.canonicality == Canonicality::Canonical
                    })
                    .map(|r| r.movement.movement_id.clone())
                    .collect();
                for id in ids {
                    self.reverse(s, &id, &head, now)?;
                }
                s.scanned_blocks
                    .entry(profile.chain_profile_id.clone())
                    .or_default()
                    .retain(|h, _| *h < height);
                s.approvals
                    .entry(profile.chain_profile_id.clone())
                    .or_default()
                    .retain(|(h, _)| *h < height);
            }
            let monitored = s
                .enrollments
                .values()
                .filter(|e| e.address.chain_profile_id == profile.chain_profile_id)
                .count() as u64;
            let first = s.anchors.get(&profile.chain_profile_id).map(|(h, _)| h + 1).unwrap_or(0);
            let evm = profile.adapter_id.as_str() == oic_adapter_evm::ADAPTER_ID;
            let stale_index = evm && s.allowance_index_version.get(&profile.chain_profile_id).copied().unwrap_or(0) < ALLOWANCE_INDEX_VERSION;
            let start = if stale_index
                || s
                    .cursors
                    .get(&profile.chain_profile_id)
                    .is_some_and(|c| c.monitored_addresses != monitored)
            {
                first
            } else {
                s.scanned_blocks
                    .get(&profile.chain_profile_id)
                    .and_then(|b| b.last_key_value())
                    .map(|(h, _)| h + 1)
                    .unwrap_or(first)
            };
            let start = backfill.map(|(from, _)| from.min(start)).unwrap_or(start).max(first);
            // A bounded backfill scans only its requested range; its durable
            // side effects must match the recorded job.
            let end = backfill
                .map(|(_, to)| to.min(head.height))
                .unwrap_or(head.height);
            for height in start..=end {
                let block = source.block(height)?;
                // Fail closed against durable history: a rescan whose parent is
                // not the recorded hash is never verified against the source
                // being rescanned.
                if height > 0
                    && s.scanned_blocks
                        .get(&profile.chain_profile_id)
                        .and_then(|b| b.get(&(height - 1)))
                        != Some(&block.parent_hash)
                {
                    return Err(OicError::stale_evidence(
                        "noncontiguous chain; backfill required",
                    ));
                }
                for effect in block.effects {
                    self.observe(s, &profile, &block.state, effect, source.source_id(), now)?;
                }
                // A rescan replaces this height's approvals instead of repeating them.
                let enrolled: Vec<Bytes> = s
                    .enrollments
                    .values()
                    .filter(|e| e.address.chain_profile_id == profile.chain_profile_id)
                    .map(|e| e.address.address.clone())
                    .collect();
                let approvals = s.approvals.entry(profile.chain_profile_id.clone()).or_default();
                approvals.retain(|(h, _)| *h != height);
                approvals.extend(block.approvals.into_iter().filter(|a| enrolled.contains(&a.owner)).map(|a| (height, a)));
                approvals.sort_by_key(|(h, _)| *h);
                s.scanned_blocks
                    .entry(profile.chain_profile_id.clone())
                    .or_default()
                    .insert(height, block.state.hash);
            }
            // Accept only below a finality checkpoint the recorded blocks
            // contain: a recorded block at that height with another hash is
            // a competing block the source served by number. A checkpoint
            // above the recorded range (a bounded backfill) accepts nothing
            // yet; the next ordinary sync does.
            let accept_through = match s.scanned_blocks.get(&profile.chain_profile_id).and_then(|b| b.get(&finality.height)) {
                Some(hash) if *hash == finality.hash => Some(finality.height),
                Some(_) => {
                    return Err(OicError::stale_evidence("the recorded block at the finalized height is not the finalized block; retry"));
                }
                None => None,
            };
            let ids: Vec<_> = s
                .movements
                .values()
                .filter(|r| {
                    r.movement.chain_profile_id == profile.chain_profile_id
                        && r.movement.canonicality == Canonicality::Canonical
                        && r.movement.acceptance == MovementAcceptance::Observed
                        && accept_through.is_some_and(|f| r.movement.observed_state.height <= f)
                })
                .map(|r| r.movement.movement_id.clone())
                .collect();
            for id in ids {
                self.accept(s, &id, now)?;
            }
            // A live chain keeps producing blocks while the scan runs, so a
            // newer head is fine. What is not fine is a replaced scanned
            // tip (every replaced ancestor changes it too) or a finality
            // checkpoint that moved back or was replaced.
            let final_now = source.finalized();
            if final_now.height < finality.height || (final_now.height == finality.height && final_now.hash != finality.hash) {
                return Err(OicError::stale_evidence("chain changed during scan; retry"));
            }
            // Check the block scanned last in this run and the retained tip,
            // which an empty range or a backfill below the tip leaves unchecked.
            let retained = s.scanned_blocks.get(&profile.chain_profile_id).and_then(|b| b.last_key_value()).map(|(h, _)| *h);
            let mut checks: Vec<u64> = (start <= end).then_some(end).into_iter().chain(retained).collect();
            checks.dedup();
            for height in checks {
                let recorded = s.scanned_blocks.get(&profile.chain_profile_id).and_then(|b| b.get(&height)).cloned();
                if Some(source.block(height)?.state.hash) != recorded {
                    return Err(OicError::stale_evidence("chain changed during scan; retry"));
                }
            }
            // Only a scan of the whole history to the head re-parses every
            // block's allowance logs; a bounded backfill does not.
            if evm && start == first && backfill.is_none() {
                s.allowance_index_version.insert(profile.chain_profile_id.clone(), ALLOWANCE_INDEX_VERSION);
            }
            // Recorded block hashes are kept for the whole scanned range:
            // they are the durable anchor that keeps rescans and fork
            // detection fail-closed instead of trusting the current source.
            let (last_scanned_height, last_scanned_hash) = s
                .scanned_blocks
                .get(&profile.chain_profile_id)
                .and_then(|b| b.last_key_value())
                .map(|(h, hash)| (Some(*h), Some(hash.clone())))
                .unwrap_or((None, None));
            let cursor = IndexCursor {
                cursor_id: CursorId::unchecked(profile.chain_profile_id.to_string()),
                chain_profile_id: profile.chain_profile_id.clone(),
                network_id: profile.network_id.clone(),
                last_scanned_height,
                last_scanned_hash,
                finalized_height: finality.height,
                monitored_addresses: s
                    .enrollments
                    .values()
                    .filter(|e| e.address.chain_profile_id == profile.chain_profile_id)
                    .count() as u64,
                updated_at: now,
            };
            s.cursors
                .insert(profile.chain_profile_id.clone(), cursor.clone());
            Ok(cursor)
        })
    }

    /// The outstanding ERC-20 and Permit2 allowances `owner` has granted on
    /// `chain_profile_id`, as of the last scanned block: the evidence item
    /// the EVM adapter requires as `allowances:<owner>` (RFC 0001 §9.3).
    ///
    /// How to use it: enroll the wallet's address, `sync` the profile's
    /// block source (every ERC-20 `Approval` and Permit2 `Approval`,
    /// `Permit` and `Lockdown` log of an enrolled owner is indexed;
    /// enrolling a new address rescans from genesis), then insert
    /// `canonical_bytes(&inventory)` under
    /// `oic_adapter_evm::evidence::allowances_key(&owner)` in the build or
    /// verify evidence. The adapter refuses a bundle whose state is above
    /// `as_of_height`, so sync at least to the evidence view first. A live
    /// source should rather re-read every pair of [`Self::allowance_pairs`]
    /// at the evidence block, which also catches allowances changed without
    /// a log. `StaleEvidence` also while the profile's history predates
    /// [`ALLOWANCE_INDEX_VERSION`]; the next `sync` rescans it.
    ///
    /// The last value per `(token, spender, permit2)` wins and zero values
    /// are dropped; reorged approvals were removed by `sync`. Errors:
    /// `InvalidRequest` when `owner` is not enrolled on the profile (its
    /// approvals were never indexed), `StaleEvidence` when the profile has
    /// not been scanned. Test: `allowance_inventory_follows_approval_logs`.
    pub fn allowance_inventory(
        &self,
        chain_profile_id: &ChainProfileId,
        owner: &[u8; 20],
    ) -> OicResult<oic_adapter_evm::evidence::AllowanceInventory> {
        use oic_adapter_evm::evidence::{AllowanceEntry, AllowanceInventory};
        let (height, hash, last) = self.indexed_allowances(chain_profile_id, owner, None)?;
        let entries = last
            .into_iter()
            .filter(|(_, (amount, _))| amount.0.iter().any(|b| *b != 0))
            .map(|((token, spender, permit2), (amount, _))| AllowanceEntry { token, spender, amount, permit2 })
            .collect();
        Ok(AllowanceInventory { owner: Bytes(owner.to_vec()), as_of_height: height, as_of_hash: hash, entries })
    }

    /// The `(token, spender, permit2)` pairs an indexed log of `owner` named
    /// on `chain_profile_id` up to and including the block `at`, sorted,
    /// each with the value the last such log set by then. These are the
    /// pairs whose live allowance a node is asked for at that block
    /// (`EvmRpcClient::live_allowance_inventory`).
    ///
    /// Which pairs: every Permit2 pair (only the owner can create one),
    /// every ERC-20 pair whose last log set a non-zero value, and ERC-20
    /// pairs whose last log revoked an allowance an earlier log granted,
    /// only on contracts registered as assets on the owner's network; there
    /// a raise without a log after the revocation is read. A pair whose
    /// logs were all zero is not read: any contract can emit such a log
    /// naming the wallet, and on a registered OpenZeppelin ERC-20 anyone can
    /// (`transferFrom(owner, to, 0)` emits `Approval(owner, caller, 0)`), so
    /// reading them would let anyone add work to every evidence build. A
    /// granting log on a conforming registered token needs the owner's
    /// `approve` or signature; a non-zero log elsewhere was refused before
    /// live reads existed.
    ///
    /// Errors as [`Self::allowance_inventory`], and `StaleEvidence` when the
    /// block `at` is not indexed yet (sync and retry) or the indexed block
    /// at its height has another hash.
    pub fn allowance_pairs(&self, chain_profile_id: &ChainProfileId, owner: &[u8; 20], at: &StateReference) -> OicResult<AllowancePairs> {
        let (height, hash, last) = self.indexed_allowances(chain_profile_id, owner, Some(at))?;
        // ERC-20 contracts registered as assets on the owner's network: an
        // admin-controlled set, unlike the contracts that can emit logs.
        let s = self.store.export()?;
        let network = s.enrollments.values().find(|e| &e.address.chain_profile_id == chain_profile_id).map(|e| e.address.network_id.clone());
        let registered: Vec<&Bytes> = s
            .assets
            .values()
            .filter(|a| Some(&a.network_id) == network.as_ref())
            .filter_map(|a| match &a.asset {
                AssetKind::Erc20 { contract } => Some(contract),
                _ => None,
            })
            .collect();
        let pairs = last
            .into_iter()
            .filter(|((token, _, permit2), (amount, ever_granted))| {
                *permit2 || amount.0.iter().any(|b| *b != 0) || (*ever_granted && registered.contains(&token))
            })
            .map(|((token, spender, permit2), (last_logged, _))| AllowancePair { token, spender, permit2, last_logged })
            .collect();
        Ok(AllowancePairs { as_of_height: height, as_of_hash: hash, pairs })
    }

    /// The last indexed allowance value per `(token, spender, permit2)` of
    /// `owner`, and whether any log set it non-zero, as of the block `at`
    /// or the last scanned block, with that block's height and hash.
    #[allow(clippy::type_complexity)]
    fn indexed_allowances(
        &self,
        chain_profile_id: &ChainProfileId,
        owner: &[u8; 20],
        at: Option<&StateReference>,
    ) -> OicResult<(u64, Bytes, BTreeMap<(Bytes, Bytes, bool), (Bytes, bool)>)> {
        let s = self.store.export()?;
        if !s
            .enrollments
            .values()
            .any(|e| &e.address.chain_profile_id == chain_profile_id && e.address.address.as_slice() == owner)
        {
            return Err(OicError::invalid_request("owner is not an enrolled address on this chain profile"));
        }
        if s.allowance_index_version.get(chain_profile_id).copied().unwrap_or(0) < ALLOWANCE_INDEX_VERSION {
            return Err(OicError::stale_evidence(
                "the allowance index predates the current log parsing (Permit2); sync rescans it from genesis",
            ));
        }
        let blocks = s.scanned_blocks.get(chain_profile_id);
        let (height, hash) = match at {
            None => blocks.and_then(|b| b.last_key_value()).map(|(h, hash)| (*h, hash.clone())),
            Some(at) => match blocks.and_then(|b| b.get(&at.height)) {
                Some(hash) if *hash == at.hash => Some((at.height, hash.clone())),
                Some(_) => return Err(OicError::stale_evidence("the indexed block at the requested height has another hash")),
                None => None,
            },
        }
        .ok_or_else(|| OicError::stale_evidence("chain profile has not been scanned to the requested block"))?;
        let mut last: BTreeMap<_, (Bytes, bool)> = BTreeMap::new();
        for (h, a) in s.approvals.get(chain_profile_id).into_iter().flatten() {
            if *h <= height && a.owner.as_slice() == owner {
                let entry = last.entry((a.token.clone(), a.spender.clone(), a.permit2)).or_insert((a.amount.clone(), false));
                entry.0 = a.amount.clone();
                entry.1 |= a.amount.0.iter().any(|b| *b != 0);
            }
        }
        Ok((height, hash, last))
    }

    /// A durable job records uncertainty before attempting the catch-up scan.
    ///
    /// `from` and `to` are inclusive heights or slots. The rescan can begin
    /// earlier than `from` when the durable cursor requires it, but never scans
    /// above `to`, so the job's side effects match the requested range.
    /// An invalid range returns `InvalidRequest`. Scan errors become a returned
    /// job with `Failed` state; job persistence errors still propagate.
    pub fn backfill(&self, source: &dyn BlockSource, from: u64, to: u64) -> OicResult<BackfillJob> {
        if from > to || to > source.head().height {
            return Err(OicError::invalid_request("backfill range"));
        }
        let id = self.store.transact(|s| {
            let id = BackfillJobId::unchecked(format!("backfill-{}", s.backfills.len() + 1));
            s.backfills.push(BackfillJob {
                job_id: id.clone(),
                chain_profile_id: source.profile().chain_profile_id,
                from_height: from,
                to_height: to,
                reason: "operator catch-up".into(),
                state: BackfillState::Running { next_height: from },
                created_at: source.now(),
                updated_at: source.now(),
            });
            Ok(id)
        })?;
        let result = self.sync_from(source, Some((from, to)));
        self.store.transact(|s| {
            let count = s
                .movements
                .values()
                .filter(|m| {
                    m.movement.chain_profile_id == source.profile().chain_profile_id
                        && (from..=to).contains(&m.movement.observed_state.height)
                        && m.movement.canonicality == Canonicality::Canonical
                })
                .count() as u64;
            let job = s
                .backfills
                .iter_mut()
                .find(|j| j.job_id == id)
                .expect("job committed");
            job.state = match &result {
                Ok(_) => BackfillState::Complete {
                    movements_found: count,
                },
                Err(e) => BackfillState::Failed {
                    reason: e.to_string(),
                },
            };
            job.updated_at = source.now();
            Ok(job.clone())
        })
    }

    /// Record an enrolled address's effect once under its network/transaction/leg
    /// identity and append an observation event. Ignore unmonitored addresses;
    /// reject conflicting canonical effects with `UnverifiableTransaction`.
    /// Hashing and event errors propagate to the surrounding transaction.
    fn observe(
        &self,
        s: &mut OperationsExport,
        profile: &ChainProfile,
        state: &StateReference,
        effect: ChainEffect,
        source: EvidenceSourceId,
        now: UnixSeconds,
    ) -> OicResult<()> {
        let Some(enrollment) = s
            .enrollments
            .values()
            .find(|e| {
                e.address.chain_profile_id == profile.chain_profile_id
                    && e.address.network_id == profile.network_id
                    && e.address.address == effect.address
            })
            .cloned()
        else {
            return Ok(());
        };
        let id = MovementId::unchecked(
            domain_hash(
                domains::OBSERVED_MOVEMENT,
                &(
                    profile.network_id.clone(),
                    effect.tx_id.clone(),
                    effect.index,
                ),
            )?
            .to_hex(),
        );
        if let Some(old) = s.movements.get(&id) {
            if old.movement.canonicality == Canonicality::Canonical {
                if old.movement.address != effect.address
                    || old.movement.asset != effect.asset
                    || old.movement.direction != effect.direction
                    || old.movement.amount_base_units != effect.amount
                    || old.movement.observed_state.hash != state.hash
                {
                    return Err(OicError::unverifiable(
                        "conflicting effect under the same transaction identity",
                    ));
                }
                return Ok(());
            }
        }
        let asset_id = s
            .assets
            .values()
            .find(|a| a.network_id == profile.network_id && a.asset == effect.asset)
            .map(|a| a.asset_id.clone());
        let movement = ObservedMovement {
            movement_id: id.clone(),
            chain_profile_id: profile.chain_profile_id.clone(),
            network_id: profile.network_id.clone(),
            deposit_address_id: Some(enrollment.address.deposit_address_id),
            chain_wallet_id: enrollment.address.chain_wallet_id,
            address: effect.address,
            direction: effect.direction,
            asset: effect.asset,
            asset_id,
            amount_base_units: effect.amount,
            counterparty: effect.counterparty,
            tx_id: effect.tx_id.clone(),
            effect_index: effect.index,
            mechanism: effect.mechanism,
            observed_state: state.clone(),
            canonicality: Canonicality::Canonical,
            acceptance: MovementAcceptance::Observed,
            operation_family_id: s.operations.get(&effect.tx_id).cloned(),
            sources: vec![source],
            observed_at: now,
            updated_at: now,
        };
        s.movements.insert(
            id.clone(),
            MovementRecord {
                movement,
                kind: effect.kind.into(),
                entries: vec![],
            },
        );
        self.event(
            s,
            LifecycleEventKind::MovementObserved {
                movement_id: id,
                acceptance: MovementAcceptance::Observed,
            },
            now,
        )
    }

    /// Accept a finalized observation or quarantine it with a case. Accepted
    /// controlled-wallet movements post journal entries; watch-only movements do
    /// not. Append the resulting acceptance event; posting errors propagate.
    fn accept(&self, s: &mut OperationsExport, id: &MovementId, now: UnixSeconds) -> OicResult<()> {
        let r = s.movements.get(id).expect("movement").clone();
        let m = &r.movement;
        let e = &s.enrollments[m.deposit_address_id.as_ref().expect("enrolled")];
        let case = if m.asset_id.is_none()
            || !e
                .address
                .supported_assets
                .contains(m.asset_id.as_ref().expect("checked below"))
        {
            Some(CaseKind::UnknownAsset)
        } else if s.assets[m.asset_id.as_ref().expect("asset")].behavior
            != AssetBehaviorProfile::Standard
        {
            Some(CaseKind::NonstandardAsset)
        } else if e.address.state == DepositAddressState::Retired {
            Some(CaseKind::RetiredAddress)
        } else if e.address.state != DepositAddressState::Active {
            Some(CaseKind::InactiveAddress)
        } else if e.address.routing_reference.is_some() {
            Some(CaseKind::MissingRoutingReference)
        } else if m.direction == MovementDirection::Inbound
            && m.amount_base_units < e.dust_threshold
        {
            Some(CaseKind::Dust)
        } else {
            None
        };
        let acceptance = if let Some(kind) = case {
            self.case(
                s,
                DepositCase {
                    case_id: CaseId::unchecked(format!("movement-{id}")),
                    kind,
                    severity: CaseSeverity::Warning,
                    chain_profile_id: m.chain_profile_id.clone(),
                    movement_id: Some(id.clone()),
                    checkpoint_id: None,
                    workflow_id: None,
                    chain_wallet_id: m.chain_wallet_id.clone(),
                    asset_id: m.asset_id.clone(),
                    amount_base_units: Some(m.amount_base_units),
                    detail: "movement quarantined; no automatic funding or credit".into(),
                    owner: "treasury-operations".into(),
                    state: CaseState::Open,
                    opened_at: now,
                },
            )?;
            MovementAcceptance::Quarantined
        } else {
            if let Some(wallet) = &m.chain_wallet_id {
                let asset = m.asset_id.clone().expect("asset accepted");
                let family = m
                    .operation_family_id
                    .clone()
                    .unwrap_or_else(|| OperationFamilyId::unchecked(format!("external-{}", id)));
                let kind = match &r.kind {
                    StoredEffectKind::Fee => JournalEntryKind::NetworkFee {
                        operation_family_id: family,
                        tx_id: m.tx_id.clone(),
                    },
                    StoredEffectKind::AccountFunding { account } => {
                        JournalEntryKind::AccountFunding {
                            operation_family_id: family,
                            tx_id: m.tx_id.clone(),
                            funded_account: account.clone(),
                        }
                    }
                    StoredEffectKind::Transfer => {
                        let other = s.movements.values().find(|r| {
                            r.kind == StoredEffectKind::Transfer
                                && r.movement.tx_id == m.tx_id
                                && r.movement.chain_profile_id == m.chain_profile_id
                                && r.movement.asset == m.asset
                                && r.movement.direction != m.direction
                                && r.movement.amount_base_units == m.amount_base_units
                                && (m.counterparty.0.is_empty()
                                    || m.counterparty == r.movement.address)
                                && (r.movement.counterparty.0.is_empty()
                                    || r.movement.counterparty == m.address)
                                && r.movement.canonicality == Canonicality::Canonical
                                && r.movement.chain_wallet_id.is_some()
                                && r.movement.chain_wallet_id != m.chain_wallet_id
                        });
                        if let Some(other) = other.filter(|_| m.operation_family_id.is_some()) {
                            JournalEntryKind::InternalTransfer {
                                operation_family_id: family,
                                leg: if m.direction == MovementDirection::Outbound {
                                    InternalLeg::Source
                                } else {
                                    InternalLeg::Destination
                                },
                                counterparty_wallet_id: other
                                    .movement
                                    .chain_wallet_id
                                    .clone()
                                    .expect("wallet"),
                                movement_id: id.clone(),
                            }
                        } else if m.direction == MovementDirection::Inbound {
                            JournalEntryKind::AcceptedReceipt {
                                movement_id: id.clone(),
                            }
                        } else {
                            JournalEntryKind::OutgoingMovement {
                                operation_family_id: family,
                                movement_id: id.clone(),
                            }
                        }
                    }
                };
                let entry = self.post(
                    s,
                    wallet.clone(),
                    asset,
                    if m.direction == MovementDirection::Inbound {
                        EntrySide::Credit
                    } else {
                        EntrySide::Debit
                    },
                    m.amount_base_units,
                    kind,
                    &m.observed_state,
                    now,
                )?;
                s.movements
                    .get_mut(id)
                    .expect("movement")
                    .entries
                    .push(entry);
            }
            MovementAcceptance::Accepted
        };
        let record = s.movements.get_mut(id).expect("movement");
        record.movement.acceptance = acceptance;
        record.movement.updated_at = now;
        self.event(
            s,
            LifecycleEventKind::MovementObserved {
                movement_id: id.clone(),
                acceptance,
            },
            now,
        )
    }

    /// Reverse a removed canonical movement with compensating journal entries,
    /// a reorg case, and an event, retaining original postings. Posting and event
    /// errors propagate to the surrounding transaction.
    fn reverse(
        &self,
        s: &mut OperationsExport,
        id: &MovementId,
        head: &StateReference,
        now: UnixSeconds,
    ) -> OicResult<()> {
        let record = s.movements.get(id).expect("movement").clone();
        for entry_id in record.entries {
            let entry = s
                .journal
                .iter()
                .find(|e| e.body.entry_id == entry_id)
                .expect("entry")
                .body
                .clone();
            self.post(
                s,
                entry.chain_wallet_id,
                entry.asset_id,
                if entry.side == EntrySide::Credit {
                    EntrySide::Debit
                } else {
                    EntrySide::Credit
                },
                entry.amount_base_units,
                JournalEntryKind::Reversal {
                    reverses: entry.entry_id,
                    reason: "canonical block replaced".into(),
                },
                head,
                now,
            )?;
        }
        let m = &record.movement;
        self.case(
            s,
            DepositCase {
                case_id: CaseId::unchecked(format!("reorg-{}-{}", id, s.journal.len())),
                kind: CaseKind::Reorged,
                severity: CaseSeverity::Warning,
                chain_profile_id: m.chain_profile_id.clone(),
                movement_id: Some(id.clone()),
                checkpoint_id: None,
                workflow_id: None,
                chain_wallet_id: m.chain_wallet_id.clone(),
                asset_id: m.asset_id.clone(),
                amount_base_units: Some(m.amount_base_units),
                detail: "canonical effect removed; prior postings reversed, not deleted".into(),
                owner: "treasury-operations".into(),
                state: CaseState::Open,
                opened_at: now,
            },
        )?;
        let r = s.movements.get_mut(id).expect("movement");
        r.movement.canonicality = Canonicality::Reorged { at: head.clone() };
        r.movement.acceptance = MovementAcceptance::Reversed;
        r.movement.updated_at = now;
        r.entries.clear();
        self.event(
            s,
            LifecycleEventKind::MovementObserved {
                movement_id: id.clone(),
                acceptance: MovementAcceptance::Reversed,
            },
            now,
        )
    }

    /// Append a hash-linked journal entry for an enrolled wallet and return its ID.
    /// Amounts are asset base units. An unenrolled wallet returns `ScopeMismatch`;
    /// hashing errors propagate. The caller commits the containing snapshot.
    pub(crate) fn post(
        &self,
        s: &mut OperationsExport,
        wallet: ChainWalletId,
        asset: AssetId,
        side: EntrySide,
        amount: Amount,
        kind: JournalEntryKind,
        state: &StateReference,
        now: UnixSeconds,
    ) -> OicResult<JournalEntryId> {
        let e = s
            .enrollments
            .values()
            .find(|e| e.address.chain_wallet_id.as_ref() == Some(&wallet))
            .ok_or_else(|| OicError::scope("journal wallet not enrolled"))?;
        let seq = s.journal.len() as u64 + 1;
        let body = JournalEntryBody {
            entry_id: JournalEntryId::unchecked(format!("journal-{seq}")),
            sequence: seq,
            previous_entry_hash: s
                .journal
                .last()
                .map(|e| e.entry_hash)
                .unwrap_or(Hash32::ZERO),
            at: now,
            institution_id: self.institution.clone(),
            environment_id: self.environment.clone(),
            vault_id: e.address.vault_id.clone(),
            chain_wallet_id: wallet,
            asset_id: asset,
            side,
            amount_base_units: amount,
            kind,
            posted_at_state: state.clone(),
        };
        let id = body.entry_id.clone();
        s.journal.push(JournalEntry {
            entry_hash: domain_hash(domains::JOURNAL, &body)?,
            body,
        });
        Ok(id)
    }

    /// Append a sequenced, service-signed lifecycle event to the supplied snapshot.
    /// Hashing errors propagate; the caller is responsible for committing it.
    pub(crate) fn event(
        &self,
        s: &mut OperationsExport,
        kind: LifecycleEventKind,
        at: UnixSeconds,
    ) -> OicResult<()> {
        let seq = s.events.len() as u64 + 1;
        let body = LifecycleEventBody {
            event_id: EventId::unchecked(format!("event-{seq}")),
            sequence: seq,
            institution_id: self.institution.clone(),
            environment_id: self.environment.clone(),
            at,
            kind,
        };
        s.events.push(LifecycleEvent {
            signature: self.sign(domain_hash(domains::WEBHOOK, &body)?),
            body,
            signing_key_id: self.key_id.clone(),
        });
        Ok(())
    }

    /// Insert a case and its signed opening event, leaving an existing case ID
    /// unchanged. Event errors propagate to the surrounding transaction.
    pub(crate) fn case(&self, s: &mut OperationsExport, case: DepositCase) -> OicResult<()> {
        if s.cases.contains_key(&case.case_id) {
            return Ok(());
        }
        self.event(
            s,
            LifecycleEventKind::CaseOpened {
                case_id: case.case_id.clone(),
                kind: case.kind,
            },
            case.opened_at,
        )?;
        s.cases.insert(case.case_id.clone(), case);
        Ok(())
    }

    /// Open an insufficient-gas case for work that was not signed because
    /// native funds after reservations do not cover it, or leave the open
    /// case with that id unchanged. Callers derive `case_id` from the work
    /// (`insufficient-gas-<intent>-r<candidate revision>` or
    /// `insufficient-gas-<workflow>-<step>`), so repeated checks
    /// open one case. `InvalidRequest` for any other kind.
    ///
    /// A resolved case with that id is opened again with the new shortfall
    /// (and a `CaseOpened` event): the same work fell short once more.
    pub fn open_insufficient_gas(&self, case: DepositCase) -> OicResult<()> {
        if case.kind != CaseKind::InsufficientGas || case.state != CaseState::Open {
            return Err(OicError::invalid_request("not an open insufficient-gas case"));
        }
        self.store.transact(|s| {
            if s.cases.get(&case.case_id).is_some_and(|c| c.kind == CaseKind::InsufficientGas && c.state != CaseState::Open) {
                s.cases.remove(&case.case_id);
            }
            self.case(s, case)
        })
    }

    /// Resolve the open insufficient-gas case `case_id` once the same work
    /// found enough native funds; nobody signs this resolution, so
    /// `resolved_by` stays empty and `resolution` says what was observed.
    /// A missing or already resolved case is left as it is.
    pub fn resolve_insufficient_gas(&self, case_id: &CaseId, resolution: &str, now: UnixSeconds) -> OicResult<()> {
        self.store.transact(|s| self.resolve_gas_case(s, case_id, resolution, now))
    }

    pub(crate) fn resolve_gas_case(&self, s: &mut OperationsExport, case_id: &CaseId, resolution: &str, now: UnixSeconds) -> OicResult<()> {
        let Some(case) = s.cases.get(case_id) else { return Ok(()) };
        if case.kind != CaseKind::InsufficientGas || case.state != CaseState::Open {
            return Ok(());
        }
        let mut case = case.clone();
        case.state = CaseState::Resolved { resolution: resolution.to_string(), resolved_by: vec![], resolved_at: now, journal_entry_id: None };
        self.event(s, LifecycleEventKind::CaseResolved { case_id: case_id.clone() }, now)?;
        s.cases.insert(case_id.clone(), case);
        Ok(())
    }

    /// Sign the supplied hash bytes with the reconciler's Ed25519 service key.
    pub(crate) fn sign(&self, hash: Hash32) -> SignatureBytes {
        SignatureBytes {
            scheme: SchemeId::Ed25519Pure,
            bytes: Bytes(self.key.sign(&hash.0).to_bytes().to_vec()),
        }
    }

    /// Publish an operational observation, not an authorization receipt. The
    /// caller supplies an authority/coordinator-observed state. Repeated ACKs
    /// do not append another event; issuance safety never depends on this log.
    pub fn record_operation_state(
        &self,
        intent: &Intent,
        candidate: &Candidate,
        to: LifecycleState,
        tx_id: Option<ChainTxId>,
        at: UnixSeconds,
    ) -> OicResult<()> {
        if intent.institution_id != self.institution
            || intent.environment_id != self.environment
            || candidate.operation_family_id
                != oic_authorization_state::family_id_for(&intent.intent_id)?
        {
            return Err(OicError::scope("operation event scope"));
        }
        self.store.transact(|s| {
            let last = s.events.iter().rev().find_map(|e| match &e.body.kind {
                LifecycleEventKind::OperationStateChanged {
                    operation_family_id,
                    to,
                    tx_id,
                    candidate_id,
                    candidate_revision,
                    ..
                } if operation_family_id == &candidate.operation_family_id => Some((
                    *to,
                    tx_id.clone(),
                    candidate_id.clone(),
                    *candidate_revision,
                )),
                _ => None,
            });
            if last.as_ref()
                == Some(&(
                    to,
                    tx_id.clone(),
                    Some(candidate.candidate_id.clone()),
                    Some(candidate.candidate_revision),
                ))
            {
                return Ok(());
            }
            self.event(
                s,
                LifecycleEventKind::OperationStateChanged {
                    intent_id: intent.intent_id.clone(),
                    operation_family_id: candidate.operation_family_id.clone(),
                    candidate_id: Some(candidate.candidate_id.clone()),
                    candidate_revision: Some(candidate.candidate_revision),
                    from: last.map(|v| v.0),
                    to,
                    tx_id,
                },
                at,
            )
        })
    }

    /// Publish a signed `PolicyActivated` or `DestinationActivated` event so
    /// event replay and webhook subscribers see configuration changes.
    ///
    /// How to use: call it after the change is in force (the authority
    /// activated the policy, or the API enrolled the destination version);
    /// `oic_service_api` does this when a configuration proposal activates.
    /// Any other event kind returns `InvalidRequest`; store errors propagate.
    pub fn record_configuration_activated(&self, kind: LifecycleEventKind, at: UnixSeconds) -> OicResult<()> {
        if !matches!(kind, LifecycleEventKind::PolicyActivated { .. } | LifecycleEventKind::DestinationActivated { .. }) {
            return Err(OicError::invalid_request("only configuration activation events may be recorded here"));
        }
        self.store.transact(|s| self.event(s, kind, at))
    }

    /// Publish a signed super wallet `user.*` delay event (a held rotation,
    /// a backup or escrow recovery requested, cancelled or completed) so a
    /// console polling `GET /v1/events` can offer the user a cancel while
    /// the delay runs. Refuses any other kind (`InvalidRequest`).
    ///
    /// Verify: `cargo test -p oic-service-api --test http_flow user_key`
    pub fn record_user_delay(&self, kind: LifecycleEventKind, at: UnixSeconds) -> OicResult<()> {
        if !kind.is_user_delay() {
            return Err(OicError::invalid_request("only user delay events may be recorded here"));
        }
        self.store.transact(|s| self.event(s, kind, at))
    }

    /// Return at most `limit` signed events in sequence order, strictly after
    /// `sequence`. Zero starts from the first event. Limits outside 1 through
    /// 1000 return `InvalidRequest`; store recovery errors propagate.
    pub fn events_since(&self, sequence: u64, limit: usize) -> OicResult<Vec<LifecycleEvent>> {
        if limit == 0 || limit > 1000 {
            return Err(OicError::invalid_request("event limit must be 1..1000"));
        }
        Ok(self
            .export()?
            .events
            .into_iter()
            .filter(|e| e.body.sequence > sequence)
            .take(limit)
            .collect())
    }

    /// Return journal-settled and pending inbound holdings in asset base units.
    /// `reserved` is supplied by the caller and reduces available holdings with
    /// a floor of zero; pending inbound does not increase availability. Unknown
    /// wallet/asset pairs have zero journal holdings. Arithmetic overflow returns
    /// `UnverifiableTransaction`, negative settled holdings return
    /// `RecoveryRequired`, and store recovery errors propagate.
    pub fn holdings(
        &self,
        wallet: &ChainWalletId,
        asset: &AssetId,
        reserved: Amount,
    ) -> OicResult<Holdings> {
        holdings(&self.export()?, wallet, asset, reserved)
    }

    /// Explicit, scoped correction. The admin quorum signs the explanation
    /// and exact entry; a reconciliation difference never balances itself.
    ///
    /// Post the exact signed checkpoint difference, resolve its open case, and
    /// publish a resolution event atomically, returning the new journal entry ID.
    /// Invalid or insufficient administrator signatures return `InvalidSignature`;
    /// mismatched correction scope or amounts return `ScopeMismatch`. Missing
    /// cases/checkpoints return `NotFound`, resolved cases return `ResourceConflict`,
    /// and an advanced journal or checkpoint returns `StaleEvidence`. Hashing,
    /// journal posting, and store errors propagate.
    pub fn resolve_difference<S: AuthorityStore>(
        &self,
        correction: &JournalCorrection,
        signatures: &[CredentialSignature],
        authority: &oic_authorization_state::Authority<S>,
        now: UnixSeconds,
    ) -> OicResult<JournalEntryId> {
        let config = authority.config();
        if correction.institution_id != self.institution
            || correction.environment_id != self.environment
            || config.institution_id != self.institution
            || config.environment_id != self.environment
            || correction.reason.trim().is_empty()
            || correction.amount.is_zero()
        {
            return Err(OicError::scope("journal correction scope or explanation"));
        }
        let hash = correction.hash()?;
        // The admin roster in force, not the provisioned genesis roster.
        let roster = authority.admin_roster()?;
        let mut approved = std::collections::BTreeSet::new();
        for signature in signatures {
            let key = roster
                .admin_keys
                .iter()
                .find(|(id, _)| id == &signature.credential_id)
                .ok_or_else(|| OicError::invalid_signature("unknown correction administrator"))?;
            verify_signature(&key.1, hash, &signature.signature)?;
            approved.insert(signature.credential_id.clone());
        }
        if approved.len() < roster.admin_quorum as usize || approved.is_empty() {
            return Err(OicError::invalid_signature(
                "journal correction needs the administrative quorum",
            ));
        }
        self.store.transact(|s| {
            let case = s
                .cases
                .get(&correction.case_id)
                .ok_or_else(|| OicError::new(ErrorCode::NotFound, "correction case"))?;
            if case.kind != CaseKind::ReconciliationDifference
                || case.checkpoint_id.as_ref() != Some(&correction.checkpoint_id)
                || case.chain_wallet_id.as_ref() != Some(&correction.chain_wallet_id)
                || case.asset_id.as_ref() != Some(&correction.asset_id)
            {
                return Err(OicError::scope("correction does not match case"));
            }
            if !matches!(case.state, CaseState::Open) {
                return Err(OicError::resource_conflict("case already resolved"));
            }
            let checkpoint = s
                .checkpoints
                .iter()
                .find(|c| c.body.checkpoint_id == correction.checkpoint_id)
                .ok_or_else(|| OicError::new(ErrorCode::NotFound, "correction checkpoint"))?;
            if checkpoint.body.journal_sequence != s.journal.len() as u64
                || s.checkpoints
                    .iter()
                    .rev()
                    .find(|c| c.body.chain_profile_id == checkpoint.body.chain_profile_id)
                    .map(|c| &c.body.checkpoint_id)
                    != Some(&correction.checkpoint_id)
            {
                return Err(OicError::stale_evidence(
                    "journal/checkpoint advanced; reconcile and authorize a fresh correction",
                ));
            }
            let balance = checkpoint
                .body
                .balances
                .iter()
                .find(|b| {
                    b.chain_wallet_id == correction.chain_wallet_id
                        && b.asset_id == correction.asset_id
                })
                .ok_or_else(|| OicError::scope("checkpoint balance"))?;
            let (negative, magnitude) = balance.difference();
            if magnitude != correction.amount
                || correction.side
                    != if negative {
                        EntrySide::Debit
                    } else {
                        EntrySide::Credit
                    }
            {
                return Err(OicError::scope(
                    "correction must explain the exact checkpoint difference",
                ));
            }
            let state = checkpoint.body.state.clone();
            let entry = self.post(
                s,
                correction.chain_wallet_id.clone(),
                correction.asset_id.clone(),
                correction.side,
                correction.amount,
                JournalEntryKind::ExternalAdjustment {
                    case_id: correction.case_id.clone(),
                    authorized_by: approved.iter().cloned().collect(),
                    reason: correction.reason.clone(),
                },
                &state,
                now,
            )?;
            s.cases.get_mut(&correction.case_id).expect("case").state = CaseState::Resolved {
                resolution: correction.reason.clone(),
                resolved_by: approved.iter().cloned().collect(),
                resolved_at: now,
                journal_entry_id: Some(entry.clone()),
            };
            self.event(
                s,
                LifecycleEventKind::CaseResolved {
                    case_id: correction.case_id.clone(),
                },
                now,
            )?;
            Ok(entry)
        })
    }

    /// Compare only a fully indexed finalized checkpoint. Independent balance
    /// reads cannot silently create journal adjustments (C19).
    ///
    /// Persist and return a signed balance checkpoint, opening cases for
    /// differences. `reserved` supplies wallet/asset reservations in base units;
    /// missing pairs use zero. A negative journal position is recorded as a
    /// checkpoint shortfall with a difference case instead of an error, keeping
    /// the quorum correction path reachable. Returns `StaleEvidence` when
    /// indexing is behind finality or finality changes during comparison.
    /// Balance reads, journal sums, hashing, and store errors propagate.
    pub fn reconcile(
        &self,
        source: &dyn BlockSource,
        reserved: &BTreeMap<(ChainWalletId, AssetId), Amount>,
    ) -> OicResult<ReconciliationCheckpoint> {
        let state = source.finalized();
        let profile = source.profile();
        self.store.transact(|s| {
            if s.scanned_blocks
                .get(&profile.chain_profile_id)
                .and_then(|b| b.get(&state.height))
                != Some(&state.hash)
                || s.cursors
                    .get(&profile.chain_profile_id)
                    .is_none_or(|c| c.finalized_height != state.height)
            {
                return Err(OicError::stale_evidence(
                    "index must catch up to finalized checkpoint",
                ));
            }
            let id = CheckpointId::unchecked(format!("checkpoint-{}", s.checkpoints.len() + 1));
            let enrollments: Vec<_> = s
                .enrollments
                .values()
                .filter(|e| {
                    e.address.chain_profile_id == profile.chain_profile_id
                        && e.address.chain_wallet_id.is_some()
                })
                .cloned()
                .collect();
            let mut balances = Vec::new();
            let mut cases_opened = Vec::new();
            for e in enrollments {
                for asset_id in &e.address.supported_assets {
                    let wallet = e.address.chain_wallet_id.clone().expect("controlled");
                    // Tolerate a negative journal position here: the checkpoint
                    // records the shortfall and opens a difference case so the
                    // quorum-authorized correction path stays reachable, and one
                    // affected balance does not abort the whole reconciliation.
                    let (credits, debits) = journal_position(s, &wallet, asset_id)?;
                    let (journal_balance, journal_shortfall) = if credits >= debits {
                        (Amount(credits - debits), Amount::ZERO)
                    } else {
                        (Amount::ZERO, Amount(debits - credits))
                    };
                    let balance = ReconciledBalance {
                        chain_wallet_id: wallet.clone(),
                        asset_id: asset_id.clone(),
                        chain_balance: source.balance(
                            &state,
                            &e.address.address,
                            &s.assets[asset_id].asset,
                        )?,
                        journal_balance,
                        journal_shortfall,
                        reserved: reserved
                            .get(&(wallet.clone(), asset_id.clone()))
                            .copied()
                            .unwrap_or_default(),
                        pending_inbound: Amount(pending_inbound(s, &wallet, asset_id)?),
                    };
                    if !balance.is_consistent() {
                        let case_id =
                            CaseId::unchecked(format!("difference-{}-{}", id, balances.len()));
                        self.case(
                            s,
                            DepositCase {
                                case_id: case_id.clone(),
                                kind: CaseKind::ReconciliationDifference,
                                severity: CaseSeverity::Critical,
                                chain_profile_id: profile.chain_profile_id.clone(),
                                movement_id: None,
                                checkpoint_id: Some(id.clone()),
                                workflow_id: None,
                                chain_wallet_id: Some(wallet),
                                asset_id: Some(asset_id.clone()),
                                amount_base_units: Some(balance.difference().1),
                                detail: format!(
                                    "chain={} journal={} shortfall={}; investigation required",
                                    balance.chain_balance,
                                    balance.journal_balance,
                                    balance.journal_shortfall
                                ),
                                owner: "treasury-operations".into(),
                                state: CaseState::Open,
                                opened_at: source.now(),
                            },
                        )?;
                        cases_opened.push(case_id);
                    }
                    balances.push(balance);
                }
            }
            if source.finalized() != state {
                return Err(OicError::stale_evidence(
                    "checkpoint changed during reconciliation",
                ));
            }
            let body = ReconciliationCheckpointBody {
                checkpoint_id: id.clone(),
                chain_profile_id: profile.chain_profile_id.clone(),
                network_id: profile.network_id.clone(),
                state,
                journal_sequence: s.journal.len() as u64,
                journal_head_hash: s
                    .journal
                    .last()
                    .map(|e| e.entry_hash)
                    .unwrap_or(Hash32::ZERO),
                balances,
                cases_opened,
                sources: vec![source.source_id()],
                at: source.now(),
            };
            let checkpoint = ReconciliationCheckpoint {
                signature: self.sign(domain_hash(domains::RECONCILIATION, &body)?),
                body,
                reconciler_key_id: self.key_id.clone(),
            };
            self.event(
                s,
                LifecycleEventKind::CheckpointPublished {
                    checkpoint_id: id,
                    consistent: checkpoint.body.is_consistent(),
                },
                source.now(),
            )?;
            s.checkpoints.push(checkpoint.clone());
            Ok(checkpoint)
        })
    }
}

/// Sum journal credits and debits for a wallet/asset pair in base units.
/// Overflow returns `UnverifiableTransaction`.
fn journal_position(
    s: &OperationsExport,
    wallet: &ChainWalletId,
    asset: &AssetId,
) -> OicResult<(u128, u128)> {
    let mut credits = 0u128;
    let mut debits = 0u128;
    for e in s
        .journal
        .iter()
        .filter(|e| &e.body.chain_wallet_id == wallet && &e.body.asset_id == asset)
    {
        let total = if e.body.side == EntrySide::Credit {
            &mut credits
        } else {
            &mut debits
        };
        *total = total
            .checked_add(e.body.amount_base_units.0)
            .ok_or_else(|| OicError::unverifiable("journal amount overflow"))?;
    }
    Ok((credits, debits))
}

/// Sum canonical, observed inbound amounts for a wallet/asset pair.
/// Overflow returns `UnverifiableTransaction`.
fn pending_inbound(
    s: &OperationsExport,
    wallet: &ChainWalletId,
    asset: &AssetId,
) -> OicResult<u128> {
    s.movements
        .values()
        .filter(|r| {
            r.movement.chain_wallet_id.as_ref() == Some(wallet)
                && r.movement.asset_id.as_ref() == Some(asset)
                && r.movement.direction == MovementDirection::Inbound
                && r.movement.acceptance == MovementAcceptance::Observed
                && r.movement.canonicality == Canonicality::Canonical
        })
        .try_fold(0u128, |a, r| a.checked_add(r.movement.amount_base_units.0))
        .ok_or_else(|| OicError::unverifiable("pending amount overflow"))
}

/// Calculate settled credits minus debits and canonical, observed inbound
/// amounts for a wallet/asset pair. Supplied reservations reduce availability
/// to a minimum of zero. Overflow returns `UnverifiableTransaction`; negative
/// settled holdings require recovery.
fn holdings(
    s: &OperationsExport,
    wallet: &ChainWalletId,
    asset: &AssetId,
    reserved: Amount,
) -> OicResult<Holdings> {
    let (credits, debits) = journal_position(s, wallet, asset)?;
    let settled = credits.checked_sub(debits).ok_or_else(|| {
        OicError::new(
            ErrorCode::RecoveryRequired,
            "journal has negative holdings; reconcile and authorize a correction",
        )
    })?;
    let pending = pending_inbound(s, wallet, asset)?;
    Ok(Holdings {
        chain_wallet_id: Some(wallet.clone()),
        asset_id: Some(asset.clone()),
        settled: Amount(settled),
        reserved,
        pending_inbound: Amount(pending),
        available: Amount(settled.saturating_sub(reserved.0)),
        as_of_sequence: s.journal.len() as u64,
    })
}

/// Conservative wallet-local reservations. Mutually exclusive candidates may
/// over-reserve here; the authority remains the source of policy exposure.
///
/// Sum active asset outflows and native fees by source wallet and asset in
/// base units. `native_assets` maps fee networks to their native asset IDs;
/// fees without a mapping are omitted. When `wallets` includes inactive
/// ones, such as pending enrollment proposals, a matching active wallet is
/// the source. An unmatched source wallet, or more than one active (or,
/// with none active, inactive) match, returns `ScopeMismatch`; sum overflow
/// returns `UnverifiableTransaction`, and authority-store read errors
/// propagate.
///
/// Verify: `cargo test -p oic-service-reconciler --test money_loop`
pub fn outstanding_reservations<S: AuthorityStore>(
    store: &S,
    wallets: &[ChainWallet],
    native_assets: &BTreeMap<NetworkId, AssetId>,
) -> OicResult<BTreeMap<(ChainWalletId, AssetId), Amount>> {
    store.read(|s| {
        let mut totals = BTreeMap::<(ChainWalletId, AssetId), Amount>::new();
        for r in s.reservations.values().filter(|r| r.state.is_active()) {
            let wallet = source_wallet(&r.reservation, wallets.iter())?;
            add_reserved(&mut totals, &wallet.chain_wallet_id, &r.reservation.claims, native_assets)?;
        }
        Ok(totals)
    })?
}

/// Like [`outstanding_reservations`], but only for `wallet`: reservations
/// that do not name it are skipped instead of refused, so a pending
/// transaction on another chain cannot block this wallet's check.
/// `source` names the wallet a reservation's intent spends from when the
/// caller knows it; that settles a UTXO, which names no owner, even with
/// several wallets in one vault. Otherwise a reservation whose resources
/// match `wallet` and another enrolled wallet is refused. Reservations of
/// `exclude_family` are left out, so a replacement is not charged on top of
/// the candidates it replaces.
pub fn wallet_reservations<S: AuthorityStore>(
    store: &S,
    wallets: &[ChainWallet],
    wallet: &ChainWallet,
    native_assets: &BTreeMap<NetworkId, AssetId>,
    exclude_family: Option<&OperationFamilyId>,
    source: impl Fn(&IntentId) -> Option<ChainWalletId>,
) -> OicResult<BTreeMap<AssetId, Amount>> {
    store.read(|s| {
        // Same-family candidates on one exclusive claim (a fee bump over the
        // same nonce or inputs) can never both execute: like the authority,
        // charge each such group at its largest candidate, per asset.
        let mut groups = BTreeMap::<(ReservationId, Option<(OperationFamilyId, oic_authorization_state::ExposureClaimMode)>), BTreeMap<(ChainWalletId, AssetId), Amount>>::new();
        for (id, r) in s.reservations.iter().filter(|(_, r)| r.state.is_active()) {
            if exclude_family == Some(&r.reservation.operation_family_id) {
                continue;
            }
            let counted = match source(&r.intent_id) {
                Some(owner) => owner == wallet.chain_wallet_id,
                None => {
                    let others = wallets.iter().filter(|w| w.chain_wallet_id != wallet.chain_wallet_id);
                    reserves_wallet(&r.reservation, wallet)
                        && source_wallet(&r.reservation, std::iter::once(wallet).chain(others))?.chain_wallet_id == wallet.chain_wallet_id
                }
            };
            if !counted {
                continue;
            }
            let mode = r.effective_claim_mode();
            let key = if mode == oic_authorization_state::ExposureClaimMode::Additive {
                (id.clone(), None)
            } else {
                (ReservationId::unchecked(String::new()), Some((r.reservation.operation_family_id.clone(), mode)))
            };
            let mut own = BTreeMap::new();
            add_reserved(&mut own, &wallet.chain_wallet_id, &r.reservation.claims, native_assets)?;
            let group = groups.entry(key).or_default();
            for (asset, amount) in own {
                let max = group.entry(asset).or_default();
                *max = (*max).max(amount);
            }
        }
        let mut totals = BTreeMap::<AssetId, Amount>::new();
        for ((_, asset), amount) in groups.into_values().flatten() {
            let total = totals.entry(asset).or_default();
            *total = total.checked_add(amount).ok_or_else(|| OicError::unverifiable("reservation overflow"))?;
        }
        Ok(totals)
    })?
}

/// The one wallet `reservation` spends from. An active wallet is the
/// source when one matches, so a pending enrollment proposal (inactive
/// until activated) never shadows it; a retired wallet still carries its
/// own in-flight reservations when no active wallet matches. `ScopeMismatch`
/// when none or more than one candidate remains.
fn source_wallet<'a>(reservation: &Reservation, wallets: impl Iterator<Item = &'a ChainWallet>) -> OicResult<&'a ChainWallet> {
    let matches: Vec<&ChainWallet> = wallets.filter(|w| reserves_wallet(reservation, w)).collect();
    let active: Vec<&ChainWallet> = matches.iter().copied().filter(|w| w.active).collect();
    let candidates = if active.is_empty() { matches } else { active };
    match candidates.as_slice() {
        [] => Err(OicError::scope("active reservation has no enrolled source wallet")),
        [w] => Ok(*w),
        _ => Err(OicError::scope("active reservation matches more than one enrolled source wallet")),
    }
}

/// Whether `reservation` spends from `wallet`'s native resources.
fn reserves_wallet(reservation: &Reservation, wallet: &ChainWallet) -> bool {
    reservation.claims.resources.iter().any(|resource| match resource {
        NativeResource::EvmNonce { network_id, sender, .. } => {
            network_id == &wallet.network_id && sender == &wallet.address
        }
        NativeResource::SolanaBlockhash { network_id, fee_payer, .. } => {
            network_id == &wallet.network_id && fee_payer == &wallet.address
        }
        NativeResource::XrplSequence { network_id, account, .. } => {
            network_id == &wallet.network_id && account == &wallet.address
        }
        // A UTXO names no owner: attribute it to the reservation's vault
        // wallet on that network; callers refuse when more than one matches.
        NativeResource::BitcoinUtxo { network_id, .. } => {
            network_id == &wallet.network_id && reservation.vault_id == wallet.vault_id
        }
        _ => false,
    })
}

/// Add `claims`' outflows and native fees to `wallet`'s totals.
fn add_reserved(
    totals: &mut BTreeMap<(ChainWalletId, AssetId), Amount>,
    wallet: &ChainWalletId,
    claims: &ResourceClaims,
    native_assets: &BTreeMap<NetworkId, AssetId>,
) -> OicResult<()> {
    for outflow in &claims.asset_outflows {
        let total = totals.entry((wallet.clone(), outflow.asset_id.clone())).or_default();
        *total = total
            .checked_add(outflow.amount_base_units)
            .ok_or_else(|| OicError::unverifiable("reservation overflow"))?;
    }
    for fee in &claims.native_fees {
        if let Some(asset) = native_assets.get(&fee.network_id) {
            let total = totals.entry((wallet.clone(), asset.clone())).or_default();
            *total = total
                .checked_add(fee.amount_base_units)
                .ok_or_else(|| OicError::unverifiable("fee reservation overflow"))?;
        }
    }
    Ok(())
}
