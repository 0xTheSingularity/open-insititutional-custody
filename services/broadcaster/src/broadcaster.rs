//! The broadcaster: durable submission, cross-checked observation, and
//! invalidation proofs, all reported to the authorization-state authority.

use crate::client::{ChainClient, Commitment, PossiblyIssued};
use crate::store::{AttemptOutcome, SubmissionAttempt, SubmissionRecord, SubmissionStore, SupersededCandidate};
use oic_adapter_api::*;
use oic_authorization_state::{Authority, Clock};
use oic_service_authority_rpc::LifecycleEndpoint;
use oic_domain_types::*;
use parking_lot::Mutex;
use std::collections::BTreeMap;
use std::sync::Arc;

/// What every configured source agreed (or did not agree) the chain shows.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Seen {
    /// Not on the canonical chain at the evidence state.
    NotVisible,
    /// Included at `state`; `l2_settlement` as the adapter reported it.
    Included { state: StateReference, execution_success: bool, fee_paid: Amount, l2_settlement: Option<L2Settlement> },
    /// Finalized under the profile's finality commitment.
    Finalized(ChainObservation),
}

/// What one evidence source reports about a family's current transaction.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case", tag = "status")]
pub enum SourceObservation {
    /// Not on this source's canonical chain.
    NotVisible,
    /// Included at `state`, not yet final under the profile's commitment,
    /// with the fee this source reports.
    Included { state: StateReference, execution_success: bool, fee_paid: Amount },
    /// Final at `state` under the profile's finality commitment, with the fee
    /// and the hash of the decoded effects this source reports.
    Finalized { state: StateReference, execution_success: bool, fee_paid: Amount, effects_hash: Hash32 },
    /// The source gave no usable answer; `code` and `detail` say why.
    Unavailable { code: ErrorCode, detail: String },
}

/// One configured evidence source and what it reports.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SourceView {
    /// The evidence source.
    pub source: EvidenceSourceId,
    /// What it reports for the transaction.
    pub observed: SourceObservation,
}

/// Every configured source's view of one family's current transaction, read
/// by [`ChainBroadcaster::source_views`] without feeding the authority.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SourceReport {
    /// The family.
    pub operation_family_id: OperationFamilyId,
    /// The chain profile its candidate was built for.
    pub chain_profile_id: ChainProfileId,
    /// The current candidate's transaction id.
    pub chain_tx_id: ChainTxId,
    /// When the sources were read.
    pub read_at: UnixSeconds,
    /// One entry per configured source, in configuration order.
    pub sources: Vec<SourceView>,
    /// True only when every source answered and all answers are equal.
    pub agree: bool,
}

/// Network registration: profile, pinned adapter, client.
struct Network {
    profile: ChainProfile,
    adapter: Arc<dyn ChainAdapter>,
    client: Arc<dyn ChainClient>,
}

/// The in-process broadcaster over a local `Authority`, as used by the API and
/// local stack. Build one with `Broadcaster::new(authority, store, clock)`.
pub type Broadcaster<S> = ChainBroadcaster<Authority<S>>;

/// Broadcaster service core over any [`LifecycleEndpoint`]. Holds no keys; it
/// can only hand already signed bytes to a chain and report what the chain
/// shows.
///
/// For a gateway that reaches the D1 authority over channel 12, pass an
/// `oic_service_authority_rpc::AuthorityRpcClient` (or `Arc<dyn
/// LifecycleEndpoint>`) to [`ChainBroadcaster::new`]; every `family` read and
/// observation then travels as an `AuthorityRequest::Family`/`Observe`.
/// `signer-net/tests/network.rs::networked_lifecycle_reaches_chain_finality`
/// shows that path reaching `FINALIZED_SUCCESS`.
pub struct ChainBroadcaster<A: LifecycleEndpoint + ?Sized> {
    authority: Arc<A>,
    clients: BTreeMap<NetworkId, Arc<dyn ChainClient>>,
    adapters: BTreeMap<AdapterId, Arc<dyn ChainAdapter>>,
    profiles: BTreeMap<ChainProfileId, ChainProfile>,
    store: Arc<dyn SubmissionStore>,
    clock: Arc<dyn Clock>,
    /// Per-family claim serializing every load-mutate-store sequence. A caller
    /// that waits here reloads the newest record, so a delayed submit cannot
    /// overwrite newer inclusion or finality evidence and concurrent submits
    /// cannot lose each other's attempt history.
    locks: Mutex<BTreeMap<OperationFamilyId, Arc<Mutex<()>>>>,
}

fn not_found(detail: impl Into<String>) -> OicError {
    OicError::new(ErrorCode::NotFound, detail)
}

impl<A: LifecycleEndpoint + ?Sized> ChainBroadcaster<A> {
    /// Start with no networks; add each with [`Self::register_network`].
    pub fn new(authority: Arc<A>, store: Arc<dyn SubmissionStore>, clock: Arc<dyn Clock>) -> Self {
        ChainBroadcaster { authority, clients: BTreeMap::new(), adapters: BTreeMap::new(), profiles: BTreeMap::new(), store, clock, locks: Mutex::new(BTreeMap::new()) }
    }

    /// The claim for one family's record. Public mutating entry points hold it
    /// across their whole read-modify-write sequence.
    fn family_claim(&self, family: &OperationFamilyId) -> Arc<Mutex<()>> {
        self.locks.lock().entry(family.clone()).or_default().clone()
    }

    /// Register a network. The client must serve the profile's network and
    /// the adapter must be the profile's adapter.
    ///
    /// Call it once per chain profile before any `submit`. Refuses with
    /// `ScopeMismatch` when the client's network or the adapter id differs
    /// from the profile's, and with `InvalidRequest` when the client declares
    /// no evidence sources. Test: `tests/evm.rs::bindings_and_registration_are_checked`.
    pub fn register_network(&mut self, profile: ChainProfile, adapter: Arc<dyn ChainAdapter>, client: Arc<dyn ChainClient>) -> OicResult<()> {
        if client.network_id() != profile.network_id {
            return Err(OicError::scope(format!("client serves {} but profile {} is for {}", client.network_id(), profile.chain_profile_id, profile.network_id)));
        }
        if adapter.manifest().adapter_id != profile.adapter_id {
            return Err(OicError::scope(format!("adapter {} does not implement profile adapter {}", adapter.manifest().adapter_id, profile.adapter_id)));
        }
        if client.sources().is_empty() {
            return Err(OicError::invalid_request("chain client declares no evidence sources"));
        }
        self.clients.insert(profile.network_id.clone(), client);
        self.adapters.insert(profile.adapter_id.clone(), adapter);
        self.profiles.insert(profile.chain_profile_id.clone(), profile);
        Ok(())
    }

    /// The authority seam this broadcaster reports to, for callers that need
    /// to read the family record it feeds.
    pub fn authority(&self) -> &Arc<A> {
        &self.authority
    }

    fn network(&self, profile_id: &ChainProfileId) -> OicResult<Network> {
        let profile = self.profiles.get(profile_id).cloned().ok_or_else(|| not_found(format!("chain profile {profile_id} is not registered")))?;
        let adapter = self.adapters.get(&profile.adapter_id).cloned().ok_or_else(|| not_found(format!("adapter {} is not registered", profile.adapter_id)))?;
        let client = self.clients.get(&profile.network_id).cloned().ok_or_else(|| not_found(format!("no client for network {}", profile.network_id)))?;
        Ok(Network { profile, adapter, client })
    }

    /// The stored record of a family, if any. Read-only; it never touches the
    /// chain or the authority.
    pub fn record(&self, family: &OperationFamilyId) -> OicResult<Option<SubmissionRecord>> {
        self.store.get(family)
    }

    fn load(&self, family: &OperationFamilyId) -> OicResult<SubmissionRecord> {
        self.store.get(family)?.ok_or_else(|| not_found(format!("no submission record for family {family}")))
    }

    fn put(&self, rec: &mut SubmissionRecord) -> OicResult<()> {
        rec.updated_at = self.clock.now();
        self.store.put(rec)
    }

    fn check_binding(candidate: &Candidate, signed: &SignedTransaction, family: &OperationFamilyId, profile_id: &ChainProfileId) -> OicResult<()> {
        if &candidate.operation_family_id != family {
            return Err(OicError::scope("candidate belongs to another operation family"));
        }
        if &candidate.chain_profile_id != profile_id {
            return Err(OicError::scope("candidate was built for another chain profile"));
        }
        if signed.candidate_id != candidate.candidate_id || signed.candidate_revision != candidate.candidate_revision {
            return Err(OicError::scope("signed transaction is not bound to this candidate revision"));
        }
        Ok(())
    }

    /// Record (without broadcasting) a candidate whose signature may exist,
    /// e.g. recovered from a signer after an issuance timeout. The record
    /// shows `ISSUANCE_UNKNOWN` until chain evidence resolves it.
    ///
    /// Follow it with [`Self::resolve_unknown`]. Repeating it with the same
    /// candidate and bytes returns the existing record. A candidate of
    /// another family or profile, or signed bytes bound to another candidate
    /// revision, is `ScopeMismatch`; an unregistered profile is `NotFound`.
    /// Test: `tests/bitcoin_xrpl.rs::bitcoin_issuance_unknown_resolves_only_after_a_final_conflicting_spend`.
    ///
    /// **Adopting a released sibling.** When the family already has a record
    /// (its original was submitted) and `candidate` is another candidate the
    /// authority released, such as a fee bump whose issuance stopped after
    /// the release and before `submit` recorded it, the call adopts it
    /// without handing anything to the chain: a higher revision becomes the
    /// current candidate with no attempts and the old current one moves to
    /// [`SubmissionRecord::superseded`]; a lower revision, or any sibling of
    /// a family already included or resolved, is added to `superseded`.
    /// `poll` then watches every candidate and `resolve_unknown` accounts
    /// for it, so a released bump is never left untracked. Broadcast it
    /// with [`Self::rebroadcast`] (once), or let the original confirm. The
    /// raw bytes carry no cancellation label, so after a cancel request
    /// `rebroadcast` refuses an adopted cancellation: hand it over with
    /// [`Self::submit_cancellation`], which labels it and sends it. Test:
    /// `tests/evm.rs::recovered_cancellation_is_sent_by_submit_cancellation`.
    /// Adopting it again returns the record unchanged, so it is never
    /// broadcast twice. Refusals: `NotFound` when the authority lists no
    /// possibly issued candidate with that id and revision;
    /// `Conflict` for a recorded candidate id with other bytes;
    /// `IssuanceUncertain` for a quarantined family. Test:
    /// `tests/bitcoin_xrpl.rs::bitcoin_fee_bump_released_but_unrecorded_before_a_crash_is_adopted_once`.
    pub fn register_possibly_issued(&self, family: &OperationFamilyId, candidate: &Candidate, signed: &SignedTransaction, profile_id: &ChainProfileId) -> OicResult<SubmissionRecord> {
        Self::check_binding(candidate, signed, family, profile_id)?;
        let net = self.network(profile_id)?;
        let claim = self.family_claim(family);
        let _claimed = claim.lock();
        if let Some(existing) = self.store.get(family)? {
            return self.adopt_sibling(existing, candidate, signed);
        }
        let now = self.clock.now();
        let mut rec = SubmissionRecord {
            operation_family_id: family.clone(),
            chain_profile_id: profile_id.clone(),
            network_id: net.profile.network_id.clone(),
            candidate: candidate.clone(),
            signed: signed.clone(),
            attempts: vec![],
            lifecycle: LifecycleState::IssuanceUnknown,
            last_inclusion: None,
            last_observation: None,
            quarantined: false,
            created_at: now,
            updated_at: now,
            superseded: vec![],
            cancel_requested_at: None,
            cancellation_candidate_ids: vec![],
        };
        self.put(&mut rec)?;
        Ok(rec)
    }

    /// [`Self::register_possibly_issued`] for a family that already has a
    /// record. The caller holds the family claim.
    fn adopt_sibling(&self, mut rec: SubmissionRecord, candidate: &Candidate, signed: &SignedTransaction) -> OicResult<SubmissionRecord> {
        if let Some((_, known)) = rec.possibly_issued().into_iter().find(|(c, _)| c.candidate_id == candidate.candidate_id) {
            if known == signed && rec.possibly_issued().iter().any(|(c, _)| *c == candidate) {
                return Ok(rec);
            }
            return Err(OicError::new(ErrorCode::Conflict, "the family already records this candidate id with other bytes"));
        }
        let fam = self.authority.family(&rec.operation_family_id)?;
        if fam.quarantined || rec.quarantined {
            return Err(OicError::new(ErrorCode::IssuanceUncertain, "operation family is quarantined by conflicting chain evidence"));
        }
        if !fam.candidates.iter().any(|c| c.candidate_id == candidate.candidate_id && c.candidate_revision == candidate.candidate_revision && c.possibly_issued) {
            return Err(not_found(format!("the authority has not released candidate {} revision {}", candidate.candidate_id, candidate.candidate_revision)));
        }
        let adopted = SupersededCandidate { candidate: candidate.clone(), signed: signed.clone(), attempts: vec![] };
        let settled = rec.lifecycle.terminal_released() || rec.last_inclusion.is_some();
        if settled || candidate.candidate_revision <= rec.candidate.candidate_revision {
            rec.superseded.push(adopted);
        } else {
            let replaced = SupersededCandidate {
                candidate: std::mem::replace(&mut rec.candidate, adopted.candidate),
                signed: std::mem::replace(&mut rec.signed, adopted.signed),
                attempts: std::mem::take(&mut rec.attempts),
            };
            rec.superseded.push(replaced);
        }
        self.put(&mut rec)?;
        Ok(rec)
    }

    /// Durably record a pending attempt, hand the bytes to the chain, then
    /// record the acknowledgement and report `Submitted` to the authority.
    /// A client error leaves the submission `SUBMISSION_UNKNOWN` (A18).
    ///
    /// Holds the per-family claim for the whole sequence: concurrent submits
    /// serialize, each reloads the newest record, and a record that already
    /// shows inclusion or a terminal lifecycle is returned without another
    /// network hand-off, so stored evidence never regresses.
    ///
    /// Replacement (RFC 0001 §9.4): submitting a different candidate of a
    /// family that already has a record broadcasts it as a replacement. The
    /// earlier candidate moves to [`SubmissionRecord::superseded`] and stays
    /// watched, because its signed bytes may still execute; `poll` reports
    /// whichever one the chain includes. Call sequence: build the
    /// replacement with `oic_service_builder::build_replacement`, approve and
    /// sign it through the coordinator (the authority releases it only when
    /// it is mutually exclusive with every possibly issued sibling), then
    /// call `submit` with it. Refused with `Conflict` when its revision is
    /// not above the current one, when a candidate of the family is already
    /// included or the family is resolved (wait for `poll`), or after
    /// [`Self::request_cancel`]. Test: `replacement_*` in `tests/evm.rs`.
    ///
    /// Other refusals: the same `ScopeMismatch` binding checks and `NotFound`
    /// as [`Self::register_possibly_issued`], and `IssuanceUncertain` for a
    /// quarantined family. Only a `VerifiedSignedTransaction` (checked by the
    /// adapter) can be submitted.
    pub fn submit(&self, family: &OperationFamilyId, candidate: &Candidate, signed: &VerifiedSignedTransaction, profile_id: &ChainProfileId) -> OicResult<SubmissionRecord> {
        self.submit_kind(family, candidate, signed, profile_id, false)
    }

    /// Broadcast a cancellation candidate of `family` (RFC 0001 §12.2): a
    /// same-resource transaction that moves no asset (EVM: a 0-value
    /// self-transfer at the replaced nonce, built by
    /// `oic_service_builder::build_cancellation`). Once final it consumes
    /// the resource, so the chain itself proves every other candidate of the
    /// family invalid and the authority settles the family as
    /// `DEFINITIVELY_INVALIDATED` with only the fee charged.
    ///
    /// How to use: call it instead of [`Self::submit`] with the signed
    /// cancellation, which the caller knows is one because the adapter
    /// decoded its bytes as `DecodedOperation::Cancellation` when it was
    /// built, approved and signed. It records a cancel request as
    /// [`Self::request_cancel`] does, so no transfer candidate is broadcast
    /// again, and then broadcasts the cancellation like a replacement: the
    /// earlier candidate moves to [`SubmissionRecord::superseded`] and stays
    /// watched, because it may still win the race. Unlike the transfer, the
    /// cancellation may be submitted again and rebroadcast after the
    /// request, and a higher-revision cancellation may replace it. Refusals
    /// are those of [`Self::submit`] apart from the cancel request. Test:
    /// `cancellation_invalidates_the_transfer_and_charges_only_its_fee` in
    /// `tests/evm.rs`.
    pub fn submit_cancellation(&self, family: &OperationFamilyId, candidate: &Candidate, signed: &VerifiedSignedTransaction, profile_id: &ChainProfileId) -> OicResult<SubmissionRecord> {
        self.submit_kind(family, candidate, signed, profile_id, true)
    }

    fn submit_kind(&self, family: &OperationFamilyId, candidate: &Candidate, signed: &VerifiedSignedTransaction, profile_id: &ChainProfileId, cancellation: bool) -> OicResult<SubmissionRecord> {
        let signed = &signed.signed;
        Self::check_binding(candidate, signed, family, profile_id)?;
        let net = self.network(profile_id)?;
        let claim = self.family_claim(family);
        let _claimed = claim.lock();
        // Read quarantine state under the claim: a concurrent poll can
        // quarantine the family, and the check must see that outcome.
        let fam = self.authority.family(family)?;
        if fam.quarantined {
            return Err(OicError::new(ErrorCode::IssuanceUncertain, "operation family is quarantined by conflicting chain evidence"));
        }
        let now = self.clock.now();
        let mut rec = match self.store.get(family)? {
            Some(existing) if existing.quarantined => {
                return Err(OicError::new(ErrorCode::IssuanceUncertain, "operation family is quarantined by conflicting chain evidence"));
            }
            Some(existing) if existing.candidate == *candidate && existing.signed == *signed => {
                if existing.lifecycle.terminal_released() || existing.last_inclusion.is_some() {
                    return Ok(existing);
                }
                // A retry of the same bytes is still a new broadcast: after
                // request_cancel it is refused like rebroadcast, unless the
                // bytes are the cancellation itself. `submit_cancellation`
                // labels them here, which a cancellation adopted through
                // `register_possibly_issued` (raw bytes, no label) needs.
                if existing.cancel_requested_at.is_some() && !cancellation && !existing.current_is_cancellation() {
                    return Err(OicError::new(ErrorCode::Conflict, "cancellation was requested for this family; the signed bytes are not broadcast again"));
                }
                existing
            }
            Some(mut existing) => {
                Self::check_replacement(&existing, candidate, cancellation)?;
                let replaced = SupersededCandidate {
                    candidate: std::mem::replace(&mut existing.candidate, candidate.clone()),
                    signed: std::mem::replace(&mut existing.signed, signed.clone()),
                    attempts: std::mem::take(&mut existing.attempts),
                };
                existing.superseded.push(replaced);
                existing
            }
            None => SubmissionRecord {
                operation_family_id: family.clone(),
                chain_profile_id: profile_id.clone(),
                network_id: net.profile.network_id.clone(),
                candidate: candidate.clone(),
                signed: signed.clone(),
                attempts: vec![],
                lifecycle: fam.lifecycle,
                last_inclusion: None,
                last_observation: None,
                quarantined: false,
                created_at: now,
                updated_at: now,
                superseded: vec![],
                cancel_requested_at: None,
                cancellation_candidate_ids: vec![],
            },
        };
        if cancellation {
            rec.cancel_requested_at.get_or_insert(now);
            if !rec.cancellation_candidate_ids.contains(&candidate.candidate_id) {
                rec.cancellation_candidate_ids.push(candidate.candidate_id.clone());
            }
        }
        self.attempt(&mut rec, &net)?;
        Ok(rec)
    }

    /// Refuse to broadcast `candidate` in place of the current one of
    /// `existing` unless it is a proper replacement (see [`Self::submit`]).
    fn check_replacement(existing: &SubmissionRecord, candidate: &Candidate, cancellation: bool) -> OicResult<()> {
        if existing.cancel_requested_at.is_some() && !cancellation {
            return Err(OicError::new(ErrorCode::Conflict, "cancellation was requested for this family; no replacement is broadcast"));
        }
        if existing.lifecycle.terminal_released() || existing.last_inclusion.is_some() {
            return Err(OicError::new(ErrorCode::Conflict, format!("a candidate of this family is already included or resolved ({:?}); poll it instead", existing.lifecycle)));
        }
        if candidate.candidate_revision <= existing.candidate.candidate_revision || existing.possibly_issued().iter().any(|(c, _)| c.candidate_id == candidate.candidate_id) {
            return Err(OicError::new(ErrorCode::Conflict, "a replacement needs a new candidate id and a revision above the current candidate"));
        }
        Ok(())
    }

    /// Record a cancellation request for a family whose signature may exist
    /// (RFC 0001 §12.2: after issuance, cancel is a request, never a
    /// guarantee that money cannot move).
    ///
    /// How to use: call it when a caller cancels an operation after
    /// dispatch. It durably sets [`SubmissionRecord::cancel_requested_at`]
    /// (the first request's time; repeating returns the record unchanged)
    /// and from then on [`Self::rebroadcast`] and replacement submits are
    /// refused with `Conflict`, so the platform stops helping the transfer
    /// land; only a cancellation from [`Self::submit_cancellation`] is still
    /// broadcast. Nothing on chain changes: the exposure stays reserved and
    /// `poll` / `resolve_unknown` still report what the chain does, which
    /// may be inclusion. `NotFound` when the family has no record. Test:
    /// `cancel_request_stops_rebroadcast_and_replacement_but_not_observation`
    /// in `tests/evm.rs`.
    pub fn request_cancel(&self, family: &OperationFamilyId) -> OicResult<SubmissionRecord> {
        let claim = self.family_claim(family);
        let _claimed = claim.lock();
        let mut rec = self.load(family)?;
        if rec.cancel_requested_at.is_none() {
            rec.cancel_requested_at = Some(self.clock.now());
            self.put(&mut rec)?;
        }
        Ok(rec)
    }

    /// Hand the recorded signed bytes to the chain again (the same bytes; no
    /// new signature can be created here). Used after a reorg dropped the
    /// transaction or after an unacknowledged attempt. Refused with
    /// `Conflict` after [`Self::request_cancel`] (unless the current
    /// candidate is the cancellation from [`Self::submit_cancellation`]),
    /// `IssuanceUncertain` for a
    /// quarantined family and `NotFound` without a record. Test:
    /// `tests/solana.rs::solana_fork_drops_then_rebroadcast_finalizes`.
    pub fn rebroadcast(&self, family: &OperationFamilyId) -> OicResult<SubmissionRecord> {
        let claim = self.family_claim(family);
        let _claimed = claim.lock();
        let mut rec = self.load(family)?;
        if rec.cancel_requested_at.is_some() && !rec.current_is_cancellation() {
            return Err(OicError::new(ErrorCode::Conflict, "cancellation was requested for this family; the signed bytes are not rebroadcast"));
        }
        if rec.quarantined || self.authority.family(family)?.quarantined {
            return Err(OicError::new(ErrorCode::IssuanceUncertain, "operation family is quarantined by conflicting chain evidence"));
        }
        if rec.lifecycle.terminal_released() {
            return Err(OicError::new(ErrorCode::Conflict, format!("operation already resolved as {:?}", rec.lifecycle)));
        }
        let net = self.network(&rec.chain_profile_id)?;
        self.attempt(&mut rec, &net)?;
        Ok(rec)
    }

    fn attempt(&self, rec: &mut SubmissionRecord, net: &Network) -> OicResult<()> {
        let n = u32::try_from(rec.attempts.len() + 1).map_err(|_| OicError::internal("attempt counter overflow"))?;
        rec.attempts.push(SubmissionAttempt { attempt: n, started_at: self.clock.now(), outcome: AttemptOutcome::Pending });
        // Durable BEFORE the chain sees the bytes.
        self.put(rec)?;
        let result = net.client.submit(&rec.signed);
        let at = self.clock.now();
        let outcome = match result {
            Ok(tx_id) if tx_id == rec.signed.chain_tx_id => AttemptOutcome::Acknowledged { tx_id, at },
            Ok(other) => AttemptOutcome::ErrorReported {
                code: ErrorCode::UnverifiableTransaction,
                detail: format!("client acknowledged tx id {other}, expected {}", rec.signed.chain_tx_id),
                at,
            },
            Err(e) => AttemptOutcome::ErrorReported { code: e.code, detail: e.detail, at },
        };
        let acknowledged = matches!(outcome, AttemptOutcome::Acknowledged { .. });
        if let Some(last) = rec.attempts.last_mut() {
            last.outcome = outcome;
        }
        if acknowledged {
            if rec.last_inclusion.is_none() && !rec.lifecycle.terminal_released() {
                let source = net.client.sources().into_iter().next().ok_or_else(|| OicError::internal("client has no sources"))?;
                let obs = ChainObservation::Submitted { tx_id: rec.signed.chain_tx_id.clone(), source, at };
                rec.lifecycle = self.authority.record_observation(&rec.operation_family_id, &rec.candidate.candidate_id, obs.clone())?;
                rec.last_observation = Some(obs);
            }
        } else if rec.last_inclusion.is_none() && !rec.lifecycle.terminal_released() && !rec.attempts.iter().any(|a| matches!(a.outcome, AttemptOutcome::Acknowledged { .. })) {
            // Nothing ever acknowledged and nothing observed: the outcome is unknown.
            rec.lifecycle = LifecycleState::SubmissionUnknown;
        }
        self.put(rec)
    }

    /// After a restart: every attempt still `Pending` was interrupted between
    /// the durable record and the acknowledgement. Its outcome is unknown.
    /// Returns the affected families.
    ///
    /// Call it once at startup, before serving, and then
    /// [`Self::resolve_unknown`] on each returned family. Test:
    /// `tests/evm.rs::crash_before_ack_reopens_as_submission_unknown_then_resolves`.
    pub fn recover(&self) -> OicResult<Vec<OperationFamilyId>> {
        let mut out = Vec::new();
        for rec in self.store.list()? {
            let claim = self.family_claim(&rec.operation_family_id);
            let _claimed = claim.lock();
            // Reload under the claim; another caller may have advanced it.
            let Some(mut rec) = self.store.get(&rec.operation_family_id)? else {
                continue;
            };
            let mut touched = false;
            for a in rec.attempts.iter_mut().filter(|a| a.outcome == AttemptOutcome::Pending) {
                a.outcome = AttemptOutcome::Interrupted { recovered_at: self.clock.now() };
                touched = true;
            }
            if touched {
                if rec.last_inclusion.is_none() && !rec.lifecycle.terminal_released() {
                    rec.lifecycle = LifecycleState::SubmissionUnknown;
                }
                self.put(&mut rec)?;
                out.push(rec.operation_family_id.clone());
            }
        }
        Ok(out)
    }

    /// Classify one adapter observation result. A `Finalized` result from a
    /// non-finality view is downgraded to `Included`.
    fn classify(result: OicResult<ChainObservation>) -> OicResult<Seen> {
        match result {
            Ok(ChainObservation::Submitted { .. }) => Ok(Seen::NotVisible),
            Ok(ChainObservation::Included { state, execution_success, fee_paid, l2_settlement, .. })
            | Ok(ChainObservation::Finalized { state, execution_success, fee_paid, l2_settlement, .. }) => {
                Ok(Seen::Included { state, execution_success, fee_paid, l2_settlement })
            }
            Ok(other) => Err(OicError::unverifiable(format!("adapter observe returned an unexpected observation {other:?}"))),
            // The scope was checked before observing; a missing transaction item
            // means the transaction is not on the canonical chain at that state.
            Err(e) if e.code == ErrorCode::StaleEvidence => Ok(Seen::NotVisible),
            Err(e) => Err(e),
        }
    }

    fn observe_source(&self, net: &Network, source: &EvidenceSourceId, tx_id: &ChainTxId) -> OicResult<Seen> {
        let now = Some(self.clock.now());
        let latest = net.client.evidence_for_tx(source, tx_id, Commitment::Latest)?;
        check_evidence_scope(&net.profile, &latest, now)?;
        if latest.state.height > net.client.head().height {
            return Err(OicError::stale_evidence(format!("source {source} reports a state above the client's head")));
        }
        let seen = Self::classify(net.adapter.observe(tx_id, &net.profile, &latest))?;
        if matches!(seen, Seen::NotVisible) {
            return Ok(seen);
        }
        let fin = net.client.evidence_for_tx(source, tx_id, Commitment::Finalized)?;
        check_evidence_scope(&net.profile, &fin, now)?;
        if fin.state.commitment == net.profile.finality_commitment && fin.state.height <= net.client.finalized().height {
            if let Ok(obs @ ChainObservation::Finalized { .. }) = net.adapter.observe(tx_id, &net.profile, &fin) {
                return Ok(Seen::Finalized(obs));
            }
        }
        Ok(seen)
    }

    /// Cross-check every source. `Ok(Ok(seen))` when they agree,
    /// `Ok(Err(conflict))` when they do not.
    fn observe_all(&self, net: &Network, tx_id: &ChainTxId) -> OicResult<Result<Seen, ChainObservation>> {
        let sources = net.client.sources();
        let mut seen: Vec<(EvidenceSourceId, Seen)> = Vec::with_capacity(sources.len());
        for s in &sources {
            seen.push((s.clone(), self.observe_source(net, s, tx_id)?));
        }
        if seen.is_empty() {
            return Err(OicError::internal("client has no sources"));
        }
        if let Some(agreed) = agree(&seen) {
            return Ok(Ok(agreed));
        }
        let detail = seen.iter().map(|(s, v)| format!("{s}: {v:?}")).collect::<Vec<_>>().join("; ");
        Ok(Err(ChainObservation::Conflict { sources, detail: format!("sources disagree about {tx_id}: {detail}") }))
    }

    /// Read what every configured evidence source reports about the family's
    /// current transaction, for an investigator comparing RPC sources (RFC
    /// 004 F6). Read-only: nothing is fed to the authority and the record is
    /// not written, so a disagreement seen here quarantines nothing; `poll`
    /// remains the only path that acts on evidence. A source that errors is
    /// reported `Unavailable` instead of failing the whole read. `NotFound`
    /// without a record. Test: `source_views_report_each_source_without_feeding`
    /// in `tests/evm.rs`.
    pub fn source_views(&self, family: &OperationFamilyId) -> OicResult<SourceReport> {
        let rec = self.load(family)?;
        let net = self.network(&rec.chain_profile_id)?;
        let tx_id = rec.signed.chain_tx_id.clone();
        let (sources, seen_all): (Vec<SourceView>, Vec<Option<Seen>>) = net
            .client
            .sources()
            .into_iter()
            .map(|source| {
                let seen = self.observe_source(&net, &source, &tx_id);
                let observed = match &seen {
                    Ok(Seen::NotVisible) => SourceObservation::NotVisible,
                    Ok(Seen::Included { state, execution_success, fee_paid, .. }) => {
                        SourceObservation::Included { state: state.clone(), execution_success: *execution_success, fee_paid: *fee_paid }
                    }
                    Ok(Seen::Finalized(ChainObservation::Finalized { state, execution_success, fee_paid, effects_hash, .. })) => SourceObservation::Finalized {
                        state: state.clone(),
                        execution_success: *execution_success,
                        fee_paid: *fee_paid,
                        effects_hash: *effects_hash,
                    },
                    Ok(Seen::Finalized(other)) => SourceObservation::Unavailable { code: ErrorCode::UnverifiableTransaction, detail: format!("unexpected observation {other:?}") },
                    Err(e) => SourceObservation::Unavailable { code: e.code, detail: e.detail.clone() },
                };
                (SourceView { source, observed }, seen.ok())
            })
            .unzip();
        // Agreement compares the complete observations, exactly as `poll`
        // does before it quarantines, not the projection shown above.
        let agree = seen_all.iter().all(|s| s.is_some() && *s == seen_all[0]);
        Ok(SourceReport { operation_family_id: family.clone(), chain_profile_id: rec.chain_profile_id, chain_tx_id: tx_id, read_at: self.clock.now(), sources, agree })
    }

    fn feed(&self, rec: &mut SubmissionRecord, obs: ChainObservation) -> OicResult<()> {
        rec.lifecycle = self.authority.record_observation(&rec.operation_family_id, &rec.candidate.candidate_id, obs.clone())?;
        rec.last_observation = Some(obs);
        Ok(())
    }

    /// Fetch evidence from every source, cross-check, and feed the agreed
    /// observation to the authority. Disagreement quarantines the family; a
    /// quarantined family is never fed again (no release, A30).
    ///
    /// Call it periodically per family until the returned lifecycle is
    /// terminal; a terminal family returns at once. `NotFound` without a
    /// record. Tests: `*_submitted_to_*_with_two_agreeing_sources` and
    /// `tests/bitcoin_xrpl.rs::xrpl_lying_source_quarantines_instead_of_finalizing`.
    pub fn poll(&self, family: &OperationFamilyId) -> OicResult<LifecycleState> {
        let claim = self.family_claim(family);
        let _claimed = claim.lock();
        let mut rec = self.load(family)?;
        self.poll_record(&mut rec)?;
        Ok(rec.lifecycle)
    }

    fn poll_record(&self, rec: &mut SubmissionRecord) -> OicResult<()> {
        if rec.lifecycle.terminal_released() {
            return Ok(());
        }
        let fam = self.authority.family(&rec.operation_family_id)?;
        if fam.quarantined || rec.quarantined {
            rec.quarantined = true;
            rec.lifecycle = fam.lifecycle;
            return self.put(rec);
        }
        let net = self.network(&rec.chain_profile_id)?;
        if let Some(previous) = &rec.last_inclusion {
            net.client.note_inclusion(&rec.signed.chain_tx_id, previous);
        }
        let mut seen = self.observe_all(&net, &rec.signed.chain_tx_id)?;
        if seen == Ok(Seen::NotVisible) {
            // A replaced candidate shares the native resource (EVM nonce), so
            // at most one of them can be included; report whichever it is.
            for i in 0..rec.superseded.len() {
                let other = self.observe_all(&net, &rec.superseded[i].signed.chain_tx_id)?;
                if other != Ok(Seen::NotVisible) {
                    if let Some(previous_state) = rec.last_inclusion.take() {
                        let tx_id = rec.signed.chain_tx_id.clone();
                        self.feed(rec, ChainObservation::Reorged { tx_id, previous_state })?;
                    }
                    rec.promote(i);
                    seen = other;
                    break;
                }
            }
        }
        let tx_id = rec.signed.chain_tx_id.clone();
        match seen {
            Err(conflict) => {
                self.feed(rec, conflict)?;
                rec.quarantined = true;
            }
            Ok(Seen::NotVisible) => {
                if let Some(previous_state) = rec.last_inclusion.take() {
                    self.feed(rec, ChainObservation::Reorged { tx_id, previous_state })?;
                }
            }
            Ok(Seen::Included { state, execution_success, fee_paid, l2_settlement }) => {
                let reported = matches!(&rec.last_observation, Some(ChainObservation::Included { l2_settlement: s, .. }) if *s == l2_settlement);
                let same = rec.last_inclusion.as_ref() == Some(&state) && rec.lifecycle == LifecycleState::Included && reported;
                if !same {
                    if let Some(previous_state) = rec.last_inclusion.take().filter(|p| p.hash != state.hash) {
                        self.feed(rec, ChainObservation::Reorged { tx_id: tx_id.clone(), previous_state })?;
                    }
                    self.feed(rec, ChainObservation::Included { tx_id, state: state.clone(), execution_success, fee_paid, l2_settlement })?;
                    rec.last_inclusion = Some(state);
                }
            }
            Ok(Seen::Finalized(obs)) => {
                if let ChainObservation::Finalized { state, .. } = &obs {
                    rec.last_inclusion = Some(state.clone());
                }
                self.feed(rec, obs)?;
            }
        }
        self.put(rec)
    }

    /// Resolve `SUBMISSION_UNKNOWN` / `ISSUANCE_UNKNOWN`: first look for the
    /// signed transaction on chain (the real outcome wins); otherwise ask the
    /// adapter to prove invalidation from the possibly issued signed bytes
    /// at the finality view of every source. Only unanimous `Definitive`
    /// proofs release the reservation; anything else stays unknown.
    ///
    /// Call it for families that `recover` returned or that are
    /// `SUBMISSION_UNKNOWN` / `ISSUANCE_UNKNOWN`, and retry later while it
    /// still returns an unknown state. Tests: the `*_issuance_unknown_*` cases
    /// in `tests/solana.rs`, `tests/bitcoin_xrpl.rs` and `tests/cosmos_move.rs`.
    pub fn resolve_unknown(&self, family: &OperationFamilyId) -> OicResult<LifecycleState> {
        let claim = self.family_claim(family);
        let _claimed = claim.lock();
        let mut rec = self.load(family)?;
        self.poll_record(&mut rec)?;
        if rec.quarantined || rec.lifecycle.terminal_released() || rec.last_inclusion.is_some() {
            return Ok(rec.lifecycle);
        }
        let net = self.network(&rec.chain_profile_id)?;
        // Every candidate whose signature may exist must be accounted for,
        // including replaced ones (§9.4: a replacement is not proof that
        // the original is invalidated).
        let issued: Vec<PossiblyIssued> = rec.possibly_issued().into_iter().map(|(c, s)| PossiblyIssued { candidate: c.clone(), signed: s.clone() }).collect();
        let candidates: Vec<Candidate> = issued.iter().map(|p| p.candidate.clone()).collect();
        let mut proof: Option<(String, StateReference)> = None;
        for s in net.client.sources() {
            let ev = net.client.evidence_for_candidates(&s, &issued, Commitment::Finalized)?;
            check_evidence_scope(&net.profile, &ev, Some(self.clock.now()))?;
            match net.adapter.prove_invalidation(family, &candidates, &net.profile, &ev)? {
                InvalidationEvidence::Definitive { reason, state } => {
                    if proof.is_none() {
                        proof = Some((reason, state));
                    }
                }
                InvalidationEvidence::Unknown => return self.still_unknown(rec),
            }
        }
        let (reason, state) = proof.ok_or_else(|| OicError::internal("client has no sources"))?;
        for candidate_id in candidates.iter().rev().map(|c| c.candidate_id.clone()) {
            // Superseded candidates first and the current one last, so the
            // recorded lifecycle is the authority's answer for the family
            // once every sibling is invalidated.
            let obs = ChainObservation::DefinitivelyInvalidated { reason: reason.clone(), state: state.clone() };
            rec.lifecycle = self.authority.record_observation(&rec.operation_family_id, &candidate_id, obs.clone())?;
            rec.last_observation = Some(obs);
        }
        self.put(&mut rec)?;
        Ok(rec.lifecycle)
    }

    fn still_unknown(&self, mut rec: SubmissionRecord) -> OicResult<LifecycleState> {
        if rec.attempts.is_empty() {
            rec.lifecycle = LifecycleState::IssuanceUnknown;
        } else if rec.has_unknown_attempt() && rec.lifecycle != LifecycleState::Reorged {
            rec.lifecycle = LifecycleState::SubmissionUnknown;
        }
        self.put(&mut rec)?;
        Ok(rec.lifecycle)
    }
}

/// The observation every source agrees on, or `None` when they disagree.
/// Sources read the L1 settlement level at slightly different times, so
/// they agree when everything else matches, and the least-settled report
/// stands (`None`, no level, counts as least); RFC 0001 §9.4 keeps
/// settlement a separate field from inclusion.
fn agree(seen: &[(EvidenceSourceId, Seen)]) -> Option<Seen> {
    let without_settlement = |v: &Seen| match v {
        Seen::Included { state, execution_success, fee_paid, .. } => {
            Seen::Included { state: state.clone(), execution_success: *execution_success, fee_paid: *fee_paid, l2_settlement: None }
        }
        other => other.clone(),
    };
    let first = without_settlement(&seen.first()?.1);
    if !seen.iter().all(|(_, v)| without_settlement(v) == first) {
        return None;
    }
    Some(match first {
        Seen::Included { state, execution_success, fee_paid, .. } => {
            let least = seen.iter().map(|(_, v)| if let Seen::Included { l2_settlement, .. } = v { *l2_settlement } else { None }).min().flatten();
            Seen::Included { state, execution_success, fee_paid, l2_settlement: least }
        }
        _ => seen[0].1.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn included(height: u64, l2_settlement: Option<L2Settlement>) -> Seen {
        let state = StateReference { height, hash: Bytes(vec![height as u8; 32]), commitment: "included".into() };
        Seen::Included { state, execution_success: true, fee_paid: Amount(7), l2_settlement }
    }

    fn sources(views: Vec<Seen>) -> Vec<(EvidenceSourceId, Seen)> {
        views.into_iter().enumerate().map(|(i, v)| (EvidenceSourceId::unchecked(format!("s{i}")), v)).collect()
    }

    /// Sources that agree on inclusion but read settlement at different
    /// moments agree on the least-settled level; a different inclusion is a
    /// conflict whatever the settlement.
    #[test]
    fn sources_agree_on_inclusion_and_report_the_least_settled_level() {
        use L2Settlement::*;
        let agreed = agree(&sources(vec![included(9, Some(FinalizedOnL1)), included(9, Some(SafeOnL1)), included(9, Some(FinalizedOnL1))]));
        assert_eq!(agreed, Some(included(9, Some(SafeOnL1))));
        assert_eq!(agree(&sources(vec![included(9, Some(FinalizedOnL1)), included(9, None)])), Some(included(9, None)));
        assert_eq!(agree(&sources(vec![included(9, None), included(9, None)])), Some(included(9, None)));
        assert_eq!(agree(&sources(vec![included(9, Some(SafeOnL1)), included(10, Some(SafeOnL1))])), None);
        assert_eq!(agree(&sources(vec![included(9, Some(UnsafeL2)), Seen::NotVisible])), None);
        assert_eq!(agree(&sources(vec![Seen::NotVisible, Seen::NotVisible])), Some(Seen::NotVisible));
    }
}
