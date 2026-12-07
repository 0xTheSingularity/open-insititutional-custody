//! D2 chain settlement (RFC 0003 §5 step 8, gap 0003-02): the broadcaster's
//! chain observations ordered by the D2 committee, settling reservations with
//! the same transition as D1. Not audited; never use with real funds.
//!
//! How to use it:
//! 1. Run one [`ChainObserver`] per settlement observer pinned in the D2
//!    registry (`oic_replicated_authority::SettlementTrust`), each with its
//!    own observer key and its own `ChainClient` (ideally a different
//!    provider). An observer signs a `Finalized` or `DefinitivelyInvalidated`
//!    observation only when every one of its own sources shows exactly it.
//! 2. On the gateway, build a [`D2Lifecycle`] from the D2 `Submitter`, the
//!    gateway's finalized `progress`, the observers, the pinned trust, and
//!    the broadcaster's `SubmissionStore`, and pass it to
//!    `oic_service_broadcaster::ChainBroadcaster::new`. The broadcaster's
//!    code is unchanged: `submit`, `poll` and `resolve_unknown` call
//!    `record_observation`, which collects an observer quorum when the
//!    observation settles, submits `Command::RecordObservation` with the next
//!    family sequence number, and resubmits until it is finalized.
//! 3. Call the broadcaster from a blocking thread (`spawn_blocking`): the
//!    lifecycle seam is synchronous and blocks on the tokio runtime whose
//!    handle [`D2Lifecycle::new`] captured.
//!
//! An observer whose new attestation contradicts a settlement attestation it
//! signed earlier for the same candidate (kept in finalized state) is
//! reported with `Command::ReportObserverEquivocation`, which quarantines the
//! family; its new attestation never counts toward a quorum.
//! `tests/finalized.rs::gateway_drives_the_d2_lifecycle_through_replica_submission`
//! reaches `FINALIZED_SUCCESS` this way over real TCP and then shows the
//! equivocation report.

use crate::submit::Submitter;
use ed25519_dalek::SigningKey;
use oic_adapter_api::{ChainAdapter, ChainProfile, InvalidationEvidence, check_evidence_scope};
use oic_authorization_state::{AuthorityCommand, Clock, FamilyRecord, IdempotencyKey, RegisteredIntent};
use oic_domain_types::*;
use oic_replicated_authority::{
    Command, ObservationAttestation, ObservationAttestationBody, ObservationLog, ObserverEquivocation, ReplicatedState, SettlementTrust,
    needs_quorum, observation_identity, runtime::FinalizedSnapshot, same_settlement, settlements_conflict, sign_observation,
};
use oic_canonical_encoding::sha256;
use oic_service_authority_rpc::LifecycleEndpoint;
use oic_service_broadcaster::{ChainClient, Commitment, PossiblyIssued, SubmissionStore};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{runtime::Handle, sync::watch};

/// A settlement observer: reads the chain through its own client and signs
/// the settlements it sees itself.
pub struct ChainObserver {
    observer: NodeId,
    key: SigningKey,
    institution_id: InstitutionId,
    environment_id: EnvironmentId,
    profile: ChainProfile,
    adapter: Arc<dyn ChainAdapter>,
    client: Arc<dyn ChainClient>,
    clock: Arc<dyn Clock>,
}

fn differs() -> OicError {
    OicError::unverifiable("this observer's own chain reading differs from the observation")
}

impl ChainObserver {
    /// `observer` and `key` must be the node id and key pinned in the D2
    /// registry's `SettlementTrust`. The client must serve `profile`'s
    /// network and the adapter must be the profile's (`ScopeMismatch`
    /// otherwise). `clock` is the observer's own time for evidence freshness.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        observer: NodeId,
        key: SigningKey,
        institution_id: InstitutionId,
        environment_id: EnvironmentId,
        profile: ChainProfile,
        adapter: Arc<dyn ChainAdapter>,
        client: Arc<dyn ChainClient>,
        clock: Arc<dyn Clock>,
    ) -> OicResult<Self> {
        if client.network_id() != profile.network_id || adapter.manifest().adapter_id != profile.adapter_id {
            return Err(OicError::scope("observer client or adapter does not serve the chain profile"));
        }
        Ok(Self { observer, key, institution_id, environment_id, profile, adapter, client, clock })
    }

    pub fn observer(&self) -> &NodeId {
        &self.observer
    }

    /// Sign `observation` for `candidate_id` of `family_id` if, and only if,
    /// every source of this observer's client shows it:
    /// - `Finalized`: evidence at the profile's finality commitment, no
    ///   higher than the client's finalized head, on which the adapter's
    ///   `observe` returns the same settlement (`same_settlement`: equal
    ///   transaction, inclusion block, result and fee; the read-time
    ///   `effects_hash` may differ);
    /// - `DefinitivelyInvalidated`: the adapter's `prove_invalidation` over
    ///   `issued` (every possibly issued candidate of the family with its
    ///   signed bytes) is `Definitive` with this reason and state. `issued`
    ///   must include `candidate_id` itself, and each entry's signed bytes
    ///   must name its own candidate and revision (`InvalidRequest`
    ///   otherwise): proving an expired sibling says nothing about the
    ///   target. The attestation lists `sha256` of every proven signed
    ///   transaction in `proven_transactions`, and replicas require the
    ///   target's ordered signature among them.
    ///
    /// Refuses `UnverifiableTransaction` when a source shows anything else,
    /// propagates evidence errors, and refuses (`InvalidRequest`) the
    /// lifecycle-only observations, which D2 orders without attestations.
    pub fn attest(
        &self,
        family_id: &OperationFamilyId,
        candidate_id: &CandidateId,
        observation: &ChainObservation,
        issued: &[PossiblyIssued],
    ) -> OicResult<ObservationAttestation> {
        let now = self.clock.now();
        let mut proven_transactions = Vec::new();
        if let ChainObservation::DefinitivelyInvalidated { .. } = observation {
            if !issued.iter().any(|p| &p.candidate.candidate_id == candidate_id) {
                return Err(OicError::invalid_request("the target candidate is not among the candidates whose invalidation is proven"));
            }
            if issued.iter().any(|p| {
                &p.candidate.operation_family_id != family_id
                    || p.signed.candidate_id != p.candidate.candidate_id
                    || p.signed.candidate_revision != p.candidate.candidate_revision
            }) {
                return Err(OicError::invalid_request("invalidation needs the family's candidates with their own signed bytes"));
            }
            proven_transactions = issued.iter().map(|p| sha256(p.signed.signed_bytes.as_slice())).collect();
            proven_transactions.sort();
            proven_transactions.dedup();
        }
        for source in self.client.sources() {
            match observation {
                ChainObservation::Finalized { tx_id, .. } => {
                    let evidence = self.client.evidence_for_tx(&source, tx_id, Commitment::Finalized)?;
                    check_evidence_scope(&self.profile, &evidence, Some(now))?;
                    if evidence.state.commitment != self.profile.finality_commitment || evidence.state.height > self.client.finalized().height {
                        return Err(differs());
                    }
                    if !same_settlement(&self.adapter.observe(tx_id, &self.profile, &evidence)?, observation) {
                        return Err(differs());
                    }
                }
                ChainObservation::DefinitivelyInvalidated { reason, state } => {
                    let candidates: Vec<Candidate> = issued.iter().map(|p| p.candidate.clone()).collect();
                    let evidence = self.client.evidence_for_candidates(&source, issued, Commitment::Finalized)?;
                    check_evidence_scope(&self.profile, &evidence, Some(now))?;
                    match self.adapter.prove_invalidation(family_id, &candidates, &self.profile, &evidence)? {
                        InvalidationEvidence::Definitive { reason: r, state: s } if &r == reason && &s == state => {}
                        _ => return Err(differs()),
                    }
                }
                _ => return Err(OicError::invalid_request("only settling observations are attested")),
            }
        }
        sign_observation(
            &self.key,
            ObservationAttestationBody {
                institution_id: self.institution_id.clone(),
                environment_id: self.environment_id.clone(),
                operation_family_id: family_id.clone(),
                candidate_id: candidate_id.clone(),
                observation: observation.clone(),
                observer: self.observer.clone(),
                attested_at: now,
                proven_transactions,
            },
        )
    }
}

/// The broadcaster's authority seam over D2; see the module docs.
pub struct D2Lifecycle {
    submitter: Submitter,
    progress: watch::Receiver<FinalizedSnapshot>,
    observers: Vec<Arc<ChainObserver>>,
    trust: SettlementTrust,
    store: Arc<dyn SubmissionStore>,
    runtime: Handle,
    finality_timeout: Duration,
}

impl D2Lifecycle {
    /// Call from inside the tokio runtime that drives `submitter` (the
    /// handle is captured here). `trust` must be the `SettlementTrust` the
    /// D2 registry pins; `store` must be the store of the broadcaster this
    /// seam serves (invalidation attestations read its signed bytes);
    /// `finality_timeout` bounds each submission's resubmit-until-finalized
    /// loop. Refuses (`InvalidRequest`) an invalid trust or an observer that
    /// it does not pin.
    pub fn new(
        submitter: Submitter,
        progress: watch::Receiver<FinalizedSnapshot>,
        observers: Vec<Arc<ChainObserver>>,
        trust: SettlementTrust,
        store: Arc<dyn SubmissionStore>,
        finality_timeout: Duration,
    ) -> OicResult<Self> {
        trust.validate()?;
        if observers.iter().any(|o| !trust.observers.iter().any(|pinned| &pinned.observer == o.observer())) {
            return Err(OicError::invalid_request("an observer is not pinned in the settlement trust"));
        }
        let runtime = Handle::try_current().map_err(|_| OicError::internal("D2Lifecycle needs a tokio runtime"))?;
        Ok(Self { submitter, progress, observers, trust, store, runtime, finality_timeout })
    }

    fn state(&self) -> Arc<ReplicatedState> {
        self.progress.borrow().state.clone()
    }

    fn submit_until(&self, commands: Vec<Command>, done: impl Fn(&ReplicatedState) -> bool) -> OicResult<()> {
        self.runtime.block_on(self.submitter.submit_until(commands, &self.progress, done, self.finality_timeout))
    }

    /// Ask every observer to attest `observation`; report any observer whose
    /// answer contradicts a settlement it signed before, and return the
    /// non-equivocating attestations once they reach the threshold
    /// (`UnverifiableTransaction` with the first refusal otherwise).
    fn quorum(&self, family_id: &OperationFamilyId, candidate_id: &CandidateId, observation: &ChainObservation) -> OicResult<Vec<ObservationAttestation>> {
        let issued: Vec<PossiblyIssued> = match observation {
            ChainObservation::DefinitivelyInvalidated { .. } => self
                .store
                .get(family_id)?
                .ok_or_else(|| OicError::new(ErrorCode::NotFound, "no submission record for this family"))?
                .possibly_issued()
                .into_iter()
                .map(|(candidate, signed)| PossiblyIssued { candidate: candidate.clone(), signed: signed.clone() })
                .collect(),
            _ => Vec::new(),
        };
        let state = self.state();
        let retained = state.observations.get(family_id).map(|log| log.settlements.clone()).unwrap_or_default();
        let mut attestations = Vec::new();
        let mut refusal = None;
        for observer in &self.observers {
            let attestation = match observer.attest(family_id, candidate_id, observation, &issued) {
                Ok(attestation) => attestation,
                Err(error) => {
                    refusal.get_or_insert(error);
                    continue;
                }
            };
            let earlier = retained.iter().find(|r| {
                r.body.observer == attestation.body.observer
                    && r.body.candidate_id == attestation.body.candidate_id
                    && settlements_conflict(&r.body.observation, &attestation.body.observation)
            });
            match earlier {
                Some(earlier) => self.report(ObserverEquivocation::new(earlier.clone(), attestation)?)?,
                None => attestations.push(attestation),
            }
        }
        if attestations.len() < usize::from(self.trust.threshold) {
            return Err(refusal.unwrap_or_else(|| OicError::unverifiable("too few settlement observers attested")));
        }
        Ok(attestations)
    }

    /// Order observer equivocation evidence until it is finalized; see
    /// `Command::ReportObserverEquivocation`.
    pub fn report(&self, evidence: ObserverEquivocation) -> OicResult<()> {
        let kept = evidence.clone();
        self.submit_until(vec![Command::ReportObserverEquivocation(Box::new(evidence))], move |state| state.observer_equivocations.contains(&kept))
    }
}

impl LifecycleEndpoint for D2Lifecycle {
    /// Order `RegisterIntent` until the idempotency key is finalized. As in
    /// D1, `created` is false when the intent was already registered.
    fn register_intent(&self, intent: &Intent, intent_hash: Hash32, key: IdempotencyKey) -> OicResult<RegisteredIntent> {
        let existed = self.state().authority.intents.contains_key(&intent.intent_id);
        let wanted = key.clone();
        let command = AuthorityCommand::RegisterIntent { intent: intent.clone(), intent_hash, key: key.clone() };
        self.submit_until(vec![Command::Authority(Box::new(command))], move |state| state.authority.idempotency.contains_key(&wanted))?;
        let state = self.state();
        let record = state.authority.idempotency.get(&key).ok_or_else(|| OicError::internal("registration missing"))?;
        if record.request_hash != intent_hash {
            return Err(OicError::new(ErrorCode::Conflict, "idempotency key reused with a different request body"));
        }
        Ok(RegisteredIntent { intent_id: record.intent_id.clone(), operation_family_id: record.operation_family_id.clone(), created: !existed })
    }

    fn family(&self, family_id: &OperationFamilyId) -> OicResult<FamilyRecord> {
        self.state().authority.families.get(family_id).cloned().ok_or_else(|| OicError::new(ErrorCode::NotFound, "family not found"))
    }

    /// Order `observation` with the family's next sequence number, with an
    /// observer quorum when it settles, resubmitting until it is finalized;
    /// return the family's finalized lifecycle.
    ///
    /// Another gateway can take the same sequence with a different
    /// observation. Once the sequence is finalized, this checks the family's
    /// `ObservationLog::entries` for this observation's identity and, when
    /// another command took the slot, resubmits with the next sequence until
    /// `finality_timeout` has passed (`OrderingUnavailable`). An observation
    /// the other command made invalid (for example `Included` after
    /// `Finalized`) is refused by the replicas and returns their error.
    fn record_observation(&self, family_id: &OperationFamilyId, candidate_id: &CandidateId, observation: ChainObservation) -> OicResult<LifecycleState> {
        let attestations = if needs_quorum(&observation) { self.quorum(family_id, candidate_id, &observation)? } else { Vec::new() };
        let identity = observation_identity(candidate_id, &observation)?;
        let applied = |state: &ReplicatedState, family: &OperationFamilyId| state.observations.get(family).map_or(0, ObservationLog::applied);
        let first = applied(&self.state(), family_id);
        let end = Instant::now() + self.finality_timeout;
        let ordered = |state: &ReplicatedState, family: &OperationFamilyId, identity: &Hash32| {
            state.observations.get(family).is_some_and(|log| log.entries.iter().skip(first as usize).any(|entry| entry == identity))
        };
        loop {
            // One snapshot: stop if this observation is already ordered
            // (possibly by another gateway), else take the next sequence.
            let sequence = {
                let state = self.state();
                if ordered(&state, family_id, &identity) {
                    return Ok(self.family(family_id)?.lifecycle);
                }
                applied(&state, family_id) + 1
            };
            let family = family_id.clone();
            let command = Command::RecordObservation {
                family_id: family_id.clone(),
                candidate_id: candidate_id.clone(),
                sequence,
                observation: observation.clone(),
                attestations: attestations.clone(),
            };
            // Each retry gets only what is left of `finality_timeout`.
            let remaining = end.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(OicError::new(ErrorCode::OrderingUnavailable, "other observations kept taking this family's next sequence"));
            }
            let target = identity;
            let done = move |state: &ReplicatedState| applied(state, &family) >= sequence || ordered(state, &family, &target);
            self.runtime.block_on(self.submitter.submit_until(vec![command], &self.progress, done, remaining))?;
        }
    }
}
