//! The D2 coordinator driver (RFC 0003 §5 steps 4-7, §6.3): carries one
//! natively verified reservation proof from `Reserve` to an ordered
//! `SIGNATURE_OBSERVED`, using finalized state as the only release evidence.
//!
//! How to use it: build a [`FinalizedCoordinator`] with a [`Submitter`] (the
//! local replica's proposer, or a `ProposalClient` on a gateway), the
//! `progress` watch of a synced follower or replica runtime, one
//! `RemoteSigner` per participant, and the pinned adapters, then call
//! [`FinalizedCoordinator::execute`]. The signer nodes must relay their MPC
//! frames on channel 20 while it runs, as their bridges or hosts do.
//!
//! The order differs from D1: signer-cores accept `OpenFinalized` only once
//! their own followers re-executed a finalized `Release`, so sessions open
//! after release. Like D1, everything after `Release` is submitted is
//! possible issuance: failures there are `IssuanceUncertain` and exposure
//! stays retained. `tests/finalized.rs::
//! gateway_drives_the_d2_lifecycle_through_replica_submission` runs it.
//!
//! Super wallet user keys are not signed here: signer-cores refuse them in
//! D2, because a user's passkey approval would come after the finalized
//! Release (see docs/signer-network.md, "Super wallet user keys in D2").
//! Sign them through the D1 coordinator. Verify:
//! `cargo test -p oic-service-signer-core --test finalized d2_refuses`

use crate::submit::Submitter;
use oic_adapter_api::{ChainAdapter, VerifiedSignedTransaction};
use oic_authorization_state::{AuthorityCommand, Clock, ReleaseRequest, ReservationState};
use oic_crypto_provider::ProtocolStep;
use oic_domain_types::*;
use oic_replicated_authority::{Command, ReplicatedState, ReserveCandidate, runtime::FinalizedSnapshot};
use oic_service_coordinator::SignerEndpoint;
use oic_service_signer_core::remote::RemoteSigner;
use oic_signer::SigningMaterials;
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use tokio::{sync::watch, time::Instant};

/// Drives one D2 issuance; see the module docs.
pub struct FinalizedCoordinator {
    submitter: Submitter,
    progress: watch::Receiver<FinalizedSnapshot>,
    signers: BTreeMap<ParticipantId, Arc<RemoteSigner>>,
    adapters: BTreeMap<AdapterId, Arc<dyn ChainAdapter>>,
    clock: Arc<dyn Clock>,
    finality_timeout: Duration,
}

fn uncertain(detail: &str) -> OicError {
    OicError::new(ErrorCode::IssuanceUncertain, format!("D2 issuance uncertain after release: {detail}"))
}

impl FinalizedCoordinator {
    /// `finality_timeout` bounds each step's [`Submitter::submit_until`]: how
    /// long it resubmits that step's command until its effect is finalized.
    /// Signers are keyed by participant id and adapters by
    /// manifest id; duplicates are `InvalidRequest`.
    pub fn new(
        submitter: Submitter,
        progress: watch::Receiver<FinalizedSnapshot>,
        signers: Vec<Arc<RemoteSigner>>,
        adapters: Vec<Arc<dyn ChainAdapter>>,
        clock: Arc<dyn Clock>,
        finality_timeout: Duration,
    ) -> OicResult<Self> {
        let mut by_participant = BTreeMap::new();
        for signer in signers {
            if by_participant.insert(signer.participant_id(), signer).is_some() {
                return Err(OicError::invalid_request("two signer endpoints for one participant"));
            }
        }
        let mut by_adapter = BTreeMap::new();
        for adapter in adapters {
            if by_adapter.insert(adapter.manifest().adapter_id, adapter).is_some() {
                return Err(OicError::invalid_request("two adapters with one id"));
            }
        }
        Ok(Self { submitter, progress, signers: by_participant, adapters: by_adapter, clock, finality_timeout })
    }

    async fn blocking<T: Send + 'static>(call: impl FnOnce() -> OicResult<T> + Send + 'static) -> OicResult<T> {
        tokio::task::spawn_blocking(call).await.map_err(|_| OicError::internal("signer call task failed"))?
    }

    /// Open the finalized session on one signer, retrying until
    /// `finality_timeout`: each core checks its own follower's finalized view,
    /// which can still lack the `Release` this node already sees (it refuses
    /// with `SessionRejected` until it catches up). A session that an earlier
    /// attempt opened, whose reply was lost, counts as opened.
    async fn open(&self, endpoint: &Arc<RemoteSigner>, body: &AuthorizationEnvelopeBody, materials: &SigningMaterials) -> OicResult<()> {
        let end = Instant::now() + self.finality_timeout;
        let mut pause = Duration::from_millis(100);
        loop {
            let (signer, open_body, open_materials) = (endpoint.clone(), body.clone(), materials.clone());
            let Err(error) = Self::blocking(move || signer.open_finalized(&open_body, &open_materials)).await else { return Ok(()) };
            let (signer, session) = (endpoint.clone(), body.signer_session_id.clone());
            if Self::blocking(move || signer.status(&session)).await.is_ok() {
                return Ok(());
            }
            if Instant::now() + pause >= end {
                return Err(error);
            }
            tokio::time::sleep(pause).await;
            pause = (pause * 2).min(Duration::from_secs(2));
        }
    }

    /// Reserve, release, sign and record one candidate.
    ///
    /// Each submission goes through [`Submitter::submit_until`], so a step
    /// whose effect is already finalized is skipped, and a lost or dropped
    /// submission is resubmitted until finalized.
    ///
    /// 1. Submit `Command::Reserve(proof)` until its reservation is
    ///    finalized. Replicas re-verify the native candidate, grants and
    ///    policy themselves.
    /// 2. Submit `Release` for the envelope's reservation and session until
    ///    it is finalized as released: `ISSUANCE_COMMITTED`.
    /// 3. `OpenFinalized` on every participant in `proof.envelope`'s
    ///    participant set (retried while that core's own finalized view still
    ///    lacks the release, up to `finality_timeout`), wait until each
    ///    prepared its share round, then `ReleaseFinalized` and aggregate on
    ///    the first participant.
    /// 4. Assemble and natively verify the signed transaction with the pinned
    ///    adapter, and submit `Command::RecordSignature` until the observation
    ///    is finalized: `SIGNATURE_OBSERVED`.
    ///
    /// Refusals before step 2 (unknown participant or adapter, reservation
    /// refused or not finalized in time) return the cause and nothing was
    /// released; an unreleased reservation lapses through `ExpireApprovals`.
    /// Any failure from step 2 on is `IssuanceUncertain`.
    pub async fn execute(&self, proof: ReserveCandidate, materials: SigningMaterials) -> OicResult<VerifiedSignedTransaction> {
        let body = proof.envelope.clone();
        let rid = body.budget_reservation_id.clone();
        let adapter = self.adapters.get(&body.adapter_id).cloned().ok_or_else(|| OicError::unsupported("adapter not configured"))?;
        let endpoints = body
            .participant_set
            .iter()
            .map(|p| self.signers.get(p).cloned().ok_or_else(|| OicError::new(ErrorCode::NotFound, "no signer endpoint for a participant")))
            .collect::<OicResult<Vec<_>>>()?;
        let first = endpoints.first().cloned().ok_or_else(|| OicError::invalid_request("empty participant set"))?;

        // 1. Reserve.
        let reserved = rid.clone();
        self.submitter
            .submit_until(vec![Command::Reserve(Box::new(proof.clone()))], &self.progress, move |state| state.authority.reservations.contains_key(&reserved), self.finality_timeout)
            .await?;

        // 2. Release: from here on a signature may exist.
        let release = ReleaseRequest {
            reservation_id: rid.clone(),
            reservation_version: body.reservation_version,
            envelope_body_hash: proof.request.envelope_body_hash,
            signer_session_id: body.signer_session_id.clone(),
            expected_policy_epoch: body.policy_epoch,
            freshness: FreshnessContext { now: self.clock.now() },
        };
        let released = rid.clone();
        let is_released = move |state: &ReplicatedState| {
            state.authority.reservations.get(&released).is_some_and(|r| !matches!(r.state, ReservationState::Reserved | ReservationState::Aborted { .. }))
        };
        self.submitter
            .submit_until(vec![Command::Authority(Box::new(AuthorityCommand::Release { request: release }))], &self.progress, is_released, self.finality_timeout)
            .await
            .map_err(|e| uncertain(&format!("release: {:?}", e.code)))?;

        // 3. Sessions against finalized release evidence.
        let session = body.signer_session_id.clone();
        for endpoint in &endpoints {
            self.open(endpoint, &body, &materials).await.map_err(|e| uncertain(&format!("open: {:?}", e.code)))?;
        }
        let mut shares = Vec::new();
        let mut complete = None;
        for endpoint in &endpoints {
            let (endpoint, session) = (endpoint.clone(), session.clone());
            let (participant, steps) = Self::blocking(move || {
                endpoint.await_prepared(&session)?;
                endpoint.release_finalized(&session).map(|steps| (endpoint.participant_id(), steps))
            })
            .await
            .map_err(|e| uncertain(&format!("share: {:?}", e.code)))?;
            for step in steps {
                match step {
                    ProtocolStep::Share(share) => shares.push((participant.clone(), share)),
                    ProtocolStep::Complete(signature) => complete = Some(signature),
                    _ => return Err(uncertain("unexpected signer output")),
                }
            }
        }
        let signature = match complete {
            Some(signature) => signature,
            None => {
                let session = session.clone();
                Self::blocking(move || first.aggregate(&session, &shares)).await.map_err(|e| uncertain(&format!("aggregate: {:?}", e.code)))?
            }
        };

        // 4. Native verification, then the ordered observation.
        let signed = adapter
            .assemble_signed_transaction(&materials.candidate, &materials.key, std::slice::from_ref(&signature))
            .and_then(|signed| adapter.verify_signed_transaction(&signed, &materials.candidate, &materials.key))
            .map_err(|e| uncertain(&format!("native verification: {:?}", e.code)))?;
        let observed = rid.clone();
        self.submitter
            .submit_until(
                vec![Command::RecordSignature { reservation_id: rid.clone(), signatures: vec![signature] }],
                &self.progress,
                move |state| state.authority.reservations.get(&observed).is_some_and(|r| r.observed_signature.is_some()),
                self.finality_timeout,
            )
            .await
            .map_err(|e| uncertain(&format!("signature record: {:?}", e.code)))?;
        Ok(signed)
    }
}
