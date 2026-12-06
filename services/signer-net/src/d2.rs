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
use tokio::sync::watch;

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
    /// `finality_timeout` bounds each wait for a submitted command to appear
    /// in finalized state. Signers are keyed by participant id and adapters by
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

    async fn finalized(&self, done: impl Fn(&ReplicatedState) -> bool) -> OicResult<()> {
        let mut progress = self.progress.clone();
        let wait = async {
            loop {
                if done(&progress.borrow_and_update().state) {
                    return Ok(());
                }
                progress.changed().await.map_err(|_| OicError::new(ErrorCode::AuthorityUnavailable, "finalized log stopped"))?;
            }
        };
        tokio::time::timeout(self.finality_timeout, wait)
            .await
            .map_err(|_| OicError::new(ErrorCode::OrderingUnavailable, "submitted command not finalized in time"))?
    }

    async fn blocking<T: Send + 'static>(call: impl FnOnce() -> OicResult<T> + Send + 'static) -> OicResult<T> {
        tokio::task::spawn_blocking(call).await.map_err(|_| OicError::internal("signer call task failed"))?
    }

    /// Reserve, release, sign and record one candidate.
    ///
    /// 1. Submit `Command::Reserve(proof)` unless finalized state already
    ///    holds its reservation, and wait for it to finalize. Replicas
    ///    re-verify the native candidate, grants and policy themselves.
    /// 2. Submit `Release` for the envelope's reservation and session and wait
    ///    for a finalized `Released`: `ISSUANCE_COMMITTED`.
    /// 3. `OpenFinalized` on every participant in `proof.envelope`'s
    ///    participant set, wait until each prepared its share round, then
    ///    `ReleaseFinalized` and aggregate on the first participant.
    /// 4. Assemble and natively verify the signed transaction with the pinned
    ///    adapter, submit `Command::RecordSignature` and wait for the
    ///    finalized observation: `SIGNATURE_OBSERVED`.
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
        if !self.progress.borrow().state.authority.reservations.contains_key(&rid) {
            self.submitter.submit(vec![Command::Reserve(Box::new(proof.clone()))]).await?;
        }
        let reserved = rid.clone();
        self.finalized(move |state| state.authority.reservations.contains_key(&reserved)).await?;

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
        if !is_released(&self.progress.borrow().state) {
            self.submitter
                .submit(vec![Command::Authority(Box::new(AuthorityCommand::Release { request: release }))])
                .await
                .map_err(|e| uncertain(&format!("release submission: {:?}", e.code)))?;
        }
        self.finalized(is_released).await.map_err(|e| uncertain(&format!("release finality: {:?}", e.code)))?;

        // 3. Sessions against finalized release evidence.
        let session = body.signer_session_id.clone();
        for endpoint in &endpoints {
            let (endpoint, body, materials) = (endpoint.clone(), body.clone(), materials.clone());
            Self::blocking(move || endpoint.open_finalized(&body, &materials)).await.map_err(|e| uncertain(&format!("open: {:?}", e.code)))?;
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
        self.submitter
            .submit(vec![Command::RecordSignature { reservation_id: rid.clone(), signatures: vec![signature] }])
            .await
            .map_err(|e| uncertain(&format!("signature submission: {:?}", e.code)))?;
        let observed = rid.clone();
        self.finalized(move |state| state.authority.reservations.get(&observed).is_some_and(|r| r.observed_signature.is_some()))
            .await
            .map_err(|e| uncertain(&format!("signature finality: {:?}", e.code)))?;
        Ok(signed)
    }
}
