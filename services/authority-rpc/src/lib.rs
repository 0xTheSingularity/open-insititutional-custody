//! # oic-service-authority-rpc
//!
//! D1 RPC for the existing trusted, single-writer authority (RFC 0003 §6.2,
//! channel 12). This adds no consensus, policy evaluation, retry loop,
//! authentication, or audit storage. Transport authenticates NodeIds; callers
//! validate/activate rosters before constructing either endpoint and replace
//! them when that roster changes.
//!
//! How to use it:
//! 1. On the authority node, wrap the local `Authority` in
//!    [`AuthorityRpcServer::new`] and pass every authenticated channel-12 frame
//!    to [`AuthorityRpcServer::handle`] (signer-net's `AuthorityHandler`).
//! 2. On a gateway, build an [`AuthorityRpcClient`] over the signer-net
//!    `Gateway` transport. It implements [`AuthorityEndpoint`] for the
//!    coordinator and [`LifecycleEndpoint`] for intent registration and the
//!    broadcaster, so the whole lifecycle from `RegisterIntent` to chain
//!    finality runs without a process on the authority host.
//!
//! `signer-net/tests/network.rs::networked_lifecycle_reaches_chain_finality`
//! runs both halves over real TCP.
//!
//! What it refuses: a peer that is not an admitted gateway (or an authority
//! node that is not in the roster's D1 committee) is `PeerNotAdmitted`; a frame
//! with the wrong roster epoch, kind, size or CBOR shape is `InvalidRequest`;
//! authority refusals cross the wire with their stable code but no detail. A
//! lost or mismatched reply to `Release` is `IssuanceUncertain` and to
//! anything else `AuthorityUnavailable`; the client never retries a mutation.
//! `tests/rpc.rs` covers each case, for example
//! `handler_rejects_non_gateways_wrong_epoch_and_denied_reply_acl_before_mutation`
//! and `release_with_lost_invalid_or_uncorrelated_reply_is_uncertain_and_never_retried`.

use oic_authorization_state::{
    Authority, AuthorityStore, CredentialChange, FamilyRecord, IdempotencyKey, RegisteredIntent, ReleaseRequest, ReserveRequest,
    SignatureObservation,
};
use oic_domain_types::*;
use oic_membership::{CommitteeKind, Role, SignedRoster};
use oic_peer_wire::{AuthorityReply, AuthorityRequest, AuthorityResult, HEADER_LEN, MAX_BODY_LEN};
use std::sync::atomic::{AtomicU64, Ordering};

// Shared across client instances and transport types; never reset or wrap.
static NEXT_REQUEST_ID: AtomicU64 = AtomicU64::new(1);

/// The coordinator's authority seam. The in-process implementation preserves
/// the authority's own policy, freeze, freshness, fencing and release semantics.
///
/// The coordinator calls `reserve`, then `release`, then, once the adapter
/// verified the signed transaction natively, `record_signature`. Any failure
/// before `release` succeeds is followed by `abort_before_issuance`. Use the
/// `Authority` itself in-process or an [`AuthorityRpcClient`] over channel 12.
pub trait AuthorityEndpoint: Send + Sync {
    /// Reserve exposure for one candidate. Returns the reservation and the
    /// authority's signed receipt; policy, freeze, freshness and fencing
    /// refusals come back as the authority's own error codes.
    fn reserve(&self, request: ReserveRequest) -> OicResult<(Reservation, AuthorityReceipt)>;
    /// Release a reservation for signing and return the release receipt and
    /// issuance record that every signer-core checks. Over RPC a lost reply is
    /// `IssuanceUncertain`: treat the signature as possibly issued.
    fn release(&self, request: ReleaseRequest) -> OicResult<(AuthorityReceipt, IssuanceRecord)>;
    /// Abort a reservation that was never released and return the commit
    /// sequence. After release the signature may exist, so this is
    /// `IssuanceUncertain`; resolve such a family from chain evidence instead.
    fn abort_before_issuance(&self, reservation_id: &ReservationId) -> OicResult<u64>;
    /// Order `SIGNATURE_OBSERVED` for a released reservation and return the
    /// candidate lifecycle; see `oic_authorization_state::SignatureObservation`
    /// for the binding rules and the `Conflict`/`NotFound` refusals.
    fn record_signature(&self, reservation_id: &ReservationId, observation: SignatureObservation) -> OicResult<LifecycleState>;
}

/// The operation-lifecycle seam outside signing: registration before the
/// coordinator runs and chain observations after it (RFC 0003 §5 steps 1, 8).
///
/// Call `register_intent` once per intent with an idempotency key (a repeat
/// with the same body returns the existing family; a different body is
/// `Conflict`). The broadcaster reads `family` and orders each cross-checked
/// chain observation with `record_observation`. Implemented by the local
/// `Authority` and by [`AuthorityRpcClient`].
pub trait LifecycleEndpoint: Send + Sync {
    /// Register `intent` (whose canonical hash is `intent_hash`) under an
    /// idempotency key and return its operation family. Same key and body
    /// returns the existing registration; same key, different body is
    /// `Conflict`.
    fn register_intent(&self, intent: &Intent, intent_hash: Hash32, key: IdempotencyKey) -> OicResult<RegisteredIntent>;
    /// Read the current ordered record of one operation family; an unknown
    /// family is `NotFound`.
    fn family(&self, family_id: &OperationFamilyId) -> OicResult<FamilyRecord>;
    /// Order one cross-checked chain observation (`Included`, `Finalized`,
    /// `Reorged`, `Conflict`, ...) for a candidate and return the resulting
    /// lifecycle state. The broadcaster is the only intended caller.
    fn record_observation(&self, family_id: &OperationFamilyId, candidate_id: &CandidateId, observation: ChainObservation) -> OicResult<LifecycleState>;
}

impl<S: AuthorityStore> LifecycleEndpoint for Authority<S> {
    fn register_intent(&self, intent: &Intent, intent_hash: Hash32, key: IdempotencyKey) -> OicResult<RegisteredIntent> {
        Authority::register_intent(self, intent, intent_hash, key)
    }

    fn family(&self, family_id: &OperationFamilyId) -> OicResult<FamilyRecord> {
        Authority::family(self, family_id)
    }

    fn record_observation(&self, family_id: &OperationFamilyId, candidate_id: &CandidateId, observation: ChainObservation) -> OicResult<LifecycleState> {
        Authority::record_observation(self, family_id, candidate_id, observation)
    }
}

impl<S: AuthorityStore> AuthorityEndpoint for Authority<S> {
    fn reserve(&self, request: ReserveRequest) -> OicResult<(Reservation, AuthorityReceipt)> {
        Authority::reserve(self, request)
    }

    fn release(&self, request: ReleaseRequest) -> OicResult<(AuthorityReceipt, IssuanceRecord)> {
        Authority::release(self, request)
    }

    fn abort_before_issuance(&self, reservation_id: &ReservationId) -> OicResult<u64> {
        Authority::abort_before_issuance(self, reservation_id)
    }

    fn record_signature(&self, reservation_id: &ReservationId, observation: SignatureObservation) -> OicResult<LifecycleState> {
        Authority::record_signature(self, reservation_id, observation)
    }
}

fn denied() -> OicError {
    OicError::new(ErrorCode::PeerNotAdmitted, "D1 authority RPC peer or channel not admitted")
}

fn authority_node(roster: &SignedRoster, node_id: &NodeId) -> bool {
    roster.node(node_id).is_some_and(|node| node.roles.contains(&Role::Authority))
        && roster.body.committees.iter().any(|committee| matches!(committee.kind, CommitteeKind::AuthorityD1) && committee.members.contains(node_id))
}

fn gateway_allowed(roster: &SignedRoster, gateway: &NodeId, authority: &NodeId) -> bool {
    roster.node(gateway).is_some_and(|node| node.roles.contains(&Role::Gateway))
        && roster.allows(12, gateway, authority)
        && roster.allows(12, authority, gateway)
}

fn body_limit(roster: &SignedRoster) -> OicResult<usize> {
    let channel = roster.body.channel_acl.iter().find(|acl| acl.channel == 12).ok_or_else(denied)?;
    // Roster/transport cap covers the complete frame, not just its CBOR body.
    let limit = (channel.max_message_size as usize).saturating_sub(HEADER_LEN).min(MAX_BODY_LEN);
    if limit == 0 {
        return Err(OicError::invalid_request("authority RPC frame limit is too small"));
    }
    Ok(limit)
}

/// Handler for a caller-validated active roster and the actual local authority.
/// The supplied sender must come from transport authentication, never a field
/// decoded from the request. Credential changes still require the authority's
/// administrative quorum; gateway admission alone cannot enroll a key. No
/// freeze endpoint is exposed.
/// Receipt-key separation covers roster node keys and the authority's configured
/// administrative/responder keys. Roster-only admin trust anchors and other
/// out-of-band key purposes still require caller-side provisioning checks.
pub struct AuthorityRpcServer<'a, S: AuthorityStore> {
    authority: &'a Authority<S>,
    roster: &'a SignedRoster,
    authority_node_id: NodeId,
    max_body_len: usize,
}

impl<'a, S: AuthorityStore> AuthorityRpcServer<'a, S> {
    /// Build the handler on the authority node. Refuses with
    /// `PeerNotAdmitted` when `authority_node_id` lacks the `Authority` role or
    /// D1 committee membership, or the roster has no channel-12 ACL; with a
    /// scope error when the authority's institution/environment differs from
    /// the roster's; and with `InvalidRequest` when the authority's receipt key
    /// is reused as any node, attestation, admin or freeze-responder key, or
    /// the channel-12 size limit leaves no room for a body. See
    /// `tests/rpc.rs::server_rejects_receipt_key_reuse_for_enrolled_node_or_administrative_purposes`.
    pub fn new(authority: &'a Authority<S>, roster: &'a SignedRoster, authority_node_id: &NodeId) -> OicResult<Self> {
        if !authority_node(roster, authority_node_id) {
            return Err(denied());
        }
        if authority.config().institution_id != roster.body.institution_id || authority.config().environment_id != roster.body.environment_id {
            return Err(OicError::scope("authority configuration differs from roster scope"));
        }
        let receipt_key = authority.verifying_key();
        let reuses_receipt_key = |key: &PublicKey| key.bytes.as_slice() == receipt_key.as_bytes();
        if roster.body.nodes.iter().any(|node| {
            reuses_receipt_key(&node.transport_key)
                || node.participant_keys.values().any(reuses_receipt_key)
                || node.attestation_key.as_ref().is_some_and(reuses_receipt_key)
        }) || authority.admin_roster()?.admin_keys.iter().any(|(_, key)| *key == receipt_key.into())
            || authority.config().freeze_responders.iter().any(|(_, key)| key == &receipt_key)
        {
            return Err(OicError::invalid_request("authority receipt key must be distinct from node and administrative keys"));
        }
        Ok(Self { authority, roster, authority_node_id: authority_node_id.clone(), max_body_len: body_limit(roster)? })
    }

    /// Answer one channel-12 frame from `authenticated_sender` with an encoded
    /// [`AuthorityReply`]. Admission and strict epoch/kind/size/CBOR checks
    /// precede any mutation: a non-gateway sender is `PeerNotAdmitted` and a
    /// malformed frame `InvalidRequest`, both with no reply frame. Authority
    /// refusals are encoded in the reply with their code and no detail.
    /// A lost or unencodable reply does not roll a committed issuance back.
    pub fn handle(&self, authenticated_sender: &NodeId, frame: &[u8]) -> OicResult<Vec<u8>> {
        if !gateway_allowed(self.roster, authenticated_sender, &self.authority_node_id) {
            return Err(denied());
        }
        let request = AuthorityRequest::decode(frame, self.roster.body.roster_epoch, self.max_body_len)
            .map_err(|_| OicError::invalid_request("invalid authority RPC frame"))?;
        let request_id = request.request_id();
        let result = match request {
            AuthorityRequest::Reserve { request, .. } => {
                self.authority.reserve(request).map(|(reservation, receipt)| AuthorityResult::Reserved { reservation, receipt })
            }
            AuthorityRequest::Release { request, .. } => {
                self.authority.release(request).map(|(receipt, issuance)| AuthorityResult::Released { receipt, issuance })
            }
            AuthorityRequest::AbortBeforeIssuance { reservation_id, .. } => {
                self.authority.abort_before_issuance(&reservation_id).map(|commit_sequence| AuthorityResult::Aborted { commit_sequence })
            }
            AuthorityRequest::ChangeCredential { proposal, signatures, .. } => {
                self.authority.change_credential(proposal, signatures).map(|commit_sequence| AuthorityResult::CredentialChanged { commit_sequence })
            }
            AuthorityRequest::Approve { intent, grant, .. } => {
                self.authority.approve(&intent, grant).map(|commit_sequence| AuthorityResult::Approved { commit_sequence })
            }
            AuthorityRequest::RegisterIntent { intent, intent_hash, key, .. } => {
                self.authority.register_intent(&intent, intent_hash, key).map(|registration| AuthorityResult::IntentRegistered { registration })
            }
            AuthorityRequest::RecordSignature { reservation_id, observation, .. } => {
                self.authority.record_signature(&reservation_id, observation).map(|lifecycle| AuthorityResult::Observed { lifecycle })
            }
            AuthorityRequest::Observe { family_id, candidate_id, observation, .. } => {
                self.authority.record_observation(&family_id, &candidate_id, observation).map(|lifecycle| AuthorityResult::Observed { lifecycle })
            }
            AuthorityRequest::Family { family_id, .. } => self.authority.family(&family_id).map(|family| AuthorityResult::Family { family }),
        };
        // Preserve stable codes but never transmit authority error details that
        // might include claims, identifiers, or policy contents (Class C).
        let result = result.map_err(|error| OicError::new(error.code, "authority rejected request"));
        AuthorityReply { request_id, result }
            .encode(self.roster.body.roster_epoch, self.max_body_len)
            .map_err(|_| OicError::new(ErrorCode::AuthorityUnavailable, "authority RPC reply unavailable"))
    }
}

/// Synchronous named-peer request correlation, implemented by signer-net.
/// Send exactly once over authenticated, confidential channel 12 to `authority`
/// and return only that peer's correlated reply. Enforce a deadline, current
/// roster admission and convergence; never retry mutations automatically.
/// Client request IDs are process-global and checked against exhaustion, so
/// rebuilding a client on a shared transport cannot reuse an earlier ID.
/// A process restart must close the old authenticated connection/correlation
/// scope before IDs start over; Gateway lifetime restart provides that boundary.
/// A missing credential-change/approval reply is unavailable even if its
/// mutation committed. Consult ordered authority state instead of resubmitting.
///
/// signer-net's `Gateway` implements it over TCP; `tests/rpc.rs` uses an
/// in-process `Loopback` with injectable faults.
pub trait AuthorityRpcTransport: Send + Sync {
    /// Send one encoded frame to `authority` and return its correlated reply
    /// frame. Any error is treated by the client as a lost reply.
    fn request(&self, authority: &NodeId, request_id: u64, frame: Vec<u8>) -> OicResult<Vec<u8>>;
}

/// Opt-in remote implementation. A network failure after a Release was handed
/// to transport means `IssuanceUncertain`, not safe-to-abort. Receipt signature
/// and envelope binding checks remain mandatory at each signer-core.
///
/// Use it wherever an [`AuthorityEndpoint`] or [`LifecycleEndpoint`] is
/// expected on a gateway: build it with [`AuthorityRpcClient::new`] and hand it
/// (in an `Arc`) to the coordinator, intent registration and the broadcaster.
/// `tests/rpc.rs::remote_lifecycle_registers_records_signature_and_observes_finality`
/// shows the full remote lifecycle.
pub struct AuthorityRpcClient<T: AuthorityRpcTransport> {
    transport: T,
    authority_node_id: NodeId,
    roster_epoch: u64,
    max_body_len: usize,
}

impl<T: AuthorityRpcTransport> AuthorityRpcClient<T> {
    /// Build a client for gateway `gateway_node_id` talking to
    /// `authority_node_id` under `roster`. Refuses with `PeerNotAdmitted` when
    /// the authority is not a D1 committee member, the gateway lacks the
    /// `Gateway` role, or channel 12 is not allowed in both directions.
    /// Rebuild it whenever the active roster changes.
    pub fn new(transport: T, roster: &SignedRoster, gateway_node_id: &NodeId, authority_node_id: &NodeId) -> OicResult<Self> {
        if !authority_node(roster, authority_node_id) || !gateway_allowed(roster, gateway_node_id, authority_node_id) {
            return Err(denied());
        }
        Ok(Self {
            transport,
            authority_node_id: authority_node_id.clone(),
            roster_epoch: roster.body.roster_epoch,
            max_body_len: body_limit(roster)?,
        })
    }

    /// Admin-quorum-signed enrollment/removal, ordered by the authority. A lost
    /// reply returns AuthorityUnavailable; this client never resubmits it.
    pub fn change_credential(&self, proposal: CredentialChange, signatures: Vec<CredentialSignature>) -> OicResult<u64> {
        match self.exchange(AuthorityRequest::ChangeCredential { request_id: Self::next_id()?, proposal, signatures })? {
            AuthorityResult::CredentialChanged { commit_sequence } => Ok(commit_sequence),
            _ => unreachable!("exchange validates the result variant"),
        }
    }

    /// Record a signed grant under current ordered enrollment and authority
    /// time. A lost reply is unavailable, not proof that the grant was rejected.
    pub fn approve(&self, intent: &Intent, grant: ApprovalGrant) -> OicResult<u64> {
        match self.exchange(AuthorityRequest::Approve { request_id: Self::next_id()?, intent: intent.clone(), grant })? {
            AuthorityResult::Approved { commit_sequence } => Ok(commit_sequence),
            _ => unreachable!("exchange validates the result variant"),
        }
    }

    fn lifecycle(&self, request: AuthorityRequest) -> OicResult<LifecycleState> {
        match self.exchange(request)? {
            AuthorityResult::Observed { lifecycle } => Ok(lifecycle),
            _ => unreachable!("exchange validates the result variant"),
        }
    }

    // `try_update` is newer than this crate's MSRV (Rust 1.85).
    #[allow(deprecated)]
    fn next_id() -> OicResult<u64> {
        NEXT_REQUEST_ID
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .map_err(|_| OicError::new(ErrorCode::AuthorityUnavailable, "authority RPC request IDs exhausted"))
    }

    fn exchange(&self, request: AuthorityRequest) -> OicResult<AuthorityResult> {
        let is_release = matches!(request, AuthorityRequest::Release { .. });
        let lost_reply = || {
            OicError::new(
                if is_release { ErrorCode::IssuanceUncertain } else { ErrorCode::AuthorityUnavailable },
                "authority RPC outcome unavailable; no automatic retry",
            )
        };
        let frame = request
            .encode(self.roster_epoch, self.max_body_len)
            .map_err(|_| OicError::invalid_request("authority RPC request cannot be encoded within limits"))?;
        let reply = self.transport.request(&self.authority_node_id, request.request_id(), frame).map_err(|_| lost_reply())?;
        let reply = AuthorityReply::decode(&reply, self.roster_epoch, self.max_body_len).map_err(|_| lost_reply())?;
        if reply.request_id != request.request_id() {
            return Err(lost_reply());
        }
        match reply.result {
            Ok(result) => {
                let matches = matches!(
                    (&request, &result),
                    (AuthorityRequest::Reserve { .. }, AuthorityResult::Reserved { .. })
                        | (AuthorityRequest::Release { .. }, AuthorityResult::Released { .. })
                        | (AuthorityRequest::AbortBeforeIssuance { .. }, AuthorityResult::Aborted { .. })
                        | (AuthorityRequest::ChangeCredential { .. }, AuthorityResult::CredentialChanged { .. })
                        | (AuthorityRequest::Approve { .. }, AuthorityResult::Approved { .. })
                        | (AuthorityRequest::RegisterIntent { .. }, AuthorityResult::IntentRegistered { .. })
                        | (AuthorityRequest::RecordSignature { .. }, AuthorityResult::Observed { .. })
                        | (AuthorityRequest::Observe { .. }, AuthorityResult::Observed { .. })
                        | (AuthorityRequest::Family { .. }, AuthorityResult::Family { .. })
                );
                if matches {
                    Ok(result)
                } else {
                    Err(lost_reply())
                }
            }
            Err(error) => {
                if is_release && matches!(error.code, ErrorCode::AuthorityUnavailable | ErrorCode::OrderingUnavailable | ErrorCode::Internal) {
                    Err(lost_reply())
                } else {
                    Err(OicError::new(error.code, "authority rejected request"))
                }
            }
        }
    }
}

impl<T: AuthorityRpcTransport> AuthorityEndpoint for AuthorityRpcClient<T> {
    fn reserve(&self, request: ReserveRequest) -> OicResult<(Reservation, AuthorityReceipt)> {
        match self.exchange(AuthorityRequest::Reserve { request_id: Self::next_id()?, request })? {
            AuthorityResult::Reserved { reservation, receipt } => Ok((reservation, receipt)),
            _ => unreachable!("exchange validates the result variant"),
        }
    }

    fn release(&self, request: ReleaseRequest) -> OicResult<(AuthorityReceipt, IssuanceRecord)> {
        match self.exchange(AuthorityRequest::Release { request_id: Self::next_id()?, request })? {
            AuthorityResult::Released { receipt, issuance } => Ok((receipt, issuance)),
            _ => unreachable!("exchange validates the result variant"),
        }
    }

    fn abort_before_issuance(&self, reservation_id: &ReservationId) -> OicResult<u64> {
        match self.exchange(AuthorityRequest::AbortBeforeIssuance { request_id: Self::next_id()?, reservation_id: reservation_id.clone() })? {
            AuthorityResult::Aborted { commit_sequence } => Ok(commit_sequence),
            _ => unreachable!("exchange validates the result variant"),
        }
    }

    /// A lost reply is `AuthorityUnavailable`; the signature may already be
    /// recorded, and an identical retry is harmless (it commits nothing).
    fn record_signature(&self, reservation_id: &ReservationId, observation: SignatureObservation) -> OicResult<LifecycleState> {
        self.lifecycle(AuthorityRequest::RecordSignature { request_id: Self::next_id()?, reservation_id: reservation_id.clone(), observation })
    }
}

/// Remote registration, family reads and chain observations. A lost reply is
/// `AuthorityUnavailable`: read `family` before resubmitting a mutation.
impl<T: AuthorityRpcTransport> LifecycleEndpoint for AuthorityRpcClient<T> {
    fn register_intent(&self, intent: &Intent, intent_hash: Hash32, key: IdempotencyKey) -> OicResult<RegisteredIntent> {
        match self.exchange(AuthorityRequest::RegisterIntent { request_id: Self::next_id()?, intent: intent.clone(), intent_hash, key })? {
            AuthorityResult::IntentRegistered { registration } => Ok(registration),
            _ => unreachable!("exchange validates the result variant"),
        }
    }

    fn family(&self, family_id: &OperationFamilyId) -> OicResult<FamilyRecord> {
        match self.exchange(AuthorityRequest::Family { request_id: Self::next_id()?, family_id: family_id.clone() })? {
            AuthorityResult::Family { family } => Ok(family),
            _ => unreachable!("exchange validates the result variant"),
        }
    }

    fn record_observation(&self, family_id: &OperationFamilyId, candidate_id: &CandidateId, observation: ChainObservation) -> OicResult<LifecycleState> {
        self.lifecycle(AuthorityRequest::Observe {
            request_id: Self::next_id()?,
            family_id: family_id.clone(),
            candidate_id: candidate_id.clone(),
            observation,
        })
    }
}
