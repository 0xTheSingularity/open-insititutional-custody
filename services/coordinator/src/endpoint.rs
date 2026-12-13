//! The signer surface the coordinator drives (RFC 0001 §1.1, §6.4).
//!
//! Every method takes owned or `'static`-free borrowed inputs and returns
//! owned outputs, so an endpoint can equally be an in-process
//! [`oic_signer::Signer`] or a remote signer reached over an authenticated
//! transport. The coordinator never learns anything from an endpoint that
//! it could use to bypass a signer: signers re-verify every envelope and
//! gate every share on the authority's release receipt.

use oic_crypto_provider::{PeerMessage, ProtocolStep};
use oic_domain_types::*;
use oic_signer::{Signer, SigningMaterials};
use std::sync::Arc;

/// One signing participant as seen by the coordinator.
pub trait SignerEndpoint: Send + Sync {
    /// The participant this endpoint speaks for.
    fn participant_id(&self) -> ParticipantId;

    /// The signer instance's current generation (§6.3); stamped on
    /// coordinator-originated messages attributed to this participant.
    fn generation(&self) -> Epoch;

    /// Verify the envelope and start the backend protocol.
    fn open_session(&self, envelope: &AuthorizationEnvelope, materials: &SigningMaterials, now: UnixSeconds) -> OicResult<ProtocolStep>;

    /// Verify an envelope that carries several payloads for the key (RFC 0001
    /// §3.3, a multi-input Bitcoin spend) and start one backend session per
    /// payload; returns each payload session id
    /// (`oic_signer::payload_session_id`) with its first step, in payload
    /// order. The default refuses (`UnsupportedCapability`):
    /// [`InProcessSigner`] implements it with
    /// `oic_signer::Signer::open_payload_sessions`.
    fn open_payload_sessions(&self, _envelope: &AuthorizationEnvelope, _materials: &SigningMaterials, _now: UnixSeconds) -> OicResult<Vec<(SigningSessionId, ProtocolStep)>> {
        Err(OicError::unsupported("endpoint signs one payload per envelope"))
    }

    /// Networked cores exchange authenticated MPC rounds directly. Such an
    /// endpoint returns no MPC messages to the coordinator and waits here for
    /// every core to have buffered the share-producing round before release.
    fn exchanges_peer_messages(&self) -> bool {
        false
    }

    /// For endpoints that exchange peer messages: block until this core has
    /// buffered the share-producing round of `session_id`. The default
    /// refuses with `UnsupportedCapability`.
    fn await_prepared(&self, _session_id: &SigningSessionId) -> OicResult<()> {
        Err(OicError::unsupported("endpoint does not exchange peer messages"))
    }

    /// Open a super wallet user session at a core that exchanges MPC rounds
    /// with its peers itself ([`Self::exchanges_peer_messages`]): hand it the
    /// user party's public round-1 message `user_round1`, and return the
    /// core's own public round-1 message (its commitment and identity-key
    /// attestation), which the coordinator relays to the user.
    ///
    /// Only the coordinator calls it, for user-key jobs whose validators are
    /// networked; nonces never travel. The default refuses
    /// (`UnsupportedCapability`); `oic_service_signer_core::remote::RemoteSigner`
    /// implements it over `SessionControl::OpenUser`.
    fn open_user_session(&self, _envelope: &AuthorizationEnvelope, _materials: &SigningMaterials, _now: UnixSeconds, _user_round1: &PeerMessage) -> OicResult<PeerMessage> {
        Err(OicError::unsupported("endpoint cannot open a user session with a relayed user round-1 message"))
    }

    /// Open a threshold ECDSA (cggmp24) super wallet user session at a core
    /// that exchanges MPC rounds with its peers itself
    /// ([`Self::exchanges_peer_messages`]), handing it `user_messages`: the
    /// user party's first messages for this core. Returns the core's
    /// messages for the user queued so far and whether the core is prepared
    /// (it holds every other party's share-round message and has nothing
    /// more for the user). Call [`Self::user_relay`] until it is.
    ///
    /// Only the coordinator calls it, for cggmp24 user-key jobs whose
    /// validators are networked. The default refuses
    /// (`UnsupportedCapability`); `oic_service_signer_core::remote::RemoteSigner`
    /// implements it over `SessionControl::OpenUserRelay`.
    fn open_user_relay(&self, _envelope: &AuthorizationEnvelope, _materials: &SigningMaterials, _now: UnixSeconds, _user_messages: &[PeerMessage]) -> OicResult<(Vec<PeerMessage>, bool)> {
        Err(OicError::unsupported("endpoint cannot open a relayed user session"))
    }

    /// Hand the user party's next messages for this core to a session
    /// opened with [`Self::open_user_relay`] for user key `key` (none to
    /// only collect); returns what [`Self::open_user_relay`] returns. The
    /// default refuses; see `SessionControl::UserRelay`.
    fn user_relay(&self, _session_id: &SigningSessionId, _key: &KeyDescriptor, _user_messages: &[PeerMessage]) -> OicResult<(Vec<PeerMessage>, bool)> {
        Err(OicError::unsupported("endpoint cannot relay user messages"))
    }

    /// Deliver one peer or coordinator message.
    fn receive(&self, session_id: &SigningSessionId, message: &PeerMessage) -> OicResult<ProtocolStep>;

    /// Present the authority's release receipt; returns the steps produced
    /// by the buffered share-round messages.
    fn release(&self, session_id: &SigningSessionId, release_receipt: &AuthorityReceipt, now: UnixSeconds) -> OicResult<Vec<ProtocolStep>>;

    /// Aggregate public shares into a natively verified signature.
    fn aggregate(&self, session_id: &SigningSessionId, shares: &[(ParticipantId, Bytes)]) -> OicResult<SignatureBytes>;

    /// Abort a session; it never produces output afterwards.
    fn abort(&self, session_id: &SigningSessionId) -> OicResult<()>;
}

/// Where a coordinator finds the user party `sw-user:<root>` of a super
/// wallet user enrolled after the coordinator was built (not audited; never
/// use with real funds).
///
/// How to use it: give one to
/// [`crate::SigningCoordinator::with_user_endpoints`]. When a job names a
/// participant that has no endpoint from `SigningCoordinator::new`, the
/// coordinator calls [`UserEndpoints::user_endpoint`] with it; return the
/// endpoint for an enrolled user party, `None` otherwise (the job is then
/// refused with `NotFound`). The returned endpoint goes through every check
/// a configured one does, so it must be a local endpoint
/// (`exchanges_peer_messages` false). `oic_service_api::UserDesk` implements
/// it for users enrolled over the HTTP API.
///
/// Verify: `cargo test -p oic-service-api --test http_flow user_key`
pub trait UserEndpoints: Send + Sync {
    /// The endpoint for `participant`, a user party, or `None`.
    fn user_endpoint(&self, participant: &ParticipantId) -> Option<Arc<dyn SignerEndpoint>>;
}

/// A signer running in this process.
#[derive(Clone)]
pub struct InProcessSigner(pub Arc<Signer>);

impl SignerEndpoint for InProcessSigner {
    fn participant_id(&self) -> ParticipantId {
        self.0.identity().participant_id.clone()
    }

    fn generation(&self) -> Epoch {
        self.0.generation()
    }

    fn open_session(&self, envelope: &AuthorizationEnvelope, materials: &SigningMaterials, now: UnixSeconds) -> OicResult<ProtocolStep> {
        self.0.open_session(envelope, materials, now)
    }

    fn open_payload_sessions(&self, envelope: &AuthorizationEnvelope, materials: &SigningMaterials, now: UnixSeconds) -> OicResult<Vec<(SigningSessionId, ProtocolStep)>> {
        self.0.open_payload_sessions(envelope, materials, now)
    }

    fn receive(&self, session_id: &SigningSessionId, message: &PeerMessage) -> OicResult<ProtocolStep> {
        self.0.receive(session_id, message)
    }

    fn release(&self, session_id: &SigningSessionId, release_receipt: &AuthorityReceipt, now: UnixSeconds) -> OicResult<Vec<ProtocolStep>> {
        self.0.release(session_id, release_receipt, now)
    }

    fn aggregate(&self, session_id: &SigningSessionId, shares: &[(ParticipantId, Bytes)]) -> OicResult<SignatureBytes> {
        self.0.aggregate(session_id, shares)
    }

    fn abort(&self, session_id: &SigningSessionId) -> OicResult<()> {
        self.0.abort(session_id)
    }
}

/// A check that must pass after the envelope body is built and before it is
/// reserved: RFC 0003 §5.1 and §7 "policy may require an attestation quorum
/// before reservation".
///
/// Install one with [`crate::SigningCoordinator::with_attestation_gate`]. The
/// coordinator calls [`AttestationGate::require`] once per job with the exact
/// body it is about to reserve and the materials it commits to. `Ok(())` lets
/// the job reserve; any error refuses the job before the authority is called
/// (lifecycle `REJECTED`, nothing reserved). Typical refusals are
/// `ApprovalRequired` (quorum not met), `PolicyDenied` (the verifiers' quorum
/// denied it) and `AttestationDisagreement` (verifiers disagree; the inputs
/// are quarantined).
///
/// A gate is defense in depth: coordinators are untrusted, so a compromised
/// coordinator can skip it, and signers still verify everything themselves.
/// `oic_service_signer_net::attest::NetworkAttestationGate` asks the roster's
/// verification committee over channels 10 and 11.
pub trait AttestationGate: Send + Sync {
    /// Pass (`Ok(())`) or refuse the job about to reserve `body`.
    fn require(&self, body: &AuthorizationEnvelopeBody, materials: &SigningMaterials) -> OicResult<()>;
}

