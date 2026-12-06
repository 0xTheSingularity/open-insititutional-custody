//! Coordinator adapter for cores that exchange MPC rounds themselves.

use oic_crypto_provider::{PeerMessage, ProtocolStep};
use oic_domain_types::*;
use oic_peer_wire::{MaterialRefs, SessionControl, SessionReply, SessionResult};
use oic_service_coordinator::SignerEndpoint;
use oic_signer::SigningMaterials;
use std::{
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

static REQUEST_ID: AtomicU64 = AtomicU64::new(1);

/// Implementations bind the response to the named, authenticated remote node.
/// Calls block and must run outside the async networking reactor.
///
/// `materials` is `Some` only with an `Open`/`OpenFinalized` whose
/// `MaterialRefs` name them. The client decides how they reach the core: a
/// network client (`oic_service_signer_net::Gateway::signer`) puts them in
/// the gateway's sealed content store for the signer to fetch by hash; a
/// [`LocalClient`] hands them to the core over local IPC.
pub trait ControlClient: Send + Sync {
    fn request(&self, control: SessionControl, materials: Option<&SigningMaterials>) -> OicResult<SessionReply>;
}

/// A gateway co-located with the core: materials go over the private IPC.
pub struct LocalClient {
    pub ipc: crate::ipc::Client,
    pub gateway: NodeId,
}

impl ControlClient for LocalClient {
    fn request(&self, control: SessionControl, materials: Option<&SigningMaterials>) -> OicResult<SessionReply> {
        self.ipc.control(&self.gateway, control, materials.cloned())
    }
}

pub struct RemoteSigner {
    participant: ParticipantId,
    generation: Epoch,
    client: Arc<dyn ControlClient>,
    prepare_timeout: Duration,
}

impl RemoteSigner {
    pub fn new(participant: ParticipantId, generation: Epoch, client: Arc<dyn ControlClient>, prepare_timeout: Duration) -> Self {
        Self { participant, generation, client, prepare_timeout }
    }

    /// The gateway supplies no D1 receipt or claimed finalized state. The
    /// receiving core checks its own locally re-executed D2 log.
    pub fn open_finalized(&self, body: &AuthorizationEnvelopeBody, materials: &SigningMaterials) -> OicResult<ProtocolStep> {
        let refs = MaterialRefs::of(materials)?;
        match self.call_with(Some(materials), |request_id| SessionControl::OpenFinalized { request_id, body: body.clone(), materials: refs })? {
            SessionResult::Accepted | SessionResult::Waiting => Ok(ProtocolStep::Waiting),
            _ => Err(OicError::new(ErrorCode::SessionRejected, "unexpected finalized signer open result")),
        }
    }

    /// This core's current result for `session_id`: `Waiting` while its MPC
    /// rounds prepare, `Accepted` once prepared, or the session's outcome. A
    /// session the core does not hold is `NotFound`. Use it after a failed
    /// [`Self::open_finalized`] to learn whether an earlier attempt whose reply
    /// was lost already opened the session, as
    /// `oic_service_signer_net::d2::FinalizedCoordinator` does.
    pub fn status(&self, session_id: &SigningSessionId) -> OicResult<SessionResult> {
        self.call(|request_id| SessionControl::Status { request_id, session_id: session_id.clone() })
    }

    pub fn release_finalized(&self, session_id: &SigningSessionId) -> OicResult<Vec<ProtocolStep>> {
        match self.call(|request_id| SessionControl::ReleaseFinalized { request_id, session_id: session_id.clone() })? {
            SessionResult::Share(bytes) => Ok(vec![ProtocolStep::Share(bytes)]),
            SessionResult::Complete(signature) => Ok(vec![ProtocolStep::Complete(signature)]),
            _ => Err(OicError::new(ErrorCode::IssuanceUncertain, "signer did not return one finalized public output")),
        }
    }

    fn call(&self, make: impl FnOnce(u64) -> SessionControl) -> OicResult<SessionResult> {
        self.call_with(None, make)
    }

    fn call_with(&self, materials: Option<&SigningMaterials>, make: impl FnOnce(u64) -> SessionControl) -> OicResult<SessionResult> {
        let id = REQUEST_ID.fetch_add(1, Ordering::Relaxed);
        let reply = self.client.request(make(id), materials)?;
        if reply.request_id != id {
            return Err(OicError::new(ErrorCode::SessionRejected, "misbound signer reply"));
        }
        reply.result
    }
}

impl SignerEndpoint for RemoteSigner {
    fn participant_id(&self) -> ParticipantId {
        self.participant.clone()
    }
    fn generation(&self) -> Epoch {
        self.generation
    }
    fn exchanges_peer_messages(&self) -> bool {
        true
    }

    fn open_session(&self, envelope: &AuthorizationEnvelope, materials: &SigningMaterials, _now: UnixSeconds) -> OicResult<ProtocolStep> {
        let refs = MaterialRefs::of(materials)?;
        match self.call_with(Some(materials), |request_id| SessionControl::Open { request_id, envelope: envelope.clone(), materials: refs })? {
            SessionResult::Accepted | SessionResult::Waiting => Ok(ProtocolStep::Waiting),
            _ => Err(OicError::new(ErrorCode::SessionRejected, "unexpected signer open result")),
        }
    }

    fn await_prepared(&self, session_id: &SigningSessionId) -> OicResult<()> {
        let start = Instant::now();
        loop {
            match self.call(|request_id| SessionControl::Status { request_id, session_id: session_id.clone() })? {
                SessionResult::Accepted => return Ok(()),
                SessionResult::Waiting if start.elapsed() < self.prepare_timeout => std::thread::sleep(Duration::from_millis(20)),
                _ => return Err(OicError::new(ErrorCode::SessionRejected, "signer preparation failed or timed out")),
            }
        }
    }

    fn receive(&self, _session_id: &SigningSessionId, _message: &PeerMessage) -> OicResult<ProtocolStep> {
        Err(OicError::unsupported("gateway cannot deliver MPC frames to a network endpoint"))
    }

    fn release(&self, session_id: &SigningSessionId, receipt: &AuthorityReceipt, _now: UnixSeconds) -> OicResult<Vec<ProtocolStep>> {
        match self.call(|request_id| SessionControl::Release { request_id, session_id: session_id.clone(), receipt: receipt.clone() })? {
            SessionResult::Share(bytes) => Ok(vec![ProtocolStep::Share(bytes)]),
            SessionResult::Complete(signature) => Ok(vec![ProtocolStep::Complete(signature)]),
            _ => Err(OicError::new(ErrorCode::IssuanceUncertain, "signer did not return one public output")),
        }
    }

    fn aggregate(&self, session_id: &SigningSessionId, shares: &[(ParticipantId, Bytes)]) -> OicResult<SignatureBytes> {
        match self.call(|request_id| SessionControl::Aggregate { request_id, session_id: session_id.clone(), shares: shares.to_vec() })? {
            SessionResult::Complete(signature) => Ok(signature),
            _ => Err(OicError::new(ErrorCode::IssuanceUncertain, "signer did not return a verified signature")),
        }
    }

    fn abort(&self, session_id: &SigningSessionId) -> OicResult<()> {
        match self.call(|request_id| SessionControl::Abort { request_id, session_id: session_id.clone() })? {
            SessionResult::Aborted => Ok(()),
            _ => Err(OicError::new(ErrorCode::SessionRejected, "signer abort not acknowledged")),
        }
    }
}
