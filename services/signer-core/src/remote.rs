//! Coordinator adapter for cores that exchange MPC rounds themselves.
//!
//! How to use it: wrap each signer as a [`RemoteSigner`] over a
//! [`ControlClient`] ([`LocalClient`] for a co-located core, or signer-net's
//! gateway client for a remote one) and pass it to the coordinator as a
//! `SignerEndpoint`. A reply bound to another request id is
//! `SessionRejected`. Shown by `tests/network.rs` and, over the network, by
//! signer-net's `tests/network.rs`.

use oic_crypto_provider::{PeerMessage, ProtocolStep};
use oic_domain_types::*;
use oic_peer_wire::{MaterialRefs, RelayedMessage, SessionControl, SessionReply, SessionResult};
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
/// Payload bytes of user messages one relay control carries (at least one
/// message), so the control fits a frame with its envelope.
const MAX_RELAY_BYTES: usize = 40 * 1024;

/// Split cggmp24 user messages into relay controls' message lists, in
/// order; always at least one (possibly empty) list.
fn relay_batches(messages: &[PeerMessage]) -> Vec<Vec<RelayedMessage>> {
    let mut batches = vec![Vec::new()];
    let mut bytes = 0;
    for m in messages {
        let last = batches.last_mut().expect("one batch");
        if !last.is_empty() && bytes + m.payload.0.len() > MAX_RELAY_BYTES {
            batches.push(Vec::new());
            bytes = 0;
        }
        bytes += m.payload.0.len();
        batches.last_mut().expect("one batch").push(RelayedMessage { round: m.round, sequence: m.sequence, to: m.to.clone(), payload: m.payload.clone() });
    }
    batches
}

/// Implementations bind the response to the named, authenticated remote node.
/// Calls block and must run outside the async networking reactor.
///
/// `materials` is `Some` only with an `Open`/`OpenFinalized` whose
/// `MaterialRefs` name them. The client decides how they reach the core: a
/// network client (`oic_service_signer_net::Gateway::signer`) puts them in
/// the gateway's sealed content store for the signer to fetch by hash; a
/// [`LocalClient`] hands them to the core over local IPC.
pub trait ControlClient: Send + Sync {
    /// Send `control` (with `materials` for an open) to the core and return
    /// its reply.
    fn request(&self, control: SessionControl, materials: Option<&SigningMaterials>) -> OicResult<SessionReply>;
}

/// A gateway co-located with the core: materials go over the private IPC.
pub struct LocalClient {
    /// IPC client for the core's socket.
    pub ipc: crate::ipc::Client,
    /// The gateway node id the core admits controls from.
    pub gateway: NodeId,
}

impl ControlClient for LocalClient {
    fn request(&self, control: SessionControl, materials: Option<&SigningMaterials>) -> OicResult<SessionReply> {
        self.ipc.control(&self.gateway, control, materials.cloned())
    }
}

/// A [`SignerEndpoint`] for a core that runs its MPC rounds over the network
/// itself: the coordinator only opens, waits for preparation, and releases.
pub struct RemoteSigner {
    participant: ParticipantId,
    generation: Epoch,
    client: Arc<dyn ControlClient>,
    prepare_timeout: Duration,
}

impl RemoteSigner {
    /// A signer endpoint for `participant` at `generation` (the roster's
    /// pinned generation), reached through `client`. `prepare_timeout` bounds
    /// how long `await_prepared` waits for the core's MPC rounds.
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

    /// Ask the core to release its share for a D2 session; the core checks
    /// its own finalized log, not anything the gateway sends. Anything but
    /// one share or signature is `IssuanceUncertain`.
    pub fn release_finalized(&self, session_id: &SigningSessionId) -> OicResult<Vec<ProtocolStep>> {
        match self.call(|request_id| SessionControl::ReleaseFinalized { request_id, session_id: session_id.clone() })? {
            SessionResult::Share(bytes) => Ok(vec![ProtocolStep::Share(bytes)]),
            SessionResult::Complete(signature) => Ok(vec![ProtocolStep::Complete(signature)]),
            _ => Err(OicError::new(ErrorCode::IssuanceUncertain, "signer did not return one finalized public output")),
        }
    }

    /// Send the remaining user `batches` of a relayed session in
    /// `UserRelay` controls and collect every `ToUser` reply, the first
    /// being `first`, as messages from this core.
    fn relay_rest(&self, session_id: &SigningSessionId, key: &KeyDescriptor, first: SessionResult, batches: Vec<Vec<RelayedMessage>>) -> OicResult<(Vec<PeerMessage>, bool)> {
        let network = oic_crypto_provider::user_key_network(key).ok_or_else(|| OicError::invalid_request("not a super wallet user key"))?;
        let mut replies = vec![first];
        for user_messages in batches {
            replies.push(self.call(|request_id| SessionControl::UserRelay { request_id, session_id: session_id.clone(), user_messages })?);
        }
        let mut out = Vec::new();
        let mut ready = false;
        for reply in replies {
            let SessionResult::ToUser { messages, prepared } = reply else {
                return Err(OicError::new(ErrorCode::SessionRejected, "unexpected signer user-relay result"));
            };
            ready = prepared;
            out.extend(messages.into_iter().map(|m| PeerMessage {
                session_id: session_id.clone(),
                key_id: network.clone(),
                key_epoch: key.key_epoch,
                from: self.participant.clone(),
                from_generation: self.generation,
                to: m.to,
                round: m.round,
                sequence: m.sequence,
                protocol_version: oic_crypto_provider_cggmp24_secp256k1::user_share::USER_PROTOCOL_VERSION.into(),
                payload: m.payload,
            }));
        }
        Ok((out, ready))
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

    /// Send one `SessionControl::Open` for an envelope with several payloads
    /// for the key (a multi-input Bitcoin spend). The core verifies it once
    /// and opens one session per payload, exchanging each one's rounds with
    /// its peers; the ids returned are `oic_signer::payload_session_id` of
    /// each payload the envelope carries for the key and scheme (the
    /// signer's own selection), each `Waiting` until
    /// [`SignerEndpoint::await_prepared`] for it succeeds.
    fn open_payload_sessions(&self, envelope: &AuthorizationEnvelope, materials: &SigningMaterials, now: UnixSeconds) -> OicResult<Vec<(SigningSessionId, ProtocolStep)>> {
        let body = &envelope.body;
        let mine: Vec<&NativeSigningPayload> =
            body.native_signing_payloads.iter().filter(|p| p.required_key_id == body.key_id && p.scheme_id == materials.key.scheme).collect();
        let ids = mine.iter().map(|p| oic_signer::payload_session_id(&body.signer_session_id, p.payload_index, mine.len())).collect::<OicResult<Vec<_>>>()?;
        self.open_session(envelope, materials, now)?;
        Ok(ids.into_iter().map(|id| (id, ProtocolStep::Waiting)).collect())
    }

    /// Send `SessionControl::OpenUser` with the user's round-1 payload and
    /// return this core's own round-1 message (from `SessionResult::Round1`),
    /// rebuilt with the network key id the user expects. The core refuses a
    /// user key through any other open control.
    fn open_user_session(&self, envelope: &AuthorizationEnvelope, materials: &SigningMaterials, _now: UnixSeconds, user_round1: &PeerMessage) -> OicResult<PeerMessage> {
        let network = oic_crypto_provider::user_key_network(&materials.key).ok_or_else(|| OicError::invalid_request("not a super wallet user key"))?;
        let refs = MaterialRefs::of(materials)?;
        let user_commitment = user_round1.payload.clone();
        match self.call_with(Some(materials), |request_id| SessionControl::OpenUser { request_id, envelope: envelope.clone(), materials: refs, user_commitment })? {
            SessionResult::Round1(payload) => Ok(PeerMessage {
                session_id: envelope.body.signer_session_id.clone(),
                key_id: network,
                key_epoch: materials.key.key_epoch,
                from: self.participant.clone(),
                from_generation: self.generation,
                to: None,
                round: 1,
                sequence: 1,
                protocol_version: match materials.key.backend_id.as_str() {
                    oic_crypto_provider_frost_secp256k1_tr::BACKEND_ID => oic_crypto_provider_frost_secp256k1_tr::user_share::USER_PROTOCOL_VERSION,
                    _ => oic_crypto_provider_frost_ed25519::user_share::USER_PROTOCOL_VERSION,
                }
                .into(),
                payload,
            }),
            _ => Err(OicError::new(ErrorCode::SessionRejected, "unexpected signer user-session open result")),
        }
    }

    /// Send `SessionControl::OpenUserRelay` with the user's first messages
    /// (more than fit one control follow in `UserRelay`s) and return this
    /// core's messages for the user, rebuilt with the network key id the
    /// user expects, and whether it is prepared.
    fn open_user_relay(&self, envelope: &AuthorizationEnvelope, materials: &SigningMaterials, _now: UnixSeconds, user_messages: &[PeerMessage]) -> OicResult<(Vec<PeerMessage>, bool)> {
        let refs = MaterialRefs::of(materials)?;
        let mut batches = relay_batches(user_messages).into_iter();
        let user_messages = batches.next().unwrap_or_default();
        let first = self.call_with(Some(materials), |request_id| SessionControl::OpenUserRelay { request_id, envelope: envelope.clone(), materials: refs, user_messages })?;
        self.relay_rest(&envelope.body.signer_session_id, &materials.key, first, batches.collect())
    }

    fn user_relay(&self, session_id: &SigningSessionId, key: &KeyDescriptor, user_messages: &[PeerMessage]) -> OicResult<(Vec<PeerMessage>, bool)> {
        let mut batches = relay_batches(user_messages).into_iter();
        let user_messages = batches.next().unwrap_or_default();
        let first = self.call(|request_id| SessionControl::UserRelay { request_id, session_id: session_id.clone(), user_messages })?;
        self.relay_rest(session_id, key, first, batches.collect())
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
