//! # oic-service-signer-net
//!
//! D1 process bridge. This process has a transport key, never chain shares,
//! participant authentication keys or a generic signer operation. Run blocking
//! coordinator/client calls in `spawn_blocking`, not on this bridge's reactor.
//! Not audited; never use it with real funds.
//!
//! How to use it: start an `oic_node::Transport` for the active roster
//! epoch, then [`Bridge::new`] with it, the epoch, the local signer-core
//! [`ipc::Client`] (signers only) and an [`AuthorityHandler`] (the authority
//! only, wrapping `AuthorityRpcServer::handle`). Add the optional roles
//! ([`Bridge::with_content`] on a gateway, [`Bridge::with_verifier`] on a
//! verifier, [`Bridge::with_extensions`] for public extensions) and spawn
//! [`Bridge::run`]. The returned [`Gateway`] handle is the blocking client
//! side: [`Gateway::signer`] gives a coordinator `ControlClient` per signer,
//! it implements `AuthorityRpcTransport` for an `AuthorityRpcClient`, and
//! [`Gateway::verify`] asks verifiers for attestations. The node HTTP APIs
//! are in [`operator`] and [`http`]; D2 consensus in [`consensus`] and [`d2`];
//! witness traffic in [`witness`].
//!
//! Tests: `tests/network.rs` (real sockets and processes, for example
//! `real_process_frost_2_of_3_native_solana_transfer` and
//! `networked_lifecycle_reaches_chain_finality`), `tests/consensus.rs`,
//! `tests/finalized.rs`, `tests/operator.rs`, `tests/witness.rs` and
//! `tests/extensions.rs`. `examples/approver_network.rs` is a local-only
//! browser approval harness with test keys.

pub mod attest;
pub mod consensus;
pub mod content;
pub mod operator;
pub mod settle;
pub mod d2;
pub mod http;
pub mod submit;
pub mod witness;

use oic_canonical_encoding::from_canonical_bytes;
use oic_domain_types::*;
use oic_node::{Event, Extension, ExtensionHandle, ExtensionHost, Transport};
use oic_peer_wire::{AuthorityReply, ContentMessage, FrameKind, MAX_BODY_LEN, MaterialRefs, PeerFrameV1, SessionControl, SessionReply, VerificationReply, VerificationRequest};
use oic_signer::SigningMaterials;
use oic_service_authority_rpc::AuthorityRpcTransport;
use oic_service_signer_core::{ipc, remote::ControlClient};
use std::{
    collections::BTreeMap,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, Ordering},
        mpsc as sync,
    },
    time::Duration,
};
use tokio::{
    sync::{mpsc, oneshot},
    time::{Instant, MissedTickBehavior},
};

const MAX_PENDING: usize = 128;
const RPC_TIMEOUT: Duration = Duration::from_secs(10);
static CONTENT_REQUEST_ID: AtomicU64 = AtomicU64::new(1);

/// The gateway's sealed content store, set once by [`Bridge::with_content`]
/// and shared with every [`Gateway`] handle of that bridge.
type SharedContent = Arc<OnceLock<Arc<content::ContentStore>>>;

/// The configured authority handler accepts authenticated node identities. It
/// must apply AuthorityRpcServer admission and existing authority transitions.
pub type AuthorityHandler = Arc<dyn Fn(&NodeId, &[u8]) -> OicResult<Vec<u8>> + Send + Sync>;

/// Answers one channel-10 `VerificationRequest` frame from an authenticated
/// node with an encoded channel-11 `VerificationReply` frame; an error sends
/// nothing. Build one with [`attest::Attestor::handler`].
pub type VerifierHandler = Arc<dyn Fn(&NodeId, &[u8]) -> OicResult<Vec<u8>> + Send + Sync>;

struct Command {
    to: NodeId,
    channel: u64,
    /// The channel the correlated reply arrives on.
    reply_channel: u64,
    request_id: u64,
    frame: Vec<u8>,
    reply: sync::SyncSender<OicResult<Vec<u8>>>,
}

struct Pending {
    expires: Instant,
    reply: sync::SyncSender<OicResult<Vec<u8>>>,
}

struct Publication {
    receipt: AuthorityReceipt,
    reply: sync::SyncSender<OicResult<()>>,
}

/// Own task cancellation even if startup fails or the bridge future is dropped.
struct Extensions {
    host: Option<ExtensionHost>,
    tasks: Vec<ExtensionHandle>,
}

impl Extensions {
    async fn shutdown(mut self) {
        self.host.take();
        for task in &self.tasks {
            task.abort();
        }
        for task in self.tasks.drain(..) {
            let _ = task.await;
        }
    }
}

impl Drop for Extensions {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

fn unavailable() -> OicError {
    OicError::new(ErrorCode::AuthorityUnavailable, "network RPC unavailable")
}

/// The blocking request side of a [`Bridge`], returned by [`Bridge::new`].
/// Clone it freely; every call queues on the bridge's reactor and waits up
/// to the RPC timeout (10 seconds), returning `AuthorityUnavailable` when
/// the bridge is stopped, the queue is full or no correlated reply arrives.
/// Call it from blocking threads only.
#[derive(Clone)]
pub struct Gateway {
    commands: mpsc::Sender<Command>,
    publications: mpsc::Sender<Publication>,
    epoch: u64,
    content: SharedContent,
}

impl Gateway {
    fn request(&self, to: &NodeId, channel: u64, reply_channel: u64, request_id: u64, frame: Vec<u8>) -> OicResult<Vec<u8>> {
        let (reply, receive) = sync::sync_channel(1);
        // Queue admission itself is bounded, so a stopped reactor cannot hold a
        // caller indefinitely before its timeout begins.
        self.commands.try_send(Command { to: to.clone(), channel, reply_channel, request_id, frame, reply }).map_err(|_| unavailable())?;
        receive.recv_timeout(RPC_TIMEOUT).map_err(|_| unavailable())?
    }

    /// Ask `verifier` for a verification attestation: send `request` on
    /// channel 10 and return the verifier's correlated channel-11 reply.
    /// Blocks up to the RPC timeout; a missing or misbound reply is
    /// `AuthorityUnavailable`. The reply is not checked here: verify its
    /// attestation with `oic_membership::AttestationQuorum`, as
    /// [`attest::NetworkAttestationGate`] does.
    pub fn verify(&self, verifier: &NodeId, request: &VerificationRequest) -> OicResult<VerificationReply> {
        let frame = request.encode(self.epoch, MAX_BODY_LEN).map_err(|_| OicError::invalid_request("verification request exceeds frame limits"))?;
        let bytes = self.request(verifier, 10, 11, request.request_id, frame)?;
        let reply = VerificationReply::decode(&bytes, self.epoch, MAX_BODY_LEN).map_err(|_| unavailable())?;
        if reply.request_id != request.request_id {
            return Err(unavailable());
        }
        Ok(reply)
    }

    /// A session-control client for signer `node`, for
    /// `oic_service_signer_core::remote::RemoteSigner`. With a content store
    /// installed ([`Bridge::with_content`]), an open's materials go into the
    /// store and only their hashes cross the network.
    pub fn signer(&self, node: NodeId) -> Arc<dyn ControlClient> {
        Arc::new(SignerClient { gateway: self.clone(), node })
    }

    /// Explicit host input, never inferred from a network reply. The caller must
    /// first verify the receipt against its actual authority and ordered state.
    /// This checks host scope/order and acknowledges publication, not consumer
    /// processing or durable monitoring. Overflow disconnects slow consumers.
    /// Like other synchronous Gateway calls, use spawn_blocking off the reactor.
    pub fn publish_extension_record(&self, receipt: AuthorityReceipt) -> OicResult<()> {
        let (reply, receive) = sync::sync_channel(1);
        self.publications.try_send(Publication { receipt, reply }).map_err(|_| unavailable())?;
        receive.recv_timeout(RPC_TIMEOUT).map_err(|_| unavailable())?
    }
}

impl AuthorityRpcTransport for Gateway {
    fn request(&self, authority: &NodeId, request_id: u64, frame: Vec<u8>) -> OicResult<Vec<u8>> {
        self.request(authority, 12, 12, request_id, frame)
    }
}

struct SignerClient {
    gateway: Gateway,
    node: NodeId,
}

impl ControlClient for SignerClient {
    /// Session opens carry their materials by hash: they are first put in
    /// this gateway's sealed content store (`Bridge::with_content`), from
    /// which the signer fetches them. Without a store an open is refused
    /// (`UnsupportedCapability`), so materials never travel inline.
    fn request(&self, control: SessionControl, materials: Option<&SigningMaterials>) -> OicResult<SessionReply> {
        if let Some(materials) = materials {
            let store = self.gateway.content.get().ok_or_else(|| OicError::unsupported("gateway has no content store for signing materials"))?;
            if Some(&store.put_materials(materials)?) != opened_refs(&control) {
                return Err(OicError::scope("session control names other materials"));
            }
        }
        let id = request_id(&control);
        let frame = PeerFrameV1::encode_confidential(&control, self.gateway.epoch, FrameKind::Content, MAX_BODY_LEN).map_err(|_| unavailable())?;
        let bytes = self.gateway.request(&self.node, 10, 10, id, frame)?;
        let frame = PeerFrameV1::decode(&bytes, self.gateway.epoch, FrameKind::Content, MAX_BODY_LEN).map_err(|_| unavailable())?;
        let reply: SessionReply = from_canonical_bytes(frame.body()).map_err(|_| unavailable())?;
        if reply.request_id != id {
            return Err(unavailable());
        }
        Ok(reply)
    }
}

fn opened_refs(control: &SessionControl) -> Option<&MaterialRefs> {
    match control {
        SessionControl::Open { materials, .. }
        | SessionControl::OpenFinalized { materials, .. }
        | SessionControl::OpenUser { materials, .. }
        | SessionControl::OpenUserRelay { materials, .. } => Some(materials),
        _ => None,
    }
}

/// Fetch the materials `refs` names from gateway `from` over the content
/// channel and check every hash. Blocking; run it off the reactor.
fn fetch_materials(fetcher: &Gateway, from: &NodeId, refs: &MaterialRefs) -> OicResult<SigningMaterials> {
    let id = CONTENT_REQUEST_ID.fetch_add(1, Ordering::Relaxed);
    let get = ContentMessage::Get { request_id: id, refs: refs.clone() };
    let frame = PeerFrameV1::encode_confidential(&get, fetcher.epoch, FrameKind::Content, MAX_BODY_LEN).map_err(|_| unavailable())?;
    let bytes = fetcher.request(from, 10, 10, id, frame)?;
    let frame = PeerFrameV1::decode(&bytes, fetcher.epoch, FrameKind::Content, MAX_BODY_LEN).map_err(|_| unavailable())?;
    match from_canonical_bytes::<ContentMessage>(frame.body()).map_err(|_| unavailable())? {
        ContentMessage::Materials { request_id, result } if request_id == id => {
            let materials = result?;
            refs.check(&materials)?;
            Ok(materials)
        }
        _ => Err(unavailable()),
    }
}

fn request_id(control: &SessionControl) -> u64 {
    match control {
        SessionControl::Open { request_id, .. }
        | SessionControl::Release { request_id, .. }
        | SessionControl::OpenFinalized { request_id, .. }
        | SessionControl::ReleaseFinalized { request_id, .. }
        | SessionControl::Aggregate { request_id, .. }
        | SessionControl::Abort { request_id, .. }
        | SessionControl::Status { request_id, .. }
        | SessionControl::OpenUser { request_id, .. }
        | SessionControl::OpenUserRelay { request_id, .. }
        | SessionControl::UserRelay { request_id, .. } => *request_id,
    }
}

/// The reactor that owns one node's transport: routes signer controls and
/// MPC frames to the local core, authority frames to the handler, content
/// and verification traffic, and the [`Gateway`]'s outgoing requests.
/// Build it with [`Bridge::new`] and run it with [`Bridge::run`].
pub struct Bridge {
    transport: Transport,
    epoch: u64,
    core: Option<ipc::Client>,
    authority: Option<AuthorityHandler>,
    verifier: Option<VerifierHandler>,
    commands: mpsc::Receiver<Command>,
    publications: mpsc::Receiver<Publication>,
    extensions: Option<Extensions>,
    pending: BTreeMap<(NodeId, u64, u64), Pending>,
    outbound_offset: usize,
    content: SharedContent,
    /// This bridge's own request handle, used by a signer to fetch materials.
    fetcher: Gateway,
}

impl Bridge {
    /// `epoch` must be the active roster epoch used to start this transport.
    /// No core is needed on a gateway; no authority is needed on a signer.
    pub fn new(transport: Transport, epoch: u64, core: Option<ipc::Client>, authority: Option<AuthorityHandler>) -> (Self, Gateway) {
        let (send, commands) = mpsc::channel(MAX_PENDING);
        let (publish, publications) = mpsc::channel(MAX_PENDING);
        let content: SharedContent = Arc::new(OnceLock::new());
        let gateway = Gateway { commands: send, publications: publish, epoch, content: content.clone() };
        (
            Self {
                transport,
                epoch,
                core,
                authority,
                verifier: None,
                commands,
                publications,
                extensions: None,
                pending: BTreeMap::new(),
                outbound_offset: 0,
                content,
                fetcher: gateway.clone(),
            },
            gateway,
        )
    }

    /// Give a gateway bridge its sealed content store (RFC 0003 §2, §7).
    ///
    /// With it, every [`Gateway::signer`] client puts an open's signing
    /// materials in the store and sends only their [`MaterialRefs`], and this
    /// bridge answers signers' `ContentMessage::Get` from the store. A
    /// bridge with a signer-core client is refused (`PolicyDenied`): signers
    /// fetch content, they do not serve it. A second call is a `Conflict`.
    pub fn with_content(self, store: Arc<content::ContentStore>) -> OicResult<Self> {
        if self.core.is_some() {
            return Err(OicError::policy_denied("signer bridges do not serve content"));
        }
        self.content.set(store).map_err(|_| OicError::new(ErrorCode::Conflict, "content store already configured"))?;
        Ok(self)
    }

    /// Answer channel-10 `VerificationRequest`s from admitted gateways with
    /// `handler` (RFC 0003 §5 step 2); without one they are dropped. The reply
    /// goes back to the sender on channel 11.
    pub fn with_verifier(mut self, handler: VerifierHandler) -> Self {
        self.verifier = Some(handler);
        self
    }

    /// Opt-in public-only extension startup on the active Tokio runtime. Bind
    /// admission to this bridge's actual transport, never a caller-supplied host.
    /// Start hooks must spawn promptly; native code is not a sandbox. No signer
    /// or recovery participant, or bridge with a core client, can host extensions.
    pub fn with_extensions(mut self, extensions: Vec<(String, Box<dyn Extension>)>) -> OicResult<Self> {
        if self.extensions.is_some() {
            return Err(OicError::new(ErrorCode::Conflict, "extensions already configured"));
        }
        if self.core.is_some() {
            return Err(OicError::policy_denied("extensions cannot run beside signer-core clients"));
        }
        if self.epoch != self.transport.roster().body.roster_epoch {
            return Err(OicError::new(ErrorCode::RosterMismatch, "extension bridge epoch differs from transport"));
        }
        let mut host = ExtensionHost::new(&self.transport)?;
        let mut configured = Extensions { host: None, tasks: Vec::new() };
        for (name, extension) in extensions {
            configured.tasks.push(host.start(&name, extension)?);
        }
        configured.host = Some(host);
        self.extensions = Some(configured);
        Ok(self)
    }

    /// Serve until `stop` fires (or its sender is dropped), then shut down
    /// extensions and the transport. Returns `AuthorityUnavailable` if the
    /// transport's event stream ends first. Spawn it on the Tokio runtime
    /// that owns the transport.
    pub async fn run(mut self, mut stop: oneshot::Receiver<()>) -> OicResult<()> {
        let mut tick = tokio::time::interval(Duration::from_millis(100));
        tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let result = loop {
            tokio::select! {
                _ = &mut stop => break Ok(()),
                Some(command) = self.commands.recv() => {
                    let key = (command.to.clone(), command.reply_channel, command.request_id);
                    if self.pending.len() >= MAX_PENDING || self.pending.contains_key(&key) {
                        let _ = command.reply.send(Err(unavailable()));
                        continue;
                    }
                    match self.transport.send(&command.to, command.channel, command.frame).await {
                        Ok(()) => { self.pending.insert(key, Pending { expires: Instant::now() + RPC_TIMEOUT, reply: command.reply }); },
                        Err(error) => { let _ = command.reply.send(Err(error)); },
                    }
                }
                Some(publication) = self.publications.recv() => {
                    let result = match self.extensions.as_mut().and_then(|extensions| extensions.host.as_mut()) {
                        Some(host) => host.publish_record(publication.receipt),
                        None => Err(OicError::unsupported("no extension host configured")),
                    };
                    let _ = publication.reply.send(result);
                }
                event = self.transport.recv() => {
                    let Some(event) = event else { break Err(unavailable()); };
                    self.incoming(event).await;
                }
                _ = tick.tick() => {
                    self.pending.retain(|_, request| {
                        if Instant::now() < request.expires { return true; }
                        let _ = request.reply.send(Err(unavailable()));
                        false
                    });
                    if let Some(core) = self.core.clone() {
                        let offset = self.outbound_offset;
                        let polled = tokio::task::spawn_blocking(move || {
                            let mut messages = Vec::new();
                            let mut next = offset;
                            for _ in 0..16 {
                                match core.outbound_at(next)? {
                                    Some(message) => { messages.push(message); next += 1; },
                                    None => { next = 0; break; },
                                }
                            }
                            Ok::<_, OicError>((messages, next))
                        }).await;
                        if let Ok(Ok((messages, next))) = polled {
                            self.outbound_offset = next;
                            for message in messages {
                                // Submission errors are retried by the next
                                // sweep, without constructing fresh MPC rounds.
                                let _ = self.transport.send(&message.to, message.channel, message.frame).await;
                            }
                        }
                    }
                }
            }
        };
        if let Some(extensions) = self.extensions.take() {
            extensions.shutdown().await;
        }
        self.transport.shutdown().await?;
        result
    }

    async fn incoming(&mut self, event: Event) {
        if event.channel >= 1024 {
            if let Some(host) = self.extensions.as_ref().and_then(|extensions| extensions.host.as_ref()) {
                // Dispatch never awaits extension consumers. Malformed input,
                // exhausted quotas and dead/full mailboxes cannot stop custody.
                let _ = host.dispatch(&event);
            }
            return;
        }
        match event.channel {
            20 => {
                if let Some(core) = self.core.clone() {
                    let _ = tokio::task::spawn_blocking(move || core.deliver(&event.from, event.bytes)).await;
                }
            }
            // mpc.ceremony: relay only; signer-core authenticates, decrypts
            // and advances the DKG (RFC 0003 §8.3).
            21 => {
                if let Some(core) = self.core.clone() {
                    let _ = tokio::task::spawn_blocking(move || core.deliver_ceremony(&event.from, event.bytes)).await;
                }
            }
            10 => {
                let Ok(frame) = PeerFrameV1::decode(&event.bytes, self.epoch, FrameKind::Content, MAX_BODY_LEN) else {
                    return;
                };
                // A verification request goes to the verifier handler, which
                // decodes it again with its own admission checks.
                if from_canonical_bytes::<VerificationRequest>(frame.body()).is_ok() {
                    let Some(handler) = self.verifier.clone() else { return };
                    let from = event.from.clone();
                    if let Ok(Ok(reply)) = tokio::task::spawn_blocking(move || handler(&from, &event.bytes)).await {
                        let _ = self.transport.send(&event.from, 11, reply).await;
                    }
                    return;
                }
                if let Ok(reply) = from_canonical_bytes::<SessionReply>(frame.body()) {
                    if let Some(pending) = self.pending.remove(&(event.from, 10, reply.request_id)) {
                        let _ = pending.reply.send(Ok(event.bytes));
                    }
                    return;
                }
                if let Ok(message) = from_canonical_bytes::<ContentMessage>(frame.body()) {
                    match message {
                        ContentMessage::Materials { request_id, .. } => {
                            if let Some(pending) = self.pending.remove(&(event.from, 10, request_id)) {
                                let _ = pending.reply.send(Ok(event.bytes));
                            }
                        }
                        // Gateway: serve signing materials from the sealed store.
                        ContentMessage::Get { request_id, refs } => {
                            let Some(store) = self.content.get().cloned() else { return };
                            let Ok(result) = tokio::task::spawn_blocking(move || store.materials(&refs)).await else { return };
                            // Error details stay generic: never echo stored content.
                            let result = result.map_err(|e| OicError::new(e.code, "signing materials unavailable"));
                            if let Ok(frame) =
                                PeerFrameV1::encode_confidential(&ContentMessage::Materials { request_id, result }, self.epoch, FrameKind::Content, MAX_BODY_LEN)
                            {
                                let _ = self.transport.send(&event.from, 10, frame).await;
                            }
                        }
                    }
                    return;
                }
                let (Some(core), Ok(control)) = (self.core.clone(), from_canonical_bytes::<SessionControl>(frame.body())) else {
                    return;
                };
                let from = event.from.clone();
                let epoch = self.epoch;
                if let Some(refs) = opened_refs(&control).cloned() {
                    // Fetching the materials needs this loop to deliver the
                    // gateway's reply, so the open completes on its own task.
                    let fetcher = self.fetcher.clone();
                    let sender = self.transport.sender();
                    tokio::spawn(async move {
                        let id = request_id(&control);
                        let gateway = from.clone();
                        let Ok(reply) = tokio::task::spawn_blocking(move || match fetch_materials(&fetcher, &gateway, &refs) {
                            Ok(materials) => core.control(&gateway, control, Some(materials)),
                            Err(e) => Ok(SessionReply { request_id: id, result: Err(OicError::new(e.code, "signing materials unavailable")) }),
                        })
                        .await
                        else {
                            return;
                        };
                        if let Ok(reply) = reply
                            && let Ok(frame) = PeerFrameV1::encode_confidential(&reply, epoch, FrameKind::Content, MAX_BODY_LEN)
                        {
                            let _ = sender.send(&from, 10, frame).await;
                        }
                    });
                    return;
                }
                if let Ok(Ok(reply)) = tokio::task::spawn_blocking(move || core.control(&from, control, None)).await
                    && let Ok(frame) = PeerFrameV1::encode_confidential(&reply, epoch, FrameKind::Content, MAX_BODY_LEN)
                {
                    let _ = self.transport.send(&event.from, 10, frame).await;
                }
            }
            11 => {
                if let Ok(reply) = VerificationReply::decode(&event.bytes, self.epoch, MAX_BODY_LEN)
                    && let Some(pending) = self.pending.remove(&(event.from, 11, reply.request_id))
                {
                    let _ = pending.reply.send(Ok(event.bytes));
                }
            }
            12 => {
                if let Ok(reply) = AuthorityReply::decode(&event.bytes, self.epoch, MAX_BODY_LEN) {
                    if let Some(pending) = self.pending.remove(&(event.from, 12, reply.request_id)) {
                        let _ = pending.reply.send(Ok(event.bytes));
                    }
                    return;
                }
                if let Some(handler) = self.authority.clone() {
                    let from = event.from.clone();
                    if let Ok(Ok(frame)) = tokio::task::spawn_blocking(move || handler(&from, &event.bytes)).await {
                        let _ = self.transport.send(&event.from, 12, frame).await;
                    }
                }
            }
            _ => {}
        }
    }
}
