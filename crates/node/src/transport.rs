use commonware_codec::DecodeExt as _;
use commonware_cryptography::ed25519;
use commonware_p2p::{Address, AddressableManager as _, AddressableTrackedPeers, Blocker as _, Receiver as _, Recipients, Sender as _, authenticated::lookup};
use commonware_runtime::{Handle, IoBuf, Quota, Spawner as _, Supervisor as _, tokio::Context};
use commonware_utils::ordered::Map;
use ed25519_dalek::SigningKey;
use oic_domain_types::*;
use oic_audit::AuditLog;
use oic_membership::{AdminTrust, Node, PeerClass, SignedRoster, roster_hash, validate_roster};
use oic_peer_wire::{FrameKind, Hello, PaddingProfile, PeerFrameV1};
use std::{collections::{BTreeMap, BTreeSet}, num::NonZeroUsize, sync::{Arc, Mutex, atomic::{AtomicU64, Ordering}}, time::Duration};
use tokio::sync::{mpsc, oneshot};
use tokio::time::{Instant, MissedTickBehavior};

/// Application bytes, excluding the private transport routing container.
pub const MAX_MESSAGE_SIZE: usize = oic_peer_wire::HEADER_LEN + oic_peer_wire::MAX_BODY_LEN;
/// A roster may lower these per-peer/per-channel messages-per-second limits.
pub const MAX_QUOTA: u32 = 100;
const QUEUE_SIZE: usize = 128;
/// Per-channel bound for inbound arrivals and for delivered events. Each
/// channel has its own queues (RFC 0003 §4.2, T12): a peer flooding one
/// channel fills only that channel's queues and cannot crowd out `Hello` or
/// `authority.rpc` replies on another channel.
const CHANNEL_QUEUE_SIZE: usize = 32;
const CONVERGENCE_TTL: Duration = Duration::from_secs(5);
// Unsigned container hints: version:u16, variant:u8, epoch:u64, roster_hash:32.
const PREFIX_LEN: usize = 43;
const HELLO: u8 = 0;
const DATA: u8 = 1;

/// Startup configuration for [`Transport::start`].
///
/// Trust comes from local configuration, never a received peer record.
/// `previous`, when present, must be the caller's already-validated active roster
/// (the same contract as membership::validate_roster). `genesis_hash` is the
/// independently compared ceremony hash; `committed_roster_hash` is authority
/// authenticated. Transport configuration is immutable; roster changes restart
/// this transport after the caller validates and orders their activation.
pub struct Config {
    pub roster: SignedRoster,
    pub admins: AdminTrust,
    pub previous: Option<SignedRoster>,
    pub institution_id: InstitutionId,
    pub environment_id: EnvironmentId,
    pub genesis_hash: Hash32,
    pub committed_roster_hash: Hash32,
    pub now: UnixSeconds,
    pub node_id: NodeId,
    pub transport_key: SigningKey,
    /// Signer instance generation this node runs. A signer's net process
    /// takes it from its own signer-core (`ipc::Client::identity`); other
    /// roles use their roster `signer_instance_generation`. Start refuses a
    /// value that differs from the roster (`StaleGeneration`).
    pub generation: Epoch,
    /// Verifier build hash this node measured for itself and advertises in
    /// `Hello`. A signer's net process takes it from signer-core; a node with
    /// no approved builds passes [`Hash32::ZERO`]. Start refuses a hash that is
    /// not in the node's roster `approved_build_hashes` (`UnsupportedCapability`).
    pub build_hash: Hash32,
    /// Signed per-node journal (RFC 0003 §9). When present, start appends
    /// `node.roster_applied` and every [`SendHandle::block`] appends
    /// `peer.blocked`; start fails if the first append fails.
    pub journal: Option<Arc<dyn AuditLog>>,
}

/// Generation and build hash a node without a signer-core advertises: its
/// roster `signer_instance_generation` and first approved build, or
/// `Hash32::ZERO` when it lists none. `None` if `node_id` is not in the roster.
///
/// Use it to fill [`Config::generation`] and [`Config::build_hash`] on a
/// gateway, authority, witness, or extension node. A signer's net process
/// must instead use what its signer-core measured (`ipc::Client::status`).
pub fn unmeasured_identity(roster: &SignedRoster, node_id: &NodeId) -> Option<(Epoch, Hash32)> {
    let node = roster.node(node_id)?;
    Some((node.signer_instance_generation, node.approved_build_hashes.first().copied().unwrap_or(Hash32::ZERO)))
}

/// The `Hello` values a roster permits for one node: its pinned generation
/// and any of its approved builds, or `Hash32::ZERO` when it lists none.
fn permitted_hellos(node: &Node, epoch: u64, hash: Hash32) -> Vec<Hello> {
    let builds = if node.approved_build_hashes.is_empty() { vec![Hash32::ZERO] } else { node.approved_build_hashes.clone() };
    builds
        .into_iter()
        .map(|build_hash| Hello { roster_epoch: epoch, roster_hash: hash, generation: node.signer_instance_generation, build_hash })
        .collect()
}

fn encode_hello(hello: &Hello, epoch: u64) -> OicResult<Vec<u8>> {
    PeerFrameV1::encode_public(hello, epoch, FrameKind::Control, 256).map_err(|_| OicError::invalid_request("invalid roster convergence record"))
}

/// Authenticated node identity; contents remain untrusted to signer-core.
pub struct Event {
    pub from: NodeId,
    pub channel: u64,
    pub bytes: Vec<u8>,
}

impl std::fmt::Debug for Event {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Event([REDACTED])")
    }
}

/// Every arrival the transport drops or refuses is counted here (RFC 0003
/// §9), and logged when a counter reaches a power of two so a flood cannot
/// also flood the log.
struct Stats {
    inbound_dropped: BTreeMap<u64, AtomicU64>,
    events_dropped: BTreeMap<u64, AtomicU64>,
    malformed_frames: AtomicU64,
    roster_mismatch_frames: AtomicU64,
    not_admitted_frames: AtomicU64,
    hello_rejected: AtomicU64,
    peers_blocked: AtomicU64,
    blocked_frames: AtomicU64,
    /// Last accepted `Hello` per peer, and peers blocked, as the actor sees them.
    views: Mutex<BTreeMap<NodeId, Instant>>,
    blocked: Mutex<BTreeSet<NodeId>>,
}

impl Stats {
    fn new(channels: impl Iterator<Item = u64> + Clone) -> Self {
        Self {
            inbound_dropped: channels.clone().map(|c| (c, AtomicU64::new(0))).collect(),
            events_dropped: channels.map(|c| (c, AtomicU64::new(0))).collect(),
            malformed_frames: AtomicU64::new(0),
            roster_mismatch_frames: AtomicU64::new(0),
            not_admitted_frames: AtomicU64::new(0),
            hello_rejected: AtomicU64::new(0),
            peers_blocked: AtomicU64::new(0),
            blocked_frames: AtomicU64::new(0),
            views: Mutex::new(BTreeMap::new()),
            blocked: Mutex::new(BTreeSet::new()),
        }
    }

    fn bump(counter: &AtomicU64, what: &'static str, channel: u64) {
        let total = counter.fetch_add(1, Ordering::Relaxed) + 1;
        if total.is_power_of_two() {
            tracing::warn!(channel, total, "transport {what}");
        }
    }

    fn snapshot(&self) -> TransportStats {
        let read = |m: &BTreeMap<u64, AtomicU64>| m.iter().map(|(c, n)| (*c, n.load(Ordering::Relaxed))).collect();
        TransportStats {
            inbound_dropped: read(&self.inbound_dropped),
            events_dropped: read(&self.events_dropped),
            malformed_frames: self.malformed_frames.load(Ordering::Relaxed),
            roster_mismatch_frames: self.roster_mismatch_frames.load(Ordering::Relaxed),
            not_admitted_frames: self.not_admitted_frames.load(Ordering::Relaxed),
            hello_rejected: self.hello_rejected.load(Ordering::Relaxed),
            peers_blocked: self.peers_blocked.load(Ordering::Relaxed),
            blocked_frames: self.blocked_frames.load(Ordering::Relaxed),
            handshake_failures: crate::handshake_failures(),
            converged_peers: self.views.lock().unwrap().iter().filter(|(_, seen)| seen.elapsed() < CONVERGENCE_TTL).map(|(id, _)| id.clone()).collect(),
            blocked_peers: self.blocked.lock().unwrap().clone(),
        }
    }
}

/// Drop, rejection, and connectivity totals since this transport started
/// (RFC 0003 §9 observability), returned by [`Transport::stats`].
///
/// Use: poll it, or render it with [`TransportStats::prometheus`] for a
/// metrics endpoint (the node API's `GET /v1/node/health` returns it as JSON).
/// Labels are channel numbers and roster node ids only, never Class C or S
/// content. `crates/node/tests/sockets.rs::real_socket_flood_on_one_channel_does_not_drop_another_channels_message`
/// asserts a flood is counted.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct TransportStats {
    /// Arrivals dropped because the channel's inbound queue was full.
    pub inbound_dropped: BTreeMap<u64, u64>,
    /// Accepted messages dropped because the channel's event queue was full.
    pub events_dropped: BTreeMap<u64, u64>,
    /// Frames from an unknown sender, of the wrong size or version, or with invalid padding.
    pub malformed_frames: u64,
    /// Frames naming another roster epoch or hash.
    pub roster_mismatch_frames: u64,
    /// Frames the roster ACL or convergence state does not admit.
    pub not_admitted_frames: u64,
    /// `Hello`s naming this roster but a generation or build the roster does
    /// not permit for the sender (stale generation, unlisted build).
    pub hello_rejected: u64,
    /// Peers blocked through [`SendHandle::block`].
    pub peers_blocked: u64,
    /// Frames that arrived from a blocked peer before Commonware closed its
    /// connection, and were discarded.
    pub blocked_frames: u64,
    /// Failed authenticated handshakes in this process (unknown key, foreign
    /// namespace, clock skew), counted only once
    /// [`crate::handshake_failure_layer`] is installed.
    pub handshake_failures: u64,
    /// Peers whose valid `Hello` arrived within the convergence TTL.
    pub converged_peers: BTreeSet<NodeId>,
    /// Peers blocked for the rest of this transport's lifetime.
    pub blocked_peers: BTreeSet<NodeId>,
}

impl TransportStats {
    /// Prometheus text exposition of these totals, with `oic_transport_`
    /// metric names. Append it to the Commonware registry text from
    /// [`Transport::metrics`] or serve it alone.
    ///
    /// ```
    /// let text = oic_node::TransportStats::default().prometheus();
    /// assert!(text.contains("oic_transport_malformed_frames_total 0"));
    /// ```
    pub fn prometheus(&self) -> String {
        let mut out = String::new();
        let mut counter = |name: &str, help: &str, rows: Vec<(String, u64)>| {
            out.push_str(&format!("# HELP oic_transport_{name} {help}\n# TYPE oic_transport_{name} counter\n"));
            for (labels, value) in rows {
                out.push_str(&format!("oic_transport_{name}{labels} {value}\n"));
            }
        };
        let per_channel = |m: &BTreeMap<u64, u64>| m.iter().map(|(c, n)| (format!("{{channel=\"{c}\"}}"), *n)).collect();
        counter("inbound_dropped_total", "arrivals dropped because the channel inbound queue was full", per_channel(&self.inbound_dropped));
        counter("events_dropped_total", "accepted messages dropped because the channel event queue was full", per_channel(&self.events_dropped));
        counter("malformed_frames_total", "frames from unknown senders or with invalid size, version or padding", vec![(String::new(), self.malformed_frames)]);
        counter("roster_mismatch_frames_total", "frames naming another roster epoch or hash (roster divergence)", vec![(String::new(), self.roster_mismatch_frames)]);
        counter("not_admitted_frames_total", "frames refused by the channel ACL or convergence state", vec![(String::new(), self.not_admitted_frames)]);
        counter("hello_rejected_total", "Hellos with a generation or build the roster does not permit", vec![(String::new(), self.hello_rejected)]);
        counter("peers_blocked_total", "peers blocked by this node", vec![(String::new(), self.peers_blocked)]);
        counter("handshake_failures_total", "failed authenticated p2p handshakes in this process", vec![(String::new(), self.handshake_failures)]);
        counter("blocked_frames_total", "frames from blocked peers that were discarded", vec![(String::new(), self.blocked_frames)]);
        out.push_str("# HELP oic_transport_converged_peers peers with a valid Hello within the convergence TTL\n# TYPE oic_transport_converged_peers gauge\n");
        out.push_str(&format!("oic_transport_converged_peers {}\n", self.converged_peers.len()));
        out
    }
}

struct Policy {
    stats: Stats,
    roster: SignedRoster,
    local: NodeId,
    hash: Hash32,
    peers: BTreeMap<NodeId, ed25519::PublicKey>,
    identities: BTreeMap<ed25519::PublicKey, NodeId>,
    sizes: BTreeMap<u64, usize>,
    padding: PaddingProfile,
    /// Exact `Hello` frame bodies each peer may send.
    hellos: BTreeMap<ed25519::PublicKey, BTreeSet<Vec<u8>>>,
    journal: Option<Arc<dyn AuditLog>>,
}

impl Policy {
    fn check(&self, to: &NodeId, channel: u64, len: usize) -> OicResult<()> {
        if to == &self.local || !self.roster.allows(channel, &self.local, to) {
            return Err(OicError::new(ErrorCode::PeerNotAdmitted, "recipient or channel is not admitted"));
        }
        if len > self.sizes[&channel] {
            return Err(OicError::invalid_request("message exceeds channel size limit"));
        }
        Ok(())
    }

    fn packet(&self, variant: u8, bytes: &[u8]) -> IoBuf {
        let mut packet = Vec::with_capacity(PREFIX_LEN + bytes.len());
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet.push(variant);
        packet.extend_from_slice(&self.roster.body.roster_epoch.to_be_bytes());
        packet.extend_from_slice(self.hash.as_ref());
        packet.extend_from_slice(bytes);
        IoBuf::from(packet)
    }
}

fn padding_kind(channel: u64) -> Option<FrameKind> {
    match channel {
        10 => Some(FrameKind::Content),
        20 => Some(FrameKind::MpcSign),
        21 => Some(FrameKind::MpcCeremony),
        _ => None,
    }
}

enum Command {
    Send { to: NodeId, channel: u64, bytes: Vec<u8>, reply: oneshot::Sender<OicResult<()>> },
    Block { to: NodeId },
    Shutdown,
}

struct Incoming {
    from: ed25519::PublicKey,
    channel: u64,
    bytes: IoBuf,
}

/// Clone this handle to send while `Transport::recv` is pending elsewhere.
#[derive(Clone)]
pub struct SendHandle {
    commands: mpsc::Sender<Command>,
    policy: Arc<Policy>,
}

impl SendHandle {
    /// Queue a named peer block without waiting on the networking reactor.
    /// With a configured journal the block is recorded as `peer.blocked`
    /// (detail `peer=<node id>`); if that append fails the block still takes
    /// effect and this returns `RecoveryRequired`. Commonware disconnects the authenticated transport key and applies its
    /// connection-block policy; the application router refuses it for the rest
    /// of this transport's lifetime. Queue refusal is an error, not a block.
    pub fn block(&self, to: &NodeId) -> OicResult<()> {
        if to == &self.policy.local || !self.policy.peers.contains_key(to) {
            return Err(OicError::new(ErrorCode::PeerNotAdmitted, "block target is not an admitted remote node"));
        }
        self.commands.try_send(Command::Block { to: to.clone() })
            .map_err(|_| OicError::new(ErrorCode::Conflict, "transport block queue unavailable"))?;
        Stats::bump(&self.policy.stats.peers_blocked, "peer blocked", 0);
        match &self.policy.journal {
            Some(journal) => journal
                .append(self.policy.local.as_str(), "peer.blocked", BTreeMap::new(), Epoch(0), &format!("peer={to}"))
                .map(|_| ())
                .map_err(|_| OicError::new(ErrorCode::RecoveryRequired, "peer block queued but its journal append failed")),
            None => Ok(()),
        }
    }

    /// Named recipient only. RosterMismatch means convergence is absent/stale;
    /// Conflict means the channel quota or router queue refused submission.
    ///
    /// Broadcast recipient sets cannot enter this API, even on MPC channels.
    /// ```compile_fail,E0308
    /// use commonware_cryptography::ed25519::PublicKey;
    /// use commonware_p2p::Recipients;
    /// use oic_node::SendHandle;
    /// async fn broadcast(handle: &SendHandle) {
    ///     let everyone = Recipients::<PublicKey>::All;
    ///     handle.send(&everyone, 20, vec![1]).await.unwrap();
    /// }
    /// ```
    pub async fn send(&self, to: &NodeId, channel: u64, bytes: Vec<u8>) -> OicResult<()> {
        self.policy.check(to, channel, bytes.len())?;
        let bytes = match padding_kind(channel) {
            Some(kind) => self.policy.padding.encode_point_to_point(
                bytes, self.policy.roster.body.roster_epoch, kind, self.policy.sizes[&channel],
            ).map_err(|_| OicError::invalid_request("invalid padded frame or padded channel size limit exceeded"))?,
            None => bytes,
        };
        let (reply, receive) = oneshot::channel();
        self.commands.send(Command::Send { to: to.clone(), channel, bytes, reply }).await.map_err(|_| closed())?;
        receive.await.map_err(|_| closed())?
    }
}

/// Cloneable, `Send + Sync` handle that reads [`TransportStats`] and the
/// metrics text after the transport itself moved into a bridge task.
///
/// Use: call [`Transport::stats_reader`] before handing the transport to
/// `oic_service_signer_net::Bridge::new`, then give the reader to the
/// operator API, which serves it at `GET /v1/node/health` and
/// `GET /v1/node/metrics`. It keeps reading the final totals after the
/// transport stops.
#[derive(Clone)]
pub struct StatsReader {
    policy: Arc<Policy>,
    metrics: Arc<Mutex<Context>>,
}

impl StatsReader {
    /// Same as [`Transport::stats`].
    pub fn stats(&self) -> TransportStats {
        self.policy.stats.snapshot()
    }

    /// Same as [`Transport::metrics`].
    pub fn metrics(&self) -> String {
        let mut text = commonware_runtime::Metrics::encode(&*self.metrics.lock().unwrap_or_else(|poisoned| poisoned.into_inner()));
        text.push_str(&self.stats().prometheus());
        text
    }

    /// The validated roster this transport admits peers from.
    pub fn roster(&self) -> &SignedRoster {
        &self.policy.roster
    }

    /// This node's id.
    pub fn node_id(&self) -> &NodeId {
        &self.policy.local
    }
}

pub struct Transport {
    sender: SendHandle,
    events: mpsc::Receiver<Event>,
    task: Option<Handle<()>>,
    metrics: Arc<Mutex<Context>>,
}

impl Transport {
    pub fn start(context: Context, config: Config) -> OicResult<Self> {
        Self::start_with_padding(context, config, PaddingProfile::Disabled)
    }

    /// Opt-in local profile for complete encoded frames on channels 10/20/21.
    /// Other channels, including native consensus 1–5, remain unchanged.
    /// Padded lengths must fit existing ACL/absolute caps; undersized ACLs fail
    /// sends, never grow implicitly. Receivers reject mixed profiles before
    /// event delivery. Restart both endpoints to enable or disable the profile.
    pub fn start_with_padding(context: Context, config: Config, padding: PaddingProfile) -> OicResult<Self> {
        Self::start_configured(context, config, padding, false)
    }

    /// Explicit single-machine development profile. Every signed roster address
    /// must be loopback. Only the peer reservation/retry cooldown becomes two
    /// seconds: authentication, IP checks, handshake/channel quotas, admission,
    /// convergence and padding are identical to the normal constructors.
    /// This does not qualify production startup or change its recommended limits.
    pub fn start_loopback(context: Context, config: Config, padding: PaddingProfile) -> OicResult<Self> {
        if config.roster.body.nodes.iter().any(|node| !node.address.ip().is_loopback()) {
            return Err(OicError::invalid_request("local retry profile requires an entirely loopback roster"));
        }
        Self::start_configured(context, config, padding, true)
    }

    fn start_configured(context: Context, config: Config, padding: PaddingProfile, loopback: bool) -> OicResult<Self> {
        validate_roster(
            &config.roster,
            &config.admins,
            &config.institution_id,
            &config.environment_id,
            config.previous.as_ref(),
            config.now,
            config.committed_roster_hash,
        )?;
        let hash = roster_hash(&config.roster.body)?;
        let anchor = if config.roster.body.roster_epoch == 0 { hash } else { config.roster.body.genesis_hash };
        if anchor != config.genesis_hash {
            return Err(OicError::scope("roster does not match the configured genesis anchor"));
        }
        let local = config.roster.node(&config.node_id).ok_or_else(|| OicError::new(ErrorCode::PeerNotAdmitted, "local node is not admitted"))?;
        if local.transport_key.bytes.as_ref() != config.transport_key.verifying_key().as_bytes() {
            return Err(OicError::invalid_signature("local transport key does not match the roster"));
        }
        if config.generation != local.signer_instance_generation {
            return Err(OicError::new(ErrorCode::StaleGeneration, "local generation differs from the roster"));
        }
        let epoch = config.roster.body.roster_epoch;
        let own = Hello { roster_epoch: epoch, roster_hash: hash, generation: config.generation, build_hash: config.build_hash };
        if !permitted_hellos(local, epoch, hash).contains(&own) {
            return Err(OicError::unsupported("local build hash is not approved for this node"));
        }
        if config.roster.body.nodes.len() > 64 || config.roster.body.channel_acl.len() > 64 {
            return Err(OicError::invalid_request("transport supports at most 64 nodes and 64 channels"));
        }
        let hello = encode_hello(&own, epoch)?;
        let sizes: BTreeMap<_, _> =
            config.roster.body.channel_acl.iter().map(|acl| (acl.channel, (acl.max_message_size as usize).min(MAX_MESSAGE_SIZE))).collect();
        let mut primary = Vec::new();
        let mut secondary = Vec::new();
        let mut peers = BTreeMap::new();
        let mut identities = BTreeMap::new();
        let mut hellos = BTreeMap::new();
        for node in &config.roster.body.nodes {
            let key = ed25519::PublicKey::decode(node.transport_key.bytes.as_slice()).map_err(|_| OicError::invalid_request("invalid transport public key"))?;
            let permitted = permitted_hellos(node, epoch, hash).iter().map(|h| encode_hello(h, epoch)).collect::<OicResult<BTreeSet<_>>>()?;
            if permitted.iter().any(|h| sizes.get(&0).is_none_or(|limit| *limit < h.len())) {
                return Err(OicError::invalid_request("control ACL must allow the bounded convergence record"));
            }
            hellos.insert(key.clone(), permitted);
            peers.insert(node.node_id.clone(), key.clone());
            identities.insert(key.clone(), node.node_id.clone());
            let entry = (key, Address::from(node.address));
            match node.peer_class {
                PeerClass::Primary => primary.push(entry),
                PeerClass::Secondary => secondary.push(entry),
            }
        }
        let crypto =
            ed25519::PrivateKey::decode(config.transport_key.as_bytes().as_slice()).map_err(|_| OicError::invalid_request("invalid transport private key"))?;
        let max_size = sizes.values().copied().max().unwrap() + PREFIX_LEN;
        let mut lookup =
            lookup::Config::recommended(crypto, &config.roster.namespace()?, local.address, NonZeroUsize::new(peers.len()).unwrap(), max_size as u32);
        if loopback {
            // When idle, Commonware's dialer wakes at the next jittered dial
            // time, clamped to [dial_frequency, cooldown] from now. A cooldown
            // equal to the dial interval collapses that range: nodes started
            // together then dial on one shared one-second grid, and two peers
            // that dial each other on the same tick reject each other's
            // handshake on every retry. Keep the range open.
            lookup.peer_connection_cooldown = lookup.dial_frequency * 2;
        }
        lookup.allow_private_ips = true;
        lookup.allow_dns = false; // Signed rosters currently contain SocketAddr only.
        lookup.bypass_ip_check = false;
        lookup.tracked_peer_sets = NonZeroUsize::new(2).unwrap();
        let primary: Map<_, _> = primary.try_into().map_err(|_| OicError::invalid_request("duplicate primary transport key"))?;
        let secondary: Map<_, _> = secondary.try_into().map_err(|_| OicError::invalid_request("duplicate secondary transport key"))?;
        let stats = Stats::new(config.roster.body.channel_acl.iter().map(|acl| acl.channel));
        if let Some(journal) = &config.journal {
            journal
                .append(config.node_id.as_str(), "node.roster_applied", BTreeMap::from([("roster".into(), hash)]), Epoch(0), "")
                .map_err(|_| OicError::new(ErrorCode::RecoveryRequired, "node journal unavailable"))?;
        }
        let policy = Arc::new(Policy {
            stats,
            roster: config.roster,
            local: config.node_id,
            hash,
            peers,
            identities,
            sizes,
            padding,
            hellos,
            journal: config.journal,
        });
        let (commands, receive) = mpsc::channel(QUEUE_SIZE);
        let (events, event_receive) = mpsc::channel(QUEUE_SIZE);
        let actor_policy = policy.clone();
        let metrics = Arc::new(Mutex::new(context.child("metrics")));
        let task = context.spawn(move |context| run(context, lookup, AddressableTrackedPeers::new(primary, secondary), actor_policy, hello, receive, events));
        Ok(Self { sender: SendHandle { commands, policy }, events: event_receive, task: Some(task), metrics })
    }

    /// Drop, rejection, and connectivity totals since start; see [`TransportStats`].
    pub fn stats(&self) -> TransportStats {
        self.sender.policy.stats.snapshot()
    }

    /// Prometheus text for this node: the Commonware runtime registry
    /// (including p2p handshake counters such as `handshakes_blocked` and
    /// per-channel rate limiting) followed by [`TransportStats::prometheus`].
    /// Serve it from an operator-only endpoint.
    pub fn metrics(&self) -> String {
        self.stats_reader().metrics()
    }

    /// A cloneable reader of [`Transport::stats`] and [`Transport::metrics`]
    /// that outlives a moved transport; see [`StatsReader`].
    pub fn stats_reader(&self) -> StatsReader {
        StatsReader { policy: self.sender.policy.clone(), metrics: self.metrics.clone() }
    }

    pub fn sender(&self) -> SendHandle {
        self.sender.clone()
    }

    /// The immutable, validated admission view actually used by this transport.
    pub fn roster(&self) -> &SignedRoster {
        &self.sender.policy.roster
    }

    pub fn node_id(&self) -> &NodeId {
        &self.sender.policy.local
    }

    /// Submission owns only the cloneable sender, not a shared borrow of the
    /// transport's non-Sync runtime supervisor. It can run in a spawned task.
    pub fn send(&self, to: &NodeId, channel: u64, bytes: Vec<u8>) -> impl std::future::Future<Output = OicResult<()>> + Send + 'static + use<> {
        let sender = self.sender();
        let to = to.clone();
        async move { sender.send(&to, channel, bytes).await }
    }

    pub async fn recv(&mut self) -> Option<Event> {
        self.events.recv().await
    }

    /// Stops only this transport's supervised subtree, not the caller's runtime.
    pub async fn shutdown(mut self) -> OicResult<()> {
        let _ = self.sender.commands.send(Command::Shutdown).await;
        if let Some(task) = self.task.take() {
            task.await.map_err(|_| closed())?;
        }
        Ok(())
    }
}

impl Drop for Transport {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

fn closed() -> OicError {
    OicError::new(ErrorCode::AuthorityUnavailable, "transport stopped")
}

/// Receive from the per-channel inbound queues round-robin, starting after the
/// channel served last, so no channel can monopolize the actor loop.
fn next_fair<'a>(queues: &'a mut [mpsc::Receiver<Incoming>], next: &'a mut usize) -> impl std::future::Future<Output = Option<Incoming>> + 'a {
    std::future::poll_fn(move |cx| {
        let n = queues.len();
        let mut closed = 0;
        for offset in 0..n {
            let index = (*next + offset) % n;
            match queues[index].poll_recv(cx) {
                std::task::Poll::Ready(Some(message)) => {
                    *next = (index + 1) % n;
                    return std::task::Poll::Ready(Some(message));
                }
                std::task::Poll::Ready(None) => closed += 1,
                std::task::Poll::Pending => {}
            }
        }
        if closed == n { std::task::Poll::Ready(None) } else { std::task::Poll::Pending }
    })
}

/// Whether `payload` decodes as a `Hello` for this roster (any generation/build).
fn is_hello_for(payload: &[u8], epoch: u64, hash: Hash32) -> bool {
    PeerFrameV1::decode(payload, epoch, FrameKind::Control, 256)
        .ok()
        .and_then(|frame| oic_canonical_encoding::from_canonical_bytes::<Hello>(frame.body()).ok())
        .is_some_and(|h| h.roster_epoch == epoch && h.roster_hash == hash)
}

fn converged(peers: &BTreeMap<NodeId, Instant>, peer: &NodeId) -> bool {
    peers.get(peer).is_some_and(|seen| seen.elapsed() < CONVERGENCE_TTL)
}

async fn run(
    context: Context,
    config: lookup::Config<ed25519::PrivateKey>,
    peers: AddressableTrackedPeers<ed25519::PublicKey>,
    policy: Arc<Policy>,
    hello: Vec<u8>,
    mut commands: mpsc::Receiver<Command>,
    events: mpsc::Sender<Event>,
) {
    let (mut network, mut oracle) = lookup::Network::new(context.child("lookup"), config);
    oracle.track(policy.roster.body.roster_epoch, peers);
    let mut inbound_queues = Vec::new();
    // Hello keeps roster convergence alive (CONVERGENCE_TTL). It gets its own
    // queue so data flooding channel 0, which Hello shares, cannot expire it.
    let (hello_incoming, hello_queue) = mpsc::channel(CHANNEL_QUEUE_SIZE);
    inbound_queues.push(hello_queue);
    let mut channel_events = BTreeMap::new();
    let mut senders = BTreeMap::new();
    let mut workers = Vec::new();
    for acl in &policy.roster.body.channel_acl {
        let channel = acl.channel;
        let quota = Quota::per_second(std::num::NonZeroU32::new(acl.quota.min(MAX_QUOTA)).unwrap());
        let (sender, mut receiver) = network.register(channel, quota);
        senders.insert(channel, sender);
        let (incoming, queue) = mpsc::channel(CHANNEL_QUEUE_SIZE);
        inbound_queues.push(queue);
        let hello_incoming = hello_incoming.clone();
        let counters = policy.clone();
        // Every valid Hello is one of the sender's exact permitted packets;
        // anything else, including a frame that only claims the Hello
        // variant, goes to the data queue.
        let canonical_hellos: BTreeMap<ed25519::PublicKey, BTreeSet<Vec<u8>>> = policy
            .hellos
            .iter()
            .map(|(key, bodies)| (key.clone(), bodies.iter().map(|b| policy.packet(HELLO, b).as_ref().to_vec()).collect()))
            .collect();
        workers.push(context.child("inbound").with_attribute("channel", channel).spawn(move |_| async move {
            while let Ok((from, bytes)) = receiver.recv().await {
                // A busy consumer drops this channel's arrivals only.
                let hello = channel == 0 && canonical_hellos.get(&from).is_some_and(|set| set.contains(bytes.as_ref()));
                let queue = if hello { &hello_incoming } else { &incoming };
                if queue.try_send(Incoming { from, channel, bytes }).is_err() {
                    Stats::bump(&counters.stats.inbound_dropped[&channel], "inbound queue full, arrival dropped", channel);
                }
            }
        }));
        let (deliver, mut pending) = mpsc::channel::<Event>(CHANNEL_QUEUE_SIZE);
        channel_events.insert(channel, deliver);
        let events = events.clone();
        workers.push(context.child("events").with_attribute("channel", channel).spawn(move |_| async move {
            // Waiting senders get shared-queue space in arrival order, so a
            // flooding channel takes turns with the others instead of filling it.
            while let Some(event) = pending.recv().await {
                if events.send(event).await.is_err() {
                    break;
                }
            }
        }));
    }
    drop(hello_incoming);
    let mut next_queue = 0;
    let mut network_task = network.start();
    let mut network_finished = false;
    let mut views: BTreeMap<NodeId, Instant> = BTreeMap::new();
    let mut blocked = BTreeSet::new();
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = &mut network_task => { network_finished = true; break; },
            _ = events.closed() => break,
            _ = tick.tick() => {
                // Internal convergence is not application control: secondary
                // witnesses/extensions also need to prove the active roster.
                let hello = policy.packet(HELLO, &hello);
                for (id, key) in &policy.peers {
                    if id != &policy.local && !blocked.contains(id) {
                        let _ = senders.get_mut(&0).unwrap().send(Recipients::One(key.clone()), hello.clone(), true);
                    }
                }
            }
            command = commands.recv() => match command {
                Some(Command::Send { to, channel, bytes, reply }) => {
                    let result = if blocked.contains(&to) {
                        Err(OicError::new(ErrorCode::PeerNotAdmitted, "recipient is blocked"))
                    } else if channel != 0 && !converged(&views, &to) {
                        Err(OicError::new(ErrorCode::RosterMismatch, "recipient roster has not converged"))
                    } else {
                        let key = policy.peers[&to].clone();
                        let packet = policy.packet(DATA, &bytes);
                        if senders.get_mut(&channel).unwrap().send(Recipients::One(key), packet, false).is_empty() {
                            Err(OicError::new(ErrorCode::Conflict, "channel quota or queue refused submission"))
                        } else { Ok(()) }
                    };
                    let _ = reply.send(result);
                }
                Some(Command::Block { to }) => {
                    views.remove(&to);
                    blocked.insert(to.clone());
                    policy.stats.views.lock().unwrap().remove(&to);
                    policy.stats.blocked.lock().unwrap().insert(to.clone());
                    if !oracle.block(policy.peers[&to].clone()).accepted() { break; }
                }
                Some(Command::Shutdown) | None => break,
            },
            Some(inbound) = next_fair(&mut inbound_queues, &mut next_queue) => {
                let stats = &policy.stats;
                let Some(from) = policy.identities.get(&inbound.from) else {
                    Stats::bump(&stats.malformed_frames, "frame from unknown sender", inbound.channel);
                    continue;
                };
                if blocked.contains(from) {
                    Stats::bump(&stats.blocked_frames, "frame from a blocked peer", inbound.channel);
                    continue;
                }
                let bytes = inbound.bytes.as_ref();
                let limit = policy.sizes[&inbound.channel];
                if bytes.len() < PREFIX_LEN || bytes.len() > PREFIX_LEN + limit || bytes[..2] != 1u16.to_be_bytes() {
                    Stats::bump(&stats.malformed_frames, "malformed frame", inbound.channel);
                    continue;
                }
                if bytes[3..11] != policy.roster.body.roster_epoch.to_be_bytes() || bytes[11..43] != policy.hash.0 {
                    Stats::bump(&stats.roster_mismatch_frames, "frame for another roster", inbound.channel);
                    views.remove(from);
                    stats.views.lock().unwrap().remove(from);
                    continue;
                }
                let payload = &bytes[PREFIX_LEN..];
                match bytes[2] {
                    HELLO if inbound.channel == 0
                        // Exact permitted bytes for this sender: no arbitrary
                        // control body or allocation is accepted internally.
                        && policy.hellos.get(&inbound.from).is_some_and(|set| set.contains(payload)) => {
                        let now = Instant::now();
                        views.insert(from.clone(), now);
                        stats.views.lock().unwrap().insert(from.clone(), now);
                    }
                    // Right roster, but a generation or build the roster does
                    // not permit for this sender: never converges.
                    HELLO if inbound.channel == 0 && is_hello_for(payload, policy.roster.body.roster_epoch, policy.hash) => {
                        Stats::bump(&stats.hello_rejected, "Hello with a stale generation or unlisted build", inbound.channel);
                    }
                    DATA if policy.roster.allows(inbound.channel, from, &policy.local)
                        && (inbound.channel == 0 || converged(&views, from)) => {
                        let payload = match padding_kind(inbound.channel) {
                            Some(kind) => {
                                let Ok(frame) = policy.padding.decode_point_to_point(
                                    payload, policy.roster.body.roster_epoch, kind, limit,
                                ) else {
                                    Stats::bump(&stats.malformed_frames, "invalid padded frame", inbound.channel);
                                    continue;
                                };
                                frame
                            }
                            None => payload,
                        };
                        if let Some(deliver) = channel_events.get(&inbound.channel) {
                            if deliver.try_send(Event { from: from.clone(), channel: inbound.channel, bytes: payload.to_vec() }).is_err() {
                                Stats::bump(&stats.events_dropped[&inbound.channel], "event queue full, message dropped", inbound.channel);
                            }
                        }
                    }
                    _ => Stats::bump(&stats.not_admitted_frames, "frame not admitted by ACL or convergence", inbound.channel),
                }
            }
        }
    }
    for worker in &workers {
        worker.abort();
    }
    for worker in workers {
        let _ = worker.await;
    }
    if !network_finished {
        network_task.abort();
        let _ = network_task.await;
    }
}
