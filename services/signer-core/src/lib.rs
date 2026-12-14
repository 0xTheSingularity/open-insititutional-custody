//! # oic-service-signer-core
//!
//! Signer-core owns participant authentication keys and chain shares. The net
//! process gets only named-recipient MPC frames and release-gated public results.
//! Gateway requests cannot supply the core clock or sign arbitrary messages.
//! Not audited; never use it with real funds.
//!
//! How to use it: fill a [`CoreConfig`] from the node's provisioned files and
//! call [`SignerCore::open`] with the `oic_signer::Signer`, the participant
//! key and a clock (add [`SignerCore::with_finalized_log`] for D2). Serve it
//! to the co-located net process with [`ipc::Server::bind`] and
//! [`ipc::Server::serve`]; the net process talks to it through
//! [`ipc::Client`]. Gateway session controls arrive at
//! [`SignerCore::control`], peer MPC frames at [`SignerCore::deliver`], and the
//! net process drains frames to send with [`SignerCore::outbound_at`]. A
//! coordinator drives a networked core through [`remote::RemoteSigner`].
//! `oic-node run` (signer role) spawns the core as its own process.
//!
//! What it refuses: `open` refuses a node that is not an admitted signer with
//! this participant key and generation (`PeerNotAdmitted` / `StaleGeneration`),
//! an unlisted verifier build (`UnsupportedCapability`), an audit key reused
//! for another purpose (`InvalidRequest`), and a halt file below
//! `minimum_halt_sequence` (`RecoveryRequired`). Tests: `tests/network.rs`
//! (`frost_private_ipc_to_native_solana_with_reordered_rounds`,
//! `tampered_open_and_gateway_mpc_forgery_produce_no_output`, the
//! `local_halt_*` cases, `core_refuses_to_start_on_an_unlisted_build`) and
//! `tests/finalized.rs` for the D2 path.
//!
//! Super wallet user keys (not audited; never use with real funds): a FROST
//! user session opens with `SessionControl::OpenUser`; a threshold ECDSA
//! (cggmp24) one with `SessionControl::OpenUserRelay`, after which the core
//! exchanges rounds with the other cores over peer frames, in each sender's
//! round order, and with the user only through the coordinator (`UserRelay`
//! controls in, `SessionResult::ToUser` replies out). Every other open
//! control is refused for a user key.
//!
//! Verify: `cargo test --release --locked -p oic-service-signer-net --test network -- --ignored ac04_ecdsa`

pub mod ceremony;
pub mod ecdsa_ceremony;
pub mod ipc;
pub mod remote;

pub use ceremony::{ceremony_key_paths, ceremony_record_path, staged_key_dir, CeremonyStatus, CEREMONY_CHANNEL, MAX_CEREMONY_SECONDS};
pub use ecdsa_ceremony::PrimeSource;

use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use oic_audit::{AuditLog, FileAuditLog};
use oic_authorization_state::Clock;
use oic_canonical_encoding::{canonical_bytes, domain_hash, from_canonical_bytes, sha256};
use oic_crypto_provider::{is_user_participant, user_key_network, user_participant_id, PeerMessage, ProtocolStep, UserKeyId};
use oic_crypto_provider_cggmp24_secp256k1::{
    user_share::USER_PROTOCOL_VERSION as CGGMP24_USER_PROTOCOL, wire as cggmp24_wire, PROTOCOL_VERSION as CGGMP24_PROTOCOL,
};
use oic_crypto_provider_frost_ed25519 as frost_ed25519;
use oic_crypto_provider_frost_secp256k1_tr as frost_taproot;
use oic_domain_types::*;
use oic_membership::{roster_hash, validate_roster, AdminTrust, CommitteeKind, Role, SignedRoster};
use oic_peer_wire::{
    ExpectedPeerMessage, FrameKind, MessageScope, RelayedMessage, SessionControl, SessionReply, SessionResult, SignedPeerMessage, MAX_BODY_LEN, MAX_PAYLOAD_LEN,
};
use oic_replicated_authority::VerifiedLog;
use oic_signer::{Signer, SigningMaterials};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, VecDeque},
    io::Write,
    path::PathBuf,
    sync::Arc,
};

const MAX_SESSIONS: usize = 128;
/// User messages one `OpenUserRelay` or `UserRelay` control may carry.
const MAX_RELAYED_MESSAGES: usize = 16;
/// Payload bytes one `SessionResult::ToUser` reply carries (it always
/// carries at least one queued message), so the reply fits `MAX_BODY_LEN`.
const MAX_TO_USER_BYTES: usize = 40 * 1024;
const HALT_DOMAIN: &str = "OIC/NODE_HALT/v1";

/// Everything [`SignerCore::open`] needs besides the signer, participant key and clock.
///
/// Build it from the node's provisioned files, then call [`SignerCore::open`].
/// Halt commands are authorized by the credentials that `roster` lists as
/// administrators of this node's own trust domain, with public keys from
/// `admins`; there is no separate operator key (RFC 0003 §10.1).
pub struct CoreConfig {
    /// This node's roster id; it must be an admitted signer.
    pub node_id: NodeId,
    /// The active signed roster.
    pub roster: SignedRoster,
    /// The roster it replaced, for the linked-epoch and fencing checks;
    /// `None` at genesis.
    pub previous_roster: Option<SignedRoster>,
    /// Administrator trust the roster is validated against; also the keys
    /// that verify halt commands.
    pub admins: AdminTrust,
    /// The roster hash the trusted authority committed (or the genesis
    /// ceremony hash); `open` validates the roster against it.
    pub committed_roster_hash: Hash32,
    /// File holding the latest applied halt command (created on first halt).
    pub halt_state_path: PathBuf,
    /// The highest halt sequence the halt issuer delivered to this node, read
    /// from a floor the issuer retains outside this node's storage (for
    /// example `oic-node halt` keeps one per node). `open` refuses with
    /// `RecoveryRequired` when the halt file on disk is below it, so restoring
    /// an older unhalt from a snapshot cannot un-halt the node. Use 0 only
    /// for a node that has never been sent a halt.
    pub minimum_halt_sequence: u64,
    /// Dedicated-key, fsynced evidence journal, opened against a witness floor.
    pub audit: Arc<FileAuditLog>,
}

/// One queued MPC frame: send `frame` to transport peer `to` on `channel`
/// (20 for `mpc.sign`, [`CEREMONY_CHANNEL`] for `mpc.ceremony`).
/// These bytes have exactly one permitted recipient. No general serde/debug.
pub struct Outbound {
    /// The only node allowed to receive `frame`.
    pub to: NodeId,
    /// Transport channel to send it on.
    pub channel: u64,
    /// The signed peer-wire frame.
    pub frame: Vec<u8>,
}

struct NetworkSession {
    owner: NodeId,
    /// The envelope's `signer_session_id`. A multi-payload envelope (a
    /// multi-input Bitcoin spend) opens one session per payload, each under
    /// its own `<envelope session>#p<index>` id; they all share this one.
    envelope_session: SigningSessionId,
    envelope_hash: Hash32,
    policy_epoch: Epoch,
    key_id: KeyId,
    key_epoch: Epoch,
    backend: String,
    /// The FROST protocol of the key's backend (`frost-ed25519/2` or
    /// `frost-secp256k1-tr/1`, or their `-user/1` form for a user-key
    /// session), or the cggmp24 one (`cggmp24-secp256k1-user/1` when the
    /// user's messages are relayed).
    protocol: &'static str,
    participants: Vec<ParticipantId>,
    payload: NativeSigningPayload,
    deadline: UnixSeconds,
    commitments: BTreeMap<ParticipantId, Bytes>,
    received: BTreeMap<(ParticipantId, u16), Hash32>,
    package: Option<Bytes>,
    buffered_package: bool,
    outcome: Option<SessionResult>,
    outbound: Vec<Outbound>,
    /// Relayed (cggmp24 user) sessions: messages for the user party, in
    /// emission order, drained by `SessionResult::ToUser` replies.
    to_user: VecDeque<PeerMessage>,
    /// Relayed sessions: verified messages waiting for their sender's
    /// earlier rounds, keyed by sender and round.
    held: BTreeMap<(ParticipantId, u16), PeerMessage>,
    /// Relayed sessions: the next round fed to the signer from each sender.
    next_round: BTreeMap<ParticipantId, u16>,
    /// Relayed sessions: this core has emitted its share-round message.
    sent_share_round: bool,
}

impl NetworkSession {
    /// Whether this is a cggmp24 session: its rounds 1a to 3 travel
    /// core-to-core on `mpc.sign` in sender order, with or without a user.
    fn relayed(&self) -> bool {
        self.protocol == CGGMP24_USER_PROTOCOL || self.protocol == CGGMP24_PROTOCOL
    }

    /// Whether the user's messages travel through the coordinator in
    /// `OpenUserRelay`/`UserRelay` (cggmp24 user sessions).
    fn has_relayed_user(&self) -> bool {
        self.protocol == CGGMP24_USER_PROTOCOL
    }
}

struct HaltState {
    institution_id: InstitutionId,
    environment_id: EnvironmentId,
    node_id: NodeId,
    sequence: u64,
    halted: bool,
}

struct State {
    halt: HaltState,
    sessions: BTreeMap<SigningSessionId, NetworkSession>,
    ceremonies: BTreeMap<SigningSessionId, ceremony::Ceremony>,
    /// cggmp24 refresh and repair ceremonies ([`ecdsa_ceremony`]).
    ecdsa_ceremonies: BTreeMap<SigningSessionId, ecdsa_ceremony::EcdsaCeremony>,
    /// Refused session opens per roster node since start; journaled at
    /// powers of two so a misbehaving gateway cannot fill the journal.
    rejected_opens: BTreeMap<NodeId, u64>,
    /// Refused opens naming a sender outside the roster, pooled so invented
    /// identities cannot grow `rejected_opens` or each trigger an append.
    rejected_opens_unadmitted: u64,
    /// Sessions aborted since start (halt, abort request, deadline, equivocation).
    sessions_aborted: u64,
}

/// Public health of one signer-core, returned by [`SignerCore::status`] and
/// over IPC by `ipc::Client::status`.
///
/// Use: a signer's net process reads `generation` and `build_hash` before it
/// starts its transport and puts them in `oic_node::Config`, so the `Hello`
/// it sends carries what signer-core measured; the node API's
/// `GET /v1/node/health` returns the whole value. Contains no Class C or S data.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoreStatus {
    /// This signer instance's generation, bumped on every open.
    pub generation: Epoch,
    /// First of [`SignerCore::measured_builds`]; every measured build is in
    /// this node's roster `approved_build_hashes` or the core would not have opened.
    pub build_hash: Hash32,
    /// Whether a local emergency halt is in force.
    pub halted: bool,
    /// Sequence of the last applied halt or unhalt (0 if none).
    pub halt_sequence: u64,
    /// Sessions this core currently holds.
    pub open_sessions: u64,
    /// Sessions aborted since start (halt, abort, deadline, equivocation).
    pub sessions_aborted: u64,
    /// Session opens refused since start.
    pub opens_rejected: u64,
}

/// Public view of one session, returned by [`SignerCore::session`] for
/// `GET /v1/node/sessions/{signer_session_id}`. Carries hashes and states only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionSummary {
    /// Hash of the envelope the session signs.
    pub envelope_hash: Hash32,
    /// Policy epoch the envelope commits to.
    pub policy_epoch: Epoch,
    /// The key being used.
    pub key_id: KeyId,
    /// The key's epoch.
    pub key_epoch: Epoch,
    /// Issuance deadline; the session is swept after it.
    pub deadline: UnixSeconds,
    /// `waiting`, `prepared`, `share_released`, `complete`, or `aborted`.
    pub state: String,
}

/// The signed content of a local emergency halt or unhalt (RFC 0003 §10.1).
///
/// Set `sequence` to one above the node's current halt sequence (start at 1),
/// keep `expires_at - issued_at` at most 120 seconds, hash it with
/// [`halt_hash`], and sign the hash with a credential that administers the
/// node's trust domain. See [`SignedHalt`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HaltBody {
    /// The node's institution.
    pub institution_id: InstitutionId,
    /// The node's environment.
    pub environment_id: EnvironmentId,
    /// The node to halt or unhalt.
    pub node_id: NodeId,
    /// The active roster epoch.
    pub roster_epoch: u64,
    /// Current halt sequence plus one.
    pub sequence: u64,
    /// `true` to halt, `false` to resume.
    pub halted: bool,
    /// Issue time; the core refuses a command not yet valid.
    pub issued_at: UnixSeconds,
    /// Expiry, at most 120 seconds after `issued_at`.
    pub expires_at: UnixSeconds,
}

/// A halt command as delivered to [`SignerCore::halt`] (or `ipc::Client::halt`).
///
/// `signature.credential_id` must be listed in the roster's `administrators`
/// for the node's own trust domain, and its key in `CoreConfig::admins`;
/// `signature.signature` is a pure Ed25519 signature over [`halt_hash`].
/// [`sign_halt`] builds one. The test
/// `local_halt_is_bound_to_the_node_domain_administrators` shows the call
/// sequence and every refusal.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignedHalt {
    /// The signed content.
    pub body: HaltBody,
    /// Ed25519 signature over [`halt_hash`] of `body`.
    pub signature: CredentialSignature,
}

/// `SHA256(OIC/NODE_HALT/v1 || CanonicalEncode(body))`, the bytes a halt credential signs.
pub fn halt_hash(body: &HaltBody) -> OicResult<Hash32> {
    domain_hash(HALT_DOMAIN, body)
}

/// Sign `body` with the domain administrator credential `credential_id` / `key`.
///
/// The result is accepted by [`SignerCore::halt`] only if `credential_id`
/// administers the target node's trust domain in the active roster. Returns
/// an error only if `body` cannot be canonically encoded.
///
/// ```
/// use ed25519_dalek::SigningKey;
/// use oic_domain_types::*;
/// use oic_service_signer_core::{halt_hash, sign_halt, HaltBody};
/// let body = HaltBody {
///     institution_id: InstitutionId::unchecked("inst"),
///     environment_id: EnvironmentId::unchecked("env"),
///     node_id: NodeId::unchecked("node-0"),
///     roster_epoch: 0,
///     sequence: 1,
///     halted: true,
///     issued_at: UnixSeconds(100),
///     expires_at: UnixSeconds(130),
/// };
/// let key = SigningKey::from_bytes(&[7; 32]);
/// let command = sign_halt(body, CredentialId::unchecked("domain-0-admin"), &key).unwrap();
/// let hash = halt_hash(&command.body).unwrap();
/// let signature = ed25519_dalek::Signature::from_slice(command.signature.signature.bytes.as_slice()).unwrap();
/// key.verifying_key().verify_strict(hash.as_ref(), &signature).unwrap();
/// ```
pub fn sign_halt(body: HaltBody, credential_id: CredentialId, key: &SigningKey) -> OicResult<SignedHalt> {
    use ed25519_dalek::Signer as _;
    let hash = halt_hash(&body)?;
    Ok(SignedHalt {
        body,
        signature: CredentialSignature {
            credential_id,
            signature: SignatureBytes { scheme: SchemeId::Ed25519Pure, bytes: key.sign(hash.as_ref()).to_bytes().to_vec().into() },
        },
    })
}

/// Verify `command`'s signature under `admins`. With `domain_admins`, also
/// require the credential to be one of them.
fn verify_halt_signature(command: &SignedHalt, admins: &AdminTrust, domain_admins: Option<&[CredentialId]>) -> OicResult<()> {
    let credential = &command.signature;
    if domain_admins.is_some_and(|ids| !ids.contains(&credential.credential_id)) {
        return Err(rejected(ErrorCode::InvalidSignature));
    }
    let key = admins.credentials.get(&credential.credential_id).ok_or_else(|| rejected(ErrorCode::InvalidSignature))?;
    let bytes: &[u8; 32] = key.bytes.as_slice().try_into().map_err(|_| rejected(ErrorCode::InvalidSignature))?;
    let key = VerifyingKey::from_bytes(bytes).map_err(|_| rejected(ErrorCode::InvalidSignature))?;
    let signature = Signature::from_slice(credential.signature.bytes.as_slice()).map_err(|_| rejected(ErrorCode::InvalidSignature))?;
    if key.is_weak() || credential.signature.scheme != SchemeId::Ed25519Pure {
        return Err(rejected(ErrorCode::InvalidSignature));
    }
    key.verify_strict(halt_hash(&command.body)?.as_ref(), &signature).map_err(|_| rejected(ErrorCode::InvalidSignature))
}

/// One signer's share-holding core: verifies session opens, runs the MPC
/// backend, and releases shares only against a valid release (see the crate
/// docs for how to open and drive it).
pub struct SignerCore {
    signer: Arc<Signer>,
    config: CoreConfig,
    participant_key: SigningKey,
    scope: MessageScope,
    clock: Arc<dyn Clock>,
    state: Mutex<State>,
    finalized_log: Option<tokio::sync::watch::Receiver<Option<VerifiedLog>>>,
    build_hash: Hash32,
    ceremonies: Option<ceremony::CeremonyKeys>,
    ecdsa_ceremonies: Option<ecdsa_ceremony::EcdsaCeremonyKeys>,
}

/// The protocol a non-cggmp24 session runs for a key of `backend_id`, with
/// or without a super wallet user party: the backend's FROST protocol
/// (Ed25519, or BIP340 Taproot), or the dev backend's. `None` for any other
/// pairing, which a core refuses.
fn frost_protocol(backend_id: &str, user: bool) -> Option<&'static str> {
    match (backend_id, user) {
        (frost_ed25519::BACKEND_ID, false) => Some(frost_ed25519::PROTOCOL_VERSION),
        (frost_ed25519::BACKEND_ID, true) => Some(frost_ed25519::user_share::USER_PROTOCOL_VERSION),
        (frost_taproot::BACKEND_ID, false) => Some(frost_taproot::PROTOCOL_VERSION),
        (frost_taproot::BACKEND_ID, true) => Some(frost_taproot::user_share::USER_PROTOCOL_VERSION),
        (oic_crypto_provider_dev::BACKEND_ID, false) => Some(oic_crypto_provider_dev::PROTOCOL_VERSION),
        _ => None,
    }
}

/// Credentials the roster lists as administrators of `node_id`'s trust domain.
fn domain_administrators<'a>(roster: &'a SignedRoster, node_id: &NodeId) -> OicResult<&'a [CredentialId]> {
    let node = roster.node(node_id).ok_or_else(|| rejected(ErrorCode::PeerNotAdmitted))?;
    roster
        .body
        .trust_domains
        .iter()
        .find(|d| d.domain_id == node.domain_id)
        .map(|d| d.administrators.as_slice())
        .ok_or_else(|| rejected(ErrorCode::PeerNotAdmitted))
}

fn rejected(code: ErrorCode) -> OicError {
    OicError::new(code, "signer-core request rejected")
}

impl SignerCore {
    /// Validate `config` against `signer` and `participant_key` and open the
    /// core. Refusals are listed in the crate docs; every refusal carries a
    /// stable code and no detail.
    pub fn open(config: CoreConfig, signer: Arc<Signer>, participant_key: SigningKey, clock: Arc<dyn Clock>) -> OicResult<Self> {
        let identity = signer.identity();
        validate_roster(
            &config.roster,
            &config.admins,
            &identity.institution_id,
            &identity.environment_id,
            config.previous_roster.as_ref(),
            clock.now(),
            config.committed_roster_hash,
        )?;
        let node = config.roster.node(&config.node_id).ok_or_else(|| rejected(ErrorCode::PeerNotAdmitted))?;
        let key = node.participant_keys.get(&identity.participant_id).ok_or_else(|| rejected(ErrorCode::PeerNotAdmitted))?;
        if !node.roles.contains(&Role::Signer)
            || node.signer_instance_generation != signer.generation()
            || key.bytes.as_slice() != participant_key.verifying_key().as_bytes()
            || key.scheme != SchemeId::Ed25519Pure
        {
            return Err(rejected(ErrorCode::StaleGeneration));
        }
        // RFC 0003 §7: measure the build this process runs (its linked
        // adapters' verifier builds) and refuse to start on an unlisted one.
        let builds = signer.verifier_builds();
        let build_hash = builds.first().map(|(_, hash)| *hash).ok_or_else(|| rejected(ErrorCode::UnsupportedCapability))?;
        if builds.iter().any(|(_, hash)| !node.approved_build_hashes.contains(hash)) {
            return Err(rejected(ErrorCode::UnsupportedCapability));
        }
        let audit_key = config.audit.verifying_key();
        let key_bytes = audit_key.as_bytes();
        if config.roster.body.nodes.iter().any(|n| {
            n.transport_key.bytes.as_slice() == key_bytes
                || n.consensus_key.as_ref().is_some_and(|k| k.bytes.as_slice() == key_bytes)
                || n.attestation_key.as_ref().is_some_and(|k| k.bytes.as_slice() == key_bytes)
                || n.participant_keys.values().any(|k| k.bytes.as_slice() == key_bytes)
        }) || config.admins.credentials.values().any(|k| k.bytes.as_slice() == key_bytes)
        {
            return Err(rejected(ErrorCode::InvalidRequest));
        }
        let domain_admins = domain_administrators(&config.roster, &config.node_id)?.to_vec();
        let scope = MessageScope {
            institution_id: identity.institution_id.clone(),
            environment_id: identity.environment_id.clone(),
            roster_epoch: config.roster.body.roster_epoch,
            roster_hash: roster_hash(&config.roster.body)?,
        };
        let halt = match std::fs::read(&config.halt_state_path) {
            Ok(bytes) => {
                let command = from_canonical_bytes::<SignedHalt>(&bytes).map_err(|_| rejected(ErrorCode::RecoveryRequired))?;
                // Any enrolled admin credential may have signed a persisted
                // command under an earlier roster. If that credential no
                // longer administers this node's domain, the node reopens
                // halted: removing an administrator never lifts a halt, and a
                // current domain administrator must sign the next unhalt.
                verify_halt_signature(&command, &config.admins, None).map_err(|_| rejected(ErrorCode::RecoveryRequired))?;
                if command.body.sequence < config.minimum_halt_sequence {
                    return Err(rejected(ErrorCode::RecoveryRequired));
                }
                let current = domain_admins.contains(&command.signature.credential_id);
                HaltState {
                    institution_id: command.body.institution_id,
                    environment_id: command.body.environment_id,
                    node_id: command.body.node_id,
                    sequence: command.body.sequence,
                    halted: command.body.halted || !current,
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && config.minimum_halt_sequence == 0 => HaltState {
                institution_id: identity.institution_id.clone(),
                environment_id: identity.environment_id.clone(),
                node_id: config.node_id.clone(),
                sequence: 0,
                halted: false,
            },
            Err(_) => return Err(rejected(ErrorCode::RecoveryRequired)),
        };
        if halt.institution_id != identity.institution_id || halt.environment_id != identity.environment_id || halt.node_id != config.node_id {
            return Err(rejected(ErrorCode::RecoveryRequired));
        }
        // A restored older halt file (for example an unhalt at a lower
        // sequence) must not lower the halt sequence this node reached.
        signer.ratchet_floor("halt sequence", halt.sequence).map_err(|_| rejected(ErrorCode::RecoveryRequired))?;
        let state = State {
            halt,
            sessions: BTreeMap::new(),
            ceremonies: BTreeMap::new(),
            ecdsa_ceremonies: BTreeMap::new(),
            rejected_opens: BTreeMap::new(),
            rejected_opens_unadmitted: 0,
            sessions_aborted: 0,
        };
        let core = Self { signer, config, participant_key, scope, clock, state: Mutex::new(state), finalized_log: None, build_hash, ceremonies: None, ecdsa_ceremonies: None };
        core.journal("node.roster_applied", BTreeMap::from([("roster".into(), core.scope.roster_hash)]), Epoch(0))?;
        Ok(core)
    }

    /// The receiver comes from the core's own keyless follower, not IPC or a
    /// gateway. It carries a non-deserializable capability only after sync.
    pub fn with_finalized_log(mut self, log: tokio::sync::watch::Receiver<Option<VerifiedLog>>) -> OicResult<Self> {
        let anchor = self.signer.finalized_anchor().ok_or_else(|| rejected(ErrorCode::InvalidRequest))?;
        if self.finalized_log.is_some() || !self.state.lock().sessions.is_empty() || anchor.roster != self.scope.roster_hash {
            return Err(rejected(ErrorCode::ScopeMismatch));
        }
        self.finalized_log = Some(log);
        Ok(self)
    }

    fn verified_log(&self, policy_epoch: Epoch) -> OicResult<VerifiedLog> {
        let receiver = self.finalized_log.as_ref().ok_or_else(|| rejected(ErrorCode::StaleEvidence))?;
        if receiver.has_changed().is_err() {
            return Err(rejected(ErrorCode::RecoveryRequired));
        }
        let log = receiver.borrow().clone().ok_or_else(|| rejected(ErrorCode::StaleEvidence))?;
        if Some(log.anchor()) != self.signer.finalized_anchor() {
            return Err(rejected(ErrorCode::ScopeMismatch));
        }
        // Retain the exact source floor in the existing fsynced, independently
        // witnessed evidence journal before any signing state can advance.
        self.journal(
            "authority.finalized",
            BTreeMap::from([
                ("block".into(), log.floor().digest),
                ("floor".into(), domain_hash("OIC/FINALIZED_FLOOR/v1", &(log.floor().height, log.floor().digest))?),
            ]),
            policy_epoch,
        )?;
        Ok(log)
    }

    /// This core's roster node id.
    pub fn node_id(&self) -> &NodeId {
        &self.config.node_id
    }

    /// Verifier builds this core measured at open; see `Signer::verifier_builds`.
    pub fn measured_builds(&self) -> Vec<(AdapterId, Hash32)> {
        self.signer.verifier_builds()
    }

    /// Current public status; see [`CoreStatus`].
    pub fn status(&self) -> CoreStatus {
        let state = self.state.lock();
        CoreStatus {
            generation: self.signer.generation(),
            build_hash: self.build_hash,
            halted: state.halt.halted,
            halt_sequence: state.halt.sequence,
            open_sessions: state.sessions.values().filter(|s| s.outcome.is_none()).count() as u64,
            sessions_aborted: state.sessions_aborted,
            opens_rejected: state.rejected_opens.values().sum::<u64>() + state.rejected_opens_unadmitted,
        }
    }

    /// Public summary of a session this core holds, or `None` if it holds no
    /// such session (never opened here, or swept after its deadline).
    pub fn session(&self, id: &SigningSessionId) -> Option<SessionSummary> {
        let state = self.state.lock();
        let s = state.sessions.get(id)?;
        let label = match &s.outcome {
            None if s.buffered_package || s.backend == oic_crypto_provider_dev::BACKEND_ID => "prepared",
            None => "waiting",
            Some(SessionResult::Share(_)) => "share_released",
            Some(SessionResult::Complete(_)) => "complete",
            Some(SessionResult::Aborted) => "aborted",
            Some(SessionResult::Accepted | SessionResult::Waiting | SessionResult::Round1(_) | SessionResult::ToUser { .. }) => "prepared",
        };
        Some(SessionSummary {
            envelope_hash: s.envelope_hash,
            policy_epoch: s.policy_epoch,
            key_id: s.key_id.clone(),
            key_epoch: s.key_epoch,
            deadline: s.deadline,
            state: label.into(),
        })
    }

    /// Abort one session and journal `signer.session_aborted` once (RFC 0003
    /// §9). Repeated calls on an aborted session do nothing more. A journal
    /// failure returns `RecoveryRequired`; the session stays aborted.
    fn abort_session(&self, id: &SigningSessionId, session: &mut NetworkSession, aborted: &mut u64, reason: &str) -> OicResult<()> {
        self.signer.abort(id)?;
        session.outbound.clear();
        session.to_user.clear();
        session.held.clear();
        if matches!(session.outcome, Some(SessionResult::Aborted)) {
            return Ok(());
        }
        // At the signed deadline, name the peers this core never heard from:
        // a finding about silence (weaker than misbehaviour), read from the
        // session the issuance deadline of the signed envelope bounds. Only
        // for a session that never prepared; the user party is local to the
        // coordinator and is not a peer of this core.
        let silent = if reason == "deadline" && session.outcome.is_none() && session.package.is_none() && !session.buffered_package {
            self.silent_peers(session)
        } else {
            Vec::new()
        };
        let detail = if silent.is_empty() { format!("reason={reason}") } else { format!("reason={reason} silent={silent:?}") };
        session.outcome = Some(SessionResult::Aborted);
        *aborted += 1;
        self.config
            .audit
            .append(
                self.config.node_id.as_str(),
                "signer.session_aborted",
                BTreeMap::from([("envelope".into(), session.envelope_hash), ("session".into(), sha256(id.as_str().as_bytes()))]),
                session.policy_epoch,
                &detail,
            )
            .map(|_| ())
            .map_err(|_| rejected(ErrorCode::RecoveryRequired))
    }

    /// The session's other validators this core received no message from.
    fn silent_peers(&self, session: &NetworkSession) -> Vec<String> {
        let me = &self.signer.identity().participant_id;
        session
            .participants
            .iter()
            .filter(|p| *p != me && !is_user_participant(p) && !session.received.keys().any(|(from, _)| from == *p))
            .map(|p| p.as_str().to_string())
            .collect()
    }

    fn journal(&self, action: &str, commitments: BTreeMap<String, Hash32>, epoch: Epoch) -> OicResult<()> {
        self.config
            .audit
            .append(self.config.node_id.as_str(), action, commitments, epoch, "")
            .map(|_| ())
            .map_err(|_| rejected(ErrorCode::RecoveryRequired))
    }

    /// The descriptors this core's signer has loaded for the super wallet
    /// users registered under network key `network_key_id`, in root order;
    /// empty without ceremonies or before the network key is loaded. After
    /// a refresh or repair they are at the epoch it installed.
    pub fn loaded_user_keys(&self, network_key_id: &KeyId) -> Vec<KeyDescriptor> {
        let roots = match (&self.ceremonies, &self.ecdsa_ceremonies) {
            (Some(keys), _) => keys.provider.registered_users(network_key_id),
            (_, Some(keys)) => keys.provider.registered_users(network_key_id),
            _ => Vec::new(),
        };
        let Some(network) = self.signer.loaded_key(network_key_id) else { return Vec::new() };
        roots.into_iter().filter_map(|root| self.signer.loaded_key(&oic_crypto_provider::UserKeyId::new(root, network.scheme).key_id())).collect()
    }

    /// Propose a newer admin-signed material enrollment to this core's
    /// running signer, for example one that enrolls the key epoch a refresh
    /// or repair produced (`Signer::propose_trust_change` at this core's
    /// clock). The signer's checks apply (quorum signatures, institution and
    /// environment, a newer epoch). A narrowing enrollment, or any with no
    /// expansion delay in the signer trust configuration, is in force at once
    /// and journaled as `signer.enrollment_advanced`. A widening one (a new
    /// key epoch adds a key hash) waits the configured delay: it is journaled
    /// as `signer.enrollment_scheduled`, and the outbound sweep puts it in
    /// force at `activates_at` (`signer.enrollment_advanced`). Scheduled
    /// changes live in memory, so keep the enrollment where the next start
    /// reads its trust roots too. Returns where the enrollment stands. If
    /// the signer errs after the enrollment took effect or was scheduled
    /// (its pending-change store write failed), the core halts and returns
    /// `RecoveryRequired`.
    pub fn advance_material_enrollment(&self, enrollment: MaterialEnrollment) -> OicResult<oic_signer::TrustChangeState> {
        // Held until the journal entry is written: the outbound sweep, which
        // activates scheduled changes, takes this lock too, so it cannot
        // journal the activation before this entry.
        let mut state = self.state.lock();
        if state.halt.halted {
            return Err(rejected(ErrorCode::NodeHalted));
        }
        let proposed = enrollment.clone();
        let proposed_hash = oic_signer::TrustChange::MaterialEnrollment(proposed.clone()).hash()?;
        let outcome = match self.signer.propose_trust_change(oic_signer::TrustChange::MaterialEnrollment(enrollment), self.clock.now()) {
            Ok(outcome) => outcome,
            // The signer can put the enrollment in force, or schedule it, and
            // then fail to write its pending-change store: the change is then
            // in force, or will be, unjournaled, so halt as for a failed
            // journal write. The sweep of a halted core activates nothing.
            Err(e)
                if self.signer.material_enrollment().as_ref() == Some(&proposed)
                    || self.signer.scheduled_trust_changes().iter().any(|s| s.hash == proposed_hash) =>
            {
                state.halt.halted = true;
                return Err(OicError::new(
                    ErrorCode::RecoveryRequired,
                    format!(
                        "material enrollment {proposed_hash} at epoch {} took effect or was scheduled, but the signer then failed ({:?}) before it was journaled; the core halted",
                        proposed.enrollment_epoch.0, e.code
                    ),
                ));
            }
            Err(e) => return Err(e),
        };
        let action = match outcome.state {
            oic_signer::TrustChangeState::Active { .. } => "signer.enrollment_advanced",
            oic_signer::TrustChangeState::Scheduled { .. } => "signer.enrollment_scheduled",
        };
        if self.journal(action, BTreeMap::from([("enrollment".into(), outcome.hash)]), outcome.epoch).is_err() {
            // The change is accepted but unrecorded: stop serving, as the
            // sweep does when it cannot journal an activation.
            state.halt.halted = true;
            return Err(OicError::new(
                ErrorCode::RecoveryRequired,
                format!("material enrollment {} at epoch {} was accepted but {action} could not be journaled; the core halted", outcome.hash, outcome.epoch.0),
            ));
        }
        Ok(outcome.state)
    }

    /// Put every scheduled trust change whose delay has passed in force and
    /// journal each activated material enrollment. Called by the outbound
    /// sweep; `false` when the signer or the journal failed. The journal
    /// commits the admin-signed `material_enrollment_hash`, as when proposed (the caller
    /// halts the node rather than lose the record).
    fn activate_due_trust_changes(&self, now: UnixSeconds) -> bool {
        let Ok(activated) = self.signer.activate_due_trust_changes(now) else { return false };
        activated.iter().filter(|o| o.kind == oic_signer::TrustChangeKind::MaterialEnrollment).all(|o| {
            self.journal("signer.enrollment_advanced", BTreeMap::from([("enrollment".into(), o.hash)]), o.epoch).is_ok()
        })
    }

    /// Apply a local emergency halt or unhalt (RFC 0003 §10.1); needs no consensus.
    ///
    /// The command must name this node, institution, environment and roster
    /// epoch, carry `sequence` equal to the current halt sequence plus one,
    /// be inside its at-most-120-second validity window, and be signed (see
    /// [`sign_halt`]) by a credential the active roster lists as an
    /// administrator of this node's own trust domain. Refusals: wrong
    /// binding, sequence or window → `InvalidRequest`; an unknown credential,
    /// another domain's administrator, or a bad signature →
    /// `InvalidSignature`; a storage failure → `RecoveryRequired` with the
    /// node left halted. On success every active session is aborted (for a
    /// halt), the command is fsynced to `halt_state_path`, the ledger floor
    /// is raised to `sequence`, and `node.halted` or `node.unhalted` is
    /// appended to the audit journal.
    pub fn halt(&self, command: &SignedHalt) -> OicResult<()> {
        let mut state = self.state.lock();
        let b = &command.body;
        let now = self.clock.now();
        if b.institution_id != self.scope.institution_id
            || b.environment_id != self.scope.environment_id
            || b.node_id != self.config.node_id
            || b.roster_epoch != self.scope.roster_epoch
            || Some(b.sequence) != state.halt.sequence.checked_add(1)
            || b.issued_at > now
            || b.expires_at <= now
            || b.expires_at.0.saturating_sub(b.issued_at.0) > 120
        {
            return Err(rejected(ErrorCode::InvalidRequest));
        }
        verify_halt_signature(command, &self.config.admins, Some(domain_administrators(&self.config.roster, &self.config.node_id)?))?;
        let next = HaltState {
            institution_id: b.institution_id.clone(),
            environment_id: b.environment_id.clone(),
            node_id: b.node_id.clone(),
            sequence: b.sequence,
            halted: b.halted,
        };
        // A storage failure must never leave the process contributing. For an
        // unhalt, remain stopped until the signed command is durably committed.
        state.halt.halted = true;
        let State { sessions, sessions_aborted, .. } = &mut *state;
        for (id, session) in sessions.iter_mut() {
            self.abort_session(id, session, sessions_aborted, "halt")?;
        }
        self.abort_ceremonies(&mut state);
        // Raise the ledger floor before the file is written. If the write then
        // fails, the older file on disk is below the floor and reopening
        // fails closed (RecoveryRequired) rather than starting unhalted.
        self.signer.ratchet_floor("halt sequence", b.sequence).map_err(|_| rejected(ErrorCode::RecoveryRequired))?;
        let parent = self.config.halt_state_path.parent().ok_or_else(|| rejected(ErrorCode::RecoveryRequired))?;
        let mut file = tempfile::NamedTempFile::new_in(parent).map_err(|_| rejected(ErrorCode::RecoveryRequired))?;
        file.write_all(&canonical_bytes(command)?).and_then(|_| file.as_file().sync_all()).map_err(|_| rejected(ErrorCode::RecoveryRequired))?;
        file.persist(&self.config.halt_state_path).map_err(|_| rejected(ErrorCode::RecoveryRequired))?;
        std::fs::File::open(parent).and_then(|f| f.sync_all()).map_err(|_| rejected(ErrorCode::RecoveryRequired))?;
        self.journal(if b.halted { "node.halted" } else { "node.unhalted" }, BTreeMap::from([("halt_command".into(), halt_hash(b)?)]), Epoch(0))?;
        state.halt = next;
        Ok(())
    }

    /// Apply one session control from gateway `from`.
    ///
    /// `Open` and `OpenFinalized` name their materials by content hash
    /// (`oic_peer_wire::MaterialRefs`); the caller passes the resolved
    /// objects in `materials`, and this refuses (`ScopeMismatch`) when they
    /// are absent or do not hash to those references, before any
    /// verification. Other controls ignore `materials`. The signer net
    /// process resolves them from the gateway's content store; see
    /// `oic_service_signer_net::Bridge`.
    pub fn control(&self, from: &NodeId, control: &SessionControl, materials: Option<&SigningMaterials>) -> SessionReply {
        let request_id = match control {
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
        };
        let result = (|| {
            if !self.config.roster.allows(10, from, &self.config.node_id)
                || !self.config.roster.node(from).is_some_and(|n| n.roles.contains(&Role::Gateway))
            {
                return Err(rejected(ErrorCode::PeerNotAdmitted));
            }
            let mut guard = self.state.lock();
            let state = &mut *guard;
            if state.halt.halted {
                return Err(rejected(ErrorCode::NodeHalted));
            }
            match control {
                SessionControl::Open { .. }
                | SessionControl::OpenUser { .. }
                | SessionControl::OpenUserRelay { .. }
                | SessionControl::UserRelay { .. }
                | SessionControl::Release { .. }
                    if self.signer.finalized_anchor().is_some() =>
                {
                    return Err(rejected(ErrorCode::SessionRejected));
                }
                SessionControl::OpenFinalized { .. } | SessionControl::ReleaseFinalized { .. } if self.signer.finalized_anchor().is_none() => {
                    return Err(rejected(ErrorCode::SessionRejected));
                }
                _ => {}
            }
            let requested_session = match control {
                SessionControl::Open { .. } | SessionControl::OpenFinalized { .. } | SessionControl::OpenUser { .. } | SessionControl::OpenUserRelay { .. } => None,
                SessionControl::UserRelay { session_id, .. }
                | SessionControl::Status { session_id, .. }
                | SessionControl::Release { session_id, .. }
                | SessionControl::ReleaseFinalized { session_id, .. }
                | SessionControl::Aggregate { session_id, .. }
                | SessionControl::Abort { session_id, .. } => Some(session_id),
            };
            // A session is named by its own id or, for Abort, by its
            // envelope's: either way only the gateway that opened it controls it.
            if requested_session.is_some_and(|id| state.sessions.iter().any(|(sid, s)| (sid == id || s.envelope_session == *id) && &s.owner != from)) {
                return Err(rejected(ErrorCode::PeerNotAdmitted));
            }
            match control {
                SessionControl::Open { .. } | SessionControl::OpenFinalized { .. } | SessionControl::OpenUser { .. } | SessionControl::OpenUserRelay { .. } => {
                    let (body, refs, legacy, user_commitment, user_messages) = match control {
                        SessionControl::Open { envelope, materials, .. } => (&envelope.body, materials, Some(envelope), None, None),
                        SessionControl::OpenFinalized { body, materials, .. } => (body, materials, None, None, None),
                        SessionControl::OpenUser { envelope, materials, user_commitment, .. } => {
                            (&envelope.body, materials, Some(envelope), Some(user_commitment), None)
                        }
                        SessionControl::OpenUserRelay { envelope, materials, user_messages, .. } => {
                            (&envelope.body, materials, Some(envelope), None, Some(user_messages.as_slice()))
                        }
                        _ => unreachable!(),
                    };
                    let materials = materials.ok_or_else(|| rejected(ErrorCode::ScopeMismatch))?;
                    refs.check(materials).map_err(|_| rejected(ErrorCode::ScopeMismatch))?;
                    // A super wallet user key opens only with the user's
                    // first messages (OpenUser for FROST, OpenUserRelay for
                    // cggmp24), never through Open or OpenFinalized; its
                    // committee is its network key's.
                    let network = user_key_network(&materials.key);
                    let user = match (&network, user_commitment.is_some() || user_messages.is_some()) {
                        (Some(_), true) => Some(user_participant_id(&UserKeyId::parse(&materials.key.key_id)?.root_id)),
                        (None, false) => None,
                        (Some(_), false) => return Err(rejected(ErrorCode::ScopeMismatch)),
                        (None, true) => return Err(rejected(ErrorCode::InvalidRequest)),
                    };
                    let committee_key = network.clone().unwrap_or_else(|| materials.key.key_id.clone());
                    let id = &body.signer_session_id;
                    if state.sessions.iter().any(|(sid, s)| sid == id || s.envelope_session == *id) {
                        return Err(rejected(ErrorCode::SessionRejected));
                    }
                    if state.sessions.len() >= MAX_SESSIONS {
                        return Err(rejected(ErrorCode::Conflict));
                    }
                    if body.participant_set.len() > 16 {
                        return Err(rejected(ErrorCode::UnsupportedCapability));
                    }
                    let me = &self.signer.identity().participant_id;
                    let node = self.config.roster.node(&self.config.node_id).unwrap();
                    if !node.approved_build_hashes.contains(&body.verifier_build_hash) {
                        return Err(rejected(ErrorCode::SessionRejected));
                    }
                    let committee = self
                        .config
                        .roster
                        .body
                        .committees
                        .iter()
                        .find(|c| {
                            matches!(&c.kind,
                        CommitteeKind::Key { key_id, key_epoch, .. } if *key_id == committee_key && *key_epoch == materials.key.key_epoch)
                        })
                        .ok_or_else(|| rejected(ErrorCode::PeerNotAdmitted))?;
                    let CommitteeKind::Key { participants, backend, .. } = &committee.kind else { unreachable!() };
                    if participants != &materials.key.participants
                        || committee.threshold != materials.key.threshold
                        || backend != self.signer.backend()
                    {
                        return Err(rejected(ErrorCode::ScopeMismatch));
                    }
                    // cggmp24 exchanges its rounds core-to-core, as a
                    // validator-only session or with a relayed user; only a
                    // cggmp24 user session relays the user's messages. FROST
                    // (Ed25519 or BIP340 Taproot) and dev keys run the
                    // round-1/round-2 path below.
                    let relayed = backend.backend_id == oic_crypto_provider_cggmp24_secp256k1::BACKEND_ID;
                    let protocol = match (relayed, user.is_some()) {
                        (true, true) => CGGMP24_USER_PROTOCOL,
                        (true, false) => CGGMP24_PROTOCOL,
                        (false, with_user) => frost_protocol(&backend.backend_id, with_user).ok_or_else(|| rejected(ErrorCode::UnsupportedCapability))?,
                    };
                    if (user_messages.is_some() && !relayed) || (relayed && user_commitment.is_some()) {
                        return Err(rejected(ErrorCode::UnsupportedCapability));
                    }
                    for participant in body.participant_set.iter().filter(|p| Some(*p) != user.as_ref()) {
                        let peer = self.config.roster.participant(participant).ok_or_else(|| rejected(ErrorCode::PeerNotAdmitted))?;
                        self.signer.set_peer_generation(participant, peer.signer_instance_generation)?;
                    }
                    // One backend session per payload the envelope carries
                    // for this key (RFC 0001 §3.3): one for most chains, one
                    // per input of a multi-input Bitcoin spend, each under
                    // its `payload_session_id`. The signer refuses several
                    // payloads for a user key.
                    let (verified, opened, evidence_kind, evidence_hash) = if let Some(envelope) = legacy {
                        let verified = self.signer.verify_envelope(envelope, materials, self.clock.now())?;
                        let opened = self.signer.open_payload_sessions(envelope, materials, self.clock.now())?;
                        (verified, opened, "reservation_receipt", sha256(&canonical_bytes(&envelope.authorization_state_receipt)?))
                    } else {
                        let log = self.verified_log(body.policy_epoch)?;
                        let verified = self.signer.verify_finalized_envelope(body, materials, &log, self.clock.now())?;
                        let opened = self.signer.open_finalized_payload_sessions(body, materials, &log, self.clock.now())?;
                        (verified, opened, "finalized_block", log.floor().digest)
                    };
                    let mut sessions: Vec<(SigningSessionId, NetworkSession)> = Vec::with_capacity(opened.len());
                    let mut own_round1 = None;
                    let started = (|| {
                        if opened.len() != verified.payloads.len() || state.sessions.len() + opened.len() > MAX_SESSIONS {
                            return Err(rejected(ErrorCode::Conflict));
                        }
                        for ((sid, step), payload) in opened.into_iter().zip(&verified.payloads) {
                            let mut session = NetworkSession {
                                owner: from.clone(),
                                envelope_session: id.clone(),
                                envelope_hash: verified.envelope_body_hash,
                                policy_epoch: body.policy_epoch,
                                key_id: committee_key.clone(),
                                key_epoch: materials.key.key_epoch,
                                backend: materials.key.backend_id.clone(),
                                protocol,
                                participants: body.participant_set.clone(),
                                payload: payload.clone(),
                                deadline: body.issuance_deadline,
                                commitments: BTreeMap::new(),
                                received: BTreeMap::new(),
                                package: None,
                                buffered_package: false,
                                outcome: None,
                                outbound: vec![],
                                to_user: VecDeque::new(),
                                held: BTreeMap::new(),
                                next_round: BTreeMap::new(),
                                sent_share_round: false,
                            };
                            match step {
                                ProtocolStep::Send(messages) if relayed => self.relay_out(&mut session, messages)?,
                                ProtocolStep::Send(messages) => {
                                    for message in messages {
                                        if message.from != *me || message.round != 1 || message.sequence != 1 || message.session_id != sid {
                                            return Err(rejected(ErrorCode::SessionRejected));
                                        }
                                        session.commitments.insert(me.clone(), Self::commitment(session.protocol, &message)?);
                                        own_round1 = Some(message.payload.clone());
                                        self.fanout(&mut session, message)?;
                                    }
                                }
                                ProtocolStep::Waiting if session.backend == oic_crypto_provider_dev::BACKEND_ID => {}
                                _ => return Err(rejected(ErrorCode::SessionRejected)),
                            };
                            sessions.push((sid, session));
                        }
                        self.journal(
                            "signer.session_opened",
                            BTreeMap::from([("envelope".into(), verified.envelope_body_hash), (evidence_kind.into(), evidence_hash)]),
                            body.policy_epoch,
                        )?;
                        Ok(())
                    })();
                    // The user's public round-1 message goes to this core's
                    // own signer, which checks it like any peer message. A
                    // user key has exactly one payload session.
                    let started = started.and_then(|()| match (&user, user_commitment, user_messages, sessions.as_mut_slice()) {
                        (Some(party), None, Some(messages), [(sid, session)]) => {
                            self.accept_from_user(sid, session, party, messages, &mut state.sessions_aborted)?;
                            Ok(Self::to_user(session))
                        }
                        (Some(party), Some(payload), None, [(sid, session)]) => {
                            let message = PeerMessage {
                                session_id: sid.clone(),
                                key_id: session.key_id.clone(),
                                key_epoch: session.key_epoch,
                                from: party.clone(),
                                from_generation: Epoch(0),
                                to: None,
                                round: 1,
                                sequence: 1,
                                protocol_version: session.protocol.into(),
                                payload: payload.clone(),
                            };
                            Self::outcome(session, self.signer.receive(sid, &message)?)?;
                            session.commitments.insert(party.clone(), Self::commitment(session.protocol, &message)?);
                            session.received.insert((party.clone(), 1), sha256(payload.as_slice()));
                            own_round1.clone().map(SessionResult::Round1).ok_or_else(|| rejected(ErrorCode::SessionRejected))
                        }
                        (None, None, None, _) => {
                            Ok(if materials.key.backend_id == oic_crypto_provider_dev::BACKEND_ID { SessionResult::Accepted } else { SessionResult::Waiting })
                        }
                        _ => Err(rejected(ErrorCode::UnsupportedCapability)),
                    });
                    let reply = match started {
                        Ok(reply) => reply,
                        Err(error) => {
                            // Given the envelope's session id, this aborts
                            // every payload session opened for it.
                            self.signer.abort(id)?;
                            return Err(error);
                        }
                    };
                    state.sessions.extend(sessions);
                    Ok(reply)
                }
                SessionControl::Status { session_id, .. } => {
                    let session = state.sessions.get_mut(session_id).ok_or_else(|| rejected(ErrorCode::NotFound))?;
                    self.check_deadline(session_id, session, &mut state.sessions_aborted)?;
                    Ok(session.outcome.clone().unwrap_or(if session.buffered_package || session.backend == oic_crypto_provider_dev::BACKEND_ID {
                        SessionResult::Accepted
                    } else {
                        SessionResult::Waiting
                    }))
                }
                SessionControl::Release { session_id, .. } | SessionControl::ReleaseFinalized { session_id, .. } => {
                    let session = state.sessions.get_mut(session_id).ok_or_else(|| rejected(ErrorCode::NotFound))?;
                    self.check_deadline(session_id, session, &mut state.sessions_aborted)?;
                    if let Some(outcome) = &session.outcome {
                        return Ok(outcome.clone());
                    }
                    if session.backend == oic_crypto_provider_dev::BACKEND_ID && !session.buffered_package {
                        let message = PeerMessage {
                            session_id: session_id.clone(),
                            key_id: session.key_id.clone(),
                            key_epoch: session.key_epoch,
                            from: self.signer.identity().participant_id.clone(),
                            from_generation: self.signer.generation(),
                            to: Some(self.signer.identity().participant_id.clone()),
                            round: 1,
                            sequence: 1,
                            protocol_version: oic_crypto_provider_dev::PROTOCOL_VERSION.into(),
                            payload: Bytes(sha256(session.payload.message_or_digest.as_slice()).0.to_vec()),
                        };
                        self.signer.receive(session_id, &message)?;
                        session.buffered_package = true;
                    } else if !session.buffered_package {
                        return Err(rejected(ErrorCode::StaleEvidence));
                    }
                    let (steps, evidence_kind, evidence_hash) = match control {
                        SessionControl::Release { receipt, .. } => {
                            (self.signer.release(session_id, receipt, self.clock.now())?, "release_receipt", sha256(&canonical_bytes(receipt)?))
                        }
                        SessionControl::ReleaseFinalized { .. } => {
                            let log = self.verified_log(session.policy_epoch)?;
                            (self.signer.release_finalized(session_id, &log, self.clock.now())?, "finalized_block", log.floor().digest)
                        }
                        _ => unreachable!(),
                    };
                    for step in steps {
                        Self::outcome(session, step)?;
                    }
                    if let Err(error) = self.journal(
                        "signer.share_released",
                        BTreeMap::from([("envelope".into(), session.envelope_hash), (evidence_kind.into(), evidence_hash)]),
                        session.policy_epoch,
                    ) {
                        self.signer.abort(session_id)?;
                        session.outcome = Some(SessionResult::Aborted);
                        session.outbound.clear();
                        state.halt.halted = true;
                        return Err(error);
                    }
                    session.outcome.clone().ok_or_else(|| rejected(ErrorCode::IssuanceUncertain))
                }
                SessionControl::Aggregate { session_id, shares, .. } => {
                    let session = state.sessions.get_mut(session_id).ok_or_else(|| rejected(ErrorCode::NotFound))?;
                    self.check_deadline(session_id, session, &mut state.sessions_aborted)?;
                    if !matches!(session.outcome, Some(SessionResult::Share(_)) | Some(SessionResult::Complete(_))) {
                        return Err(rejected(ErrorCode::SessionRejected));
                    }
                    match self.signer.aggregate(session_id, shares) {
                        Ok(signature) => Ok(SessionResult::Complete(signature)),
                        // Identifiable abort (RFC 0001 §14, signer participation
                        // evidence): journal who the provider named before the
                        // error, with its culprits, goes back to the coordinator.
                        // The share labels come from the relaying node `from`,
                        // and a FROST share carries no origin signature, so the
                        // entry records the relayer: it is the provider's finding
                        // about the bytes it was given, not proof of who sent them.
                        // Culprits are written as a quoted, escaped list so an id containing a comma
                        // cannot make two different sets read the same.
                        Err(e) if e.code == ErrorCode::MisbehavingParticipant && !e.culprits.is_empty() => {
                            let names = format!("{:?}", e.culprits.iter().map(|p| p.as_str()).collect::<Vec<_>>());
                            match self.config.audit.append(
                                self.config.node_id.as_str(),
                                "signer.misbehaving_participant",
                                BTreeMap::from([("envelope".into(), session.envelope_hash), ("session".into(), sha256(session_id.as_str().as_bytes()))]),
                                session.policy_epoch,
                                &format!("culprits={names} relayed_by={from}"),
                            ) {
                                Ok(_) => Err(e),
                                // The journal failed, so the node needs recovery,
                                // but the finding is kept: the coordinator still
                                // aborts every session and records the culprits.
                                Err(_) => Err(rejected(ErrorCode::RecoveryRequired).with_culprits(e.culprits)),
                            }
                        }
                        Err(e) => Err(e),
                    }
                }
                SessionControl::Abort { session_id, .. } => {
                    // A payload session id aborts that session; an envelope's
                    // session id aborts every payload session opened for it.
                    let State { sessions, sessions_aborted, .. } = state;
                    let mut found = false;
                    for (id, session) in sessions.iter_mut().filter(|(id, s)| *id == session_id || s.envelope_session == *session_id) {
                        found = true;
                        self.abort_session(id, session, sessions_aborted, "requested")?;
                    }
                    if !found {
                        return Err(rejected(ErrorCode::NotFound));
                    }
                    Ok(SessionResult::Aborted)
                }
                SessionControl::UserRelay { session_id, user_messages, .. } => {
                    let session = state.sessions.get_mut(session_id).ok_or_else(|| rejected(ErrorCode::NotFound))?;
                    self.check_deadline(session_id, session, &mut state.sessions_aborted)?;
                    if !session.has_relayed_user() {
                        return Err(rejected(ErrorCode::InvalidRequest));
                    }
                    if matches!(session.outcome, Some(SessionResult::Aborted)) {
                        return Err(rejected(ErrorCode::SessionRejected));
                    }
                    let party = session.participants.iter().find(|p| is_user_participant(p)).cloned().ok_or_else(|| rejected(ErrorCode::Internal))?;
                    self.accept_from_user(session_id, session, &party, user_messages, &mut state.sessions_aborted)?;
                    Ok(Self::to_user(session))
                }
            }
        })();
        // RFC 0003 §9: a refused session open is journaled with its reason
        // code. Status and other controls are not, so polling cannot fill
        // the journal.
        let result = match result {
            Err(e) => {
                let session = match control {
                    SessionControl::Open { envelope, .. } | SessionControl::OpenUser { envelope, .. } | SessionControl::OpenUserRelay { envelope, .. } => {
                        Some(&envelope.body.signer_session_id)
                    }
                    SessionControl::OpenFinalized { body, .. } => Some(&body.signer_session_id),
                    _ => None,
                };
                match session {
                    // Like every other journal write, a failed append is RecoveryRequired.
                    Some(session) => self.journal_rejected_open(from, session, e.code).and(Err(e)),
                    None => Err(e),
                }
            }
            ok => ok,
        };
        // Do not send detailed adapter/backend inputs back to a net process.
        // Culprits are participant ids, not secrets: they stay (RFC 0001 §6.1).
        SessionReply { request_id, result: result.map_err(|e| rejected(e.code).with_culprits(e.culprits)) }
    }

    /// Journal a refused session open at power-of-two counts per sender. The
    /// session id is attacker-chosen, so it is committed by hash, never
    /// written as text; senders outside the roster share one counter.
    fn journal_rejected_open(&self, from: &NodeId, session: &SigningSessionId, code: ErrorCode) -> OicResult<()> {
        let admitted = self.config.roster.node(from).is_some();
        let count = {
            let mut state = self.state.lock();
            let n = if admitted { state.rejected_opens.entry(from.clone()).or_insert(0) } else { &mut state.rejected_opens_unadmitted };
            *n += 1;
            *n
        };
        if !count.is_power_of_two() {
            return Ok(());
        }
        let sender = if admitted { from.as_str() } else { "unadmitted" };
        self.config
            .audit
            .append(
                self.config.node_id.as_str(),
                "signer.session_rejected",
                BTreeMap::from([("session".into(), sha256(session.as_str().as_bytes()))]),
                Epoch(0),
                &format!("from={sender} code={code:?} refused_from_sender={count}"),
            )
            .map(|_| ())
            .map_err(|_| rejected(ErrorCode::RecoveryRequired))
    }

    fn check_deadline(&self, id: &SigningSessionId, session: &mut NetworkSession, aborted: &mut u64) -> OicResult<()> {
        if self.clock.now() >= session.deadline {
            self.abort_session(id, session, aborted, "deadline")?;
            return Err(rejected(ErrorCode::SessionRejected));
        }
        Ok(())
    }

    fn fanout(&self, session: &mut NetworkSession, message: PeerMessage) -> OicResult<()> {
        // The user party is not a roster node; it gets this core's messages
        // through the coordinator (`SessionResult::Round1` or `ToUser`).
        let recipients: Vec<ParticipantId> = session.participants.iter().filter(|p| **p != message.from && !is_user_participant(p)).cloned().collect();
        for to in recipients {
            self.send_to(session, &to, message.clone())?;
        }
        Ok(())
    }

    /// Queue `message` for the core of participant `to` only, signed with
    /// this core's participant key and addressed to `to`.
    fn send_to(&self, session: &mut NetworkSession, to: &ParticipantId, mut message: PeerMessage) -> OicResult<()> {
        let node = self.config.roster.participant(to).ok_or_else(|| rejected(ErrorCode::PeerNotAdmitted))?;
        if !self.config.roster.allows(20, &self.config.node_id, &node.node_id) {
            return Err(rejected(ErrorCode::PeerNotAdmitted));
        }
        message.to = Some(to.clone());
        let frame = SignedPeerMessage::sign(message, self.scope.clone(), &self.participant_key)
            .and_then(|m| m.encode_point_to_point(FrameKind::MpcSign, MAX_BODY_LEN))
            .map_err(|_| rejected(ErrorCode::InvalidRequest))?;
        session.outbound.push(Outbound { to: node.node_id.clone(), channel: 20, frame });
        Ok(())
    }

    /// Send this core's own messages of a relayed (cggmp24 user) session:
    /// a broadcast goes to the user (queued for `ToUser`) and to every other
    /// core, a point-to-point message only to its one recipient. Only
    /// rounds before the partial signature leave this way.
    fn relay_out(&self, session: &mut NetworkSession, messages: Vec<PeerMessage>) -> OicResult<()> {
        for message in messages {
            if message.from != self.signer.identity().participant_id
                || !(cggmp24_wire::ROUND_1A..=cggmp24_wire::ROUND_3).contains(&message.round)
                || message.payload.0.len() > MAX_PAYLOAD_LEN
            {
                return Err(rejected(ErrorCode::SessionRejected));
            }
            session.sent_share_round |= message.round == cggmp24_wire::ROUND_3;
            match message.to.clone() {
                Some(to) if is_user_participant(&to) => session.to_user.push_back(message),
                Some(to) => self.send_to(session, &to, message)?,
                None => {
                    if session.has_relayed_user() {
                        session.to_user.push_back(message.clone());
                    }
                    self.fanout(session, message)?;
                }
            }
        }
        Ok(())
    }

    /// Hand the user party's relayed messages to a relayed session. The
    /// session, key, protocol and sender come from the session itself; a
    /// point-to-point message must name this core.
    fn accept_from_user(&self, id: &SigningSessionId, session: &mut NetworkSession, party: &ParticipantId, messages: &[RelayedMessage], aborted: &mut u64) -> OicResult<()> {
        if messages.len() > MAX_RELAYED_MESSAGES {
            return Err(rejected(ErrorCode::InvalidRequest));
        }
        let me = &self.signer.identity().participant_id;
        for relayed in messages {
            if relayed.to.as_ref().is_some_and(|to| to != me) {
                return Err(rejected(ErrorCode::ScopeMismatch));
            }
            let message = PeerMessage {
                session_id: id.clone(),
                key_id: session.key_id.clone(),
                key_epoch: session.key_epoch,
                from: party.clone(),
                from_generation: Epoch(0),
                to: relayed.to.clone(),
                round: relayed.round,
                sequence: relayed.sequence,
                protocol_version: CGGMP24_USER_PROTOCOL.into(),
                payload: relayed.payload.clone(),
            };
            self.accept_relayed(session, message, aborted)?;
        }
        Ok(())
    }

    /// Feed one authenticated message of a relayed session to the signer.
    ///
    /// Each sender's messages reach the signer in round order (cggmp24
    /// refuses a lower sequence after a higher one); one that arrives early
    /// is held until its sender's earlier rounds arrive. A retransmission
    /// is ignored; a different message for the same sender and round is
    /// equivocation and aborts the session. Once this core has sent its
    /// share-round message and holds every other party's, it is prepared.
    fn accept_relayed(&self, session: &mut NetworkSession, message: PeerMessage, aborted: &mut u64) -> OicResult<()> {
        if !(cggmp24_wire::ROUND_1A..=cggmp24_wire::ROUND_3).contains(&message.round) || cggmp24_wire::is_p2p_round(message.round) != message.to.is_some() {
            return Err(rejected(ErrorCode::InvalidRequest));
        }
        let identity = (message.from.clone(), message.round);
        let hash = sha256(message.payload.as_slice());
        if let Some(previous) = session.received.get(&identity) {
            if *previous == hash {
                return Ok(());
            }
            let id = message.session_id.clone();
            self.abort_session(&id, session, aborted, "equivocation")?;
            return Err(rejected(ErrorCode::SessionRejected));
        }
        if session.outcome.is_some() {
            return Ok(());
        }
        session.received.insert(identity.clone(), hash);
        session.held.insert(identity, message);
        loop {
            let ready = session.held.keys().find(|(from, round)| *round == session.next_round.get(from).copied().unwrap_or(cggmp24_wire::ROUND_1A)).cloned();
            let Some(key) = ready else { break };
            let message = session.held.remove(&key).ok_or_else(|| rejected(ErrorCode::Internal))?;
            session.next_round.insert(key.0, key.1 + 1);
            match self.signer.receive(&message.session_id, &message)? {
                ProtocolStep::Send(messages) => self.relay_out(session, messages)?,
                step => Self::outcome(session, step)?,
            }
        }
        let me = &self.signer.identity().participant_id;
        let others_ready = session.participants.iter().filter(|p| *p != me).all(|p| session.next_round.get(p).is_some_and(|r| *r > cggmp24_wire::ROUND_3));
        if session.sent_share_round && others_ready {
            session.buffered_package = true;
        }
        Ok(())
    }

    /// The `ToUser` reply of a relayed session: its queued messages for the
    /// user, in order, up to `MAX_TO_USER_BYTES` of payload (at least one),
    /// and whether it is prepared with nothing left queued.
    fn to_user(session: &mut NetworkSession) -> SessionResult {
        let mut messages = Vec::new();
        let mut bytes = 0;
        while let Some(next) = session.to_user.front() {
            if !messages.is_empty() && bytes + next.payload.0.len() > MAX_TO_USER_BYTES {
                break;
            }
            bytes += next.payload.0.len();
            let Some(m) = session.to_user.pop_front() else { break };
            messages.push(RelayedMessage { round: m.round, sequence: m.sequence, to: m.to, payload: m.payload });
        }
        SessionResult::ToUser { messages, prepared: session.buffered_package && session.to_user.is_empty() }
    }

    /// The FROST commitments inside a round-1 message of `protocol`.
    fn commitment(protocol: &str, message: &PeerMessage) -> OicResult<Bytes> {
        let commitments = match protocol {
            frost_ed25519::user_share::USER_PROTOCOL_VERSION => frost_ed25519::user_share::user_round1_commitments(message),
            frost_taproot::user_share::USER_PROTOCOL_VERSION => frost_taproot::user_share::user_round1_commitments(message),
            _ => return Ok(message.payload.clone()),
        };
        commitments.map_err(|_| rejected(ErrorCode::InvalidRequest))
    }

    /// The FROST round-2 signing package of `session`, from every party's
    /// round-1 commitments, built by the key's backend.
    fn signing_package(session: &NetworkSession) -> OicResult<Bytes> {
        let pairs = session.participants.iter().map(|p| (p.clone(), session.commitments[p].clone())).collect::<Vec<_>>();
        let message = session.payload.message_or_digest.as_slice();
        match session.backend.as_str() {
            frost_ed25519::BACKEND_ID => frost_ed25519::build_signing_package(&pairs, message),
            frost_taproot::BACKEND_ID => frost_taproot::build_signing_package(&pairs, message),
            _ => Err(rejected(ErrorCode::UnsupportedCapability)),
        }
    }

    fn outcome(session: &mut NetworkSession, step: ProtocolStep) -> OicResult<()> {
        match step {
            ProtocolStep::Waiting => {}
            ProtocolStep::Share(bytes) => session.outcome = Some(SessionResult::Share(bytes)),
            ProtocolStep::Complete(signature) => session.outcome = Some(SessionResult::Complete(signature)),
            ProtocolStep::Aborted(_) => session.outcome = Some(SessionResult::Aborted),
            ProtocolStep::Send(_) => return Err(rejected(ErrorCode::UnsupportedCapability)),
        }
        Ok(())
    }

    /// Transport origin and participant signature must both match. Duplicate
    /// retransmissions are harmless; equivocation at an accepted round aborts.
    pub fn deliver(&self, from: &NodeId, frame: &[u8]) -> OicResult<()> {
        if !self.config.roster.allows(20, from, &self.config.node_id) {
            return Err(rejected(ErrorCode::PeerNotAdmitted));
        }
        let signed = SignedPeerMessage::decode_point_to_point(frame, self.scope.roster_epoch, FrameKind::MpcSign, MAX_BODY_LEN)
            .map_err(|_| rejected(ErrorCode::InvalidRequest))?;
        let origin = self.config.roster.node(from).ok_or_else(|| rejected(ErrorCode::PeerNotAdmitted))?;
        let key = origin.participant_keys.get(signed.sender()).ok_or_else(|| rejected(ErrorCode::PeerNotAdmitted))?;
        let key = VerifyingKey::from_bytes(key.bytes.as_slice().try_into().map_err(|_| rejected(ErrorCode::InvalidSignature))?)
            .map_err(|_| rejected(ErrorCode::InvalidSignature))?;
        let mut guard = self.state.lock();
        let state = &mut *guard;
        if state.halt.halted {
            return Err(rejected(ErrorCode::NodeHalted));
        }
        let session = state.sessions.get_mut(signed.session_id()).ok_or_else(|| rejected(ErrorCode::NotFound))?;
        self.check_deadline(signed.session_id(), session, &mut state.sessions_aborted)?;
        let relayed = session.relayed();
        let rounds = if relayed { cggmp24_wire::ROUND_1A..=cggmp24_wire::ROUND_3 } else { 1..=2 };
        if !session.participants.contains(signed.sender()) || !rounds.contains(&signed.round()) {
            return Err(rejected(ErrorCode::PeerNotAdmitted));
        }
        let expected = ExpectedPeerMessage {
            scope: self.scope.clone(),
            session_id: signed.session_id().clone(),
            key_id: session.key_id.clone(),
            key_epoch: session.key_epoch,
            from: signed.sender().clone(),
            from_generation: origin.signer_instance_generation,
            to: self.signer.identity().participant_id.clone(),
            round: signed.round(),
            // cggmp24 numbers every message a sender emits and checks the
            // order itself; FROST sends one message per round.
            sequence: if relayed { signed.sequence() } else { signed.round() as u64 },
            protocol_version: session.protocol.into(),
        };
        let message = signed.verify(&expected, &key).map_err(|_| rejected(ErrorCode::InvalidSignature))?;
        if relayed {
            // A broadcast was signed for the network to this core alone;
            // the sender's identity signature inside covers `to: None`.
            let mut message = message.clone();
            if !cggmp24_wire::is_p2p_round(message.round) {
                message.to = None;
            }
            return self.accept_relayed(session, message, &mut state.sessions_aborted);
        }
        let identity = (message.from.clone(), message.round);
        let hash = sha256(message.payload.as_slice());
        if let Some(previous) = session.received.get(&identity) {
            if *previous == hash {
                return Ok(());
            }
            self.abort_session(&message.session_id, session, &mut state.sessions_aborted, "equivocation")?;
            return Err(rejected(ErrorCode::SessionRejected));
        }
        if session.outcome.is_some() {
            return Ok(());
        }
        if message.round == 2 {
            if session.package.as_ref() != Some(&message.payload) {
                return Err(rejected(ErrorCode::StaleEvidence));
            }
            if !session.buffered_package {
                Self::outcome(session, self.signer.receive(&message.session_id, message)?)?;
                session.buffered_package = true;
            }
        } else {
            Self::outcome(session, self.signer.receive(&message.session_id, message)?)?;
            session.commitments.insert(message.from.clone(), Self::commitment(session.protocol, message)?);
        }
        session.received.insert(identity, hash);
        if session.package.is_none() && session.commitments.len() == session.participants.len() {
            let package = Self::signing_package(session)?;
            let outgoing = PeerMessage {
                session_id: message.session_id.clone(),
                key_id: session.key_id.clone(),
                key_epoch: session.key_epoch,
                from: self.signer.identity().participant_id.clone(),
                from_generation: self.signer.generation(),
                to: None,
                round: 2,
                sequence: 2,
                protocol_version: session.protocol.into(),
                payload: package.clone(),
            };
            self.fanout(session, outgoing)?;
            session.package = Some(package);
        }
        Ok(())
    }

    /// Idempotent retransmission source. Deadline and halt checks suppress stale
    /// frames, including after a participant has already produced its share.
    pub fn outbound_at(&self, offset: usize) -> Option<Outbound> {
        let mut guard = self.state.lock();
        let state = &mut *guard;
        if state.halt.halted {
            return None;
        }
        let now = self.clock.now();
        // Polling is also the independent timeout sweep. The signer retains its
        // replay tombstone; the bounded network cache can drop expired bodies.
        // An expired session is journaled as aborted before it is dropped; if
        // that append fails the node halts rather than lose the record.
        let mut journal_failed = false;
        let State { sessions, sessions_aborted, .. } = state;
        sessions.retain(|id, session| {
            if now < session.deadline {
                return true;
            }
            journal_failed |= self.abort_session(id, session, sessions_aborted, "deadline").is_err();
            false
        });
        // A widening trust change (such as a re-enrollment after a refresh)
        // goes in force once its expansion delay has passed.
        if journal_failed || (offset == 0 && !self.activate_due_trust_changes(now)) {
            state.halt.halted = true;
            return None;
        }
        // A ceremony is swept after its deadline; a running one is aborted
        // first so its round secrets are wiped. Its stored key, if any, stays.
        let expired: Vec<SigningSessionId> = state.ceremonies.iter().filter(|(_, c)| now >= c.deadline()).map(|(id, _)| id.clone()).collect();
        for id in expired {
            if let Some(mut ceremony) = state.ceremonies.remove(&id) {
                self.check_ceremony_deadline(&mut ceremony);
            }
        }
        let expired: Vec<SigningSessionId> = state.ecdsa_ceremonies.iter().filter(|(_, c)| now >= c.deadline()).map(|(id, _)| id.clone()).collect();
        for id in expired {
            if let Some(mut ceremony) = state.ecdsa_ceremonies.remove(&id) {
                self.check_ecdsa_deadline(&mut ceremony);
            }
        }
        // A cggmp24 ceremony waiting for primes starts once they are ready.
        if offset == 0 {
            self.retry_ecdsa_starts(&mut state.ecdsa_ceremonies);
        }
        state
            .sessions
            .values()
            .filter(|s| self.clock.now() < s.deadline)
            .flat_map(|s| s.outbound.iter())
            .chain(state.ceremonies.values().flat_map(|c| c.outbound.iter()))
            .chain(state.ecdsa_ceremonies.values().flat_map(|c| c.outbound.iter()))
            .nth(offset)
            .map(|m| Outbound { to: m.to.clone(), channel: m.channel, frame: m.frame.clone() })
    }
}
