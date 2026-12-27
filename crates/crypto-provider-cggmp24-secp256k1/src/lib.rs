//! # oic-crypto-provider-cggmp24-secp256k1
//!
//! **Not audited; never use with real funds.**
//!
//! [`Cggmp24Secp256k1Provider`] is one participant's instance of t-of-n
//! threshold ECDSA over secp256k1 for EVM transactions. It implements
//! [`CryptoProvider`] on top of the pinned `cggmp24` 0.7.0 crate
//! (LFDT-Lockness). Use it as the backend of an `oic_signer::Signer` for
//! keys with scheme `EcdsaSecp256k1Keccak256Prehashed` (EVM, from
//! [`Cggmp24Secp256k1Provider::new`]), `EcdsaSecp256k1Sha256dPrehashed`
//! (Bitcoin P2WPKH) or `EcdsaSecp256k1Sha256Prehashed` (Cosmos SDK
//! `SIGN_MODE_DIRECT`, the SHA-256 of the sign doc), both from
//! [`Cggmp24Secp256k1Provider::for_scheme`]; the coordinator moves its
//! messages with `oic_service_coordinator::Cggmp24Secp256k1Driver`. Every
//! scheme signs a caller-supplied 32-byte digest the same way; an instance
//! serves one scheme, so each scheme has its own key and key ceremony.
//!
//! ## Audit status
//!
//! cggmp24 0.7.0 has no published audit. Kudelski Security reviewed the
//! predecessor crate cggmp21 at commit `d2b8494a` (report dated
//! 2023-09-21), which predates cggmp21 0.1.0 and every cggmp24 release.
//! This crate and its use of cggmp24 have not been reviewed either. The
//! descriptor's `security_note` ([`SECURITY_NOTE`]) says so in operator
//! tooling.
//!
//! ## How to use it
//!
//! 1. **Create one instance per participant** with
//!    [`Cggmp24Secp256k1Provider::new`] (or [`Cggmp24Secp256k1Provider::with_os_rng`]):
//!    its participant id and a 32-byte sealing key for shares at rest.
//! 2. **Generate the key** with the per-participant calls
//!    [`Cggmp24Secp256k1Provider::dkg_start`] and
//!    [`Cggmp24Secp256k1Provider::dkg_receive`], delivering every
//!    [`CeremonyMessage`] to its recipient (`to == None` means every other
//!    participant). [`run_dkg`] does this for in-process instances. Each
//!    participant needs its own safe primes ([`Primes`]); generating them
//!    takes about a minute per party in a release build, so generate them
//!    ahead of time with `Primes::generate(&mut OsRng)`. The ceremony runs
//!    cggmp24's threshold key generation and its auxiliary-info generation
//!    (Paillier key and ring-Pedersen parameters with proofs) side by side.
//!    When both finish, the participant installs its share and returns the
//!    [`KeyDescriptor`] and its sealed share.
//! 3. **Load the share** in later processes with [`CryptoProvider::load_share`].
//! 4. **Sign** through `oic_signer::Signer`, which calls
//!    [`CryptoProvider::start_signing_session`], then
//!    [`CryptoProvider::advance_protocol`] for every peer message, and
//!    [`CryptoProvider::aggregate`] on one participant. The test
//!    `two_of_three_signs_for_every_pair` in `tests/cggmp_provider.rs`
//!    drives the calls directly.
//!
//! ## What it enforces
//!
//! * **Threshold:** no party ever holds the whole key. Exactly `t`
//!   participants sign (cggmp24 requires exactly `t`); fewer or more are
//!   refused before anything is allocated.
//! * **Message binding:** every participant derives the cggmp24 execution id
//!   from its own session: session id, key, signing set, and the 32-byte
//!   digest ([`wire::signing_execution_id`]). A participant given another
//!   digest computes another execution id, its peers' proofs fail, and the
//!   session aborts without a signature.
//! * **One-time state (§6.3):** each session allocates one ledger record. The
//!   record is consumed, bound to `SHA-256(digest)`, before the first
//!   round-3 message reaches the protocol, because the last round-3 message
//!   makes the protocol compute the partial signature. A session never signs
//!   twice; a retry needs a new session and fresh nonces.
//! * **Release gating:** the descriptor's `share_producing_round` is
//!   [`wire::ROUND_3`], so the signer withholds round-3 messages until the
//!   authority's release receipt arrives.
//! * **Native result:** [`CryptoProvider::aggregate`] returns 65 bytes
//!   `r ‖ s ‖ recid` with low `s`, verified with `k256` against the key, the
//!   format the EVM adapter and the dev backend use. For
//!   `EcdsaSecp256k1Sha256dPrehashed` (Bitcoin P2WPKH) and
//!   `EcdsaSecp256k1Sha256Prehashed` (Cosmos SDK) it returns the 64 bytes
//!   `r ‖ s` with low `s`, because neither chain carries a recovery id: the
//!   Bitcoin adapter DER-encodes them into the witness and a Cosmos `TxRaw`
//!   carries them as they are ([`signature_len`]).
//!
//! ## What it does not do
//!
//! * No trusted dealer (`generate_distributed_key` is refused), no share
//!   refresh, no recover/replace: cggmp24 0.7.0 has no key refresh, and
//!   its `key_refresh` module only regenerates auxiliary info.
//! * Only partial identifiable abort. cggmp24 0.7.0 does not implement
//!   identifiable abort; this crate adds what public data allows (see
//!   [`attribution`]). Every round message and partial signature is signed
//!   with the sender's identity key ([`Cggmp24Secp256k1Provider::set_identity_key`],
//!   [`wire::seal_round`]); a bad partial signature fails `aggregate` with
//!   `MisbehavingParticipant` naming its sender, and a failed round-1-3
//!   proof names the party cggmp24 blames. A round-3 `delta_j`/`S_j`
//!   inconsistent with the sender's secrets ("Delta != G * delta") still
//!   names nobody: that needs proofs cggmp24 0.7.0 does not have.
//! * No transport: p2p messages, including key-generation shares, must travel
//!   over mutually authenticated, encrypted channels, and broadcasts over an
//!   authenticated channel (§6.4). cggmp24 adds its own reliability check
//!   for broadcast rounds.
//! * Secrets in memory: cggmp24's `num-bigint` Paillier primes are not
//!   zeroized on drop; the secret scalar share is. Shares at rest are sealed
//!   with ChaCha20-Poly1305 (`seal`).
//! * Each protocol run occupies one thread (see `worker`), kept after the
//!   share is released so this instance can aggregate. At most
//!   [`MAX_LIVE_SESSIONS`] sessions hold a thread: starting one more aborts
//!   the oldest still running, or drops the oldest released session's
//!   thread, after which that session can no longer aggregate here. Ended
//!   sessions without a thread are kept up to [`MAX_TERMINAL_SESSIONS`],
//!   oldest dropped first.
//!
//! ## Wire contract
//!
//! * `protocol_version` = [`PROTOCOL_VERSION`].
//! * `round` = [`wire::signing_round`] of the payload's message; rounds
//!   [`wire::ROUND_1B`] and [`wire::ROUND_2`] are point to point (`to` set),
//!   the others broadcast (`to == None`). The provider refuses any mismatch.
//! * Round [`wire::ROUND_4`] never crosses `advance_protocol`: it is the
//!   participant's [`ProtocolStep::Share`], the 32-byte big-endian partial
//!   signature `sigma_i`.
//! * `sequence` strictly increases per sender within a session, and
//!   `from_generation` must be at least the roster generation set with
//!   [`Cggmp24Secp256k1Provider::set_roster_generation`].
//! * Participant index at key generation = position in
//!   `KeyDescriptor::participants`; index while signing = position in the
//!   session's participant list (envelope order).

pub mod attribution;
pub mod refresh;
mod seal;
pub mod user_share;
mod user_state;
pub mod wire;
mod worker;

pub use user_state::{USER_STATE_FORMAT, USER_STATE_PURPOSE};

use cggmp24::generic_ec::Scalar;
use cggmp24::key_share::{AnyKeyShare, AuxInfo, IncompleteKeyShare};
use cggmp24::round_based::{Incoming, MessageDestination, MessageType, Outgoing};
use cggmp24::signing::msg::{Msg as SignMsg, MsgRound4};
use cggmp24::{ExecutionId, KeyShare, PartialSignature, PrehashedDataToSign, Signature};
use k256::ecdsa::{RecoveryId, Signature as EcdsaSignature, VerifyingKey as EcdsaVerifyingKey};
use oic_canonical_encoding::{canonical_bytes, from_canonical_bytes, sha256};
use oic_crypto_provider::*;
use oic_domain_types::*;
use parking_lot::Mutex;
use rand_chacha::ChaCha20Rng;
use rand_core::{CryptoRngCore, OsRng, SeedableRng};
use seal::{SealContext, SealingKey};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::sync::Arc;
use ed25519_dalek::{SigningKey as IdentityKey, VerifyingKey as IdentityPublicKey};
use wire::{CeremonyPhase, Curve, KeygenMsg, Level, RoundHeader, SigningMsg, Suite};
use worker::{Progress, Worker};
use zeroize::{Zeroize, Zeroizing};

pub use wire::Primes;

/// `KeyDescriptor::backend_id` and `BackendDescriptor::backend_id` of this backend.
pub const BACKEND_ID: &str = "cggmp24-secp256k1";
/// `PeerMessage.protocol_version` of every signing round.
pub const PROTOCOL_VERSION: &str = "cggmp24-secp256k1/1";
/// Pinned upstream crate versions (as resolved in the workspace `Cargo.lock`).
pub const PINNED_VERSIONS: &str = "cggmp24=0.7.0;cggmp24-keygen=0.7.0;key-share=0.7.1;paillier-zk=0.7.0;fast-paillier=0.4.0;\
generic-ec=0.5.2;round-based=0.4.3;k256=0.13.4;chacha20poly1305=0.10.1";
/// Largest key ceremony this backend accepts (`n`).
pub const MAX_PARTICIPANTS: u16 = 16;
/// Smallest threshold this backend accepts (`t`); cggmp24 requires `t >= 2`.
pub const MIN_THRESHOLD: u16 = 2;
/// Label every operator surface shows for this backend.
pub const AUDIT_LABEL: &str = "not audited; never use with real funds";
/// `BackendDescriptor::security_note`: the audit label, upstream audit
/// status, and what the backend does not support.
pub const SECURITY_NOTE: &str = "NOT AUDITED; NEVER USE WITH REAL FUNDS. Threshold secp256k1 ECDSA via cggmp24 0.7.0 \
(LFDT-Lockness, num-bigint backend). cggmp24 has no published audit: Kudelski's 2023-09-21 report covered cggmp21 commit \
d2b8494a, before cggmp21 0.1.0. Exactly t signers per session; no trusted dealer. Share refresh and lost-share repair are a Feldman-checked reshare at a \
higher epoch (this repository's construction, awaiting specialist review). \
Identifiable abort is partial: bad partial signatures and failed round proofs are attributed through identity-signed \
round messages, a bad round-3 delta is not. Requires authenticated broadcast and encrypted point-to-point transport.";
/// Format tag inside a sealed share's plaintext.
pub const SHARE_FORMAT: &str = "oic-cggmp24-secp256k1-share/v1";
/// The secp256k1 prehashed schemes an instance can be created for.
pub const SCHEMES: [SchemeId; 3] =
    [SchemeId::EcdsaSecp256k1Keccak256Prehashed, SchemeId::EcdsaSecp256k1Sha256dPrehashed, SchemeId::EcdsaSecp256k1Sha256Prehashed];

/// Length of this backend's signature for `scheme`: 64 bytes `r ‖ s` for
/// `EcdsaSecp256k1Sha256dPrehashed` (Bitcoin) and
/// `EcdsaSecp256k1Sha256Prehashed` (Cosmos), whose transactions carry no
/// recovery id; 65 bytes `r ‖ s ‖ recid` for EVM.
///
/// Verify: `cargo test -p oic-crypto-provider-cggmp24-secp256k1 sha256`
pub fn signature_len(scheme: SchemeId) -> usize {
    if scheme == SchemeId::EcdsaSecp256k1Keccak256Prehashed { 65 } else { 64 }
}

/// Signing sessions that may hold a protocol thread at once (see the crate docs).
pub const MAX_LIVE_SESSIONS: usize = 64;

/// Ended signing sessions without a protocol thread (aborted, aggregated, or
/// released and then evicted from its thread) an instance keeps; with the
/// [`MAX_LIVE_SESSIONS`] that hold a thread, this bounds the session map.
/// Starting a session past it drops the oldest of them (by start order):
/// `session_transcript` and `session_record_id` then answer `NotFound`, and
/// a replayed message for the session gets `NotFound` and no share. Its
/// one-time record stays consumed in the ledger. A session that can still
/// aggregate holds a thread and is never dropped. Test:
/// `terminal_sessions_are_bounded`.
pub const MAX_TERMINAL_SESSIONS: usize = 256;

fn not_found(detail: impl Into<String>) -> OicError {
    OicError::new(ErrorCode::NotFound, detail)
}

fn fresh_rng(rng: &Mutex<Box<dyn CryptoRngCore + Send>>) -> ChaCha20Rng {
    let mut seed = [0u8; 32];
    rng.lock().fill_bytes(&mut seed);
    let out = ChaCha20Rng::from_seed(seed);
    seed.zeroize();
    out
}

/// One key-generation message between ceremony participants.
///
/// Deliver it unchanged to `to`, or to every other ceremony participant when
/// `to` is `None`, and feed it to [`Cggmp24Secp256k1Provider::dkg_receive`].
/// Point-to-point key-generation payloads carry secret shares: send them
/// only over mutually authenticated, encrypted channels. `Debug` is
/// redacted and there is no `Serialize`, so a payload cannot be logged by
/// accident.
#[derive(Clone, PartialEq, Eq)]
pub struct CeremonyMessage {
    /// Ceremony key id and epoch; the receiver refuses any other.
    pub key_id: KeyId,
    /// Epoch of that key.
    pub key_epoch: Epoch,
    /// Which of the two protocols the payload belongs to.
    pub phase: CeremonyPhase,
    /// The sending participant (authenticated by the transport).
    pub from: ParticipantId,
    /// `None` = broadcast.
    pub to: Option<ParticipantId>,
    /// `serde_json` encoding of the cggmp24 message ([`wire::encode`]).
    pub payload: Bytes,
}

impl fmt::Debug for CeremonyMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CeremonyMessage([REDACTED])")
    }
}

/// What one participant produced while a key ceremony advanced.
///
/// Send every message in `outgoing`. `finished` is `Some` once this
/// participant holds its share: the key descriptor (identical at every
/// participant) and this participant's sealed share for storage.
pub struct DkgStep {
    /// Messages to deliver, in order.
    pub outgoing: Vec<CeremonyMessage>,
    /// The key descriptor and this participant's sealed share, once done.
    pub finished: Option<(KeyDescriptor, Bytes)>,
}

#[derive(Serialize, Deserialize)]
struct SharePlain {
    format: String,
    key_share: Bytes,
}

impl Drop for SharePlain {
    fn drop(&mut self) {
        self.key_share.0.zeroize();
    }
}

struct LoadedKey {
    descriptor: KeyDescriptor,
    share: Arc<KeyShare<Suite>>,
}

type SignWorker = Worker<SigningMsg, Signature<Suite>>;

#[derive(Clone, Debug, PartialEq, Eq)]
enum SessionState {
    Running,
    ShareReleased,
    Aggregated,
    Aborted(String),
}

struct Session {
    key_id: KeyId,
    key_epoch: Epoch,
    generation: Epoch,
    payload: NativeSigningPayload,
    public_key: PublicKey,
    /// Signing set in envelope order; position = cggmp24 signing index.
    participants: Vec<ParticipantId>,
    roster: BTreeMap<ParticipantId, Epoch>,
    record_id: String,
    consumed: bool,
    worker: Option<SignWorker>,
    seen: BTreeSet<(ParticipantId, u16)>,
    last_sequence: BTreeMap<ParticipantId, u64>,
    next_sequence: u64,
    next_incoming_id: u64,
    /// This participant's signed round-4 message (its `ProtocolStep::Share`).
    own_partial: Option<Bytes>,
    state: SessionState,
    /// Identity key that signs this participant's round messages.
    identity: IdentityKey,
    /// Identity public keys of the other signers, snapshotted at start.
    peer_keys: BTreeMap<ParticipantId, IdentityPublicKey>,
    /// Signed round-2 and round-3 messages this participant sent and
    /// accepted, the evidence [`attribution::partial_signature_culprits`] reads.
    transcript: Vec<PeerMessage>,
    /// [`PROTOCOL_VERSION`], or [`user_share::USER_PROTOCOL_VERSION`] in a
    /// user-party session.
    protocol_version: &'static str,
    /// Set in a validator's user-party session (see [`user_share`]).
    user: Option<user_share::UserSessionCtx>,
    /// Start order, set by [`launch`]; orders eviction of terminal sessions.
    started: u64,
}

impl Session {
    /// A running session with no thread yet, no one-time record, no roster
    /// floors, generation 0, and the validator protocol version.
    fn fresh(
        key_id: KeyId,
        key_epoch: Epoch,
        payload: NativeSigningPayload,
        public_key: PublicKey,
        participants: Vec<ParticipantId>,
        identity: IdentityKey,
        peer_keys: BTreeMap<ParticipantId, IdentityPublicKey>,
    ) -> Session {
        Session {
            key_id,
            key_epoch,
            generation: Epoch(0),
            payload,
            public_key,
            participants,
            roster: BTreeMap::new(),
            record_id: String::new(),
            consumed: false,
            worker: None,
            seen: BTreeSet::new(),
            last_sequence: BTreeMap::new(),
            next_sequence: 0,
            next_incoming_id: 0,
            own_partial: None,
            state: SessionState::Running,
            identity,
            peer_keys,
            transcript: Vec::new(),
            protocol_version: PROTOCOL_VERSION,
            user: None,
            started: 0,
        }
    }

    fn abort(&mut self, reason: String) {
        self.worker = None;
        self.state = SessionState::Aborted(reason);
    }

    fn index_of(&self, p: &ParticipantId) -> Option<u16> {
        self.participants.iter().position(|q| q == p).and_then(|i| u16::try_from(i).ok())
    }

    fn peer_message(&mut self, me: &ParticipantId, session_id: &SigningSessionId, out: Outgoing<SigningMsg>) -> OicResult<PeerMessage> {
        let to = match out.recipient {
            MessageDestination::AllParties => None,
            MessageDestination::OneParty(j) => {
                Some(self.participants.get(usize::from(j)).cloned().ok_or_else(|| OicError::internal("cggmp24 addressed an unknown signer"))?)
            }
        };
        let round = wire::signing_round(&out.msg);
        let header = RoundHeader { session_id, key_id: &self.key_id, key_epoch: self.key_epoch, from: me, to: to.as_ref(), round };
        let payload = wire::seal_round(&self.identity, &header, wire::encode(&out.msg)?.as_slice())?;
        self.next_sequence += 1;
        let m = PeerMessage {
            session_id: session_id.clone(),
            key_id: self.key_id.clone(),
            key_epoch: self.key_epoch,
            from: me.clone(),
            from_generation: self.generation,
            to,
            round,
            sequence: self.next_sequence,
            protocol_version: self.protocol_version.into(),
            payload,
        };
        if round == wire::ROUND_2 || round == wire::ROUND_3 {
            self.transcript.push(m.clone());
        }
        Ok(m)
    }

    /// Turn protocol progress into the step the caller sees.
    fn step(&mut self, me: &ParticipantId, session_id: &SigningSessionId, p: Progress<SigningMsg, Signature<Suite>>) -> OicResult<ProtocolStep> {
        let mut msgs = Vec::new();
        let mut partial = None;
        for out in p.outgoing {
            match out.msg {
                SignMsg::Round4(MsgRound4 { partial_sig }) => partial = Some(partial_sig.sigma.to_be_bytes()),
                _ => msgs.push(self.peer_message(me, session_id, out)?),
            }
        }
        if let Some(Err(failure)) = p.output {
            let reason = format!("cggmp24 signing failed: {failure}");
            self.abort(reason.clone());
            // Every message cggmp24 saw carried a verified identity
            // signature, so its blame names who signed the bad message.
            let culprits: Vec<ParticipantId> = failure.blamed.iter().filter_map(|j| self.participants.get(usize::from(*j)).cloned()).collect();
            if culprits.is_empty() {
                return Ok(ProtocolStep::Aborted(reason));
            }
            let names: Vec<&str> = culprits.iter().map(|p| p.as_str()).collect();
            return Err(OicError::misbehaving(culprits.clone(), format!("{reason}; cggmp24 blames the signed message of {}", names.join(", "))));
        }
        if let Some(sigma) = partial {
            if !self.consumed || !msgs.is_empty() {
                self.abort("partial signature without a consumed one-time record".into());
                return Err(OicError::internal("cggmp24 produced a partial signature out of order; session aborted"));
            }
            let header = RoundHeader { session_id, key_id: &self.key_id, key_epoch: self.key_epoch, from: me, to: None, round: wire::ROUND_4 };
            let own = wire::seal_round(&self.identity, &header, sigma.as_ref())?;
            self.own_partial = Some(own.clone());
            self.state = SessionState::ShareReleased;
            return Ok(ProtocolStep::Share(own));
        }
        Ok(if msgs.is_empty() { ProtocolStep::Waiting } else { ProtocolStep::Send(msgs) })
    }

    /// Check and feed one peer message (see
    /// [`CryptoProvider::advance_protocol`] for the checks). `gate` runs once,
    /// before the first round-3 message reaches the protocol; if it fails the
    /// session aborts and its error is returned.
    fn advance(
        &mut self,
        me: &ParticipantId,
        session_id: &SigningSessionId,
        message: &PeerMessage,
        gate: &mut dyn FnMut(&Session) -> OicResult<()>,
    ) -> OicResult<ProtocolStep> {
        match &self.state {
            SessionState::Running => {}
            SessionState::ShareReleased | SessionState::Aggregated => {
                return Ok(ProtocolStep::Aborted("session already released its partial signature; its nonce is used".into()))
            }
            SessionState::Aborted(r) => return Ok(ProtocolStep::Aborted(format!("session aborted: {r}"))),
        }
        if message.session_id != *session_id || message.key_id != self.key_id || message.key_epoch != self.key_epoch {
            return Err(OicError::scope("peer message session/key/epoch does not match the session"));
        }
        if message.protocol_version != self.protocol_version {
            return Err(OicError::invalid_request(format!("protocol_version must be {}", self.protocol_version)));
        }
        if message.from == *me {
            return Err(OicError::scope("peer message claims to be from this participant"));
        }
        let sender = self.index_of(&message.from).ok_or_else(|| OicError::scope(format!("{} is not in this signing set", message.from)))?;
        if message.round == wire::ROUND_4 {
            return Err(OicError::invalid_request("round-4 partial signatures are combined by aggregate, not fed to the protocol"));
        }
        let p2p = wire::is_p2p_round(message.round);
        match (&message.to, p2p) {
            (Some(to), true) if to == me => {}
            (None, false) => {}
            _ => return Err(OicError::scope(format!("round {} message has the wrong addressing for this participant", message.round))),
        }
        let floor = self.roster.get(&message.from).copied().unwrap_or_default();
        if message.from_generation < floor {
            return Err(OicError::scope(format!("message from {} has stale generation {} below roster generation {floor}", message.from, message.from_generation)));
        }
        if let Some(last) = self.last_sequence.get(&message.from) {
            if message.sequence <= *last {
                return Err(OicError::resource_conflict(format!("non-monotonic sequence {} from {} (last {last})", message.sequence, message.from)));
            }
        }
        if self.seen.contains(&(message.from.clone(), message.round)) {
            return Err(OicError::resource_conflict(format!("duplicate round-{} message from {}", message.round, message.from)));
        }
        let peer_key = self.peer_keys.get(&message.from).ok_or_else(|| OicError::internal("signing peer without a pinned identity key"))?;
        // Bytes without the sender's identity signature are dropped without
        // blame: anyone on the path could have made them.
        let inner = wire::open_round(peer_key, &RoundHeader::of(message), message.payload.as_slice())?;
        // From here the sender signed exactly these bytes for this round.
        let msg = match wire::decode::<SigningMsg>(inner.as_slice()) {
            Ok(msg) if wire::signing_round(&msg) == message.round => msg,
            _ => {
                let reason = format!("{} signed a round-{} payload that is not a round-{} message", message.from, message.round, message.round);
                self.abort(reason.clone());
                return Err(OicError::misbehaving(vec![message.from.clone()], reason));
            }
        };
        self.seen.insert((message.from.clone(), message.round));
        self.last_sequence.insert(message.from.clone(), message.sequence);
        if message.round == wire::ROUND_2 || message.round == wire::ROUND_3 {
            self.transcript.push(message.clone());
        }

        // §6.3: durable consumption precedes the input that yields the share.
        if message.round == wire::ROUND_3 && !self.consumed {
            if let Err(e) = gate(self) {
                self.abort(format!("share release refused: {}", e.detail));
                return Err(e);
            }
            self.consumed = true;
        }
        let id = self.next_incoming_id;
        self.next_incoming_id += 1;
        let msg_type = if p2p { MessageType::P2P } else { MessageType::Broadcast };
        let Some(worker) = self.worker.as_mut() else {
            self.abort("protocol thread missing".into());
            return Err(OicError::internal("session protocol thread missing"));
        };
        let progress = worker.feed(Incoming { id, sender, msg_type, msg });
        self.step(me, session_id, progress)
    }

    /// Combine partial signatures; see [`CryptoProvider::aggregate`].
    fn aggregate(&mut self, me: &ParticipantId, session_id: &SigningSessionId, shares: &[(ParticipantId, Bytes)]) -> OicResult<SignatureBytes> {
        if self.state != SessionState::ShareReleased {
            return Err(OicError::invalid_request(format!("session is {:?}; only a session that released its share here can aggregate", self.state)));
        }
        let own = self.own_partial.clone().ok_or_else(|| OicError::internal("released session without its partial"))?;
        let mut by_sender: BTreeMap<u16, &ParticipantId> = BTreeMap::new();
        for (p, bytes) in shares {
            let j = self.index_of(p).ok_or_else(|| OicError::scope(format!("share from {p}, who is not in the signing set")))?;
            if by_sender.insert(j, p).is_some() {
                return Err(OicError::invalid_request(format!("duplicate share from {p}")));
            }
            if p == me && *bytes != own {
                return Err(OicError::invalid_signature("the share given for this participant is not the one it produced"));
            }
        }
        if by_sender.len() != self.participants.len() {
            return Err(OicError::invalid_request(format!("need shares from all {} session signers, got {}", self.participants.len(), by_sender.len())));
        }
        let mut identities: BTreeMap<ParticipantId, [u8; 32]> = self.peer_keys.iter().map(|(p, k)| (p.clone(), k.to_bytes())).collect();
        identities.insert(me.clone(), self.identity.verifying_key().to_bytes());
        let session = attribution::SigningSession {
            session_id,
            key_id: &self.key_id,
            key_epoch: self.key_epoch,
            participants: &self.participants,
            digest: self.payload.message_or_digest.as_slice(),
        };
        let culprits = attribution::partial_signature_culprits(&session, &identities, &self.transcript, shares)?;
        if !culprits.is_empty() {
            let names: Vec<&str> = culprits.iter().map(|p| p.as_str()).collect();
            let reason = format!("partial signature from {} does not match its signed round-3 commitment; no signature produced", names.join(", "));
            self.abort(reason.clone());
            return Err(OicError::misbehaving(culprits, reason));
        }
        let my_index = self.index_of(me).ok_or_else(|| OicError::internal("this participant left the session"))?;
        let mut partials = Vec::new();
        for (p, bytes) in shares.iter().filter(|(p, _)| p != me) {
            let header = RoundHeader { session_id, key_id: &self.key_id, key_epoch: self.key_epoch, from: p, to: None, round: wire::ROUND_4 };
            let inner = wire::open_round(&self.peer_keys[p], &header, bytes.as_slice())?;
            let sigma = Scalar::from_be_bytes(inner.as_slice()).map_err(|_| OicError::internal(format!("share from {p} passed attribution but is not a scalar")))?;
            let j = self.index_of(p).ok_or_else(|| OicError::internal("signer left the session"))?;
            debug_assert_ne!(j, my_index);
            partials.push((j, sigma));
        }
        let Some(mut worker) = self.worker.take() else {
            return Err(OicError::invalid_request("this session's protocol thread was evicted; aggregate on another signing participant"));
        };
        let mut output = None;
        for (j, sigma) in partials {
            let id = self.next_incoming_id;
            self.next_incoming_id += 1;
            let msg = SignMsg::Round4(MsgRound4 { partial_sig: PartialSignature { sigma } });
            let p = worker.feed(Incoming { id, sender: j, msg_type: MessageType::Broadcast, msg });
            if p.output.is_some() {
                output = p.output;
                break;
            }
        }
        let sig = match output {
            Some(Ok(sig)) => sig,
            other => {
                let reason = match other {
                    Some(Err(e)) => format!("partial signatures do not combine into a valid signature ({e}); no signature produced"),
                    _ => "cggmp24 did not finish after every partial signature".into(),
                };
                self.abort(reason.clone());
                return Err(OicError::invalid_signature(reason));
            }
        };
        self.state = SessionState::Aggregated;
        let out = native_signature(&self.public_key, self.payload.message_or_digest.as_slice(), &sig)?;
        verify_native(&self.public_key, self.payload.message_or_digest.as_slice(), &out)?;
        Ok(out)
    }
}

/// Start one cggmp24 signing run on its own thread: party `i` of the signing
/// set, `indexes` the parties' positions in `share`, signing `digest`.
fn spawn_signing(eid: Hash32, i: u16, indexes: Vec<u16>, share: Arc<KeyShare<Suite>>, digest: [u8; 32], mut rng: ChaCha20Rng) -> OicResult<SignWorker> {
    Worker::spawn("cggmp24-sign", move |driver| {
        let eid = ExecutionId::new(&eid.0);
        let data = PrehashedDataToSign::<Suite>::from_scalar(Scalar::from_be_bytes_mod_order(digest));
        driver.run(cggmp24::signing(eid, i, &indexes, &share).sign_sync(&mut rng, &data));
    })
}

/// Register `session_id` as holding a thread and stop the oldest threads
/// beyond [`MAX_LIVE_SESSIONS`]: a running session is aborted, a released one
/// only loses the ability to aggregate here.
fn admit_live(live: &Mutex<VecDeque<SigningSessionId>>, sessions: &mut BTreeMap<SigningSessionId, Session>, session_id: &SigningSessionId) {
    let mut live = live.lock();
    live.retain(|id| sessions.get(id).is_some_and(|s| s.worker.is_some()));
    live.push_back(session_id.clone());
    while live.len() > MAX_LIVE_SESSIONS {
        if let Some(s) = live.pop_front().and_then(|old| sessions.get_mut(&old)) {
            match s.state {
                SessionState::Running => s.abort(format!("evicted: more than {MAX_LIVE_SESSIONS} live sessions")),
                _ => s.worker = None,
            }
        }
    }
}

/// Start order of signing sessions, oldest first.
static SESSION_STARTS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Drop the oldest sessions without a protocol thread beyond
/// [`MAX_TERMINAL_SESSIONS`]. A running session always holds its thread
/// (losing it aborts the session), so only ended sessions are dropped.
fn reclaim_terminal_sessions(sessions: &mut BTreeMap<SigningSessionId, Session>) {
    if sessions.len() <= MAX_TERMINAL_SESSIONS {
        return;
    }
    let mut terminal: Vec<(u64, &SigningSessionId)> = sessions.iter().filter(|(_, s)| s.worker.is_none()).map(|(id, s)| (s.started, id)).collect();
    let Some(excess) = terminal.len().checked_sub(MAX_TERMINAL_SESSIONS).filter(|n| *n > 0) else {
        return;
    };
    terminal.sort_unstable();
    let evict: Vec<SigningSessionId> = terminal[..excess].iter().map(|(_, id)| (*id).clone()).collect();
    for id in evict {
        sessions.remove(&id);
    }
}

/// Spawn `s`'s signing thread (party `i`, `indexes` into `share`), run it
/// to its first messages, store the session and admit its thread.
#[allow(clippy::too_many_arguments)]
fn launch(
    me: &ParticipantId,
    rng: &Mutex<Box<dyn CryptoRngCore + Send>>,
    live: &Mutex<VecDeque<SigningSessionId>>,
    sessions: &mut BTreeMap<SigningSessionId, Session>,
    session_id: &SigningSessionId,
    mut s: Session,
    eid: Hash32,
    i: u16,
    indexes: Vec<u16>,
    share: Arc<KeyShare<Suite>>,
    digest: [u8; 32],
) -> OicResult<ProtocolStep> {
    let mut worker = spawn_signing(eid, i, indexes, share, digest, fresh_rng(rng))?;
    let first = worker.start();
    s.worker = Some(worker);
    let step = s.step(me, session_id, first);
    s.started = SESSION_STARTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    reclaim_terminal_sessions(sessions);
    sessions.insert(session_id.clone(), s);
    admit_live(live, sessions, session_id);
    step
}

/// Start only the aux phase of a ceremony whose key share `core` already
/// exists (a reshare), and register it so `dkg_receive` finishes it.
#[allow(clippy::too_many_arguments)]
fn start_aux_ceremony(
    provider: &Cggmp24Secp256k1Provider,
    ceremony: &KeygenCeremony,
    i: u16,
    core: IncompleteKeyShare<Curve>,
    users: Vec<(RootId, user_share::UserRecord)>,
    snapshot: Vec<user_share::UserState>,
    primes: Primes,
    stage: Option<Epoch>,
) -> OicResult<Vec<CeremonyMessage>> {
    let n = ceremony.participants.len() as u16;
    let mut ceremonies = provider.ceremonies.lock();
    if ceremonies.contains_key(&ceremony.key_id) {
        return Err(OicError::resource_conflict(format!("a ceremony for {} is already running", ceremony.key_id)));
    }
    if provider.staged.lock().contains_key(&ceremony.key_id) {
        return Err(OicError::resource_conflict(format!("a refresh of {} is staged; install or abort it first", ceremony.key_id)));
    }
    // Checked under the ceremonies lock, which user changes also take, so
    // nothing changes between this check and the freeze below.
    provider.check_user_snapshot(&ceremony.key_id, &snapshot)?;
    let aux_eid = wire::ceremony_execution_id(CeremonyPhase::Aux, ceremony)?;
    let mut aux_rng = fresh_rng(&provider.rng);
    let mut aux = Worker::spawn("cggmp24-aux", move |driver| {
        let eid = ExecutionId::new(&aux_eid.0);
        driver.run(cggmp24::aux_info_gen(eid, i, n, primes).into_state_machine(&mut aux_rng));
    })?;
    let first = aux.start();
    let mut c = Ceremony { ceremony: ceremony.clone(), keygen: None, aux: Some(aux), incomplete: Some(core), aux_info: None, next_incoming_id: 0, users, reshare_snapshot: Some(snapshot), stage };
    let mut out = Vec::new();
    provider.absorb_aux(&mut c, first, &mut out)?;
    ceremonies.insert(ceremony.key_id.clone(), c);
    Ok(out)
}

struct Ceremony {
    ceremony: KeygenCeremony,
    keygen: Option<Worker<KeygenMsg, IncompleteKeyShare<Curve>>>,
    aux: Option<Worker<wire::AuxMsg, AuxInfo<Level>>>,
    incomplete: Option<IncompleteKeyShare<Curve>>,
    aux_info: Option<AuxInfo<Level>>,
    next_incoming_id: u64,
    /// Per-user records a reshare installs when the ceremony finishes.
    users: Vec<(RootId, user_share::UserRecord)>,
    /// In a reshare, the old per-user state the deals reported. While it is
    /// set, user changes under this key are refused, and the records are
    /// installed only if this instance's state still equals it.
    reshare_snapshot: Option<Vec<user_share::UserState>>,
    /// In a refresh, the key epoch it re-shares: the finished step stages
    /// the output instead of installing it (see [`refresh`]).
    stage: Option<Epoch>,
}

/// One participant's cggmp24 threshold-ECDSA provider instance. See the
/// crate docs for the call sequence.
pub struct Cggmp24Secp256k1Provider {
    participant: ParticipantId,
    scheme: SchemeId,
    sealing: SealingKey,
    rng: Mutex<Box<dyn CryptoRngCore + Send>>,
    keys: Mutex<BTreeMap<KeyId, LoadedKey>>,
    sessions: Mutex<BTreeMap<SigningSessionId, Session>>,
    /// Sessions holding a protocol thread, oldest first.
    live: Mutex<VecDeque<SigningSessionId>>,
    roster: Mutex<BTreeMap<ParticipantId, Epoch>>,
    ceremonies: Mutex<BTreeMap<KeyId, Ceremony>>,
    identity: Mutex<Option<IdentityKey>>,
    peer_identities: Mutex<BTreeMap<ParticipantId, IdentityPublicKey>>,
    /// Super wallet users per network key (see [`user_share`]).
    users: Mutex<BTreeMap<(KeyId, RootId), user_share::UserRecord>>,
    /// Refresh outputs waiting for [`Self::install_refresh`] (see [`refresh`]).
    staged: Mutex<BTreeMap<KeyId, refresh::Staged>>,
    /// Per key, the newest epoch this instance installed and the hash of
    /// its share material: older epochs are retired, and other material at
    /// that epoch is refused.
    floors: Mutex<BTreeMap<KeyId, (Epoch, Hash32)>>,
    /// Sealed file the per-user state is written to (see [`Self::with_user_state`]).
    user_store: Mutex<Option<user_state::UserStateFile>>,
    /// Durable copy of the epochs in `floors` (see [`Self::with_epoch_floor`]).
    epoch_floor: Option<Arc<dyn oic_one_time_state_ledger::KeyEpochFloor>>,
}

impl Cggmp24Secp256k1Provider {
    /// Create the instance for `participant` with a 32-byte share-sealing
    /// key and an injectable CSPRNG. The CSPRNG seeds a fresh ChaCha20 RNG
    /// for every protocol run (key generation, auxiliary info, signing
    /// nonces) and the sealing nonces.
    ///
    /// The instance signs `EcdsaSecp256k1Keccak256Prehashed` (EVM); use
    /// [`Self::for_scheme`] for Bitcoin or Cosmos.
    pub fn new(participant: ParticipantId, sealing_key: [u8; 32], rng: Box<dyn CryptoRngCore + Send>) -> Self {
        Self::build(participant, SealingKey::new(sealing_key), rng)
    }

    /// [`Self::new`] with shares sealed by a key-protection backend, such as
    /// `oic_key_protection_pkcs11`'s token key, so the sealing key never
    /// enters this process. Shares it seals start with `OICSEAL2` and open
    /// only through the same backend. For the Bitcoin scheme, call
    /// [`Self::for_scheme_with_key_protection`].
    pub fn with_key_protection(participant: ParticipantId, sealing: Arc<dyn oic_at_rest::KeyProtection>, rng: Box<dyn CryptoRngCore + Send>) -> Self {
        Self::build(participant, SealingKey::protected(sealing), rng)
    }

    /// [`Self::for_scheme`] with shares sealed by a key-protection backend
    /// (see [`Self::with_key_protection`]).
    pub fn for_scheme_with_key_protection(
        scheme: SchemeId,
        participant: ParticipantId,
        sealing: Arc<dyn oic_at_rest::KeyProtection>,
        rng: Box<dyn CryptoRngCore + Send>,
    ) -> OicResult<Self> {
        if !SCHEMES.contains(&scheme) {
            return Err(OicError::unsupported(format!("{BACKEND_ID} signs {SCHEMES:?}, not {scheme:?}")));
        }
        Ok(Cggmp24Secp256k1Provider { scheme, ..Self::with_key_protection(participant, sealing, rng) })
    }

    fn build(participant: ParticipantId, sealing: SealingKey, rng: Box<dyn CryptoRngCore + Send>) -> Self {
        Cggmp24Secp256k1Provider {
            participant,
            scheme: SchemeId::EcdsaSecp256k1Keccak256Prehashed,
            sealing,
            rng: Mutex::new(rng),
            keys: Mutex::new(BTreeMap::new()),
            sessions: Mutex::new(BTreeMap::new()),
            live: Mutex::new(VecDeque::new()),
            roster: Mutex::new(BTreeMap::new()),
            ceremonies: Mutex::new(BTreeMap::new()),
            identity: Mutex::new(None),
            peer_identities: Mutex::new(BTreeMap::new()),
            users: Mutex::new(BTreeMap::new()),
            staged: Mutex::new(BTreeMap::new()),
            floors: Mutex::new(BTreeMap::new()),
            user_store: Mutex::new(None),
            epoch_floor: None,
        }
    }

    /// Keep the retired-epoch floor durably in `floor` as well as in
    /// memory (A33): every install (load, key ceremony, reshare or refresh)
    /// raises it before the share is installed, and an epoch below it is
    /// refused (`ResourceConflict`), also in a fresh process restored from
    /// a backup taken before a refresh. Put `floor` on storage that is not
    /// restored with the share store (see
    /// `oic_one_time_state_ledger::FileKeyEpochFloor`). A read or write
    /// failure refuses the install (`AuthorityUnavailable`). Test:
    /// `durable_floor_refuses_a_restored_old_share` (`--test refresh`).
    pub fn with_epoch_floor(mut self, floor: Arc<dyn oic_one_time_state_ledger::KeyEpochFloor>) -> Self {
        self.epoch_floor = Some(floor);
        self
    }

    /// The newest epoch of `key_id` this instance installed: the higher of
    /// the durable floor and the in-memory one; `Epoch(0)` when none was.
    /// A read failure of the durable floor is returned.
    pub fn installed_epoch_floor(&self, key_id: &KeyId) -> OicResult<Epoch> {
        let memory = self.floors.lock().get(key_id).map_or(Epoch(0), |(e, _)| *e);
        let durable = match &self.epoch_floor {
            Some(store) => store.load(key_id)?,
            None => Epoch(0),
        };
        Ok(memory.max(durable))
    }

    /// Refuse an epoch below the durable floor, then raise the floor to it.
    /// Called under the floors lock, after [`check_epoch_floor`].
    fn advance_durable_floor(&self, descriptor: &KeyDescriptor) -> OicResult<()> {
        let Some(store) = &self.epoch_floor else { return Ok(()) };
        // One step under the store's lock: another instance raising the
        // floor in between cannot let this lower epoch through.
        store.raise_to(&descriptor.key_id, descriptor.key_epoch)
    }

    /// [`Self::new`] for another secp256k1 prehashed scheme in [`SCHEMES`]:
    /// `EcdsaSecp256k1Keccak256Prehashed`, `EcdsaSecp256k1Sha256dPrehashed`
    /// or `EcdsaSecp256k1Sha256Prehashed`.
    /// Any other scheme is refused with `UnsupportedCapability`. Keys made by
    /// this instance carry `scheme`, and it loads and signs only such keys.
    /// The test `bitcoin_sha256d_key_signs_and_stays_separate` uses it.
    pub fn for_scheme(scheme: SchemeId, participant: ParticipantId, sealing_key: [u8; 32], rng: Box<dyn CryptoRngCore + Send>) -> OicResult<Self> {
        if !SCHEMES.contains(&scheme) {
            return Err(OicError::unsupported(format!("{BACKEND_ID} signs {SCHEMES:?}, not {scheme:?}")));
        }
        Ok(Cggmp24Secp256k1Provider { scheme, ..Self::new(participant, sealing_key, rng) })
    }

    /// [`Self::new`] with the operating-system CSPRNG.
    pub fn with_os_rng(participant: ParticipantId, sealing_key: [u8; 32]) -> Self {
        Self::new(participant, sealing_key, Box::new(OsRng))
    }

    /// The participant this instance speaks for.
    pub fn participant(&self) -> &ParticipantId {
        &self.participant
    }

    /// Set the Ed25519 identity key (from a 32-byte seed) that signs every
    /// signing-round message and partial signature this instance emits
    /// ([`wire::seal_round`]). Signing sessions refuse to start without it.
    ///
    /// Use the signer's long-term participant identity, the key its peers
    /// pin in the roster; publish [`Self::identity_public_key`] to them.
    /// The seed is wiped after use.
    pub fn set_identity_key(&self, mut seed: [u8; 32]) {
        *self.identity.lock() = Some(IdentityKey::from_bytes(&seed));
        seed.zeroize();
    }

    /// The identity public key for the roster; `UnsupportedCapability`
    /// before [`Self::set_identity_key`].
    pub fn identity_public_key(&self) -> OicResult<[u8; 32]> {
        self.identity.lock().as_ref().map(|k| k.verifying_key().to_bytes()).ok_or_else(|| OicError::unsupported("no identity key set"))
    }

    /// Pin a peer's identity public key. Sessions started afterwards refuse
    /// a signing set with a peer that has none, and refuse (`InvalidSignature`)
    /// any message from that peer not signed by this key. `InvalidRequest`
    /// for bytes that are not an Ed25519 public key.
    pub fn set_peer_identity(&self, participant: &ParticipantId, public_key: [u8; 32]) -> OicResult<()> {
        let key = IdentityPublicKey::from_bytes(&public_key).map_err(|_| OicError::invalid_request("invalid identity public key"))?;
        self.peer_identities.lock().insert(participant.clone(), key);
        Ok(())
    }

    /// Record a peer's current signer-instance generation (§6.3). Sessions
    /// started afterwards refuse that peer's messages from an older
    /// generation. Generations only move forward: a lower value is refused
    /// with `ResourceConflict`.
    pub fn set_roster_generation(&self, participant: &ParticipantId, generation: Epoch) -> OicResult<()> {
        let mut roster = self.roster.lock();
        let cur = roster.entry(participant.clone()).or_default();
        if generation < *cur {
            return Err(OicError::resource_conflict(format!(
                "roster generation for {participant} cannot move backwards from {cur} to {generation}"
            )));
        }
        *cur = generation;
        Ok(())
    }

    /// This instance's identity key and the pinned identity public key of
    /// every other member of `participants` (the user party included in a
    /// user session); `UnsupportedCapability` when either is missing.
    fn session_identities(&self, participants: &[ParticipantId]) -> OicResult<(IdentityKey, BTreeMap<ParticipantId, IdentityPublicKey>)> {
        let identity = self.identity.lock().clone().ok_or_else(|| OicError::unsupported("no identity key set; cggmp24 sessions sign every round message"))?;
        let known = self.peer_identities.lock();
        let peer_keys = participants
            .iter()
            .filter(|p| **p != self.participant)
            .map(|p| known.get(p).map(|k| (p.clone(), *k)).ok_or_else(|| OicError::unsupported(format!("no identity key pinned for {p}"))))
            .collect::<OicResult<_>>()?;
        Ok((identity, peer_keys))
    }

    /// The signed round-2 and round-3 messages a session sent and accepted,
    /// in order: the transcript [`attribution::partial_signature_culprits`]
    /// reads. Hand it to an auditor with the shares to let them recompute an
    /// attribution. `NotFound` for an unknown session.
    pub fn session_transcript(&self, session_id: &SigningSessionId) -> OicResult<Vec<PeerMessage>> {
        self.sessions.lock().get(session_id).map(|s| s.transcript.clone()).ok_or_else(|| not_found(format!("unknown session {session_id}")))
    }

    /// The one-time-state record id a session allocated; `NotFound` for an
    /// unknown session.
    pub fn session_record_id(&self, session_id: &SigningSessionId) -> OicResult<String> {
        self.sessions.lock().get(session_id).map(|s| s.record_id.clone()).ok_or_else(|| not_found(format!("unknown session {session_id}")))
    }

    /// Abort a session (for example after a coordinator timeout): its
    /// protocol thread stops and the session never produces a share
    /// afterwards. `NotFound` for an unknown session.
    pub fn abort_session(&self, session_id: &SigningSessionId, reason: &str) -> OicResult<()> {
        let mut sessions = self.sessions.lock();
        let s = sessions.get_mut(session_id).ok_or_else(|| not_found(format!("unknown session {session_id}")))?;
        s.abort(reason.to_string());
        Ok(())
    }

    /// Abort the key ceremony (key generation or reshare) running for
    /// `key_id` on this instance, for example after a member restarted or
    /// disappeared. The ceremony is dropped: its workers' inboxes close, so
    /// their threads exit, and its partial share, aux state and reshared
    /// user records are dropped. A reshare's freeze on rotations and
    /// registrations for the key ends, and the key and user records that
    /// were loaded before stay as they were. Start again with
    /// [`Self::dkg_start`] or [`Self::reshare_start`] (the execution ids
    /// depend on the key epoch, so use a new one). `NotFound` if no ceremony
    /// runs for `key_id`.
    pub fn ceremony_abort(&self, key_id: &KeyId) -> OicResult<()> {
        self.ceremonies.lock().remove(key_id).map(drop).ok_or_else(|| not_found(format!("no ceremony running for {key_id}")))
    }

    fn seal_ctx<'a>(&'a self, key_id: &'a KeyId, key_epoch: Epoch, participant: &'a ParticipantId) -> SealContext<'a> {
        SealContext { backend_id: BACKEND_ID, key_id, key_epoch, participant }
    }

    fn validate_ceremony(&self, ceremony: &KeygenCeremony) -> OicResult<u16> {
        check_topology(&self.capabilities(), ceremony.participants.len(), ceremony.threshold)?;
        let distinct: BTreeSet<&ParticipantId> = ceremony.participants.iter().collect();
        if distinct.len() != ceremony.participants.len() {
            return Err(OicError::invalid_request("ceremony participants contain duplicates"));
        }
        if ceremony.participants.iter().any(is_user_participant) {
            return Err(OicError::scope("a user party can never join a network key ceremony"));
        }
        let i = ceremony.participants.iter().position(|p| *p == self.participant).ok_or_else(|| OicError::scope("this participant is not in the ceremony"))?;
        u16::try_from(i).map_err(|_| OicError::invalid_request("too many participants"))
    }

    /// Refuse a key share that does not belong to this participant's slot of `descriptor`.
    pub(crate) fn check_share(&self, descriptor: &KeyDescriptor, share: &KeyShare<Suite>) -> OicResult<()> {
        let expected_i = descriptor.participants.iter().position(|p| *p == self.participant).ok_or_else(|| OicError::scope("this participant is not in the key"))?;
        if usize::from(share.core.i) != expected_i {
            return Err(OicError::scope("key share index does not match this participant's position in the descriptor"));
        }
        if usize::from(share.n()) != descriptor.participants.len() || share.min_signers() != descriptor.threshold || share.core.vss_setup.is_none() {
            return Err(OicError::scope("key share participant count or threshold does not match the descriptor"));
        }
        if public_key_of(self.scheme, share) != descriptor.public_key {
            return Err(OicError::scope("key share does not match the descriptor public key"));
        }
        Ok(())
    }

    /// Validate a completed key share against a descriptor and install it.
    ///
    /// Epoch binding: refuses (`ResourceConflict`) an epoch below the newest
    /// one this instance installed for the key, and other share material at
    /// that newest epoch (an exact reload is accepted). Installing a newer
    /// epoch aborts the key's open sessions of older epochs.
    fn install(&self, descriptor: &KeyDescriptor, share: KeyShare<Suite>) -> OicResult<()> {
        self.check_share(descriptor, &share)?;
        let material = share_material(&share)?;
        let mut floors = self.floors.lock();
        check_epoch_floor(&floors, descriptor, &material)?;
        self.advance_durable_floor(descriptor)?;
        self.install_locked(&mut floors, descriptor, share, material);
        Ok(())
    }

    /// [`Self::install`] for a fresh key ceremony: also refuses
    /// (`ResourceConflict`) when this instance loaded any share for the key
    /// ID since the ceremony started, or the durable floor already records
    /// it (another instance on the same floor loaded or created it), so the
    /// new key never replaces another.
    fn install_fresh(&self, descriptor: &KeyDescriptor, share: KeyShare<Suite>) -> OicResult<()> {
        self.check_share(descriptor, &share)?;
        let material = share_material(&share)?;
        let mut floors = self.floors.lock();
        if floors.contains_key(&descriptor.key_id) {
            return Err(OicError::resource_conflict(format!("key {} was loaded on this instance while its key ceremony ran; a new key needs a new key ID", descriptor.key_id)));
        }
        // Another instance on the same durable floor may have loaded the
        // key ID meanwhile: claiming it refuses any existing floor in the
        // same locked step as the write.
        if let Some(store) = &self.epoch_floor {
            store.claim(&descriptor.key_id, descriptor.key_epoch)?;
        }
        self.install_locked(&mut floors, descriptor, share, material);
        Ok(())
    }

    /// [`Self::install`] together with the per-user records the same change
    /// re-shared (a reshare or refresh): check the share and its epoch
    /// floor, seal and install `users`, then install the share, all under
    /// the floors lock, so a concurrent `load_share` cannot install a newer
    /// epoch in between and leave older user records beside it. A failure
    /// before the records are sealed installs nothing and leaves `users` as
    /// they were.
    pub(crate) fn install_with_users(&self, descriptor: &KeyDescriptor, share: KeyShare<Suite>, users: &mut Vec<(RootId, user_share::UserRecord)>) -> OicResult<()> {
        self.check_share(descriptor, &share)?;
        let material = share_material(&share)?;
        let mut floors = self.floors.lock();
        check_epoch_floor(&floors, descriptor, &material)?;
        // Raised before the user records are sealed: if that write fails,
        // the output stays staged and a retry (or a resume after a
        // restart) installs it at the floor epoch.
        self.advance_durable_floor(descriptor)?;
        self.install_users(&descriptor.key_id, users)?;
        self.install_locked(&mut floors, descriptor, share, material);
        Ok(())
    }

    /// Record the epoch floor, retire older sessions and load the share.
    /// The caller holds the floors lock and has checked the floor.
    fn install_locked(&self, floors: &mut BTreeMap<KeyId, (Epoch, Hash32)>, descriptor: &KeyDescriptor, share: KeyShare<Suite>, material: Hash32) {
        let key_id = &descriptor.key_id;
        floors.insert(key_id.clone(), (descriptor.key_epoch, material));
        // A newer epoch retires the older one: its open sessions end here.
        // The key is replaced under the sessions lock, and session starts
        // recheck the epoch under it (`require_loaded_epoch`), so no session
        // copied before this point registers afterwards.
        let mut sessions = self.sessions.lock();
        for s in sessions.values_mut().filter(|s| s.key_id == *key_id && s.key_epoch < descriptor.key_epoch) {
            s.abort(format!("key {key_id} moved to epoch {}", descriptor.key_epoch.0));
        }
        self.keys.lock().insert(key_id.clone(), LoadedKey { descriptor: descriptor.clone(), share: Arc::new(share) });
    }

    /// Refuse (`ResourceConflict`) a session start whose copied key epoch is
    /// no longer the loaded one. Call it holding the sessions lock, which
    /// [`Self::install`] and `erase_key` also hold while they change keys.
    pub(crate) fn require_loaded_epoch(&self, key_id: &KeyId, epoch: Epoch) -> OicResult<()> {
        match self.keys.lock().get(key_id) {
            Some(k) if k.descriptor.key_epoch == epoch => Ok(()),
            _ => Err(OicError::resource_conflict(format!("key {key_id} left epoch {} while the session started", epoch.0))),
        }
    }

    // -----------------------------------------------------------------------
    // Key generation (per participant)
    // -----------------------------------------------------------------------

    /// Refuse (`ResourceConflict`) a fresh key generation under a key ID
    /// this instance already holds: a loaded or staged share, per-user
    /// records, or a durable epoch floor. A new key needs a new key ID; the
    /// existing key changes epoch only by refresh or reshare, which carry
    /// its user records. Reusing the ID would raise the floor (retiring the
    /// old share) for a different key and drop the old key's user records.
    fn refuse_key_id_reuse(&self, key_id: &KeyId) -> OicResult<()> {
        // One lock at a time: `install_refresh` takes `staged` before
        // `floors`, so holding `floors` while taking `staged` could deadlock.
        let staged = self.staged.lock().contains_key(key_id);
        let loaded = self.floors.lock().contains_key(key_id);
        let users = self.users.lock().keys().any(|(k, _)| k == key_id);
        let held = staged || loaded || users;
        let durable = match &self.epoch_floor {
            Some(store) => store.load(key_id)? > Epoch(0),
            None => false,
        };
        if held || durable {
            return Err(OicError::resource_conflict(format!("key {key_id} already exists on this instance; a new key needs a new key ID")));
        }
        Ok(())
    }

    /// Start this participant's part of a key ceremony and return its first
    /// messages.
    ///
    /// `primes` are this participant's own pregenerated safe primes; they
    /// become its Paillier key and ring-Pedersen modulus. Refuses
    /// (`UnsupportedCapability`) a topology outside 2 ≤ t ≤ n ≤ 16,
    /// (`ScopeMismatch`) a ceremony without this participant, (`InvalidRequest`)
    /// duplicate participants, and (`ResourceConflict`) a second ceremony
    /// for the same key id while one runs or for a key id this instance
    /// already holds ([`Self::refuse_key_id_reuse`]). The cggmp24 execution
    /// ids come from [`wire::ceremony_execution_id`], so retry a failed
    /// ceremony with a new `key_id` or `key_epoch`.
    pub fn dkg_start(&self, ceremony: &KeygenCeremony, primes: Primes) -> OicResult<Vec<CeremonyMessage>> {
        let i = self.validate_ceremony(ceremony)?;
        let n = ceremony.participants.len() as u16;
        let t = ceremony.threshold;
        // Under `ceremonies`, which a finishing ceremony holds while it
        // installs its key, so another ceremony cannot install this key ID
        // after the check. `load_share` does not take `ceremonies`: a share
        // it loads meanwhile is refused when this ceremony finishes
        // (`install_fresh`). Every path takes `ceremonies` before the locks
        // this takes.
        let mut ceremonies = self.ceremonies.lock();
        self.refuse_key_id_reuse(&ceremony.key_id)?;
        if ceremonies.contains_key(&ceremony.key_id) {
            return Err(OicError::resource_conflict(format!("a ceremony for {} is already running", ceremony.key_id)));
        }
        let keygen_eid = wire::ceremony_execution_id(CeremonyPhase::Keygen, ceremony)?;
        let aux_eid = wire::ceremony_execution_id(CeremonyPhase::Aux, ceremony)?;
        let mut keygen_rng = fresh_rng(&self.rng);
        let mut aux_rng = fresh_rng(&self.rng);
        let mut keygen = Worker::spawn("cggmp24-keygen", move |driver| {
            let eid = ExecutionId::new(&keygen_eid.0);
            driver.run(cggmp24::keygen::<Suite>(eid, i, n).set_threshold(t).into_state_machine(&mut keygen_rng));
        })?;
        let mut aux = Worker::spawn("cggmp24-aux", move |driver| {
            let eid = ExecutionId::new(&aux_eid.0);
            driver.run(cggmp24::aux_info_gen(eid, i, n, primes).into_state_machine(&mut aux_rng));
        })?;
        let mut c = Ceremony { ceremony: ceremony.clone(), keygen: None, aux: None, incomplete: None, aux_info: None, next_incoming_id: 0, users: Vec::new(), reshare_snapshot: None, stage: None };
        let mut out = Vec::new();
        let first_keygen = keygen.start();
        let first_aux = aux.start();
        c.keygen = Some(keygen);
        c.aux = Some(aux);
        let done = self.absorb_keygen(&mut c, first_keygen, &mut out).and_then(|_| self.absorb_aux(&mut c, first_aux, &mut out));
        match done {
            Ok(()) => {
                ceremonies.insert(ceremony.key_id.clone(), c);
                Ok(out)
            }
            Err(e) => Err(e),
        }
    }

    /// Feed one ceremony message addressed to this participant (or
    /// broadcast) and return what to send next; see [`DkgStep`].
    ///
    /// Refuses (`NotFound`) a key id with no running ceremony, (`ScopeMismatch`) a
    /// message from a non-participant, from this participant, for another
    /// key epoch, or addressed to someone else, and (`InvalidRequest`) an
    /// undecodable payload. If cggmp24 rejects a message (a bad proof, a
    /// duplicate, an inconsistent broadcast), the ceremony ends here with
    /// `InvalidRequest` naming the protocol error, and must be restarted
    /// with a new key epoch.
    pub fn dkg_receive(&self, key_id: &KeyId, message: &CeremonyMessage) -> OicResult<DkgStep> {
        let mut ceremonies = self.ceremonies.lock();
        let c = ceremonies.get_mut(key_id).ok_or_else(|| not_found(format!("no ceremony running for {key_id}")))?;
        if message.key_id != *key_id || message.key_epoch != c.ceremony.key_epoch {
            return Err(OicError::scope("ceremony message is for another key or key epoch"));
        }
        if message.to.as_ref().is_some_and(|to| *to != self.participant) {
            return Err(OicError::scope("ceremony message is addressed to another participant"));
        }
        let sender = c
            .ceremony
            .participants
            .iter()
            .position(|p| *p == message.from && *p != self.participant)
            .ok_or_else(|| OicError::scope(format!("{} is not a peer in this ceremony", message.from)))? as u16;
        let msg_type = if message.to.is_some() { MessageType::P2P } else { MessageType::Broadcast };
        let id = c.next_incoming_id;
        c.next_incoming_id += 1;
        let mut out = Vec::new();
        let result = match message.phase {
            CeremonyPhase::Keygen => {
                let msg: KeygenMsg = wire::decode(message.payload.as_slice())?;
                let progress = match c.keygen.as_mut() {
                    Some(w) => w.feed(Incoming { id, sender, msg_type, msg }),
                    None => return Err(OicError::invalid_request("key generation already finished")),
                };
                self.absorb_keygen(c, progress, &mut out)
            }
            CeremonyPhase::Aux => {
                let msg: wire::AuxMsg = wire::decode(message.payload.as_slice())?;
                let progress = match c.aux.as_mut() {
                    Some(w) => w.feed(Incoming { id, sender, msg_type, msg }),
                    None => return Err(OicError::invalid_request("auxiliary info generation already finished")),
                };
                self.absorb_aux(c, progress, &mut out)
            }
        };
        if let Err(e) = result {
            ceremonies.remove(key_id);
            return Err(e);
        }
        if c.incomplete.is_none() || c.aux_info.is_none() {
            return Ok(DkgStep { outgoing: out, finished: None });
        }
        let Some(c) = ceremonies.remove(key_id) else {
            return Err(OicError::internal("ceremony vanished"));
        };
        let finished = self.finish_ceremony(c)?;
        Ok(DkgStep { outgoing: out, finished: Some(finished) })
    }

    fn ceremony_message(&self, c: &Ceremony, phase: CeremonyPhase, recipient: MessageDestination, payload: Bytes) -> OicResult<CeremonyMessage> {
        let to = match recipient {
            MessageDestination::AllParties => None,
            MessageDestination::OneParty(j) => {
                Some(c.ceremony.participants.get(usize::from(j)).cloned().ok_or_else(|| OicError::internal("cggmp24 addressed an unknown party"))?)
            }
        };
        Ok(CeremonyMessage { key_id: c.ceremony.key_id.clone(), key_epoch: c.ceremony.key_epoch, phase, from: self.participant.clone(), to, payload })
    }

    fn absorb_keygen(&self, c: &mut Ceremony, p: Progress<KeygenMsg, IncompleteKeyShare<Curve>>, out: &mut Vec<CeremonyMessage>) -> OicResult<()> {
        for m in p.outgoing {
            out.push(self.ceremony_message(c, CeremonyPhase::Keygen, m.recipient, wire::encode(&m.msg)?)?);
        }
        match p.output {
            None => Ok(()),
            Some(Ok(share)) => {
                c.keygen = None;
                c.incomplete = Some(share);
                Ok(())
            }
            Some(Err(e)) => Err(OicError::invalid_request(format!("cggmp24 key generation failed: {e}"))),
        }
    }

    fn absorb_aux(&self, c: &mut Ceremony, p: Progress<wire::AuxMsg, AuxInfo<Level>>, out: &mut Vec<CeremonyMessage>) -> OicResult<()> {
        for m in p.outgoing {
            out.push(self.ceremony_message(c, CeremonyPhase::Aux, m.recipient, wire::encode(&m.msg)?)?);
        }
        match p.output {
            None => Ok(()),
            Some(Ok(aux)) => {
                c.aux = None;
                c.aux_info = Some(aux);
                Ok(())
            }
            Some(Err(e)) => Err(OicError::invalid_request(format!("cggmp24 auxiliary info generation failed: {e}"))),
        }
    }

    fn finish_ceremony(&self, mut c: Ceremony) -> OicResult<(KeyDescriptor, Bytes)> {
        let (Some(core), Some(aux)) = (c.incomplete.take(), c.aux_info.take()) else {
            return Err(OicError::internal("ceremony finished without both outputs"));
        };
        let share = KeyShare::<Suite>::from_parts((core, aux)).map_err(|e| OicError::internal(format!("cggmp24 key share assembly: {e}")))?;
        let ceremony = &c.ceremony;
        let descriptor = KeyDescriptor {
            key_id: ceremony.key_id.clone(),
            key_epoch: ceremony.key_epoch,
            scheme: self.scheme,
            public_key: public_key_of(self.scheme, &share),
            backend_id: BACKEND_ID.into(),
            backend_commit: PINNED_VERSIONS.into(),
            participants: ceremony.participants.clone(),
            threshold: ceremony.threshold,
            institution_id: ceremony.institution_id.clone(),
            environment_id: ceremony.environment_id.clone(),
            networks: ceremony.networks.clone(),
            recovery_profile: ceremony.recovery_profile.clone(),
        };
        if let Some(snapshot) = &c.reshare_snapshot {
            self.check_user_snapshot(&descriptor.key_id, snapshot)?;
        }
        if let Some(source) = c.stage {
            let snapshot = c.reshare_snapshot.take().unwrap_or_default();
            return self.stage_output(descriptor, share, std::mem::take(&mut c.users), source, snapshot);
        }
        let sealed = self.seal_share(&descriptor, &share)?;
        if c.reshare_snapshot.is_none() {
            // A fresh key has no user records, so nothing fallible follows
            // the floor advance. `dkg_start` refused a held key ID, but
            // `load_share` does not take `ceremonies`, so a share for this
            // key ID loaded while the ceremony ran is refused here, under
            // the floors lock that `load_share` installs under.
            self.install_fresh(&descriptor, share)?;
            return Ok((descriptor, sealed));
        }
        // The per-user records are sealed first; if that write fails,
        // neither the share nor the records are installed.
        self.install_with_users(&descriptor, share, &mut c.users)?;
        Ok((descriptor, sealed))
    }

    fn seal_share(&self, descriptor: &KeyDescriptor, share: &KeyShare<Suite>) -> OicResult<Bytes> {
        let plain = SharePlain { format: SHARE_FORMAT.into(), key_share: wire::encode(share)? };
        let bytes = Zeroizing::new(canonical_bytes(&plain)?);
        let mut rng = self.rng.lock();
        Ok(Bytes(seal::seal(&self.sealing, &mut **rng, &self.seal_ctx(&descriptor.key_id, descriptor.key_epoch, &self.participant), &bytes)?))
    }

}

/// Hash of a key share's material, bound to its epoch by [`check_epoch_floor`].
fn share_material(share: &KeyShare<Suite>) -> OicResult<Hash32> {
    Ok(sha256(&wire::encode(share)?.0))
}

/// Refuse (`ResourceConflict`) an epoch below the key's floor, and other
/// share material at the floor epoch.
fn check_epoch_floor(floors: &BTreeMap<KeyId, (Epoch, Hash32)>, descriptor: &KeyDescriptor, material: &Hash32) -> OicResult<()> {
    let key_id = &descriptor.key_id;
    match floors.get(key_id) {
        Some((floor, _)) if descriptor.key_epoch < *floor => {
            Err(OicError::resource_conflict(format!("key {key_id} epoch {} is retired on this instance (it installed epoch {floor})", descriptor.key_epoch.0)))
        }
        Some((floor, bound)) if descriptor.key_epoch == *floor && bound != material => {
            Err(OicError::resource_conflict(format!("key {key_id} epoch {floor} is bound to other share material on this instance")))
        }
        _ => Ok(()),
    }
}

/// Compressed SEC1 bytes of the key share's group public key.
fn public_key_of(scheme: SchemeId, share: &KeyShare<Suite>) -> PublicKey {
    PublicKey { scheme, bytes: Bytes(share.shared_public_key().to_bytes(true).as_ref().to_vec()) }
}

/// Development harness: run a key ceremony across in-process instances,
/// broadcasting `to == None` messages to every other instance and handing
/// each point-to-point message only to its recipient.
///
/// `primes[i]` belongs to `providers[i]`. Every instance ends with its share
/// installed; the result holds each share sealed under its own instance's
/// sealing key. In production the same [`Cggmp24Secp256k1Provider::dkg_start`]
/// and [`Cggmp24Secp256k1Provider::dkg_receive`] calls run over the
/// authenticated, encrypted transport. Refuses (`InvalidRequest`) unless
/// there is exactly one provider and one set of primes per ceremony
/// participant. The test `two_of_three_signs_for_every_pair` uses it.
pub fn run_dkg(providers: &[&Cggmp24Secp256k1Provider], ceremony: &KeygenCeremony, primes: Vec<Primes>) -> OicResult<DistributedKeyResult> {
    let mine: BTreeSet<&ParticipantId> = providers.iter().map(|p| &p.participant).collect();
    let wanted: BTreeSet<&ParticipantId> = ceremony.participants.iter().collect();
    if providers.windows(2).any(|w| w[0].scheme != w[1].scheme) {
        return Err(OicError::invalid_request("run_dkg needs providers of one scheme"));
    }
    if mine != wanted || providers.len() != ceremony.participants.len() || primes.len() != providers.len() {
        return Err(OicError::invalid_request("run_dkg needs exactly one provider and one set of primes per ceremony participant"));
    }
    let mut queue: VecDeque<CeremonyMessage> = VecDeque::new();
    for (p, pr) in providers.iter().zip(primes) {
        queue.extend(p.dkg_start(ceremony, pr)?);
    }
    drive_ceremony(providers, ceremony, queue)
}

/// Deliver ceremony messages among in-process instances until every one
/// finishes; see [`run_dkg`].
fn drive_ceremony(providers: &[&Cggmp24Secp256k1Provider], ceremony: &KeygenCeremony, queue: VecDeque<CeremonyMessage>) -> OicResult<DistributedKeyResult> {
    let (descriptor, sealed_shares) = drive_ceremony_outputs(providers, ceremony, queue)?;
    Ok(DistributedKeyResult { descriptor, sealed_shares })
}

/// Deliver ceremony messages until every participant finishes; return the
/// descriptor they all agree on and each one's sealed output, in
/// ceremony order.
fn drive_ceremony_outputs(providers: &[&Cggmp24Secp256k1Provider], ceremony: &KeygenCeremony, mut queue: VecDeque<CeremonyMessage>) -> OicResult<(KeyDescriptor, Vec<(ParticipantId, Bytes)>)> {
    let mut finished: BTreeMap<ParticipantId, (KeyDescriptor, Bytes)> = BTreeMap::new();
    while let Some(m) = queue.pop_front() {
        for p in providers.iter().filter(|p| p.participant != m.from && m.to.as_ref().is_none_or(|to| *to == p.participant)) {
            let step = p.dkg_receive(&ceremony.key_id, &m)?;
            queue.extend(step.outgoing);
            if let Some(done) = step.finished {
                finished.insert(p.participant.clone(), done);
            }
        }
    }
    let mut descriptor: Option<KeyDescriptor> = None;
    let mut sealed_shares = Vec::new();
    for p in &ceremony.participants {
        let (d, sealed) = finished.remove(p).ok_or_else(|| OicError::internal(format!("{p} did not finish the ceremony")))?;
        match &descriptor {
            Some(prev) if *prev != d => return Err(OicError::internal("ceremony participants derived different keys")),
            _ => descriptor = Some(d),
        }
        sealed_shares.push((p.clone(), sealed));
    }
    let descriptor = descriptor.ok_or_else(|| OicError::invalid_request("no participants"))?;
    Ok((descriptor, sealed_shares))
}

/// Verify a secp256k1 signature over a 32-byte digest: low `s`, a valid
/// signature under `public_key`, and, for the 65-byte `r ‖ s ‖ recid` form,
/// a recovery id that recovers exactly that key. The length must be
/// [`signature_len`] of the scheme.
fn verify_native(public_key: &PublicKey, digest: &[u8], signature: &SignatureBytes) -> OicResult<()> {
    if !SCHEMES.contains(&public_key.scheme) || signature.scheme != public_key.scheme {
        return Err(OicError::unsupported(format!("{BACKEND_ID} verifies {SCHEMES:?} signatures under a key of the same scheme")));
    }
    let b = signature.bytes.as_slice();
    let want = signature_len(public_key.scheme);
    if b.len() != want {
        return Err(OicError::invalid_signature(format!("{:?} signature must be {want} bytes", public_key.scheme)));
    }
    if digest.len() != 32 {
        return Err(OicError::invalid_request("prehashed secp256k1 message must be 32 bytes"));
    }
    let sig = EcdsaSignature::from_slice(&b[..64]).map_err(|_| OicError::invalid_signature("r or s out of range"))?;
    if sig.normalize_s().is_some() {
        return Err(OicError::invalid_signature("high-s signature rejected"));
    }
    let vk = EcdsaVerifyingKey::from_sec1_bytes(public_key.bytes.as_slice()).map_err(|_| OicError::invalid_request("public key is not a valid secp256k1 point"))?;
    use k256::ecdsa::signature::hazmat::PrehashVerifier;
    vk.verify_prehash(digest, &sig).map_err(|_| OicError::invalid_signature("ECDSA verification failed"))?;
    if want == 64 {
        return Ok(());
    }
    let recid = RecoveryId::from_byte(b[64]).filter(|r| r.to_byte() <= 1).ok_or_else(|| OicError::invalid_signature("recovery id must be 0 or 1"))?;
    let recovered = EcdsaVerifyingKey::recover_from_prehash(digest, &sig, recid).map_err(|_| OicError::invalid_signature("public key recovery failed"))?;
    if recovered != vk {
        return Err(OicError::invalid_signature("recovery id does not recover the signing key"));
    }
    Ok(())
}

/// `r ‖ s ‖ recid` of a cggmp24 signature, with the recovery id that
/// recovers `public_key`, or `r ‖ s` alone for a scheme whose
/// [`signature_len`] is 64.
fn native_signature(public_key: &PublicKey, digest: &[u8], sig: &Signature<Suite>) -> OicResult<SignatureBytes> {
    let sig = sig.normalize_s();
    let mut rs = [0u8; 64];
    sig.write_to_slice(&mut rs);
    if signature_len(public_key.scheme) == 64 {
        return Ok(SignatureBytes { scheme: public_key.scheme, bytes: Bytes(rs.to_vec()) });
    }
    let vk = EcdsaVerifyingKey::from_sec1_bytes(public_key.bytes.as_slice()).map_err(|_| OicError::invalid_request("public key is not a valid secp256k1 point"))?;
    let ecdsa = EcdsaSignature::from_slice(&rs).map_err(|_| OicError::invalid_signature("r or s out of range"))?;
    for y_odd in [false, true] {
        let recid = RecoveryId::new(y_odd, false);
        if EcdsaVerifyingKey::recover_from_prehash(digest, &ecdsa, recid).is_ok_and(|k| k == vk) {
            let mut bytes = rs.to_vec();
            bytes.push(recid.to_byte());
            return Ok(SignatureBytes { scheme: public_key.scheme, bytes: Bytes(bytes) });
        }
    }
    Err(OicError::invalid_signature("no recovery id recovers the signing key"))
}

impl CryptoProvider for Cggmp24Secp256k1Provider {
    /// The inherent [`Cggmp24Secp256k1Provider::abort_session`].
    fn abort_session(&self, session_id: &SigningSessionId, reason: &str) -> OicResult<()> {
        Cggmp24Secp256k1Provider::abort_session(self, session_id, reason)
    }

    fn capabilities(&self) -> BackendDescriptor {
        BackendDescriptor {
            backend_id: BACKEND_ID.into(),
            pinned_version: PINNED_VERSIONS.into(),
            license: "MIT OR Apache-2.0 (cggmp24, round-based, paillier-zk, generic-ec, num-bigint); Apache-2.0 (this crate)".into(),
            scheme: self.scheme,
            message_convention: MessageConvention::Prehashed32,
            topology: ThresholdTopology::Threshold { max_participants: MAX_PARTICIPANTS, min_threshold: MIN_THRESHOLD },
            supports_refresh: true,
            supports_recover_or_replace: true,
            native_verifier_compatible: true,
            has_one_time_state: true,
            share_producing_round: wire::ROUND_3,
            security_note: SECURITY_NOTE.into(),
        }
    }

    /// Always `UnsupportedCapability`: a single instance cannot run the
    /// distributed key generation, and this crate does not enable cggmp24's
    /// trusted dealer (`spof` feature). Use [`run_dkg`] or
    /// `dkg_start`/`dkg_receive`.
    fn generate_distributed_key(&self, _ceremony: &KeygenCeremony) -> OicResult<DistributedKeyResult> {
        Err(OicError::unsupported(format!(
            "{BACKEND_ID}: a single instance cannot run a distributed key generation and there is no trusted dealer; use run_dkg or dkg_start/dkg_receive"
        )))
    }

    /// Open a sealed share and install it after checking it against the
    /// descriptor (backend, scheme, this participant's index, participant
    /// count, threshold, public key). Refuses a share sealed under another
    /// key, epoch, participant, or sealing key.
    fn load_share(&self, descriptor: &KeyDescriptor, participant: &ParticipantId, sealed: &Bytes) -> OicResult<()> {
        if descriptor.backend_id != BACKEND_ID {
            return Err(OicError::scope(format!("descriptor backend {} is not {BACKEND_ID}", descriptor.backend_id)));
        }
        if descriptor.scheme != self.scheme {
            return Err(OicError::unsupported(format!("this {BACKEND_ID} instance serves {:?} keys, not {:?}", self.scheme, descriptor.scheme)));
        }
        if *participant != self.participant || !descriptor.participants.contains(participant) {
            return Err(OicError::scope("share is not for this participant instance"));
        }
        let plain = seal::open(&self.sealing, &self.seal_ctx(&descriptor.key_id, descriptor.key_epoch, participant), sealed.as_slice())?;
        let share: SharePlain = from_canonical_bytes(&plain)?;
        if share.format != SHARE_FORMAT {
            return Err(OicError::invalid_request(format!("unknown share format {}", share.format)));
        }
        let key_share: KeyShare<Suite> = serde_json::from_slice(share.key_share.as_slice()).map_err(|e| OicError::invalid_request(format!("key share does not decode: {e}")))?;
        self.install(descriptor, key_share)
    }

    /// Allocate the session's one-time record and start cggmp24 signing.
    /// Returns `Send` with this participant's round-1a broadcast and round-1b
    /// point-to-point messages.
    ///
    /// Refuses (`ScopeMismatch`) a payload for another key, a signer outside the key,
    /// a set without this participant, or a key that is the network key of a
    /// user registered on this instance; (`UnsupportedCapability`) another
    /// scheme; (`InvalidRequest`) a digest that is not 32 bytes, duplicates,
    /// or a set whose size is not exactly the threshold; (`NotFound`) an
    /// unloaded key; (`ResourceConflict`) a reused session id.
    ///
    /// A network key with a registered user signs only in user sessions
    /// ([`CryptoProvider::start_user_signing_session`]). A signature under
    /// `X_net` on `z` is one under the user's `X_u` on `z - r*w_u`, so
    /// validators alone never sign under `X_net` once a user depends on it
    /// (`docs/super-wallet-ecdsa-findings.md`, section 5.2). Network-owned
    /// funds use a separate key. The check reads this instance's user
    /// records: it stops misrouted honest software, not `t` validators that
    /// collude. A provider with [`Cggmp24Secp256k1Provider::with_user_state`]
    /// reloads those records when it opens, so it refuses again at once
    /// after a restart. Without that state file the records are in memory
    /// only, and a restarted validator does not refuse until its users are
    /// registered again. A session that started before the first
    /// registration runs to its end.
    fn start_signing_session(
        &self,
        session_id: &SigningSessionId,
        key_id: &KeyId,
        payload: &NativeSigningPayload,
        participants: &[ParticipantId],
        ledger: &dyn OneTimeStateLedger,
        signer_generation: Epoch,
    ) -> OicResult<ProtocolStep> {
        if payload.required_key_id != *key_id {
            return Err(OicError::scope("payload required_key_id does not match session key"));
        }
        if payload.scheme_id != self.scheme {
            return Err(OicError::unsupported(format!("this {BACKEND_ID} instance signs only {:?} payloads", self.scheme)));
        }
        let digest: [u8; 32] = payload.message_or_digest.as_slice().try_into().map_err(|_| OicError::invalid_request("prehashed secp256k1 payload must be exactly a 32-byte digest"))?;
        let (descriptor, share) = {
            let keys = self.keys.lock();
            let k = keys.get(key_id).ok_or_else(|| not_found(format!("no share loaded for key {key_id}")))?;
            (k.descriptor.clone(), k.share.clone())
        };
        let distinct: BTreeSet<&ParticipantId> = participants.iter().collect();
        if distinct.len() != participants.len() {
            return Err(OicError::invalid_request("signing set contains duplicates"));
        }
        let mut keygen_indexes = Vec::with_capacity(participants.len());
        for p in participants {
            let i = descriptor.participants.iter().position(|q| q == p).ok_or_else(|| OicError::scope(format!("{p} is not a participant of key {key_id}")))?;
            keygen_indexes.push(i as u16);
        }
        let i = participants.iter().position(|p| *p == self.participant).ok_or_else(|| OicError::scope("this participant is not in the signing set"))? as u16;
        if participants.len() != usize::from(descriptor.threshold) {
            return Err(OicError::invalid_request(format!(
                "cggmp24 signs with exactly the threshold of {} signers; got {}",
                descriptor.threshold,
                participants.len()
            )));
        }
        let (identity, peer_keys) = self.session_identities(participants)?;
        let roster = self.roster.lock().clone();
        let mut sessions = self.sessions.lock();
        if sessions.contains_key(session_id) {
            return Err(OicError::resource_conflict(format!("session {session_id} already exists")));
        }
        // Lock order: sessions, then users.
        if self.users.lock().keys().any(|(k, _)| k == key_id) {
            return Err(OicError::scope(format!(
                "{key_id} is the network key of a registered user; validators alone never sign under it (docs/super-wallet-ecdsa-findings.md, section 5.2)"
            )));
        }
        self.require_loaded_epoch(key_id, descriptor.key_epoch)?;
        let eid = wire::signing_execution_id(session_id, key_id, descriptor.key_epoch, participants, &payload.message_or_digest)?;
        let record = ledger.allocate(key_id, descriptor.key_epoch, signer_generation, session_id)?;
        let s = Session {
            generation: signer_generation,
            roster,
            record_id: record.record_id,
            ..Session::fresh(key_id.clone(), descriptor.key_epoch, payload.clone(), descriptor.public_key.clone(), participants.to_vec(), identity, peer_keys)
        };
        launch(&self.participant, &self.rng, &self.live, &mut sessions, session_id, s, eid, i, keygen_indexes, share, digest)
    }

    /// Start this validator's part of a super wallet user session (see
    /// [`user_share`]): user plus exactly `t` validators sign for the user's
    /// address key `X_u = A_u + X_net + tau_u*G` with cggmp24 over an ad-hoc
    /// additive set. Returns `Send` with this validator's first messages
    /// (protocol version [`user_share::USER_PROTOCOL_VERSION`]); the session
    /// then runs through `advance_protocol` and `aggregate` like any other.
    ///
    /// Refuses: another scheme (`UnsupportedCapability`); a payload whose
    /// `required_key_id` is not the user's key id, a user participant that
    /// does not belong to the user key, a set without the user party (there
    /// is no network delegation) or with a non-member (`ScopeMismatch`); a
    /// set without exactly `t` validators, or a digest that is not 32 bytes
    /// (`InvalidRequest`); an unloaded key, an unregistered user, or a user
    /// without completed per-user aux info (`NotFound`); a reused session id
    /// (`ResourceConflict`). Before its share is released (first round-3
    /// message) it checks that the user has not rotated since the start,
    /// claims `(user.nonce_slot, user.operation)` with
    /// `OneTimeStateLedger::claim_native_nonce`, and consumes its one-time
    /// record; any failure aborts the session.
    fn start_user_signing_session(
        &self,
        session_id: &SigningSessionId,
        key_id: &KeyId,
        payload: &NativeSigningPayload,
        participants: &[ParticipantId],
        user: &UserParty,
        ledger: &dyn OneTimeStateLedger,
        signer_generation: Epoch,
    ) -> OicResult<ProtocolStep> {
        self.start_user_session(session_id, key_id, payload, participants, user, ledger, signer_generation)
    }

    /// The address key `X_u` (33-byte compressed) of `user`, registered
    /// under `network_key_id` with
    /// [`Cggmp24Secp256k1Provider::register_user`]; it follows rotations
    /// (unchanged) and reshares. A signer uses it to build the user key
    /// descriptor (`oic_crypto_provider::user_key_descriptor`). Refuses
    /// (`UnsupportedCapability`) another scheme and (`NotFound`) an
    /// unregistered user.
    fn user_address_key(&self, network_key_id: &KeyId, user: &UserKeyId) -> OicResult<PublicKey> {
        if user.scheme != self.scheme {
            return Err(OicError::unsupported(format!("this {BACKEND_ID} instance holds only {:?} user keys", self.scheme)));
        }
        Ok(self.user_view(network_key_id, &user.root_id)?.address_public_key())
    }

    /// Feed one peer signing message.
    ///
    /// Checks, before cggmp24 sees anything: session, key and epoch;
    /// protocol version; sender in the signing set and not this participant;
    /// addressing (`to` is this participant for point-to-point rounds and
    /// `None` for broadcasts); sender generation; strictly increasing
    /// sequence; one message per sender and round; payload size and that the
    /// payload's own round equals `round`. Round 4 is refused: partial
    /// signatures go to [`CryptoProvider::aggregate`].
    ///
    /// Before the first round-3 message is fed, the session's one-time
    /// record is consumed for `SHA-256(digest)`; if that fails the session
    /// aborts. The step after the last round-3 message is `Share` with this
    /// participant's partial signature. A cggmp24 failure (bad proof,
    /// inconsistent broadcast) returns `Aborted` and ends the session.
    fn advance_protocol(&self, session_id: &SigningSessionId, message: &PeerMessage, ledger: &dyn OneTimeStateLedger) -> OicResult<ProtocolStep> {
        let mut sessions = self.sessions.lock();
        let s = sessions.get_mut(session_id).ok_or_else(|| not_found(format!("unknown session {session_id}")))?;
        s.advance(&self.participant, session_id, message, &mut |s: &Session| {
            if let Some(ctx) = &s.user {
                self.spend_user_session(&s.key_id, ctx, ledger)?;
            }
            ledger.consume(&s.record_id, sha256(s.payload.message_or_digest.as_slice()))
        })
    }

    /// Combine the session's partial signatures into a low-`s` signature of
    /// [`signature_len`] bytes (`r ‖ s ‖ recid` for EVM, `r ‖ s` for
    /// Bitcoin and Cosmos) and
    /// verify it with `k256`.
    ///
    /// Call it on one signing participant whose session released its share,
    /// with every signer's `ProtocolStep::Share` bytes (a signed round-4
    /// message, see [`wire::seal_round`]), including this participant's own
    /// unchanged.
    ///
    /// Before cggmp24 combines anything, every partial signature is checked
    /// on its own against its sender's signed round-3 values
    /// ([`attribution::partial_signature_culprits`]). If any fails, the
    /// session ends here with `MisbehavingParticipant` and `culprits` naming
    /// exactly those senders: cggmp24 0.7.0 has no identifiable abort, so
    /// this is how a bad partial gets a name. Their signed round-4 bytes and
    /// the signed transcript prove it to anyone holding the identity keys.
    ///
    /// Refuses (`InvalidRequest`) a session that did not release a share
    /// here, was already aggregated, or whose protocol thread was evicted,
    /// and a wrong share count or a duplicate; (`ScopeMismatch`) a share from
    /// outside the set; (`InvalidSignature`) a share not signed by its
    /// labelled sender's identity key (nobody is blamed for unsigned bytes)
    /// or a share given for this participant that is not the one it made.
    /// A failure ends the session here; retry aggregation on another signer
    /// or sign again in a new session without the culprits.
    fn aggregate(&self, session_id: &SigningSessionId, shares: &[(ParticipantId, Bytes)]) -> OicResult<SignatureBytes> {
        let mut sessions = self.sessions.lock();
        let s = sessions.get_mut(session_id).ok_or_else(|| not_found(format!("unknown session {session_id}")))?;
        s.aggregate(&self.participant, session_id, shares)
    }

    /// Verify a signature of [`signature_len`] bytes over the payload's
    /// 32-byte digest (low `s`; a recovery id, when present, must recover
    /// `public_key`).
    fn verify_result(&self, public_key: &PublicKey, payload: &NativeSigningPayload, signature: &SignatureBytes) -> OicResult<()> {
        if payload.scheme_id != self.scheme {
            return Err(OicError::unsupported(format!("this {BACKEND_ID} instance verifies only {:?} payloads", self.scheme)));
        }
        verify_native(public_key, payload.message_or_digest.as_slice(), signature)
    }
}
