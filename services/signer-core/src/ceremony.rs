//! Networked distributed key generation on `mpc.ceremony` (RFC 0003 §8.3,
//! §13.3; channel 21).
//!
//! Signer-core runs the FROST-Ed25519 DKG itself; the network process only
//! relays the frames it is given. Every message is a
//! [`SignedPeerMessage`] signed with this core's participant key and
//! addressed to one named participant (never `Recipients::All`); see
//! `oic_peer_wire::ceremony` for the round-to-kind table.
//!
//! Call sequence:
//!
//! 1. Open each participant's core with [`SignerCore::with_ceremonies`].
//! 2. On one participant, call [`SignerCore::open_ceremony`] with a
//!    [`CeremonyOpen`] for a key committee the active roster lists. It runs
//!    DKG round 1 and queues a signed `CeremonyOpen` and its round-1 package
//!    for every other participant.
//! 3. Each net process sends what [`SignerCore::outbound_at`] returns on
//!    `Outbound::channel` and hands channel-21 arrivals to
//!    [`SignerCore::deliver_ceremony`]. A participant joins on a valid open,
//!    runs round 2 once it holds every peer's round-1 package, and sends each
//!    peer its round-2 package encrypted to that peer's roster participant
//!    key, so the network process never sees a dealing in plaintext.
//! 4. With every round-2 package it derives the key, sends its
//!    `CeremonyResult{KeyDescriptor}` to every peer, and when all `n`
//!    descriptors agree it writes the descriptor and sealed share under the
//!    key store ([`ceremony_key_paths`]), loads the key into its signer, and
//!    reports [`CeremonyStatus::Complete`] from [`SignerCore::ceremony_status`].
//!
//! Refusals: no ceremony support configured → `UnsupportedCapability`; a
//! ceremony that does not match a roster key committee, names another
//! institution, or leaves this node out → `ScopeMismatch` or
//! `PeerNotAdmitted`; a key that was already generated or is being generated
//! → `Conflict`; a halted node → `NodeHalted`. A participant that sends two
//! different messages for one round, an undecryptable dealing, a deadline
//! that passes, or disagreeing results abort the ceremony on this core
//! ([`CeremonyStatus::Aborted`]); nothing is written and the round secrets are
//! wiped. The real-process test
//! `networked_dkg_over_real_sockets_yields_one_key_that_signs` in
//! `services/signer-net/tests/network.rs` shows the whole run.
//!
//! Dealing encryption (the scheme RFC 0003 §19.5 leaves open): ephemeral-static
//! X25519 to the recipient's Ed25519 participant key in Montgomery form,
//! a SHA-256 key derivation over the shared secret, both public points and a
//! binding hash, then ChaCha20-Poly1305 with the binding hash as associated
//! data. The binding covers the roster scope, ceremony id, key id and epoch,
//! sender and recipient, so a dealing cannot be replayed into another
//! ceremony or to another participant.
//!
//! REVIEW REQUIRED: this construction is this repository's own choice, not
//! a scheme the RFC specifies. It has not had a specialist cryptography
//! review by Naman (key reuse of the Ed25519 participant key for X25519 key
//! agreement, the ad hoc SHA-256 key derivation, the fixed nonce under a
//! per-message key). Do not rely on it for real key material before that
//! review signs it off.

use crate::{rejected, Outbound, SignerCore, State};
use chacha20poly1305::{aead::Aead, aead::Payload, ChaCha20Poly1305, KeyInit};
use curve25519_dalek::montgomery::MontgomeryPoint;
use ed25519_dalek::{SigningKey, VerifyingKey};
use oic_canonical_encoding::{canonical_bytes, domain_hash, from_canonical_bytes, sha256};
use oic_crypto_provider::PeerMessage;
use oic_crypto_provider_frost_ed25519::FrostEd25519Provider;
use oic_domain_types::*;
use oic_membership::CommitteeKind;
use oic_peer_wire::{
    CeremonyOpen, CeremonyResult, ExpectedPeerMessage, FrameKind, MessageScope, SignedPeerMessage, CEREMONY_OPEN, CEREMONY_PROTOCOL_VERSION,
    CEREMONY_RESULT, CEREMONY_ROUND1, CEREMONY_ROUND2, MAX_BODY_LEN,
};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    io::Write,
    path::{Path, PathBuf},
    sync::Arc,
};
use zeroize::Zeroizing;

/// The `mpc.ceremony` channel (RFC 0003 §4.2).
pub const CEREMONY_CHANNEL: u64 = 21;
const MAX_CEREMONIES: usize = 4;
/// Longest ceremony a core accepts, counted from its own clock.
pub const MAX_CEREMONY_SECONDS: u64 = 600;
const DEALING_MAGIC: &[u8] = b"OICDKG1";

/// What [`SignerCore::ceremony_status`] reports for a ceremony.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CeremonyStatus {
    /// Rounds are still being exchanged.
    Running,
    /// Every participant reported this descriptor; the key is stored and loaded.
    Complete(Box<KeyDescriptor>),
    /// This core gave up; nothing was stored.
    Aborted,
}

pub(crate) struct CeremonyKeys {
    provider: Arc<FrostEd25519Provider>,
    key_store: PathBuf,
}

pub(crate) struct Ceremony {
    open: CeremonyOpen,
    round1: BTreeMap<ParticipantId, Bytes>,
    round2: BTreeMap<ParticipantId, Zeroizing<Vec<u8>>>,
    part2_done: bool,
    derived: Option<(KeyDescriptor, Bytes)>,
    results: BTreeMap<ParticipantId, KeyDescriptor>,
    received: BTreeMap<(ParticipantId, u16), Hash32>,
    status: CeremonyStatus,
    pub(crate) outbound: Vec<Outbound>,
}

impl Ceremony {
    pub(crate) fn deadline(&self) -> UnixSeconds {
        self.open.deadline
    }
}

/// Where a completed ceremony stores its output under `key_store`:
/// `(descriptor file, sealed share file)`.
///
/// The directory is `<key_store>/<hex SHA-256 of key_id>-<key_epoch>`, mode
/// 0700, and both files are mode 0600. The
/// descriptor is canonical bytes of the [`KeyDescriptor`]; the share is sealed
/// under the participant's sealing key. Load them at the next start with
/// `oic_signer::Signer::load_key`.
pub fn ceremony_key_paths(key_store: &Path, key_id: &KeyId, key_epoch: Epoch) -> (PathBuf, PathBuf) {
    let dir = key_store.join(format!("{}-{}", sha256(key_id.as_str().as_bytes()), key_epoch.0));
    (dir.join("descriptor.bin"), dir.join("share.sealed"))
}

#[derive(Serialize)]
struct DealingBinding<'a> {
    scope: &'a MessageScope,
    ceremony_id: &'a SigningSessionId,
    key_id: &'a KeyId,
    key_epoch: Epoch,
    from: &'a ParticipantId,
    to: &'a ParticipantId,
}

fn dealing_key(shared: &MontgomeryPoint, ephemeral: &MontgomeryPoint, recipient: &MontgomeryPoint, binding: &Hash32) -> OicResult<Zeroizing<[u8; 32]>> {
    if shared.as_bytes() == &[0; 32] {
        return Err(rejected(ErrorCode::InvalidSignature));
    }
    let mut hash = Sha256::new();
    hash.update(b"OIC/DKG_DEALING_KEY/v1");
    hash.update(shared.as_bytes());
    hash.update(ephemeral.as_bytes());
    hash.update(recipient.as_bytes());
    hash.update(binding.as_ref());
    Ok(Zeroizing::new(hash.finalize().into()))
}

/// Encrypt `plaintext` to `recipient`'s Ed25519 participant key under `binding`.
pub(crate) fn seal_dealing(recipient: &VerifyingKey, binding: &Hash32, plaintext: &[u8]) -> OicResult<Vec<u8>> {
    let mut secret = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(secret.as_mut());
    let ephemeral = MontgomeryPoint::mul_base_clamped(*secret);
    let to = recipient.to_montgomery();
    let key = dealing_key(&to.mul_clamped(*secret), &ephemeral, &to, binding)?;
    // Each key is fresh (new ephemeral secret), so a fixed nonce is never reused.
    let sealed = ChaCha20Poly1305::new(key.as_ref().into())
        .encrypt(&[0; 12].into(), Payload { msg: plaintext, aad: binding.as_ref() })
        .map_err(|_| rejected(ErrorCode::Internal))?;
    Ok([DEALING_MAGIC, ephemeral.as_bytes(), &sealed].concat())
}

/// Decrypt a dealing sealed to `own`'s public key under `binding`.
pub(crate) fn open_dealing(own: &SigningKey, binding: &Hash32, bytes: &[u8]) -> OicResult<Zeroizing<Vec<u8>>> {
    let body = bytes.strip_prefix(DEALING_MAGIC).filter(|b| b.len() > 32).ok_or_else(|| rejected(ErrorCode::InvalidSignature))?;
    let ephemeral = MontgomeryPoint(body[..32].try_into().map_err(|_| rejected(ErrorCode::InvalidSignature))?);
    let key = dealing_key(&ephemeral.mul_clamped(own.to_scalar_bytes()), &ephemeral, &own.verifying_key().to_montgomery(), binding)?;
    ChaCha20Poly1305::new(key.as_ref().into())
        .decrypt(&[0; 12].into(), Payload { msg: &body[32..], aad: binding.as_ref() })
        .map(Zeroizing::new)
        .map_err(|_| rejected(ErrorCode::InvalidSignature))
}

fn write_private(path: &Path, bytes: &[u8]) -> OicResult<()> {
    let parent = path.parent().ok_or_else(|| rejected(ErrorCode::RecoveryRequired))?;
    let mut file = tempfile::NamedTempFile::new_in(parent).map_err(|_| rejected(ErrorCode::RecoveryRequired))?;
    file.write_all(bytes).and_then(|_| file.as_file().sync_all()).map_err(|_| rejected(ErrorCode::RecoveryRequired))?;
    file.persist(path).map_err(|_| rejected(ErrorCode::RecoveryRequired))?;
    std::fs::File::open(parent).and_then(|f| f.sync_all()).map_err(|_| rejected(ErrorCode::RecoveryRequired))
}

impl SignerCore {
    /// Enable networked key generation on this core (RFC 0003 §8.3).
    ///
    /// `provider` must be the FROST-Ed25519 provider this core's signer was
    /// opened with (or one with the same participant and sealing key), and
    /// `key_store` an existing directory private to this core (no group or
    /// other permission bits), where completed ceremonies write their output
    /// ([`ceremony_key_paths`]). Call it once, right after
    /// [`SignerCore::open`]. Refusals: a second call, or a signer on another
    /// backend → `UnsupportedCapability`; a missing or shared directory →
    /// `InvalidRequest`. The module docs describe the ceremony run.
    pub fn with_ceremonies(mut self, provider: Arc<FrostEd25519Provider>, key_store: PathBuf) -> OicResult<Self> {
        use std::os::unix::fs::PermissionsExt;
        if self.ceremonies.is_some()
            || self.signer.backend().backend_id != oic_crypto_provider_frost_ed25519::BACKEND_ID
            || provider.participant() != &self.signer.identity().participant_id
        {
            return Err(rejected(ErrorCode::UnsupportedCapability));
        }
        let metadata = std::fs::symlink_metadata(&key_store).map_err(|_| rejected(ErrorCode::InvalidRequest))?;
        if !metadata.is_dir() || metadata.permissions().mode() & 0o077 != 0 {
            return Err(rejected(ErrorCode::InvalidRequest));
        }
        self.ceremonies = Some(CeremonyKeys { provider, key_store });
        Ok(self)
    }

    /// Start a key-generation ceremony as its opening participant.
    ///
    /// Call on one participant's core (normally through `ipc::Client::open_ceremony`)
    /// after [`SignerCore::with_ceremonies`]. `open.ceremony` must match a
    /// `CommitteeKind::Key` committee of the active roster exactly
    /// (key id, key epoch, participant list and threshold, FROST backend),
    /// name this institution and environment, and include this core's
    /// participant; `open.deadline` must be in the future and at most
    /// [`MAX_CEREMONY_SECONDS`] away. The core then runs DKG round 1 and
    /// queues the signed open and its round-1 package for every other
    /// participant; poll [`SignerCore::ceremony_status`] for the result.
    /// Refusals are listed in the module docs.
    pub fn open_ceremony(&self, open: CeremonyOpen) -> OicResult<()> {
        let mut state = self.state.lock();
        if state.halt.halted {
            return Err(rejected(ErrorCode::NodeHalted));
        }
        self.start_ceremony(&mut state, open, None)
    }

    /// Report a ceremony this core knows: running, complete with its key
    /// descriptor, or aborted. Unknown ids (including ceremonies swept after
    /// their deadline; their stored key remains) → `NotFound`.
    pub fn ceremony_status(&self, ceremony_id: &SigningSessionId) -> OicResult<CeremonyStatus> {
        let mut state = self.state.lock();
        let ceremony = state.ceremonies.get_mut(ceremony_id).ok_or_else(|| rejected(ErrorCode::NotFound))?;
        self.check_ceremony_deadline(ceremony);
        Ok(ceremony.status.clone())
    }

    /// Accept one `mpc.ceremony` frame that the net process received on
    /// channel 21 from transport peer `from`.
    ///
    /// The channel-21 ACL must admit `from` to this node, the frame must be a
    /// `SignedPeerMessage` from a participant whose roster key lives on
    /// `from`, addressed to this core's participant, at the sender's roster
    /// generation. A `CeremonyOpen` from a participant joins the ceremony
    /// after the checks of [`SignerCore::open_ceremony`]; other rounds for an
    /// unknown ceremony return `NotFound` and are resent by the peer's next
    /// sweep. Repeats are harmless; a different message for the same round
    /// aborts the ceremony and returns `SessionRejected`.
    pub fn deliver_ceremony(&self, from: &NodeId, frame: &[u8]) -> OicResult<()> {
        let keys = self.ceremonies.as_ref().ok_or_else(|| rejected(ErrorCode::UnsupportedCapability))?;
        if !self.config.roster.allows(CEREMONY_CHANNEL, from, &self.config.node_id) {
            return Err(rejected(ErrorCode::PeerNotAdmitted));
        }
        let signed = SignedPeerMessage::decode_point_to_point(frame, self.scope.roster_epoch, FrameKind::MpcCeremony, MAX_BODY_LEN)
            .map_err(|_| rejected(ErrorCode::InvalidRequest))?;
        let origin = self.config.roster.node(from).ok_or_else(|| rejected(ErrorCode::PeerNotAdmitted))?;
        let sender = signed.sender().clone();
        let key = origin.participant_keys.get(&sender).ok_or_else(|| rejected(ErrorCode::PeerNotAdmitted))?;
        let key = VerifyingKey::from_bytes(key.bytes.as_slice().try_into().map_err(|_| rejected(ErrorCode::InvalidSignature))?)
            .map_err(|_| rejected(ErrorCode::InvalidSignature))?;
        let mut state = self.state.lock();
        if state.halt.halted {
            return Err(rejected(ErrorCode::NodeHalted));
        }
        let round = signed.round();
        let ceremony_id = signed.session_id().clone();
        let (key_id, key_epoch) = match state.ceremonies.get(&ceremony_id) {
            Some(c) => (c.open.ceremony.key_id.clone(), c.open.ceremony.key_epoch),
            None if round == CEREMONY_OPEN => (signed.key_hint().0.clone(), signed.key_hint().1),
            None => return Err(rejected(ErrorCode::NotFound)),
        };
        let expected = ExpectedPeerMessage {
            scope: self.scope.clone(),
            session_id: ceremony_id.clone(),
            key_id,
            key_epoch,
            from: sender.clone(),
            from_generation: origin.signer_instance_generation,
            to: self.signer.identity().participant_id.clone(),
            round,
            sequence: round as u64,
            protocol_version: CEREMONY_PROTOCOL_VERSION.into(),
        };
        let message = signed.verify(&expected, &key).map_err(|_| rejected(ErrorCode::InvalidSignature))?;
        if !state.ceremonies.contains_key(&ceremony_id) {
            let open: CeremonyOpen = from_canonical_bytes(message.payload.as_slice()).map_err(|_| rejected(ErrorCode::InvalidRequest))?;
            if open.ceremony_id != ceremony_id || open.ceremony.key_id != message.key_id || open.ceremony.key_epoch != message.key_epoch {
                return Err(rejected(ErrorCode::ScopeMismatch));
            }
            self.start_ceremony(&mut state, open, Some(&sender))?;
        }
        let ceremony = state.ceremonies.get_mut(&ceremony_id).ok_or_else(|| rejected(ErrorCode::Internal))?;
        self.check_ceremony_deadline(ceremony);
        if !ceremony.open.ceremony.participants.contains(&sender) || round > CEREMONY_RESULT {
            return Err(rejected(ErrorCode::PeerNotAdmitted));
        }
        let hash = sha256(message.payload.as_slice());
        if let Some(previous) = ceremony.received.get(&(sender.clone(), round)) {
            if *previous == hash {
                return Ok(());
            }
            self.abort_ceremony(keys, ceremony);
            return Err(rejected(ErrorCode::SessionRejected));
        }
        ceremony.received.insert((sender.clone(), round), hash);
        if ceremony.status != CeremonyStatus::Running {
            return Ok(());
        }
        let step = (|| match round {
            CEREMONY_OPEN => {
                let open: CeremonyOpen = from_canonical_bytes(message.payload.as_slice()).map_err(|_| rejected(ErrorCode::InvalidRequest))?;
                if open != ceremony.open {
                    return Err(rejected(ErrorCode::SessionRejected));
                }
                Ok(())
            }
            CEREMONY_ROUND1 => {
                ceremony.round1.insert(sender.clone(), message.payload.clone());
                self.advance_ceremony(keys, ceremony)
            }
            CEREMONY_ROUND2 => {
                let binding = self.dealing_binding(&ceremony.open, &sender, &self.signer.identity().participant_id)?;
                let dealing = open_dealing(&self.participant_key, &binding, message.payload.as_slice())?;
                ceremony.round2.insert(sender.clone(), dealing);
                self.advance_ceremony(keys, ceremony)
            }
            _ => {
                let result: CeremonyResult = from_canonical_bytes(message.payload.as_slice()).map_err(|_| rejected(ErrorCode::InvalidRequest))?;
                ceremony.results.insert(sender.clone(), result.descriptor);
                self.finish_ceremony(keys, ceremony)
            }
        })();
        if let Err(error) = step {
            self.abort_ceremony(keys, ceremony);
            return Err(rejected(error.code));
        }
        Ok(())
    }

    fn start_ceremony(&self, state: &mut State, open: CeremonyOpen, opener: Option<&ParticipantId>) -> OicResult<()> {
        let keys = self.ceremonies.as_ref().ok_or_else(|| rejected(ErrorCode::UnsupportedCapability))?;
        let me = self.signer.identity().participant_id.clone();
        let c = &open.ceremony;
        let now = self.clock.now();
        if open.deadline <= now || open.deadline.0 - now.0 > MAX_CEREMONY_SECONDS {
            return Err(rejected(ErrorCode::InvalidRequest));
        }
        if c.institution_id != self.scope.institution_id || c.environment_id != self.scope.environment_id {
            return Err(rejected(ErrorCode::ScopeMismatch));
        }
        let committee = self
            .config
            .roster
            .body
            .committees
            .iter()
            .find(|committee| matches!(&committee.kind, CommitteeKind::Key { key_id, key_epoch, .. } if key_id == &c.key_id && *key_epoch == c.key_epoch))
            .ok_or_else(|| rejected(ErrorCode::PeerNotAdmitted))?;
        let CommitteeKind::Key { participants, backend, .. } = &committee.kind else {
            return Err(rejected(ErrorCode::Internal));
        };
        if participants != &c.participants || committee.threshold != c.threshold || backend != self.signer.backend() {
            return Err(rejected(ErrorCode::ScopeMismatch));
        }
        if !c.participants.contains(&me) || opener.is_some_and(|p| !c.participants.contains(p)) {
            return Err(rejected(ErrorCode::PeerNotAdmitted));
        }
        for participant in c.participants.iter().filter(|p| **p != me) {
            let node = self.config.roster.participant(participant).ok_or_else(|| rejected(ErrorCode::PeerNotAdmitted))?;
            if !self.config.roster.allows(CEREMONY_CHANNEL, &self.config.node_id, &node.node_id) {
                return Err(rejected(ErrorCode::PeerNotAdmitted));
            }
        }
        if state.ceremonies.contains_key(&open.ceremony_id)
            || state.ceremonies.values().any(|other| other.open.ceremony.key_id == c.key_id && other.status == CeremonyStatus::Running)
            || ceremony_key_paths(&keys.key_store, &c.key_id, c.key_epoch).0.exists()
        {
            return Err(rejected(ErrorCode::Conflict));
        }
        if state.ceremonies.len() >= MAX_CEREMONIES {
            state.ceremonies.retain(|_, other| other.status == CeremonyStatus::Running);
            if state.ceremonies.len() >= MAX_CEREMONIES {
                return Err(rejected(ErrorCode::Conflict));
            }
        }
        let round1 = keys.provider.dkg_part1(c)?;
        let mut ceremony = Ceremony {
            open,
            round1: BTreeMap::new(),
            round2: BTreeMap::new(),
            part2_done: false,
            derived: None,
            results: BTreeMap::new(),
            received: BTreeMap::new(),
            status: CeremonyStatus::Running,
            outbound: vec![],
        };
        let queued = (|| {
            let peers: Vec<ParticipantId> = ceremony.open.ceremony.participants.iter().filter(|p| **p != me).cloned().collect();
            if opener.is_none() {
                let open = Bytes(canonical_bytes(&ceremony.open)?);
                for peer in &peers {
                    let frame = self.ceremony_frame(&ceremony.open, peer, CEREMONY_OPEN, open.clone())?;
                    ceremony.outbound.push(frame);
                }
            }
            for peer in &peers {
                let frame = self.ceremony_frame(&ceremony.open, peer, CEREMONY_ROUND1, round1.clone())?;
                ceremony.outbound.push(frame);
            }
            self.journal("signer.ceremony_opened", BTreeMap::from([("ceremony".into(), domain_hash("OIC/CEREMONY_OPEN/v1", &ceremony.open)?)]), Epoch(0))
        })();
        if let Err(error) = queued {
            keys.provider.dkg_abort(&ceremony.open.ceremony.key_id);
            return Err(error);
        }
        state.ceremonies.insert(ceremony.open.ceremony_id.clone(), ceremony);
        Ok(())
    }

    /// Round 2 once every peer's round-1 package is here; derive the key once
    /// every round-2 package addressed to this participant is here.
    fn advance_ceremony(&self, keys: &CeremonyKeys, ceremony: &mut Ceremony) -> OicResult<()> {
        let peers = ceremony.open.ceremony.participants.len() - 1;
        let key_id = ceremony.open.ceremony.key_id.clone();
        if !ceremony.part2_done && ceremony.round1.len() == peers {
            for (to, package) in keys.provider.dkg_part2(&key_id, &ceremony.round1)? {
                let package = Zeroizing::new(package.0);
                let node = self.config.roster.participant(&to).ok_or_else(|| rejected(ErrorCode::PeerNotAdmitted))?;
                let key = node.participant_keys.get(&to).ok_or_else(|| rejected(ErrorCode::PeerNotAdmitted))?;
                let key = VerifyingKey::from_bytes(key.bytes.as_slice().try_into().map_err(|_| rejected(ErrorCode::InvalidSignature))?)
                    .map_err(|_| rejected(ErrorCode::InvalidSignature))?;
                let binding = self.dealing_binding(&ceremony.open, &self.signer.identity().participant_id, &to)?;
                let sealed = seal_dealing(&key, &binding, &package)?;
                let frame = self.ceremony_frame(&ceremony.open, &to, CEREMONY_ROUND2, Bytes(sealed))?;
                ceremony.outbound.push(frame);
            }
            ceremony.part2_done = true;
        }
        if ceremony.part2_done && ceremony.derived.is_none() && ceremony.round2.len() == peers {
            let round2 = ceremony.round2.iter().map(|(p, b)| (p.clone(), Bytes(b.to_vec()))).collect();
            let (descriptor, sealed) = keys.provider.dkg_part3(&key_id, &ceremony.round1, &round2)?;
            let result = Bytes(canonical_bytes(&CeremonyResult { descriptor: descriptor.clone() })?);
            for peer in ceremony.open.ceremony.participants.clone().iter().filter(|p| **p != self.signer.identity().participant_id) {
                let frame = self.ceremony_frame(&ceremony.open, peer, CEREMONY_RESULT, result.clone())?;
                ceremony.outbound.push(frame);
            }
            ceremony.results.insert(self.signer.identity().participant_id.clone(), descriptor.clone());
            ceremony.derived = Some((descriptor, sealed));
            self.finish_ceremony(keys, ceremony)?;
        }
        Ok(())
    }

    /// Store and load the key only when all `n` participants report the same descriptor.
    fn finish_ceremony(&self, keys: &CeremonyKeys, ceremony: &mut Ceremony) -> OicResult<()> {
        let Some((descriptor, sealed)) = ceremony.derived.clone() else {
            return Ok(());
        };
        if ceremony.results.values().any(|other| *other != descriptor) {
            return Err(rejected(ErrorCode::SessionRejected));
        }
        if ceremony.results.len() < ceremony.open.ceremony.participants.len() {
            return Ok(());
        }
        let (descriptor_path, share_path) = ceremony_key_paths(&keys.key_store, &descriptor.key_id, descriptor.key_epoch);
        let dir = descriptor_path.parent().ok_or_else(|| rejected(ErrorCode::RecoveryRequired))?;
        // Private like the key store itself: only this core may read the share.
        std::os::unix::fs::DirBuilderExt::mode(&mut std::fs::DirBuilder::new(), 0o700)
            .create(dir)
            .map_err(|_| rejected(ErrorCode::RecoveryRequired))?;
        write_private(&share_path, sealed.as_slice())?;
        // The descriptor is written last: its presence marks a complete key.
        write_private(&descriptor_path, &canonical_bytes(&descriptor)?)?;
        self.signer.load_key(&descriptor, &sealed)?;
        self.journal(
            "signer.ceremony_completed",
            BTreeMap::from([("public_key".into(), oic_signer::public_key_hash(&descriptor.public_key)?)]),
            Epoch(0),
        )?;
        ceremony.status = CeremonyStatus::Complete(Box::new(descriptor));
        Ok(())
    }

    pub(crate) fn abort_ceremony(&self, keys: &CeremonyKeys, ceremony: &mut Ceremony) {
        if ceremony.status == CeremonyStatus::Running {
            keys.provider.dkg_abort(&ceremony.open.ceremony.key_id);
            ceremony.status = CeremonyStatus::Aborted;
        }
        ceremony.round2.clear();
        ceremony.derived = None;
        ceremony.outbound.clear();
    }

    /// Abort every running ceremony (used by a local halt).
    pub(crate) fn abort_ceremonies(&self, state: &mut State) {
        if let Some(keys) = &self.ceremonies {
            for ceremony in state.ceremonies.values_mut() {
                self.abort_ceremony(keys, ceremony);
            }
        }
    }

    pub(crate) fn check_ceremony_deadline(&self, ceremony: &mut Ceremony) {
        if self.clock.now() >= ceremony.open.deadline {
            if let Some(keys) = &self.ceremonies {
                self.abort_ceremony(keys, ceremony);
            }
        }
    }

    fn dealing_binding(&self, open: &CeremonyOpen, from: &ParticipantId, to: &ParticipantId) -> OicResult<Hash32> {
        domain_hash(
            "OIC/DKG_DEALING/v1",
            &DealingBinding {
                scope: &self.scope,
                ceremony_id: &open.ceremony_id,
                key_id: &open.ceremony.key_id,
                key_epoch: open.ceremony.key_epoch,
                from,
                to,
            },
        )
    }

    fn ceremony_frame(&self, open: &CeremonyOpen, to: &ParticipantId, round: u16, payload: Bytes) -> OicResult<Outbound> {
        let node = self.config.roster.participant(to).ok_or_else(|| rejected(ErrorCode::PeerNotAdmitted))?;
        let message = PeerMessage {
            session_id: open.ceremony_id.clone(),
            key_id: open.ceremony.key_id.clone(),
            key_epoch: open.ceremony.key_epoch,
            from: self.signer.identity().participant_id.clone(),
            from_generation: self.signer.generation(),
            to: Some(to.clone()),
            round,
            sequence: round as u64,
            protocol_version: CEREMONY_PROTOCOL_VERSION.into(),
            payload,
        };
        let frame = SignedPeerMessage::sign(message, self.scope.clone(), &self.participant_key)
            .and_then(|m| m.encode_point_to_point(FrameKind::MpcCeremony, MAX_BODY_LEN))
            .map_err(|_| rejected(ErrorCode::InvalidRequest))?;
        Ok(Outbound { to: node.node_id.clone(), channel: CEREMONY_CHANNEL, frame })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dealings_open_only_for_their_recipient_and_binding() {
        let alice = SigningKey::from_bytes(&[1; 32]);
        let bob = SigningKey::from_bytes(&[2; 32]);
        let binding = Hash32([9; 32]);
        let sealed = seal_dealing(&alice.verifying_key(), &binding, b"round-2 package").unwrap();
        assert_eq!(open_dealing(&alice, &binding, &sealed).unwrap().as_slice(), b"round-2 package");
        // Two seals of the same dealing differ (fresh ephemeral key), and the
        // plaintext does not appear in the ciphertext a net process relays.
        let again = seal_dealing(&alice.verifying_key(), &binding, b"round-2 package").unwrap();
        assert_ne!(sealed, again);
        assert!(!sealed.windows(15).any(|w| w == b"round-2 package"));
        // Another participant's key, another binding (ceremony, sender or
        // recipient), or one flipped bit is refused.
        assert_eq!(open_dealing(&bob, &binding, &sealed).unwrap_err().code, ErrorCode::InvalidSignature);
        assert_eq!(open_dealing(&alice, &Hash32([8; 32]), &sealed).unwrap_err().code, ErrorCode::InvalidSignature);
        let mut tampered = sealed.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert_eq!(open_dealing(&alice, &binding, &tampered).unwrap_err().code, ErrorCode::InvalidSignature);
        assert!(open_dealing(&alice, &binding, &sealed[..20]).is_err());
        // A low-order ephemeral point yields an all-zero shared secret.
        let mut low_order = DEALING_MAGIC.to_vec();
        low_order.extend([0; 32]);
        low_order.extend(&sealed[DEALING_MAGIC.len() + 32..]);
        assert_eq!(open_dealing(&alice, &binding, &low_order).unwrap_err().code, ErrorCode::InvalidSignature);
    }
}
