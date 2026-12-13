//! Networked share refresh and lost-share repair for the cggmp24 secp256k1
//! backend (EVM, Bitcoin) on `mpc.ceremony` (channel 21; RFC 0001 §6.1,
//! §7.4; A33).
//!
//! **Not audited; never use with real funds. The construction awaits
//! Naman's specialist cryptography review:** it runs the provider's
//! Feldman reshare at a higher key epoch plus a new cggmp24 aux-info
//! generation (`Cggmp24Secp256k1Provider::refresh_deal`, `refresh_start`,
//! `install_refresh`; docs/share-refresh-and-repair.md). The reshare has no
//! complaint round and no agreement on the dealer set; this module only
//! carries its messages between cores and handles staging, install,
//! retirement and recovery the way [`crate::ceremony`] does for FROST.
//!
//! Call sequence:
//!
//! 1. Open each participant's core with
//!    [`SignerCore::with_ecdsa_ceremonies`] (the signer's own cggmp24
//!    provider instance, a private key store and a [`PrimeSource`]).
//! 2. Have the administrative quorum publish a roster with a
//!    `CommitteeKind::Key` committee for the new epoch, then call
//!    `open_ceremony` on one party with `CeremonyProcedure::Refresh` (the
//!    new epoch's committee: the old members or a subset of at least the
//!    threshold) or `CeremonyProcedure::Repair { helpers, target }`.
//! 3. Relay frames exactly as for FROST (`outbound_at`, `deliver_ceremony`)
//!    and poll `ceremony_status` until `Complete`.
//!
//! The procedures:
//!
//! * **Refresh**: every committee member deals its Lagrange-weighted share
//!   to every other member, all run the reshare and the aux-info
//!   generation, and each stages the new share durably
//!   (`<epoch dir>.staged`, holding the provider's sealed staged blob)
//!   before it sends its result. When every result agrees (same descriptor
//!   and same hash of every member's public share), each installs the new
//!   share, stores it under [`crate::ceremony_key_paths`], loads it into its
//!   signer, erases its stored copy of the old epoch and journals
//!   `signer.refresh_completed`.
//! * **Repair**: a refresh whose committee includes a replacement core for
//!   the lost member (`target`, with an empty key store). Only `helpers`
//!   deal; `helpers` plus `target` must be the whole committee of the new
//!   epoch, because every share changes (unlike FROST's repairable scheme,
//!   which rebuilds one share at the same epoch). The target journals
//!   `signer.repair_completed`, each helper `signer.repair_helped`.
//!
//! Wire (`protocol_version` [`CGGMP24_CEREMONY_PROTOCOL_VERSION`]): the
//! signed open (round 0) and result (round 3) as for FROST; everything else
//! is round 2, an ordered stream from each party to each other party
//! (`sequence` 1, 2, ... per pair) of chunks of at most 24 KiB, each
//! encrypted to the recipient's roster participant key with the FROST
//! ceremony's payload encryption (same review caveat). A stream carries the
//! sender's reshare deal, if it deals, then its cggmp24 messages; a
//! broadcast message is sent to every peer separately and cggmp24's own
//! reliable-broadcast check compares the copies.
//!
//! Refusals: no cggmp24 ceremony support, a `Dkg` procedure, or a procedure
//! the backend does not declare → `UnsupportedCapability`; a repair whose
//! helpers and target are not the committee → `InvalidRequest`; the other
//! refusals of `open_ceremony` and `deliver_ceremony`. A party that sends two
//! different frames for one sequence, a chunk out of order, a deal that does
//! not match the others, a missed deadline or disagreeing results abort the
//! ceremony on this core; a core that staged its share keeps it for
//! [`SignerCore::resume_refresh`]. Test:
//! `cggmp24_refresh_and_repair_run_as_ceremonies_and_retire_old_shares` in
//! `tests/ecdsa_ceremony.rs` (`--release -- --ignored`, in the CI job
//! "ECDSA user-share acceptance").

use crate::ceremony::{ceremony_record_path, erase_stored_key, open_dealing, record_ceremony, seal_dealing, staged_key_dir, store_key, sync_dir, write_key_dir, CeremonyStatus};
use crate::{rejected, ceremony_key_paths, Outbound, SignerCore, State, CEREMONY_CHANNEL, MAX_CEREMONY_SECONDS};
use ed25519_dalek::VerifyingKey;
use oic_canonical_encoding::{canonical_bytes, domain_hash, from_canonical_bytes, sha256};
use oic_crypto_provider::{is_user_participant, PeerMessage, RootId};
use oic_crypto_provider_cggmp24_secp256k1::user_share::{NetworkPublic, ReshareDeal, ResharePublic, ReshareShare};
use oic_crypto_provider_cggmp24_secp256k1::wire::CeremonyPhase;
use oic_crypto_provider_cggmp24_secp256k1::{CeremonyMessage, Cggmp24Secp256k1Provider, Primes};
use oic_domain_types::*;
use oic_membership::CommitteeKind;
use oic_peer_wire::{
    CeremonyOpen, CeremonyProcedure, CeremonyResult, ExpectedPeerMessage, FrameKind, SignedPeerMessage, CEREMONY_OPEN, CEREMONY_RESULT, CEREMONY_ROUND2,
    CGGMP24_CEREMONY_PROTOCOL_VERSION, MAX_BODY_LEN,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::Arc,
};
use zeroize::{Zeroize, Zeroizing};

/// Where a core gets the safe primes of its next cggmp24 aux-info run.
///
/// Called under the core's state lock, so it must return at once:
/// generating safe primes takes about a minute, so a deployment
/// pregenerates them (for example a background thread calling
/// `Primes::generate(&mut OsRng)` into a slot) and the source hands out the
/// next set, or `Ok(None)` while none is ready. On `None` the ceremony
/// waits, and every outbound sweep (`SignerCore::outbound_at` with offset
/// 0) asks again until the deadline. An error aborts the ceremony. Every
/// set must be used once.
pub type PrimeSource = Arc<dyn Fn() -> OicResult<Option<Primes>> + Send + Sync>;

/// Data bytes per stream chunk; with the encryption and framing it stays
/// under `MAX_PAYLOAD_LEN`.
const CHUNK: usize = 24 * 1024;
/// Chunks one sender may hold out of order at this core.
const MAX_HELD: usize = 4096;
/// Largest reassembled stream item: the canonical decoder's own limit,
/// checked before each append so a peer cannot make this core buffer more
/// than it could ever decode.
const MAX_ITEM: usize = oic_canonical_encoding::value::MAX_TOTAL_LEN;
/// cggmp24 messages one sender may have buffered before this core starts
/// its reshare; together they hold at most `MAX_ITEM` bytes.
const MAX_EARLY: usize = 64;
/// Frames one ceremony records from all its peers: far above a refresh's
/// traffic (a few thousand chunks at 16 parties).
const MAX_RECEIVED: usize = 1 << 16;

pub(crate) struct EcdsaCeremonyKeys {
    pub(crate) provider: Arc<Cggmp24Secp256k1Provider>,
    pub(crate) key_store: PathBuf,
    primes: PrimeSource,
}

/// One sender's reshare deal for this member, as carried in its stream.
#[derive(Serialize, Deserialize)]
struct DealPayload {
    /// The key's public state the dealer holds; every dealer must report
    /// the same, and a member that holds the key compares it with its own.
    old: NetworkPublic,
    public: ResharePublic,
    /// This member's sub-share of `x_net`, 32-byte big-endian.
    network: Bytes,
    /// This member's sub-share of each user's rotation offset.
    users: BTreeMap<RootId, Bytes>,
}

impl Drop for DealPayload {
    fn drop(&mut self) {
        self.network.0.zeroize();
        self.users.values_mut().for_each(|b| b.0.zeroize());
    }
}

#[derive(Serialize, Deserialize)]
enum StreamItem {
    Deal(DealPayload),
    Protocol { phase: CeremonyPhase, broadcast: bool, payload: Bytes },
}

impl Drop for StreamItem {
    fn drop(&mut self) {
        if let StreamItem::Protocol { payload, .. } = self {
            payload.0.zeroize();
        }
    }
}

/// One encrypted round-2 frame's plaintext: part `part` of `parts` of one
/// canonically encoded [`StreamItem`].
#[derive(Serialize, Deserialize)]
struct Chunk {
    part: u32,
    parts: u32,
    data: Bytes,
}

impl Drop for Chunk {
    fn drop(&mut self) {
        self.data.0.zeroize();
    }
}

pub(crate) struct EcdsaCeremony {
    open: CeremonyOpen,
    dealers: Vec<ParticipantId>,
    deals: BTreeMap<ParticipantId, (NetworkPublic, ReshareDeal)>,
    started: bool,
    /// Per sender: the next stream sequence to process.
    next: BTreeMap<ParticipantId, u64>,
    /// Decrypted chunks that arrived ahead of `next`.
    held: BTreeMap<(ParticipantId, u64), Zeroizing<Vec<u8>>>,
    /// Per sender: the parts of an item received so far, and their count.
    partial: BTreeMap<ParticipantId, (Zeroizing<Vec<u8>>, u32)>,
    /// cggmp24 messages that arrived before this core started its reshare.
    early: Vec<CeremonyMessage>,
    /// Per recipient: the last stream sequence this core sent it.
    sent: BTreeMap<ParticipantId, u64>,
    derived: Option<CeremonyResult>,
    results: BTreeMap<ParticipantId, CeremonyResult>,
    received: BTreeMap<(ParticipantId, u16, u64), Hash32>,
    status: CeremonyStatus,
    pub(crate) outbound: Vec<Outbound>,
}

impl EcdsaCeremony {
    pub(crate) fn deadline(&self) -> UnixSeconds {
        self.open.deadline
    }

    fn parties(&self) -> Vec<ParticipantId> {
        self.open.ceremony.participants.clone()
    }

    /// Drop the round state. `outbound` is kept: a completed ceremony may
    /// still have to send its result to peers that derived before it did.
    fn wipe(&mut self) {
        self.deals.clear();
        self.held.clear();
        self.partial.clear();
        self.early.clear();
    }
}

impl SignerCore {
    /// Enable networked cggmp24 share refresh and lost-share repair on this
    /// core (see the [module docs](crate::ecdsa_ceremony)).
    ///
    /// `provider` must be the cggmp24 provider instance (the same `Arc`)
    /// this core's signer was opened with; `key_store` an existing
    /// directory private to this core (no group or other permission bits);
    /// `primes` the source of each run's safe primes. Call it once, right
    /// after [`SignerCore::open`]. Refusals: a second call, FROST ceremonies
    /// already enabled, a signer on another backend, or another provider
    /// instance → `UnsupportedCapability`; a missing or shared directory →
    /// `InvalidRequest`; a staged refresh share in `key_store` that does not
    /// open → `RecoveryRequired`. A staged share newer than the loaded key
    /// goes back into the provider, which freezes per-user changes until it
    /// is resumed or discarded.
    pub fn with_ecdsa_ceremonies(mut self, provider: Arc<Cggmp24Secp256k1Provider>, key_store: PathBuf, primes: PrimeSource) -> OicResult<Self> {
        use std::os::unix::fs::PermissionsExt;
        if self.ecdsa_ceremonies.is_some()
            || self.ceremonies.is_some()
            || self.signer.backend().backend_id != oic_crypto_provider_cggmp24_secp256k1::BACKEND_ID
            || provider.participant() != &self.signer.identity().participant_id
            || !self.signer.uses_provider(&provider)
        {
            return Err(rejected(ErrorCode::UnsupportedCapability));
        }
        let metadata = std::fs::symlink_metadata(&key_store).map_err(|_| rejected(ErrorCode::InvalidRequest))?;
        if !metadata.is_dir() || metadata.permissions().mode() & 0o077 != 0 {
            return Err(rejected(ErrorCode::InvalidRequest));
        }
        // A share staged by a refresh that did not install before a restart
        // can still be installed (`resume_refresh`) or discarded: put it back
        // in the provider, whose staged refresh freezes per-user changes, so
        // the users it carries cannot diverge from it in between.
        for entry in std::fs::read_dir(&key_store).map_err(|_| rejected(ErrorCode::InvalidRequest))? {
            let dir = entry.map_err(|_| rejected(ErrorCode::RecoveryRequired))?.path();
            // A `.staging-*` directory is a write that crashed before its
            // rename: nothing can install it.
            if dir.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with(".staging-")) {
                std::fs::remove_dir_all(&dir).map_err(|_| rejected(ErrorCode::RecoveryRequired))?;
                sync_dir(&key_store)?;
                continue;
            }
            let Ok(bytes) = std::fs::read(dir.join("descriptor.bin")) else { continue };
            let stored: KeyDescriptor = from_canonical_bytes(&bytes).map_err(|_| rejected(ErrorCode::RecoveryRequired))?;
            if dir != staged_key_dir(&key_store, &stored.key_id, stored.key_epoch) {
                continue;
            }
            if self.signer.loaded_key(&stored.key_id).is_some_and(|loaded| loaded.key_epoch >= stored.key_epoch) {
                continue;
            }
            let share_name = ceremony_key_paths(&key_store, &stored.key_id, stored.key_epoch).1;
            let blob = std::fs::read(dir.join(share_name.file_name().unwrap_or_default())).map_err(|_| rejected(ErrorCode::RecoveryRequired))?;
            provider.resume_refresh(&stored, &Bytes(blob)).map_err(|_| rejected(ErrorCode::RecoveryRequired))?;
        }
        self.ecdsa_ceremonies = Some(EcdsaCeremonyKeys { provider, key_store, primes });
        Ok(self)
    }

    pub(crate) fn open_ecdsa_ceremony(&self, open: CeremonyOpen) -> OicResult<()> {
        let mut state = self.state.lock();
        if state.halt.halted {
            return Err(rejected(ErrorCode::NodeHalted));
        }
        self.start_ecdsa_ceremony(&mut state, open, None)
    }

    pub(crate) fn ecdsa_ceremony_status(&self, ceremony_id: &SigningSessionId) -> Option<CeremonyStatus> {
        let mut state = self.state.lock();
        let ceremony = state.ecdsa_ceremonies.get_mut(ceremony_id)?;
        self.check_ecdsa_deadline(ceremony);
        Some(ceremony.status.clone())
    }

    fn start_ecdsa_ceremony(&self, state: &mut State, open: CeremonyOpen, opener: Option<&ParticipantId>) -> OicResult<()> {
        let keys = self.ecdsa_ceremonies.as_ref().ok_or_else(|| rejected(ErrorCode::UnsupportedCapability))?;
        let me = self.signer.identity().participant_id.clone();
        let c = &open.ceremony;
        let now = self.clock.now();
        if open.deadline <= now || open.deadline.0 - now.0 > MAX_CEREMONY_SECONDS {
            return Err(rejected(ErrorCode::InvalidRequest));
        }
        if c.institution_id != self.scope.institution_id || c.environment_id != self.scope.environment_id {
            return Err(rejected(ErrorCode::ScopeMismatch));
        }
        let backend = self.signer.backend();
        let committee_set: BTreeSet<&ParticipantId> = c.participants.iter().collect();
        if committee_set.len() != c.participants.len() || c.participants.iter().any(is_user_participant) {
            return Err(rejected(ErrorCode::ScopeMismatch));
        }
        let dealers = match &open.procedure {
            CeremonyProcedure::Refresh if backend.supports_refresh => c.participants.clone(),
            CeremonyProcedure::Repair { helpers, target } if backend.supports_recover_or_replace => {
                if is_user_participant(target) || helpers.iter().any(is_user_participant) {
                    return Err(rejected(ErrorCode::ScopeMismatch));
                }
                let distinct: BTreeSet<&ParticipantId> = helpers.iter().collect();
                let parties: BTreeSet<&ParticipantId> = helpers.iter().chain([target]).collect();
                if distinct.len() != helpers.len() || distinct.contains(target) || helpers.len() < c.threshold as usize || parties != committee_set {
                    return Err(rejected(ErrorCode::InvalidRequest));
                }
                helpers.clone()
            }
            _ => return Err(rejected(ErrorCode::UnsupportedCapability)),
        };
        // The committee of the new epoch, exactly as the roster lists it.
        let committee = self
            .config
            .roster
            .body
            .committees
            .iter()
            .find(|committee| matches!(&committee.kind, CommitteeKind::Key { key_id, key_epoch, .. } if key_id == &c.key_id && *key_epoch == c.key_epoch))
            .ok_or_else(|| rejected(ErrorCode::PeerNotAdmitted))?;
        let CommitteeKind::Key { participants, backend: committee_backend, .. } = &committee.kind else {
            return Err(rejected(ErrorCode::Internal));
        };
        if participants != &c.participants || committee.threshold != c.threshold || committee_backend != backend {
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
        if state.ecdsa_ceremonies.contains_key(&open.ceremony_id)
            // A swept ceremony keeps its id through its durable record.
            || ceremony_record_path(&keys.key_store, &open.ceremony_id).exists()
            || state.ecdsa_ceremonies.values().any(|other| other.open.ceremony.key_id == c.key_id && other.status == CeremonyStatus::Running)
            || ceremony_key_paths(&keys.key_store, &c.key_id, c.key_epoch).0.exists()
            || staged_key_dir(&keys.key_store, &c.key_id, c.key_epoch).exists()
            // A refresh staged by an earlier ceremony whose outcome is
            // unknown stays until it is resumed or discarded; refusing here,
            // before any provider call, keeps this open's failure cleanup
            // from touching it.
            || keys.provider.staged_refresh(&c.key_id).is_some()
        {
            return Err(rejected(ErrorCode::Conflict));
        }
        if state.ecdsa_ceremonies.len() >= 4 {
            // A completed ceremony stays until its deadline: peers that have
            // not yet derived still need the result it queued.
            let now = self.clock.now();
            state.ecdsa_ceremonies.retain(|_, other| {
                // An aborted core that derived also still sends its result.
                other.status == CeremonyStatus::Running || (!other.outbound.is_empty() && now < other.open.deadline)
            });
            if state.ecdsa_ceremonies.len() >= 4 {
                return Err(rejected(ErrorCode::Conflict));
            }
        }
        // A repair target holds no share of the key; every other party holds
        // an older epoch of it.
        let held = keys.provider.network_public(&c.key_id).ok();
        let target = matches!(&open.procedure, CeremonyProcedure::Repair { target, .. } if *target == me);
        match (&held, target) {
            (Some(_), true) => return Err(rejected(ErrorCode::Conflict)),
            (None, false) => return Err(rejected(ErrorCode::NotFound)),
            (Some(old), false) if old.descriptor.key_epoch >= c.key_epoch => return Err(rejected(ErrorCode::ScopeMismatch)),
            // A share-less target refuses a repair at or below the epoch its
            // node already installed: a relayed open of a finished repair
            // would otherwise hold the key and block the intended one.
            (None, true) if keys.provider.installed_epoch_floor(&c.key_id)? >= c.key_epoch => return Err(rejected(ErrorCode::ScopeMismatch)),
            _ => {}
        }
        let mut ceremony = EcdsaCeremony {
            open: open.clone(),
            dealers: dealers.clone(),
            deals: BTreeMap::new(),
            started: false,
            next: BTreeMap::new(),
            held: BTreeMap::new(),
            partial: BTreeMap::new(),
            early: Vec::new(),
            sent: BTreeMap::new(),
            derived: None,
            results: BTreeMap::new(),
            received: BTreeMap::new(),
            status: CeremonyStatus::Running,
            outbound: Vec::new(),
        };
        let queued = (|| {
            let peers: Vec<ParticipantId> = c.participants.iter().filter(|p| **p != me).cloned().collect();
            if opener.is_none() {
                let bytes = Bytes(canonical_bytes(&open)?);
                for peer in &peers {
                    let frame = self.peer_frame(&open, peer, CEREMONY_OPEN, CEREMONY_OPEN as u64, CGGMP24_CEREMONY_PROTOCOL_VERSION, bytes.clone())?;
                    ceremony.outbound.push(frame);
                }
            }
            if let (true, Some(old)) = (dealers.contains(&me), &held) {
                let mut deal = keys.provider.refresh_deal(&c.key_id, &dealers, &c.participants)?;
                for peer in &peers {
                    let share = deal.shares.remove(peer).ok_or_else(|| rejected(ErrorCode::Internal))?;
                    let item = StreamItem::Deal(DealPayload {
                        old: old.clone(),
                        public: deal.public.clone(),
                        network: Bytes(share.network.to_vec()),
                        users: share.users.iter().map(|(root, s)| (*root, Bytes(s.to_vec()))).collect(),
                    });
                    self.send_item(&mut ceremony, peer, &item)?;
                }
                let own = deal.shares.remove(&me).ok_or_else(|| rejected(ErrorCode::Internal))?;
                ceremony.deals.insert(me.clone(), (old.clone(), ReshareDeal { public: deal.public, shares: BTreeMap::from([(me.clone(), own)]) }));
            }
            self.journal("signer.ceremony_opened", BTreeMap::from([("ceremony".into(), domain_hash("OIC/CEREMONY_OPEN/v1", &open)?)]), Epoch(0))?;
            self.try_start_ecdsa(keys, &mut ceremony)
        })();
        if let Err(error) = queued {
            keys.provider.abort_refresh(&c.key_id);
            return Err(error);
        }
        state.ecdsa_ceremonies.insert(open.ceremony_id.clone(), ceremony);
        Ok(())
    }

    pub(crate) fn deliver_ecdsa_ceremony(&self, keys: &EcdsaCeremonyKeys, from: &NodeId, frame: &[u8]) -> OicResult<()> {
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
        let (round, sequence) = (signed.round(), signed.sequence());
        let sequence_ok = match round {
            CEREMONY_OPEN | CEREMONY_RESULT => sequence == round as u64,
            CEREMONY_ROUND2 => sequence >= 1,
            _ => false,
        };
        if !sequence_ok {
            return Err(rejected(ErrorCode::InvalidRequest));
        }
        let ceremony_id = signed.session_id().clone();
        let (key_id, key_epoch) = match state.ecdsa_ceremonies.get(&ceremony_id) {
            Some(c) => (c.open.ceremony.key_id.clone(), c.open.ceremony.key_epoch),
            None if round == CEREMONY_OPEN => (signed.key_hint().0.clone(), signed.key_hint().1),
            None => return Err(rejected(ErrorCode::NotFound)),
        };
        let me = self.signer.identity().participant_id.clone();
        let expected = ExpectedPeerMessage {
            scope: self.scope.clone(),
            session_id: ceremony_id.clone(),
            key_id,
            key_epoch,
            from: sender.clone(),
            from_generation: origin.signer_instance_generation,
            to: me.clone(),
            round,
            sequence,
            protocol_version: CGGMP24_CEREMONY_PROTOCOL_VERSION.into(),
        };
        let message = signed.verify(&expected, &key).map_err(|_| rejected(ErrorCode::InvalidSignature))?;
        if !state.ecdsa_ceremonies.contains_key(&ceremony_id) {
            let open: CeremonyOpen = from_canonical_bytes(message.payload.as_slice()).map_err(|_| rejected(ErrorCode::InvalidRequest))?;
            if open.ceremony_id != ceremony_id || open.ceremony.key_id != message.key_id || open.ceremony.key_epoch != message.key_epoch {
                return Err(rejected(ErrorCode::ScopeMismatch));
            }
            self.start_ecdsa_ceremony(&mut state, open, Some(&sender))?;
        }
        let ceremony = state.ecdsa_ceremonies.get_mut(&ceremony_id).ok_or_else(|| rejected(ErrorCode::Internal))?;
        self.check_ecdsa_deadline(ceremony);
        if !ceremony.open.ceremony.participants.contains(&sender) || sender == me {
            return Err(rejected(ErrorCode::PeerNotAdmitted));
        }
        let hash = sha256(message.payload.as_slice());
        if let Some(previous) = ceremony.received.get(&(sender.clone(), round, sequence)) {
            if *previous == hash {
                return Ok(());
            }
            self.abort_ecdsa_ceremony(keys, ceremony);
            return Err(rejected(ErrorCode::SessionRejected));
        }
        // An ended ceremony records nothing more, and a running one holds a
        // bounded number of frames.
        if ceremony.status != CeremonyStatus::Running {
            return Ok(());
        }
        if ceremony.received.len() >= MAX_RECEIVED {
            self.abort_ecdsa_ceremony(keys, ceremony);
            return Err(rejected(ErrorCode::SessionRejected));
        }
        ceremony.received.insert((sender.clone(), round, sequence), hash);
        let step = (|| match round {
            CEREMONY_OPEN => {
                let open: CeremonyOpen = from_canonical_bytes(message.payload.as_slice()).map_err(|_| rejected(ErrorCode::InvalidRequest))?;
                if open != ceremony.open {
                    return Err(rejected(ErrorCode::SessionRejected));
                }
                Ok(())
            }
            CEREMONY_ROUND2 => {
                let binding = self.dealing_binding(&ceremony.open, &sender, &me)?;
                let chunk = open_dealing(&self.participant_key, &binding, message.payload.as_slice())?;
                let next = *ceremony.next.get(&sender).unwrap_or(&1);
                if sequence >= next {
                    if ceremony.held.len() >= MAX_HELD {
                        return Err(rejected(ErrorCode::Conflict));
                    }
                    ceremony.held.insert((sender.clone(), sequence), chunk);
                }
                self.drain_ecdsa_stream(keys, ceremony, &sender)
            }
            _ => {
                let result: CeremonyResult = from_canonical_bytes(message.payload.as_slice()).map_err(|_| rejected(ErrorCode::InvalidRequest))?;
                ceremony.results.insert(sender.clone(), result);
                self.finish_ecdsa_ceremony(keys, ceremony)
            }
        })();
        if let Err(error) = step {
            self.abort_ecdsa_ceremony(keys, ceremony);
            return Err(rejected(error.code));
        }
        Ok(())
    }

    /// Process `sender`'s stream chunks in sequence order: reassemble each
    /// item and act on it.
    fn drain_ecdsa_stream(&self, keys: &EcdsaCeremonyKeys, ceremony: &mut EcdsaCeremony, sender: &ParticipantId) -> OicResult<()> {
        loop {
            let next = *ceremony.next.get(sender).unwrap_or(&1);
            let Some(bytes) = ceremony.held.remove(&(sender.clone(), next)) else { return Ok(()) };
            ceremony.next.insert(sender.clone(), next + 1);
            let chunk: Chunk = from_canonical_bytes(&bytes).map_err(|_| rejected(ErrorCode::InvalidRequest))?;
            let (buffer, count) = ceremony.partial.entry(sender.clone()).or_insert_with(|| (Zeroizing::new(Vec::new()), 0));
            if chunk.parts == 0
                || chunk.part != *count
                || chunk.part >= chunk.parts
                || chunk.data.0.len() > CHUNK
                || buffer.len() + chunk.data.0.len() > MAX_ITEM
            {
                return Err(rejected(ErrorCode::SessionRejected));
            }
            buffer.extend_from_slice(chunk.data.as_slice());
            *count += 1;
            if *count < chunk.parts {
                continue;
            }
            let (item_bytes, _) = ceremony.partial.remove(sender).ok_or_else(|| rejected(ErrorCode::Internal))?;
            let item: StreamItem = from_canonical_bytes(&item_bytes).map_err(|_| rejected(ErrorCode::InvalidRequest))?;
            self.ecdsa_item(keys, ceremony, sender, item)?;
        }
    }

    fn ecdsa_item(&self, keys: &EcdsaCeremonyKeys, ceremony: &mut EcdsaCeremony, sender: &ParticipantId, item: StreamItem) -> OicResult<()> {
        let me = self.signer.identity().participant_id.clone();
        match &item {
            StreamItem::Deal(deal) => {
                if !ceremony.dealers.contains(sender) || ceremony.deals.contains_key(sender) || ceremony.started || deal.public.dealer != *sender {
                    return Err(rejected(ErrorCode::SessionRejected));
                }
                let network: [u8; 32] = deal.network.as_slice().try_into().map_err(|_| rejected(ErrorCode::InvalidRequest))?;
                let users = deal
                    .users
                    .iter()
                    .map(|(root, s)| Ok((*root, Zeroizing::new(<[u8; 32]>::try_from(s.as_slice()).map_err(|_| rejected(ErrorCode::InvalidRequest))?))))
                    .collect::<OicResult<_>>()?;
                let share = ReshareShare { network: Zeroizing::new(network), users };
                ceremony.deals.insert(sender.clone(), (deal.old.clone(), ReshareDeal { public: deal.public.clone(), shares: BTreeMap::from([(me, share)]) }));
                self.try_start_ecdsa(keys, ceremony)
            }
            StreamItem::Protocol { phase, broadcast, payload } => {
                let message = CeremonyMessage {
                    key_id: ceremony.open.ceremony.key_id.clone(),
                    key_epoch: ceremony.open.ceremony.key_epoch,
                    phase: *phase,
                    from: sender.clone(),
                    to: (!broadcast).then_some(me),
                    payload: payload.clone(),
                };
                if ceremony.started {
                    self.feed_ecdsa(keys, ceremony, message)
                } else {
                    // A peer cannot get past its first round before this
                    // core starts, so it has few early messages: cap them.
                    let (count, bytes) = ceremony.early.iter().filter(|m| m.from == *sender).fold((0, 0), |(n, b), m| (n + 1, b + m.payload.0.len()));
                    if count >= MAX_EARLY || bytes + message.payload.0.len() > MAX_ITEM {
                        return Err(rejected(ErrorCode::SessionRejected));
                    }
                    ceremony.early.push(message);
                    Ok(())
                }
            }
        }
    }

    /// Start the reshare once every dealer's deal is here and they agree on
    /// the key's public state.
    fn try_start_ecdsa(&self, keys: &EcdsaCeremonyKeys, ceremony: &mut EcdsaCeremony) -> OicResult<()> {
        if ceremony.started || ceremony.deals.len() < ceremony.dealers.len() {
            return Ok(());
        }
        let key_id = ceremony.open.ceremony.key_id.clone();
        let old = ceremony.deals.values().next().map(|(old, _)| old.clone()).ok_or_else(|| rejected(ErrorCode::Internal))?;
        if ceremony.deals.values().any(|(other, _)| *other != old) {
            return Err(rejected(ErrorCode::SessionRejected));
        }
        if let Ok(own) = keys.provider.network_public(&key_id) {
            if own != old {
                return Err(rejected(ErrorCode::SessionRejected));
            }
        }
        // No primes ready yet: wait; the next outbound sweep asks again.
        let Some(primes) = (keys.primes)()? else { return Ok(()) };
        let deals: Vec<ReshareDeal> = ceremony.dealers.iter().filter_map(|d| ceremony.deals.remove(d).map(|(_, deal)| deal)).collect();
        let messages = keys.provider.refresh_start(&ceremony.open.ceremony, &old, &deals, primes)?;
        drop(deals);
        ceremony.started = true;
        for message in messages {
            self.send_protocol(ceremony, message)?;
        }
        for message in std::mem::take(&mut ceremony.early) {
            self.feed_ecdsa(keys, ceremony, message)?;
        }
        Ok(())
    }

    /// Start every running ceremony that holds all its deals but was
    /// waiting for primes; one that fails is aborted. Called once per
    /// outbound sweep.
    pub(crate) fn retry_ecdsa_starts(&self, ceremonies: &mut BTreeMap<SigningSessionId, EcdsaCeremony>) {
        let Some(keys) = &self.ecdsa_ceremonies else { return };
        for ceremony in ceremonies.values_mut().filter(|c| c.status == CeremonyStatus::Running && !c.started) {
            // The sweep's clock reading may be stale by now: a ceremony whose
            // deadline passed meanwhile is aborted, not started.
            self.check_ecdsa_deadline(ceremony);
            if ceremony.status != CeremonyStatus::Running {
                continue;
            }
            if self.try_start_ecdsa(keys, ceremony).is_err() {
                self.abort_ecdsa_ceremony(keys, ceremony);
            }
        }
    }

    fn feed_ecdsa(&self, keys: &EcdsaCeremonyKeys, ceremony: &mut EcdsaCeremony, message: CeremonyMessage) -> OicResult<()> {
        let key_id = ceremony.open.ceremony.key_id.clone();
        let step = keys.provider.dkg_receive(&key_id, &message)?;
        for out in step.outgoing {
            self.send_protocol(ceremony, out)?;
        }
        let Some((descriptor, staged)) = step.finished else { return Ok(()) };
        // Durable before any peer can see our result: a peer that completes
        // erases its old epoch, so this core must be able to install the new
        // one even if it aborts or crashes now (`resume_refresh`).
        write_key_dir(&keys.key_store, &staged_key_dir(&keys.key_store, &key_id, descriptor.key_epoch), &descriptor, &staged)?;
        let public = keys.provider.staged_network_public(&key_id)?;
        let result = CeremonyResult { descriptor, public_key_package: sha256(&canonical_bytes(&public)?) };
        record_ceremony(&keys.key_store, &ceremony.open.ceremony_id, &result)?;
        let bytes = Bytes(canonical_bytes(&result)?);
        let me = self.signer.identity().participant_id.clone();
        for peer in ceremony.parties().iter().filter(|p| **p != me) {
            let frame = self.peer_frame(&ceremony.open, peer, CEREMONY_RESULT, CEREMONY_RESULT as u64, CGGMP24_CEREMONY_PROTOCOL_VERSION, bytes.clone())?;
            ceremony.outbound.push(frame);
        }
        ceremony.results.insert(me, result.clone());
        ceremony.derived = Some(result);
        self.finish_ecdsa_ceremony(keys, ceremony)
    }

    /// Install the staged share once every party reported the same result.
    fn finish_ecdsa_ceremony(&self, keys: &EcdsaCeremonyKeys, ceremony: &mut EcdsaCeremony) -> OicResult<()> {
        let Some(result) = ceremony.derived.clone() else { return Ok(()) };
        if ceremony.results.values().any(|other| *other != result) {
            return Err(rejected(ErrorCode::SessionRejected));
        }
        if ceremony.results.len() < ceremony.open.ceremony.participants.len() {
            return Ok(());
        }
        let me = &self.signer.identity().participant_id;
        let descriptor = &result.descriptor;
        let sealed = keys.provider.install_refresh(&descriptor.key_id, descriptor.key_epoch)?;
        self.store_installed(keys, descriptor, &sealed)?;
        let action = match &ceremony.open.procedure {
            CeremonyProcedure::Repair { target, .. } if target == me => "signer.repair_completed",
            CeremonyProcedure::Repair { .. } => "signer.repair_helped",
            _ => "signer.refresh_completed",
        };
        self.journal(
            action,
            BTreeMap::from([("public_key".into(), oic_signer::public_key_hash(&descriptor.public_key)?), ("public_key_package".into(), result.public_key_package)]),
            descriptor.key_epoch,
        )?;
        ceremony.status = CeremonyStatus::Complete(Box::new(descriptor.clone()));
        ceremony.wipe();
        Ok(())
    }

    /// Store an installed share under its epoch directory, load it and its
    /// registered users' keys into the signer (an exact reload in the
    /// provider), erase the stored copy of every older epoch (an earlier
    /// erase may have stopped part way, so not only the one this ceremony
    /// retired) and remove the staged copy.
    fn store_installed(&self, keys: &EcdsaCeremonyKeys, descriptor: &KeyDescriptor, sealed: &Bytes) -> OicResult<()> {
        if !ceremony_key_paths(&keys.key_store, &descriptor.key_id, descriptor.key_epoch).0.exists() {
            store_key(&keys.key_store, descriptor, sealed)?;
        }
        self.signer.load_key(descriptor, sealed)?;
        // The provider moved the users' records with the network share: the
        // signer takes their descriptors at the new epoch too.
        for root in keys.provider.registered_users(&descriptor.key_id) {
            self.signer.load_user_key(&descriptor.key_id, &oic_crypto_provider::UserKeyId::new(root, descriptor.scheme))?;
        }
        for epoch in older_stored_epochs(&keys.key_store, &descriptor.key_id, descriptor.key_epoch)? {
            erase_stored_key(&keys.key_store, &descriptor.key_id, epoch)?;
        }
        let staged = staged_key_dir(&keys.key_store, &descriptor.key_id, descriptor.key_epoch);
        if staged.exists() {
            std::fs::remove_dir_all(&staged).map_err(|_| rejected(ErrorCode::RecoveryRequired))?;
            sync_dir(&keys.key_store)?;
        }
        Ok(())
    }

    /// cggmp24 side of [`SignerCore::resume_refresh`]: install the share this
    /// core staged for `key_epoch` (after an abort, or a restart, when a peer
    /// already moved), or finish loading one it installed and stored.
    pub(crate) fn resume_ecdsa_refresh(&self, keys: &EcdsaCeremonyKeys, key_id: &KeyId, key_epoch: Epoch) -> OicResult<KeyDescriptor> {
        let state = self.state.lock();
        if state.halt.halted {
            return Err(rejected(ErrorCode::NodeHalted));
        }
        if state.ecdsa_ceremonies.values().any(|c| c.open.ceremony.key_id == *key_id && c.status == CeremonyStatus::Running) {
            return Err(rejected(ErrorCode::Conflict));
        }
        let loaded = self.signer.loaded_key(key_id).map(|d| d.key_epoch);
        if loaded == Some(key_epoch) {
            // Installed and loaded, but an earlier attempt failed to erase the
            // retired copies: finish that, and nothing else.
            let staged = staged_key_dir(&keys.key_store, key_id, key_epoch);
            let retired = older_stored_epochs(&keys.key_store, key_id, key_epoch)?;
            if retired.is_empty() && !staged.exists() {
                return Err(rejected(ErrorCode::NotFound));
            }
            for epoch in retired {
                erase_stored_key(&keys.key_store, key_id, epoch)?;
            }
            if staged.exists() {
                std::fs::remove_dir_all(&staged).map_err(|_| rejected(ErrorCode::RecoveryRequired))?;
                sync_dir(&keys.key_store)?;
            }
            let descriptor = self.signer.loaded_key(key_id).ok_or_else(|| rejected(ErrorCode::Internal))?;
            let public = keys.provider.network_public(key_id)?;
            self.journal(
                "signer.refresh_resumed",
                BTreeMap::from([
                    ("public_key".into(), oic_signer::public_key_hash(&descriptor.public_key)?),
                    ("public_key_package".into(), sha256(&canonical_bytes(&public)?)),
                ]),
                key_epoch,
            )?;
            return Ok(descriptor);
        }
        if loaded.is_some_and(|e| e >= key_epoch) {
            return Err(rejected(ErrorCode::NotFound));
        }
        let staged = staged_key_dir(&keys.key_store, key_id, key_epoch);
        let (descriptor_path, share_path) = ceremony_key_paths(&keys.key_store, key_id, key_epoch);
        let published = descriptor_path.parent().is_some_and(Path::exists);
        let source = if published { descriptor_path.parent().map(Path::to_path_buf).unwrap_or_default() } else { staged.clone() };
        let name = |p: &Path| source.join(p.file_name().unwrap_or_default());
        let (Ok(descriptor_bytes), Ok(blob)) = (std::fs::read(name(&descriptor_path)), std::fs::read(name(&share_path))) else {
            return Err(rejected(ErrorCode::NotFound));
        };
        let descriptor: KeyDescriptor = from_canonical_bytes(&descriptor_bytes).map_err(|_| rejected(ErrorCode::RecoveryRequired))?;
        let listed = self.config.roster.body.committees.iter().any(|committee| {
            committee.threshold == descriptor.threshold
                && matches!(&committee.kind, CommitteeKind::Key { key_id: k, key_epoch: e, participants, backend }
                    if k == key_id && *e == key_epoch && *participants == descriptor.participants && backend == self.signer.backend())
        });
        let same_key = self.signer.loaded_key(key_id).is_none_or(|d| d.public_key == descriptor.public_key);
        if descriptor.key_id != *key_id || descriptor.key_epoch != key_epoch || !listed || !same_key {
            return Err(rejected(ErrorCode::ScopeMismatch));
        }
        let blob = Bytes(blob);
        let sealed = if published {
            blob
        } else if keys.provider.network_public(key_id).is_ok_and(|held| held.descriptor == descriptor) {
            // `install_refresh` succeeded but storing its output failed: the
            // provider already holds this epoch, and installing again would
            // find the source epoch gone.
            keys.provider.sealed_share(key_id, key_epoch)?
        } else {
            if keys.provider.staged_refresh(key_id).as_ref() != Some(&descriptor) {
                keys.provider.resume_refresh(&descriptor, &blob)?;
            }
            keys.provider.install_refresh(key_id, key_epoch)?
        };
        // Erases every older epoch still stored, including on a core
        // resuming at start (`oic-node` after a stop between installing and
        // publishing), which has nothing loaded.
        self.store_installed(keys, &descriptor, &sealed)?;
        let public = keys.provider.network_public(key_id)?;
        self.journal(
            "signer.refresh_resumed",
            BTreeMap::from([
                ("public_key".into(), oic_signer::public_key_hash(&descriptor.public_key)?),
                ("public_key_package".into(), sha256(&canonical_bytes(&public)?)),
            ]),
            key_epoch,
        )?;
        Ok(descriptor)
    }

    /// cggmp24 side of [`SignerCore::discard_staged_refresh`].
    pub(crate) fn discard_ecdsa_staged(&self, keys: &EcdsaCeremonyKeys, key_id: &KeyId, key_epoch: Epoch) -> OicResult<()> {
        let state = self.state.lock();
        if state.ecdsa_ceremonies.values().any(|c| c.open.ceremony.key_id == *key_id && c.status == CeremonyStatus::Running) {
            return Err(rejected(ErrorCode::Conflict));
        }
        let staged = staged_key_dir(&keys.key_store, key_id, key_epoch);
        let on_disk = staged.exists();
        let in_provider = keys.provider.staged_refresh(key_id).is_some_and(|d| d.key_epoch == key_epoch);
        if !on_disk && !in_provider {
            return Err(rejected(ErrorCode::NotFound));
        }
        // The provider raised the durable floor to this epoch when it
        // installed the stage; if publishing then failed, this copy is the
        // only share at the floor and the older epoch no longer loads, so it
        // must be resumed, not discarded.
        let published = ceremony_key_paths(&keys.key_store, key_id, key_epoch).0.exists();
        if !published && keys.provider.installed_epoch_floor(key_id)? == key_epoch {
            return Err(rejected(ErrorCode::Conflict));
        }
        if on_disk {
            std::fs::remove_dir_all(&staged).map_err(|_| rejected(ErrorCode::RecoveryRequired))?;
        }
        // A retry after a failed sync finds the copy gone and the provider
        // stage for this epoch still held: sync again and clear only that.
        sync_dir(&keys.key_store)?;
        if in_provider {
            keys.provider.abort_refresh(key_id);
        }
        Ok(())
    }

    pub(crate) fn abort_ecdsa_ceremony(&self, keys: &EcdsaCeremonyKeys, ceremony: &mut EcdsaCeremony) {
        if ceremony.status == CeremonyStatus::Running {
            // A staged share (whose result peers may have seen) stays staged
            // in the provider and on disk for `resume_refresh`.
            if ceremony.derived.is_none() {
                keys.provider.abort_refresh(&ceremony.open.ceremony.key_id);
            }
            ceremony.status = CeremonyStatus::Aborted;
        }
        // A core that derived (and durably recorded) its result still sends
        // it: this core can resume its staged share, and peers still waiting
        // for the result can complete instead of waiting out the deadline.
        if ceremony.derived.is_none() {
            ceremony.outbound.clear();
        }
        ceremony.derived = None;
        ceremony.wipe();
    }

    pub(crate) fn check_ecdsa_deadline(&self, ceremony: &mut EcdsaCeremony) {
        if self.clock.now() >= ceremony.open.deadline {
            if let Some(keys) = &self.ecdsa_ceremonies {
                self.abort_ecdsa_ceremony(keys, ceremony);
            }
        }
    }

    fn send_protocol(&self, ceremony: &mut EcdsaCeremony, message: CeremonyMessage) -> OicResult<()> {
        let me = self.signer.identity().participant_id.clone();
        let recipients: Vec<ParticipantId> = match &message.to {
            Some(to) => vec![to.clone()],
            None => ceremony.parties().into_iter().filter(|p| *p != me).collect(),
        };
        let item = StreamItem::Protocol { phase: message.phase, broadcast: message.to.is_none(), payload: message.payload.clone() };
        for to in &recipients {
            self.send_item(ceremony, to, &item)?;
        }
        Ok(())
    }

    /// Queue `item` for `to` as encrypted chunks at its next stream sequences.
    fn send_item(&self, ceremony: &mut EcdsaCeremony, to: &ParticipantId, item: &StreamItem) -> OicResult<()> {
        let node = self.config.roster.participant(to).ok_or_else(|| rejected(ErrorCode::PeerNotAdmitted))?;
        let key = node.participant_keys.get(to).ok_or_else(|| rejected(ErrorCode::PeerNotAdmitted))?;
        let key = VerifyingKey::from_bytes(key.bytes.as_slice().try_into().map_err(|_| rejected(ErrorCode::InvalidSignature))?)
            .map_err(|_| rejected(ErrorCode::InvalidSignature))?;
        let binding = self.dealing_binding(&ceremony.open, &self.signer.identity().participant_id, to)?;
        let bytes = Zeroizing::new(canonical_bytes(item)?);
        let parts = bytes.chunks(CHUNK).count().max(1);
        for (part, data) in bytes.chunks(CHUNK).enumerate() {
            let chunk = Chunk { part: part as u32, parts: parts as u32, data: Bytes(data.to_vec()) };
            let plain = Zeroizing::new(canonical_bytes(&chunk)?);
            let sealed = seal_dealing(&key, &binding, &plain)?;
            let sequence = ceremony.sent.entry(to.clone()).or_insert(0);
            *sequence += 1;
            let frame = self.peer_frame(&ceremony.open, to, CEREMONY_ROUND2, *sequence, CGGMP24_CEREMONY_PROTOCOL_VERSION, Bytes(sealed))?;
            ceremony.outbound.push(frame);
        }
        Ok(())
    }

    /// A signed `mpc.ceremony` frame for `to`.
    pub(crate) fn peer_frame(&self, open: &CeremonyOpen, to: &ParticipantId, round: u16, sequence: u64, protocol: &str, payload: Bytes) -> OicResult<Outbound> {
        let node = self.config.roster.participant(to).ok_or_else(|| rejected(ErrorCode::PeerNotAdmitted))?;
        let message = PeerMessage {
            session_id: open.ceremony_id.clone(),
            key_id: open.ceremony.key_id.clone(),
            key_epoch: open.ceremony.key_epoch,
            from: self.signer.identity().participant_id.clone(),
            from_generation: self.signer.generation(),
            to: Some(to.clone()),
            round,
            sequence,
            protocol_version: protocol.into(),
            payload,
        };
        let frame = SignedPeerMessage::sign(message, self.scope.clone(), &self.participant_key)
            .and_then(|m| m.encode_point_to_point(FrameKind::MpcCeremony, MAX_BODY_LEN))
            .map_err(|_| rejected(ErrorCode::InvalidRequest))?;
        Ok(Outbound { to: node.node_id.clone(), channel: CEREMONY_CHANNEL, frame })
    }
}

/// Every epoch of `key_id` below `below` still in `key_store`, found by its
/// published directory (`<hex key id>-<epoch>`), whether or not the current
/// roster still lists it: an erase that stopped part way leaves the
/// directory.
fn older_stored_epochs(key_store: &Path, key_id: &KeyId, below: Epoch) -> OicResult<Vec<Epoch>> {
    let prefix = format!("{}-", sha256(key_id.as_str().as_bytes()));
    let mut epochs = Vec::new();
    for entry in std::fs::read_dir(key_store).map_err(|_| rejected(ErrorCode::RecoveryRequired))? {
        let name = entry.map_err(|_| rejected(ErrorCode::RecoveryRequired))?.file_name();
        if let Some(epoch) = name.to_str().and_then(|n| n.strip_prefix(&prefix)).and_then(|e| e.parse::<u64>().ok()).filter(|e| *e < below.0) {
            epochs.push(Epoch(epoch));
        }
    }
    Ok(epochs)
}
