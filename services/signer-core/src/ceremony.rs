//! Networked key ceremonies on `mpc.ceremony` (RFC 0003 §8.3, §13.3;
//! channel 21): distributed key generation, share refresh and lost-share
//! repair (RFC 0001 §6.1, §7.4). `CeremonyOpen::procedure` selects which.
//!
//! Signer-core runs the FROST-Ed25519 backend steps itself; the network
//! process only relays the frames it is given. Every message is a
//! [`SignedPeerMessage`] signed with this core's participant key and
//! addressed to one named participant (never `Recipients::All`); see
//! `oic_peer_wire::ceremony` for the round-to-kind table. Every secret
//! payload (a DKG or refresh round-2 package, a repair delta or
//! contribution) is encrypted to its recipient's roster participant key.
//!
//! Call sequence:
//!
//! 1. Open each participant's core with [`SignerCore::with_ceremonies`].
//! 2. On one party, call [`SignerCore::open_ceremony`] with a
//!    [`CeremonyOpen`] for a key committee the active roster lists. It runs
//!    the procedure's first step and queues a signed `CeremonyOpen` and its
//!    first messages for every other party.
//! 3. Each net process sends what [`SignerCore::outbound_at`] returns on
//!    `Outbound::channel` and hands channel-21 arrivals to
//!    [`SignerCore::deliver_ceremony`]. A party joins on a valid open and
//!    runs each next step once it holds every message that step needs.
//! 4. The core reports [`CeremonyStatus::Complete`] from
//!    [`SignerCore::ceremony_status`] when the results agree, and journals
//!    `signer.ceremony_completed`, `signer.refresh_completed`,
//!    `signer.repair_completed` (the repaired participant) or
//!    `signer.repair_helped` (each helper).
//!
//! The procedures:
//!
//! * **DKG** (`CeremonyProcedure::Dkg`): every participant derives its
//!   share, and when all `n` results agree it writes the descriptor and
//!   sealed share under the key store ([`ceremony_key_paths`]) and loads the
//!   key into its signer.
//! * **Refresh** (`CeremonyProcedure::Refresh`): the roster lists a key
//!   committee for the new epoch (the old committee, or a subset of at
//!   least the threshold). Each of its participants runs the backend's
//!   zero-constant re-sharing; when all results agree (same descriptor and
//!   same public key package hash) it stores and loads the new share, then
//!   erases the stored share of the epoch it held. Each core stages its new
//!   share durably (`<epoch dir>.staged`) before it sends its result, and an
//!   abort keeps it: if a peer completed (and erased its old epoch) but this
//!   core missed a result or restarted, install the staged share with
//!   [`SignerCore::resume_refresh`] so the cores end on one epoch. A new
//!   refresh to an epoch with a staged share is refused (`Conflict`). The provider then refuses
//!   the old epoch, and its open sessions on it are aborted. A member the
//!   new committee leaves out keeps only a retired share that no longer
//!   combines with new ones; it does not stop `t` stolen old shares (RFC
//!   0001 §7.4: replace the key and migrate).
//! * **Repair** (`CeremonyProcedure::Repair { helpers, target }`): `t` or
//!   more helpers that hold the key's current epoch send each other one
//!   encrypted delta, then each sends the target an encrypted contribution;
//!   the target rebuilds its share, accepts it only if it matches its
//!   verifying share in the key's public key package, stores and loads it,
//!   and sends its result to the helpers, which compare it with the key
//!   they hold. The target's core must not hold the key. A user participant
//!   (`sw-user:*`) is refused as target or helper (`ScopeMismatch`): only
//!   the user holds its share.
//!
//! Refusals: no ceremony support configured, or a procedure the backend
//! does not declare → `UnsupportedCapability`; a ceremony that does not
//! match a roster key committee, names another institution, or leaves this
//! node out of the procedure's parties → `ScopeMismatch` or
//! `PeerNotAdmitted`; a key that was already generated or is being
//! generated, refreshed or repaired → `Conflict`; a halted node →
//! `NodeHalted`. A party that sends two different messages for one round,
//! an undecryptable payload, a deadline that passes, or disagreeing results
//! abort the ceremony on this core ([`CeremonyStatus::Aborted`]); the round
//! secrets are wiped and nothing is published. A refreshing core that
//! already announced its result keeps its staged share (see Refresh). Tests:
//! `networked_dkg_over_real_sockets_yields_one_key_that_signs` in
//! `services/signer-net/tests/network.rs` (DKG over real sockets) and
//! `a33_refresh_and_repair_run_as_ceremonies_and_retire_old_shares` in
//! `services/signer-core/tests/ceremony.rs` (refresh and repair between
//! in-process cores). Not audited; never use with real funds.
//!
//! Payload encryption (the scheme RFC 0003 §19.5 leaves open): ephemeral-static
//! X25519 to the recipient's Ed25519 participant key in Montgomery form,
//! a SHA-256 key derivation over the shared secret, both public points and a
//! binding hash, then ChaCha20-Poly1305 with the binding hash as associated
//! data. The binding covers the roster scope, ceremony id, key id and epoch,
//! sender and recipient, so a payload cannot be replayed into another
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
use oic_crypto_provider::is_user_participant;
use oic_crypto_provider_frost_ed25519::{CeremonyRun, FrostEd25519Provider, RepairContribution};
use oic_domain_types::*;
use oic_membership::CommitteeKind;
use oic_peer_wire::{
    CeremonyOpen, CeremonyProcedure, CeremonyResult, ExpectedPeerMessage, FrameKind, MessageScope, SignedPeerMessage, CEREMONY_OPEN, CEREMONY_PROTOCOL_VERSION,
    CEREMONY_RESULT, CEREMONY_ROUND1, CEREMONY_ROUND2, MAX_BODY_LEN,
};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Write,
    path::{Path, PathBuf},
    sync::Arc,
};
use zeroize::{Zeroize, Zeroizing};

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
    /// This core gave up. A share may still be staged, or even published
    /// and loaded (for example after a completion-journal failure), so
    /// `Aborted` alone never makes `discard_staged_refresh` safe; follow
    /// the recovery steps in docs/share-refresh-and-repair.md.
    Aborted,
}

pub(crate) struct CeremonyKeys {
    pub(crate) provider: Arc<FrostEd25519Provider>,
    key_store: PathBuf,
}

/// What this core derived: the result it reports and, when it holds a new
/// share (DKG, refresh, or the repaired participant), that share sealed.
#[derive(Clone)]
struct Derived {
    result: CeremonyResult,
    sealed: Option<Bytes>,
}

pub(crate) struct Ceremony {
    open: CeremonyOpen,
    /// DKG and refresh round-1 packages (public).
    round1: BTreeMap<ParticipantId, Bytes>,
    /// Decrypted point-to-point payloads: DKG and refresh round-2 packages,
    /// a repair helper's deltas, or a repaired participant's contributions.
    secret: BTreeMap<ParticipantId, Zeroizing<Vec<u8>>>,
    part2_done: bool,
    derived: Option<Derived>,
    results: BTreeMap<ParticipantId, CeremonyResult>,
    /// Refresh only: the epoch of the share this core held when it joined;
    /// its stored copy is erased once the refresh completes.
    retired_epoch: Option<Epoch>,
    /// Refresh or repair helper: the provider's token for this run; later
    /// rounds only advance state carrying it.
    run: Option<CeremonyRun>,
    received: BTreeMap<(ParticipantId, u16), Hash32>,
    status: CeremonyStatus,
    pub(crate) outbound: Vec<Outbound>,
}

impl Ceremony {
    pub(crate) fn deadline(&self) -> UnixSeconds {
        self.open.deadline
    }
}

/// Whether the procedure lets `sender` send `round` to `me`. DKG and
/// refresh: every round between any two participants. Repair: the open
/// from anyone; deltas (round 1) helper to helper; contributions (round 2)
/// helper to the repaired participant; the result from it to helpers.
fn round_allowed(open: &CeremonyOpen, me: &ParticipantId, sender: &ParticipantId, round: u16) -> bool {
    match &open.procedure {
        CeremonyProcedure::Dkg | CeremonyProcedure::Refresh => round <= CEREMONY_RESULT,
        CeremonyProcedure::Repair { helpers, target } => match round {
            CEREMONY_OPEN => true,
            CEREMONY_ROUND1 => helpers.contains(sender) && helpers.contains(me),
            CEREMONY_ROUND2 => helpers.contains(sender) && me == target,
            CEREMONY_RESULT => sender == target && helpers.contains(me),
            _ => false,
        },
    }
}

/// Write a completed ceremony's share, then its descriptor (whose presence
/// marks a complete key), under [`ceremony_key_paths`].
///
/// Both files are written into a private staging directory in `key_store`
/// that is renamed into place only after both writes succeed, so a failed
/// write leaves nothing that blocks a retry (the staging directory is
/// removed). The rename refuses a directory that already holds files, so an
/// already published key is never overwritten.
pub(crate) fn store_key(key_store: &Path, descriptor: &KeyDescriptor, sealed: &Bytes) -> OicResult<()> {
    let (descriptor_path, _) = ceremony_key_paths(key_store, &descriptor.key_id, descriptor.key_epoch);
    let dir = descriptor_path.parent().ok_or_else(|| rejected(ErrorCode::RecoveryRequired))?;
    write_key_dir(key_store, dir, descriptor, sealed)
}

/// Where a refreshing core stages its new share before it announces its
/// result: the epoch directory of [`ceremony_key_paths`] with `.staged`
/// appended. Its files are named like the published ones.
pub fn staged_key_dir(key_store: &Path, key_id: &KeyId, key_epoch: Epoch) -> PathBuf {
    let (descriptor_path, _) = ceremony_key_paths(key_store, key_id, key_epoch);
    let mut dir = descriptor_path.parent().map(|d| d.as_os_str().to_owned()).unwrap_or_default();
    dir.push(".staged");
    PathBuf::from(dir)
}

/// Publish a staged refresh share: rename its directory to the epoch
/// directory and sync the key store. Refuses if the epoch is already published.
fn publish_staged(key_store: &Path, key_id: &KeyId, key_epoch: Epoch) -> OicResult<()> {
    let (descriptor_path, _) = ceremony_key_paths(key_store, key_id, key_epoch);
    let dir = descriptor_path.parent().ok_or_else(|| rejected(ErrorCode::RecoveryRequired))?;
    std::fs::rename(staged_key_dir(key_store, key_id, key_epoch), dir).map_err(|_| rejected(ErrorCode::RecoveryRequired))?;
    sync_dir(key_store)
}

/// Write `descriptor` and `sealed` into `dir` under `key_store` through a
/// private staging directory renamed into place only when both are written.
pub(crate) fn write_key_dir(key_store: &Path, dir: &Path, descriptor: &KeyDescriptor, sealed: &Bytes) -> OicResult<()> {
    let (descriptor_path, share_path) = ceremony_key_paths(key_store, &descriptor.key_id, descriptor.key_epoch);
    // Private like the key store itself: only this core may read the share.
    let staging = tempfile::Builder::new()
        .prefix(".staging-")
        .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .tempdir_in(key_store)
        .map_err(|_| rejected(ErrorCode::RecoveryRequired))?;
    let descriptor_bytes = canonical_bytes(descriptor)?;
    for (path, bytes) in [(&share_path, sealed.as_slice()), (&descriptor_path, descriptor_bytes.as_slice())] {
        let name = path.file_name().ok_or_else(|| rejected(ErrorCode::RecoveryRequired))?;
        write_private(&staging.path().join(name), bytes)?;
    }
    std::fs::rename(staging.path(), dir).map_err(|_| rejected(ErrorCode::RecoveryRequired))?;
    let _ = staging.keep();
    // Persist the new directory entry too, before a refresh erases the old
    // epoch; otherwise a power cut can leave neither epoch loadable.
    sync_dir(key_store)
}

pub(crate) fn sync_dir(dir: &Path) -> OicResult<()> {
    std::fs::File::open(dir).and_then(|f| f.sync_all()).map_err(|_| rejected(ErrorCode::RecoveryRequired))
}

/// Erase the stored copy of a share a refresh retired: the share first,
/// then the descriptor (which, while it remains, marks the epoch as still
/// to be erased), then the directory. Missing files are fine. The removals are synced (the
/// directory if it remains, then the key store) before this returns, so a
/// power cut after `Complete` does not bring the retired share back.
/// Unlinking does not scrub the disk or backups; the operator destroys
/// those (RFC 0001 §6.3).
pub(crate) fn erase_stored_key(key_store: &Path, key_id: &KeyId, epoch: Epoch) -> OicResult<()> {
    let (descriptor_path, share_path) = ceremony_key_paths(key_store, key_id, epoch);
    // The secret first: a failure part way leaves the descriptor, which
    // marks the epoch as still to be erased.
    for path in [&share_path, &descriptor_path] {
        match std::fs::remove_file(path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(rejected(ErrorCode::RecoveryRequired)),
        }
    }
    if let Some(dir) = descriptor_path.parent() {
        if std::fs::remove_dir(dir).is_err() && dir.exists() {
            sync_dir(dir)?;
        }
    }
    sync_dir(key_store)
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

/// Where a core records the result it derived in ceremony `ceremony_id`
/// (a DKG, a refresh, or the target's side of a repair; a FROST repair
/// helper's key does not change, so it records nothing):
/// `<key_store>/ceremonies/<hex SHA-256 of ceremony_id>`, canonical bytes of
/// the [`CeremonyResult`] (descriptor and public key package hash), mode
/// 0600 in a 0700 directory. Written before the core reports its result to
/// any peer, so a completed or resumed ceremony is still known by id after
/// its status is swept (`SignerCore::ceremony_status`).
pub fn ceremony_record_path(key_store: &Path, ceremony_id: &SigningSessionId) -> PathBuf {
    key_store.join("ceremonies").join(sha256(ceremony_id.as_str().as_bytes()).to_string())
}

/// Durably record `result` as ceremony `ceremony_id`'s (see [`ceremony_record_path`]).
/// Refuses (`Conflict`) to replace a record holding another result; the
/// same result again is rewritten, so a retry after a failed write works.
pub(crate) fn record_ceremony(key_store: &Path, ceremony_id: &SigningSessionId, result: &CeremonyResult) -> OicResult<()> {
    let path = ceremony_record_path(key_store, ceremony_id);
    let dir = path.parent().ok_or_else(|| rejected(ErrorCode::RecoveryRequired))?;
    if !dir.exists() {
        std::os::unix::fs::DirBuilderExt::mode(&mut std::fs::DirBuilder::new(), 0o700).create(dir).map_err(|_| rejected(ErrorCode::RecoveryRequired))?;
    }
    // Every time, not only after creating `ceremonies/`: a retry after a
    // failed sync must make its entry durable before the record counts.
    sync_dir(key_store)?;
    let bytes = canonical_bytes(result)?;
    match std::fs::read(&path) {
        Ok(existing) if existing != bytes => return Err(rejected(ErrorCode::Conflict)),
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(rejected(ErrorCode::RecoveryRequired)),
    }
    write_private(&path, &bytes)
}

/// The descriptor ceremony `ceremony_id` produced, from its record, if
/// this core still holds exactly that share set: the loaded descriptor
/// equals the recorded one and `loaded_package` (the hash of the loaded
/// key's public key package) equals the recorded hash. A ceremony that
/// staged a result and then aborted (its staged share discarded) or whose
/// epoch a later ceremony replaced gives `None`, even when another
/// ceremony reached the same epoch: the package hash differs. A record
/// that exists but cannot be read or decoded, or a loaded key whose
/// package cannot be read, is `RecoveryRequired`, not `None`: the share
/// set may still be held, so a caller must not treat it as gone.
pub(crate) fn recorded_ceremony(
    key_store: &Path,
    ceremony_id: &SigningSessionId,
    loaded: impl FnOnce(&KeyId) -> Option<KeyDescriptor>,
    loaded_package: impl FnOnce(&KeyId) -> OicResult<Hash32>,
) -> OicResult<Option<KeyDescriptor>> {
    let bytes = match std::fs::read(ceremony_record_path(key_store, ceremony_id)) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(rejected(ErrorCode::RecoveryRequired)),
    };
    let result: CeremonyResult = from_canonical_bytes(&bytes).map_err(|_| rejected(ErrorCode::RecoveryRequired))?;
    let key_id = &result.descriptor.key_id;
    if loaded(key_id).as_ref() != Some(&result.descriptor) {
        return Ok(None);
    }
    let package = loaded_package(key_id).map_err(|_| rejected(ErrorCode::RecoveryRequired))?;
    Ok((package == result.public_key_package).then_some(result.descriptor))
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

pub(crate) fn write_private(path: &Path, bytes: &[u8]) -> OicResult<()> {
    let parent = path.parent().ok_or_else(|| rejected(ErrorCode::RecoveryRequired))?;
    let mut file = tempfile::NamedTempFile::new_in(parent).map_err(|_| rejected(ErrorCode::RecoveryRequired))?;
    file.write_all(bytes).and_then(|_| file.as_file().sync_all()).map_err(|_| rejected(ErrorCode::RecoveryRequired))?;
    file.persist(path).map_err(|_| rejected(ErrorCode::RecoveryRequired))?;
    std::fs::File::open(parent).and_then(|f| f.sync_all()).map_err(|_| rejected(ErrorCode::RecoveryRequired))
}

impl SignerCore {
    /// Enable networked key ceremonies on this core (RFC 0003 §8.3): DKG,
    /// share refresh and lost-share repair.
    ///
    /// `provider` must be the same FROST-Ed25519 provider instance (the same
    /// `Arc`) this core's signer was opened with: a refresh checks and
    /// freezes per-user secret state in that instance's user records, so a
    /// second instance with an empty user map would let a key with rotation
    /// addends or escrow shares be refreshed. `key_store` must be an
    /// existing directory private to this core (no group or
    /// other permission bits), where completed ceremonies write their output
    /// ([`ceremony_key_paths`]). Call it once, right after
    /// [`SignerCore::open`]. Refusals: a second call, a signer on another
    /// backend, or a provider that is not the signer's own instance →
    /// `UnsupportedCapability`; a missing or shared directory →
    /// `InvalidRequest`. The module docs describe the ceremony runs.
    pub fn with_ceremonies(mut self, provider: Arc<FrostEd25519Provider>, key_store: PathBuf) -> OicResult<Self> {
        use std::os::unix::fs::PermissionsExt;
        if self.ceremonies.is_some()
            || self.ecdsa_ceremonies.is_some()
            || self.signer.backend().backend_id != oic_crypto_provider_frost_ed25519::BACKEND_ID
            || provider.participant() != &self.signer.identity().participant_id
            || !self.signer.uses_provider(&provider)
        {
            return Err(rejected(ErrorCode::UnsupportedCapability));
        }
        let metadata = std::fs::symlink_metadata(&key_store).map_err(|_| rejected(ErrorCode::InvalidRequest))?;
        if !metadata.is_dir() || metadata.permissions().mode() & 0o077 != 0 {
            return Err(rejected(ErrorCode::InvalidRequest));
        }
        // A share staged or published by a refresh that did not finish before
        // a restart can still be installed: keep per-user deals frozen until
        // it is (`resume_refresh`) or discarded (`discard_staged_refresh`).
        for entry in std::fs::read_dir(&key_store).map_err(|_| rejected(ErrorCode::InvalidRequest))? {
            let dir = entry.map_err(|_| rejected(ErrorCode::RecoveryRequired))?.path();
            // A `.staging-*` directory is a write that crashed before its
            // rename: nothing can install it, so remove it rather than let
            // its descriptor freeze the key for good.
            if dir.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with(".staging-")) {
                std::fs::remove_dir_all(&dir).map_err(|_| rejected(ErrorCode::RecoveryRequired))?;
                sync_dir(&key_store)?;
                continue;
            }
            let Ok(bytes) = std::fs::read(dir.join("descriptor.bin")) else { continue };
            let stored: KeyDescriptor = from_canonical_bytes(&bytes).map_err(|_| rejected(ErrorCode::RecoveryRequired))?;
            // Honor only the paths `resume_refresh` and
            // `discard_staged_refresh` look at: the descriptor's published
            // epoch directory, or that directory plus `.staged`.
            let published = ceremony_key_paths(&key_store, &stored.key_id, stored.key_epoch).0.parent().map(Path::to_path_buf);
            let staged = dir == staged_key_dir(&key_store, &stored.key_id, stored.key_epoch);
            if !staged && published.as_ref() != Some(&dir) {
                continue;
            }
            // A staged share, or a published epoch newer than the loaded key
            // (a crash between publish and load), can still be installed.
            let published_ahead = provider.key_descriptor(&stored.key_id).is_ok_and(|loaded| stored.key_epoch > loaded.key_epoch);
            if staged || published_ahead {
                provider.hold_refresh_freeze(&stored.key_id, stored.key_epoch);
            }
        }
        self.ceremonies = Some(CeremonyKeys { provider, key_store });
        Ok(self)
    }

    /// Start a key ceremony as its opening party.
    ///
    /// Call on one party's core (normally through `ipc::Client::open_ceremony`)
    /// after [`SignerCore::with_ceremonies`]. `open.ceremony` must match a
    /// `CommitteeKind::Key` committee of the active roster exactly
    /// (key id, key epoch, participant list and threshold, FROST backend),
    /// name this institution and environment, and this core's participant
    /// must be one of `open.procedure`'s parties; `open.deadline` must be in
    /// the future and at most [`MAX_CEREMONY_SECONDS`] away. For a refresh
    /// the committee is the one of the new epoch; for a repair it is the
    /// key's current one. The core then runs the procedure's first step and
    /// queues the signed open and its first messages for the other parties;
    /// poll [`SignerCore::ceremony_status`] for the result. Refusals are
    /// listed in the module docs.
    pub fn open_ceremony(&self, open: CeremonyOpen) -> OicResult<()> {
        if self.ecdsa_ceremonies.is_some() {
            return self.open_ecdsa_ceremony(open);
        }
        let mut state = self.state.lock();
        if state.halt.halted {
            return Err(rejected(ErrorCode::NodeHalted));
        }
        self.start_ceremony(&mut state, open, None)
    }

    /// Install the refreshed share this core staged for `key_epoch` of
    /// `key_id` when its refresh ceremony did not complete here (it aborted
    /// at the deadline because a peer's result never arrived, or the core
    /// restarted after announcing its result).
    ///
    /// Call it once another member of the refreshed committee has moved to
    /// the new epoch: it reports the ceremony `Complete`, or (if its
    /// completion journal failed) it published that epoch under its key
    /// store or loaded it. That member saw every result agree, including
    /// this core's, and may have erased its old epoch, so this core must
    /// move too. Wait until this core's own ceremony is no longer `Running`
    /// (it aborts at the deadline); after a restart, first load the old
    /// epoch with `Signer::load_key` from its stored descriptor and share,
    /// as at any start. The staged share is published under
    /// [`ceremony_key_paths`], loaded into the signer, the stored copy of the
    /// epoch it replaces is erased, and `signer.refresh_resumed` is
    /// journaled. If an earlier call published the share but failed later,
    /// calling it again finishes from the published copy. Returns the new
    /// descriptor.
    ///
    /// Refusals: no ceremony support → `UnsupportedCapability`; a halted
    /// node → `NodeHalted`; a refresh of the key still running → `Conflict`;
    /// nothing staged or left to install for that epoch → `NotFound`;
    /// validators now hold per-user secret shares → `UnsupportedCapability`;
    /// a staged descriptor that is not a higher epoch of the loaded key with
    /// the same group key, or that does not match a roster key committee →
    /// `ScopeMismatch`. When the outcome is unknown (no member is known to
    /// have published or loaded the new epoch), keep the staged share; use
    /// [`Self::discard_staged_refresh`] only when every member has stopped
    /// and none published or loaded it. Verify: `cargo test -p oic-service-signer-core --test ceremony a33_refresh_core_that_misses_the_last_result_resumes`.
    pub fn resume_refresh(&self, key_id: &KeyId, key_epoch: Epoch) -> OicResult<KeyDescriptor> {
        if let Some(keys) = &self.ecdsa_ceremonies {
            return self.resume_ecdsa_refresh(keys, key_id, key_epoch);
        }
        let keys = self.ceremonies.as_ref().ok_or_else(|| rejected(ErrorCode::UnsupportedCapability))?;
        let state = self.state.lock();
        if state.halt.halted {
            return Err(rejected(ErrorCode::NodeHalted));
        }
        if state.ceremonies.values().any(|c| c.open.ceremony.key_id == *key_id && c.status == CeremonyStatus::Running) {
            return Err(rejected(ErrorCode::Conflict));
        }
        // The staged copy, or the published one if an earlier call (or the
        // ceremony itself) published it but did not finish installing.
        let (descriptor_path, share_path) = ceremony_key_paths(&keys.key_store, key_id, key_epoch);
        let staged = staged_key_dir(&keys.key_store, key_id, key_epoch);
        let published = !staged.exists();
        let source = if published { descriptor_path.parent().map(Path::to_path_buf).unwrap_or_default() } else { staged };
        let name = |p: &Path| source.join(p.file_name().unwrap_or_default());
        let (Ok(descriptor_bytes), Ok(sealed)) = (std::fs::read(name(&descriptor_path)), std::fs::read(name(&share_path))) else {
            return Err(rejected(ErrorCode::NotFound));
        };
        let descriptor: KeyDescriptor = from_canonical_bytes(&descriptor_bytes).map_err(|_| rejected(ErrorCode::RecoveryRequired))?;
        let current = keys.provider.key_descriptor(key_id)?;
        // The signer's epoch, not the provider's, says what is left to do:
        // a `load_key` that failed after the provider took the share leaves
        // the provider at `key_epoch` and the signer behind, and a retry
        // finishes it (an exact reload).
        let loaded = self.signer.loaded_key(key_id).map(|d| d.key_epoch).ok_or_else(|| rejected(ErrorCode::NotFound))?;
        if published && loaded >= key_epoch {
            return Err(rejected(ErrorCode::NotFound));
        }
        let listed = self.config.roster.body.committees.iter().any(|committee| {
            committee.threshold == descriptor.threshold
                && matches!(&committee.kind, CommitteeKind::Key { key_id: k, key_epoch: e, participants, backend }
                    if k == key_id && *e == key_epoch && *participants == descriptor.participants && backend == self.signer.backend())
        });
        let provider_ahead = current.key_epoch > key_epoch || (current.key_epoch == key_epoch && current != descriptor);
        if descriptor.key_id != *key_id || descriptor.key_epoch != key_epoch || descriptor.public_key != current.public_key || loaded >= key_epoch || provider_ahead || !listed {
            return Err(rejected(ErrorCode::ScopeMismatch));
        }
        let sealed = Bytes(sealed);
        // Deals were frozen since this core staged; refuse if per-user
        // secrets exist anyway (the refresh did not re-deal them). Skip it
        // when the provider already holds exactly this epoch (a `load_key`
        // that failed after `load_share`): that install passed the check
        // and lifted the freeze, deals since were made for this epoch, and
        // the retry is an exact reload.
        if current != descriptor {
            keys.provider.check_refresh_install(key_id)?;
        }
        if published {
            // An earlier call may have failed on this very sync: make the
            // new directory entry durable before the old share is retired.
            sync_dir(&keys.key_store)?;
        } else {
            publish_staged(&keys.key_store, key_id, key_epoch)?;
        }
        if let Err(error) = self.signer.load_key(&descriptor, &sealed) {
            // The provider refused the share (for example its refresh
            // re-shared another epoch than the loaded one): move it back to
            // staged, so `discard_staged_refresh` can still remove it and
            // lift its freeze. A share the provider took stays published
            // for the exact-reload retry.
            if keys.provider.key_descriptor(key_id).ok().as_ref() != Some(&descriptor) {
                let dir = descriptor_path.parent().ok_or_else(|| rejected(ErrorCode::RecoveryRequired))?;
                std::fs::rename(dir, staged_key_dir(&keys.key_store, key_id, key_epoch)).map_err(|_| rejected(ErrorCode::RecoveryRequired))?;
                sync_dir(&keys.key_store)?;
            }
            return Err(error);
        }
        self.reload_user_keys(keys, &descriptor)?;
        erase_stored_key(&keys.key_store, key_id, loaded)?;
        self.journal(
            "signer.refresh_resumed",
            BTreeMap::from([
                ("public_key".into(), oic_signer::public_key_hash(&descriptor.public_key)?),
                ("public_key_package".into(), sha256(keys.provider.network_public_package(key_id)?.as_slice())),
            ]),
            key_epoch,
        )?;
        Ok(descriptor)
    }

    /// Delete the share this core staged for `key_epoch` of `key_id` and
    /// lift the per-user deal freeze it held. Only when every member of the
    /// refreshed committee has stopped (none reports `Running`) and no
    /// member published or loaded that epoch: otherwise a peer may depend
    /// on this share (see [`Self::resume_refresh`]). Refusals: a refresh of
    /// the key still running → `Conflict`; nothing staged → `NotFound`;
    /// cggmp24, a stage this core installed (the durable floor is at its
    /// epoch) but did not publish → `Conflict`, since the older epoch no
    /// longer loads and only resuming keeps a share.
    pub fn discard_staged_refresh(&self, key_id: &KeyId, key_epoch: Epoch) -> OicResult<()> {
        if let Some(keys) = &self.ecdsa_ceremonies {
            return self.discard_ecdsa_staged(keys, key_id, key_epoch);
        }
        let keys = self.ceremonies.as_ref().ok_or_else(|| rejected(ErrorCode::UnsupportedCapability))?;
        let state = self.state.lock();
        if state.ceremonies.values().any(|c| c.open.ceremony.key_id == *key_id && c.status == CeremonyStatus::Running) {
            return Err(rejected(ErrorCode::Conflict));
        }
        let staged = staged_key_dir(&keys.key_store, key_id, key_epoch);
        let removed = staged.exists();
        if removed {
            std::fs::remove_dir_all(&staged).map_err(|_| rejected(ErrorCode::RecoveryRequired))?;
        } else if ceremony_key_paths(&keys.key_store, key_id, key_epoch).0.parent().is_some_and(Path::exists) {
            return Err(rejected(ErrorCode::NotFound));
        }
        // A retry after a failed sync finds the copy gone and the freeze for
        // this epoch still held: sync again and lift only that freeze.
        sync_dir(&keys.key_store)?;
        if !keys.provider.lift_refresh_freeze(key_id, key_epoch) && !removed {
            return Err(rejected(ErrorCode::NotFound));
        }
        Ok(())
    }

    /// Report a ceremony this core knows: running, complete with its key
    /// descriptor, or aborted. A ceremony whose status was swept (after its
    /// deadline, or by a restart) is still `Complete` while this core holds
    /// the exact share set it recorded deriving (`ceremony_record_path`),
    /// including one installed by `resume_refresh`. Other ids → `NotFound`;
    /// a record that exists but cannot be read → `RecoveryRequired`.
    pub fn ceremony_status(&self, ceremony_id: &SigningSessionId) -> OicResult<CeremonyStatus> {
        let recorded = |key_store: &Path, package: &dyn Fn(&KeyId) -> OicResult<Hash32>| {
            recorded_ceremony(key_store, ceremony_id, |k| self.signer.loaded_key(k), package)?
                .map(|d| CeremonyStatus::Complete(Box::new(d)))
                .ok_or_else(|| rejected(ErrorCode::NotFound))
        };
        // An aborted ceremony without a usable record stays `Aborted`; an
        // unreadable record is still `RecoveryRequired`.
        let or_aborted = |durable: OicResult<CeremonyStatus>| match durable {
            Err(e) if e.code == ErrorCode::NotFound => Ok(CeremonyStatus::Aborted),
            other => other,
        };
        // An aborted ceremony whose staged share `resume_refresh` installed
        // is `Complete` from its durable record, as after the sweep. A cached
        // `Complete` holds only while the signer still has that key loaded:
        // a later refresh or repair replaced it otherwise.
        let current = |status: CeremonyStatus| match status {
            CeremonyStatus::Complete(d) if self.signer.loaded_key(&d.key_id).as_ref() != Some(&*d) => Err(rejected(ErrorCode::NotFound)),
            status => Ok(status),
        };
        if let Some(keys) = &self.ecdsa_ceremonies {
            let durable = || recorded(&keys.key_store, &|k| Ok(sha256(&canonical_bytes(&keys.provider.network_public(k)?)?)));
            return match self.ecdsa_ceremony_status(ceremony_id) {
                Some(CeremonyStatus::Aborted) => or_aborted(durable()),
                Some(status) => current(status),
                None => durable(),
            };
        }
        let keys = self.ceremonies.as_ref();
        let durable = || match keys {
            Some(keys) => recorded(&keys.key_store, &|k| Ok(sha256(keys.provider.network_public_package(k)?.as_slice()))),
            None => Err(rejected(ErrorCode::NotFound)),
        };
        let mut state = self.state.lock();
        if let Some(ceremony) = state.ceremonies.get_mut(ceremony_id) {
            self.check_ceremony_deadline(ceremony);
            let status = ceremony.status.clone();
            drop(state);
            return match status {
                CeremonyStatus::Aborted => or_aborted(durable()),
                status => current(status),
            };
        }
        drop(state);
        durable()
    }

    /// Accept one `mpc.ceremony` frame that the net process received on
    /// channel 21 from transport peer `from`.
    ///
    /// The channel-21 ACL must admit `from` to this node, the frame must be a
    /// `SignedPeerMessage` from a party whose roster key lives on `from`,
    /// addressed to this core's participant, at the sender's roster
    /// generation, in a round the procedure lets that sender send to this
    /// core (a repair helper never receives round 2, for example). A
    /// `CeremonyOpen` from a party joins the ceremony after the checks of
    /// [`SignerCore::open_ceremony`]; other rounds for an unknown ceremony
    /// return `NotFound` and are resent by the peer's next sweep. Repeats are
    /// harmless; a different message for the same round aborts the ceremony
    /// and returns `SessionRejected`.
    pub fn deliver_ceremony(&self, from: &NodeId, frame: &[u8]) -> OicResult<()> {
        if let Some(keys) = &self.ecdsa_ceremonies {
            return self.deliver_ecdsa_ceremony(keys, from, frame);
        }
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
        if !ceremony.open.procedure.parties(&ceremony.open.ceremony).contains(&sender) || !round_allowed(&ceremony.open, &me, &sender, round) {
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
        let repair = matches!(ceremony.open.procedure, CeremonyProcedure::Repair { .. });
        let step = (|| match round {
            CEREMONY_OPEN => {
                let open: CeremonyOpen = from_canonical_bytes(message.payload.as_slice()).map_err(|_| rejected(ErrorCode::InvalidRequest))?;
                if open != ceremony.open {
                    return Err(rejected(ErrorCode::SessionRejected));
                }
                Ok(())
            }
            CEREMONY_ROUND1 if !repair => {
                ceremony.round1.insert(sender.clone(), message.payload.clone());
                self.advance_ceremony(keys, ceremony)
            }
            // A repair delta (round 1) and every round 2 are encrypted to this participant.
            CEREMONY_ROUND1 | CEREMONY_ROUND2 => {
                let binding = self.dealing_binding(&ceremony.open, &sender, &me)?;
                let dealing = open_dealing(&self.participant_key, &binding, message.payload.as_slice())?;
                ceremony.secret.insert(sender.clone(), dealing);
                self.advance_ceremony(keys, ceremony)
            }
            _ => {
                let result: CeremonyResult = from_canonical_bytes(message.payload.as_slice()).map_err(|_| rejected(ErrorCode::InvalidRequest))?;
                ceremony.results.insert(sender.clone(), result);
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
        // The procedure must be one the backend declares, and a repair is
        // never for (or helped by) a user party: only the user holds its share.
        let backend = self.signer.backend();
        match &open.procedure {
            CeremonyProcedure::Dkg => {}
            CeremonyProcedure::Refresh if backend.supports_refresh => {}
            CeremonyProcedure::Repair { helpers, target } if backend.supports_recover_or_replace => {
                if is_user_participant(target) || helpers.iter().any(is_user_participant) {
                    return Err(rejected(ErrorCode::ScopeMismatch));
                }
                let distinct: BTreeSet<&ParticipantId> = helpers.iter().collect();
                if distinct.len() != helpers.len() || distinct.contains(target) || helpers.len() < c.threshold as usize {
                    return Err(rejected(ErrorCode::InvalidRequest));
                }
                if !c.participants.contains(target) || helpers.iter().any(|h| !c.participants.contains(h)) {
                    return Err(rejected(ErrorCode::ScopeMismatch));
                }
            }
            _ => return Err(rejected(ErrorCode::UnsupportedCapability)),
        }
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
        let parties = open.procedure.parties(c);
        if !parties.contains(&me) || opener.is_some_and(|p| !parties.contains(p)) {
            return Err(rejected(ErrorCode::PeerNotAdmitted));
        }
        for participant in parties.iter().filter(|p| **p != me) {
            let node = self.config.roster.participant(participant).ok_or_else(|| rejected(ErrorCode::PeerNotAdmitted))?;
            if !self.config.roster.allows(CEREMONY_CHANNEL, &self.config.node_id, &node.node_id) {
                return Err(rejected(ErrorCode::PeerNotAdmitted));
            }
        }
        // A repair helper holds the stored key; everyone else must not.
        let helper = matches!(&open.procedure, CeremonyProcedure::Repair { helpers, .. } if helpers.contains(&me));
        if state.ceremonies.contains_key(&open.ceremony_id)
            // A swept ceremony keeps its id through its durable record.
            || ceremony_record_path(&keys.key_store, &open.ceremony_id).exists()
            || state.ceremonies.values().any(|other| other.open.ceremony.key_id == c.key_id && other.status == CeremonyStatus::Running)
            || (!helper && ceremony_key_paths(&keys.key_store, &c.key_id, c.key_epoch).0.exists())
            || staged_key_dir(&keys.key_store, &c.key_id, c.key_epoch).exists()
        {
            return Err(rejected(ErrorCode::Conflict));
        }
        if state.ceremonies.len() >= MAX_CEREMONIES {
            state.ceremonies.retain(|_, other| other.status == CeremonyStatus::Running);
            if state.ceremonies.len() >= MAX_CEREMONIES {
                return Err(rejected(ErrorCode::Conflict));
            }
        }
        // The procedure's first backend step: a public round-1 package for
        // every peer, or (repair helper) one secret delta per other helper.
        let mut retired_epoch = None;
        let mut run = None;
        let (broadcast, dealings) = match &open.procedure {
            CeremonyProcedure::Dkg => (Some(keys.provider.dkg_part1(c)?), BTreeMap::new()),
            CeremonyProcedure::Refresh => {
                let (round1, token) = keys.provider.refresh_part1_run(c)?;
                run = Some(token);
                // The epoch round 1 checked is the one round 3 re-shares (it
                // refuses any other), so it is the stored copy to erase.
                retired_epoch = keys.provider.refresh_source_epoch(&c.key_id);
                (Some(round1), BTreeMap::new())
            }
            CeremonyProcedure::Repair { helpers, target } if helper => {
                let (deltas, token) = keys.provider.repair_part1_run(c, helpers, target)?;
                run = Some(token);
                (None, deltas)
            }
            CeremonyProcedure::Repair { .. } => {
                if keys.provider.key_descriptor(&c.key_id).is_ok() {
                    return Err(rejected(ErrorCode::Conflict));
                }
                (None, BTreeMap::new())
            }
        };
        let mut ceremony = Ceremony {
            open,
            round1: BTreeMap::new(),
            secret: BTreeMap::new(),
            part2_done: false,
            derived: None,
            results: BTreeMap::new(),
            retired_epoch,
            run,
            received: BTreeMap::new(),
            status: CeremonyStatus::Running,
            outbound: vec![],
        };
        let queued = (|| {
            let peers: Vec<ParticipantId> = parties.iter().filter(|p| **p != me).cloned().collect();
            if opener.is_none() {
                let open = Bytes(canonical_bytes(&ceremony.open)?);
                for peer in &peers {
                    let frame = self.ceremony_frame(&ceremony.open, peer, CEREMONY_OPEN, open.clone())?;
                    ceremony.outbound.push(frame);
                }
            }
            if let Some(round1) = &broadcast {
                for peer in &peers {
                    let frame = self.ceremony_frame(&ceremony.open, peer, CEREMONY_ROUND1, round1.clone())?;
                    ceremony.outbound.push(frame);
                }
            }
            for (to, mut delta) in dealings {
                let frame = self.sealed_frame(&ceremony.open, &to, CEREMONY_ROUND1, delta.as_slice());
                delta.0.zeroize();
                ceremony.outbound.push(frame?);
            }
            self.journal("signer.ceremony_opened", BTreeMap::from([("ceremony".into(), domain_hash("OIC/CEREMONY_OPEN/v1", &ceremony.open)?)]), Epoch(0))
        })();
        if let Err(error) = queued {
            self.abort_provider_state(keys, &ceremony);
            return Err(error);
        }
        state.ceremonies.insert(ceremony.open.ceremony_id.clone(), ceremony);
        Ok(())
    }

    /// Run the next backend step once this core holds every message it needs.
    ///
    /// DKG and refresh: round 2 once every peer's round-1 package is here;
    /// derive the share once every round-2 package addressed to this
    /// participant is here. Repair helper: its contribution to the lost
    /// participant once every other helper's delta is here. Repaired
    /// participant: the share once every helper's contribution is here.
    fn advance_ceremony(&self, keys: &CeremonyKeys, ceremony: &mut Ceremony) -> OicResult<()> {
        let me = self.signer.identity().participant_id.clone();
        let key_id = ceremony.open.ceremony.key_id.clone();
        match ceremony.open.procedure.clone() {
            procedure @ (CeremonyProcedure::Dkg | CeremonyProcedure::Refresh) => {
                let refresh = procedure == CeremonyProcedure::Refresh;
                let peers = ceremony.open.ceremony.participants.len() - 1;
                if !ceremony.part2_done && ceremony.round1.len() == peers {
                    let packages =
                        if refresh { keys.provider.refresh_part2_run(&key_id, ceremony.run.ok_or_else(|| rejected(ErrorCode::Internal))?, &ceremony.round1)? } else { keys.provider.dkg_part2(&key_id, &ceremony.round1)? };
                    for (to, package) in packages {
                        let package = Zeroizing::new(package.0);
                        let frame = self.sealed_frame(&ceremony.open, &to, CEREMONY_ROUND2, &package)?;
                        ceremony.outbound.push(frame);
                    }
                    ceremony.part2_done = true;
                }
                if ceremony.part2_done && ceremony.derived.is_none() && ceremony.secret.len() == peers {
                    let mut round2: BTreeMap<ParticipantId, Bytes> = ceremony.secret.iter().map(|(p, b)| (p.clone(), Bytes(b.to_vec()))).collect();
                    let derived = if refresh {
                        let run = ceremony.run.ok_or_else(|| rejected(ErrorCode::Internal))?;
                        keys.provider.refresh_part3_run(&key_id, run, &ceremony.round1, &round2).map(Ok)
                    } else {
                        keys.provider.dkg_part3(&key_id, &ceremony.round1, &round2).map(Err)
                    };
                    // The copies are secret: wipe them before any error returns.
                    round2.values_mut().for_each(|b| b.0.zeroize());
                    let (descriptor, sealed, package) = match derived? {
                        Ok(share) => {
                        // Durable before any peer can see our result: a peer
                        // that completes erases its old epoch, so this core
                        // must be able to install the new one even if it
                        // aborts or crashes now (`resume_refresh`).
                        let staged = staged_key_dir(&keys.key_store, &share.descriptor.key_id, share.descriptor.key_epoch);
                        write_key_dir(&keys.key_store, &staged, &share.descriptor, &share.sealed_share)?;
                        (share.descriptor, share.sealed_share, share.public_key_package)
                        }
                        Err((descriptor, sealed)) => (descriptor, sealed, keys.provider.network_public_package(&key_id)?),
                    };
                    ceremony.secret.clear();
                    let result = CeremonyResult { descriptor, public_key_package: sha256(package.as_slice()) };
                    // Set before the record is written, so if the write
                    // fails the abort knows what this core derived: a DKG's
                    // unconfirmed key is erased, a staged refresh is kept.
                    ceremony.derived = Some(Derived { result: result.clone(), sealed: Some(sealed) });
                    record_ceremony(&keys.key_store, &ceremony.open.ceremony_id, &result)?;
                    let bytes = Bytes(canonical_bytes(&result)?);
                    for peer in ceremony.open.ceremony.participants.clone().iter().filter(|p| **p != me) {
                        let frame = self.ceremony_frame(&ceremony.open, peer, CEREMONY_RESULT, bytes.clone())?;
                        ceremony.outbound.push(frame);
                    }
                    ceremony.results.insert(me, result);
                    self.finish_ceremony(keys, ceremony)?;
                }
            }
            CeremonyProcedure::Repair { helpers, target } if helpers.contains(&me) => {
                if !ceremony.part2_done && ceremony.secret.len() == helpers.len() - 1 {
                    let mut deltas: BTreeMap<ParticipantId, Bytes> = ceremony.secret.iter().map(|(p, b)| (p.clone(), Bytes(b.to_vec()))).collect();
                    let contribution = match ceremony.run {
                        Some(run) => keys.provider.repair_part2_run(&key_id, run, &deltas),
                        None => Err(rejected(ErrorCode::Internal)),
                    };
                    // The copies are secret: wipe them before any error returns.
                    deltas.values_mut().for_each(|b| b.0.zeroize());
                    let contribution = contribution?;
                    ceremony.secret.clear();
                    let frame = self.sealed_frame(&ceremony.open, &target, CEREMONY_ROUND2, &contribution.to_bytes()?)?;
                    ceremony.outbound.push(frame);
                    let result =
                        CeremonyResult { descriptor: contribution.descriptor.clone(), public_key_package: sha256(contribution.public_key_package.as_slice()) };
                    ceremony.derived = Some(Derived { result, sealed: None });
                    ceremony.part2_done = true;
                    self.finish_ceremony(keys, ceremony)?;
                }
            }
            CeremonyProcedure::Repair { helpers, .. } => {
                if ceremony.derived.is_none() && ceremony.secret.len() == helpers.len() {
                    let contributions = ceremony
                        .secret
                        .iter()
                        .map(|(p, b)| RepairContribution::from_bytes(b).map(|c| (p.clone(), c)))
                        .collect::<OicResult<BTreeMap<_, _>>>()?;
                    ceremony.secret.clear();
                    let share = keys.provider.repair_part3(&ceremony.open.ceremony, &helpers, &contributions)?;
                    let result = CeremonyResult { descriptor: share.descriptor.clone(), public_key_package: sha256(share.public_key_package.as_slice()) };
                    record_ceremony(&keys.key_store, &ceremony.open.ceremony_id, &result)?;
                    let bytes = Bytes(canonical_bytes(&result)?);
                    for helper in &helpers {
                        let frame = self.ceremony_frame(&ceremony.open, helper, CEREMONY_RESULT, bytes.clone())?;
                        ceremony.outbound.push(frame);
                    }
                    ceremony.derived = Some(Derived { result, sealed: Some(share.sealed_share.clone()) });
                    self.finish_ceremony(keys, ceremony)?;
                }
            }
        }
        Ok(())
    }

    /// Complete the ceremony once the results agree: every DKG or refresh
    /// participant reported the same descriptor and public key package; a
    /// repair helper got the repaired participant's result and it matches
    /// the key the helper holds; a repaired participant has its share.
    /// A new share is stored and loaded (which, after a refresh, retires the
    /// old share: its stored copy is erased and the provider refuses it).
    fn finish_ceremony(&self, keys: &CeremonyKeys, ceremony: &mut Ceremony) -> OicResult<()> {
        let Some(Derived { result, sealed }) = ceremony.derived.clone() else {
            return Ok(());
        };
        let me = &self.signer.identity().participant_id;
        let action = match &ceremony.open.procedure {
            procedure @ (CeremonyProcedure::Dkg | CeremonyProcedure::Refresh) => {
                if ceremony.results.values().any(|other| *other != result) {
                    return Err(rejected(ErrorCode::SessionRejected));
                }
                if ceremony.results.len() < ceremony.open.ceremony.participants.len() {
                    return Ok(());
                }
                if *procedure == CeremonyProcedure::Dkg {
                    "signer.ceremony_completed"
                } else {
                    "signer.refresh_completed"
                }
            }
            CeremonyProcedure::Repair { target, .. } if target == me => "signer.repair_completed",
            CeremonyProcedure::Repair { target, .. } => match ceremony.results.get(target) {
                None => return Ok(()),
                Some(reported) if *reported != result => return Err(rejected(ErrorCode::SessionRejected)),
                Some(_) => "signer.repair_helped",
            },
        };
        let descriptor = &result.descriptor;
        if let Some(sealed) = &sealed {
            if ceremony.open.procedure == CeremonyProcedure::Refresh {
                publish_staged(&keys.key_store, &descriptor.key_id, descriptor.key_epoch)?;
            } else {
                store_key(&keys.key_store, descriptor, sealed)?;
            }
            // `with_ceremonies` requires the signer's own provider instance,
            // so this installs the new epoch where the ceremony ran.
            self.signer.load_key(descriptor, sealed)?;
            self.reload_user_keys(keys, descriptor)?;
        }
        if let Some(epoch) = ceremony.retired_epoch.filter(|epoch| *epoch != descriptor.key_epoch) {
            erase_stored_key(&keys.key_store, &descriptor.key_id, epoch)?;
        }
        self.journal(
            action,
            BTreeMap::from([
                ("public_key".into(), oic_signer::public_key_hash(&descriptor.public_key)?),
                ("public_key_package".into(), result.public_key_package),
            ]),
            descriptor.key_epoch,
        )?;
        ceremony.status = CeremonyStatus::Complete(Box::new(descriptor.clone()));
        Ok(())
    }

    /// Load every super wallet user registered under `network`'s key into
    /// the signer again, at `network`'s epoch, after a refresh or repair
    /// installed it: the provider moved their shares with the network key.
    fn reload_user_keys(&self, keys: &CeremonyKeys, network: &KeyDescriptor) -> OicResult<()> {
        for root in keys.provider.registered_users(&network.key_id) {
            self.signer.load_user_key(&network.key_id, &oic_crypto_provider::UserKeyId::new(root, network.scheme))?;
        }
        Ok(())
    }

    /// Drop only this ceremony's provider state: a DKG by key id, a refresh
    /// or a repair helper by its run token, a repair target none (it holds
    /// no round state). So aborting a repair never lifts the deal freeze a
    /// staged refresh of the same key holds. A DKG that derived its share
    /// (round 3 installed it in the provider) but neither stored nor loaded
    /// it into the signer also erases that unconfirmed share, so a new DKG
    /// for the same epoch can run.
    fn abort_provider_state(&self, keys: &CeremonyKeys, ceremony: &Ceremony) {
        let key_id = &ceremony.open.ceremony.key_id;
        match (&ceremony.open.procedure, ceremony.run) {
            (CeremonyProcedure::Dkg, _) => {
                // DKG state only: a staged refresh's freeze stays.
                keys.provider.abort_keygen(key_id);
                if let Some(derived) = &ceremony.derived {
                    let descriptor = &derived.result.descriptor;
                    let stored = ceremony_key_paths(&keys.key_store, key_id, descriptor.key_epoch).0.exists();
                    let unconfirmed = keys.provider.key_descriptor(key_id).is_ok_and(|d| d == *descriptor)
                        && self.signer.loaded_key(key_id).is_none_or(|d| d.key_epoch < descriptor.key_epoch);
                    if !stored && unconfirmed {
                        let _ = keys.provider.erase_key(key_id);
                    }
                }
            }
            (CeremonyProcedure::Refresh, Some(run)) => {
                keys.provider.abort_refresh(key_id, run);
            }
            (CeremonyProcedure::Repair { .. }, Some(run)) => {
                keys.provider.abort_repair(key_id, run);
            }
            (_, None) => {}
        }
    }

    pub(crate) fn abort_ceremony(&self, keys: &CeremonyKeys, ceremony: &mut Ceremony) {
        if ceremony.status == CeremonyStatus::Running {
            // A refresh that staged its share (and may have sent its result)
            // keeps the provider's deal freeze: `resume_refresh` can still
            // install it. `discard_staged_refresh` lifts it.
            let staged = ceremony.open.procedure == CeremonyProcedure::Refresh && ceremony.derived.is_some();
            if !staged {
                self.abort_provider_state(keys, ceremony);
            }
            ceremony.status = CeremonyStatus::Aborted;
        }
        ceremony.secret.clear();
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
        if let Some(keys) = &self.ecdsa_ceremonies {
            for ceremony in state.ecdsa_ceremonies.values_mut() {
                self.abort_ecdsa_ceremony(keys, ceremony);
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

    pub(crate) fn dealing_binding(&self, open: &CeremonyOpen, from: &ParticipantId, to: &ParticipantId) -> OicResult<Hash32> {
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

    /// A frame carrying `plaintext` encrypted to `to`'s roster participant key.
    fn sealed_frame(&self, open: &CeremonyOpen, to: &ParticipantId, round: u16, plaintext: &[u8]) -> OicResult<Outbound> {
        let node = self.config.roster.participant(to).ok_or_else(|| rejected(ErrorCode::PeerNotAdmitted))?;
        let key = node.participant_keys.get(to).ok_or_else(|| rejected(ErrorCode::PeerNotAdmitted))?;
        let key = VerifyingKey::from_bytes(key.bytes.as_slice().try_into().map_err(|_| rejected(ErrorCode::InvalidSignature))?)
            .map_err(|_| rejected(ErrorCode::InvalidSignature))?;
        let binding = self.dealing_binding(open, &self.signer.identity().participant_id, to)?;
        let sealed = seal_dealing(&key, &binding, plaintext)?;
        self.ceremony_frame(open, to, round, Bytes(sealed))
    }

    fn ceremony_frame(&self, open: &CeremonyOpen, to: &ParticipantId, round: u16, payload: Bytes) -> OicResult<Outbound> {
        self.peer_frame(open, to, round, round as u64, CEREMONY_PROTOCOL_VERSION, payload)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// How to: check that a ceremony share is published whole or not at all.
    /// An epoch directory left without files (as an interrupted write left it
    /// before staging) no longer blocks storing the key; a published key is
    /// never overwritten; no staging directory is left behind.
    #[test]
    fn store_key_publishes_whole_and_retries_over_an_empty_epoch_directory() {
        use std::os::unix::fs::PermissionsExt;
        let store = tempfile::tempdir().unwrap();
        let descriptor = KeyDescriptor {
            key_id: KeyId::unchecked("key-sol"),
            key_epoch: Epoch(2),
            scheme: SchemeId::Ed25519Pure,
            public_key: PublicKey { scheme: SchemeId::Ed25519Pure, bytes: Bytes(vec![7; 32]) },
            backend_id: "frost".into(),
            backend_commit: "pinned".into(),
            participants: vec![ParticipantId::unchecked("v1"), ParticipantId::unchecked("v2")],
            threshold: 2,
            institution_id: InstitutionId::unchecked("inst"),
            environment_id: EnvironmentId::unchecked("dev"),
            networks: vec![],
            recovery_profile: "dkg".into(),
        };
        let (descriptor_path, share_path) = ceremony_key_paths(store.path(), &descriptor.key_id, descriptor.key_epoch);
        std::fs::create_dir(descriptor_path.parent().unwrap()).unwrap();
        store_key(store.path(), &descriptor, &Bytes(b"sealed".to_vec())).unwrap();
        assert_eq!(std::fs::read(&share_path).unwrap(), b"sealed");
        let stored: KeyDescriptor = from_canonical_bytes(&std::fs::read(&descriptor_path).unwrap()).unwrap();
        assert_eq!(stored, descriptor);
        assert_eq!(std::fs::metadata(descriptor_path.parent().unwrap()).unwrap().permissions().mode() & 0o777, 0o700);
        // A second store of a published key is refused and changes nothing.
        assert!(store_key(store.path(), &descriptor, &Bytes(b"other".to_vec())).is_err());
        assert_eq!(std::fs::read(&share_path).unwrap(), b"sealed");
        assert_eq!(std::fs::read_dir(store.path()).unwrap().count(), 1, "no staging directory is left behind");
        // Erasing removes the epoch directory.
        erase_stored_key(store.path(), &descriptor.key_id, descriptor.key_epoch).unwrap();
        assert_eq!(std::fs::read_dir(store.path()).unwrap().count(), 0);
    }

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
