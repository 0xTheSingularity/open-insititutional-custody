//! Per-user validator state sealed at rest with [`oic_at_rest`].
//!
//! **Not audited; never use with real funds.**
//!
//! A validator's super wallet state for each registered user (its share of
//! the per-user addend, retired user points, the agent capability, how
//! many sessions it has used and whether the backup factor revoked it, the
//! escrow share and any pending escrow recovery, the sealed backup share and
//! any pending backup recovery, and a primary rotation held for its delay
//! with its dealt share) is as important as the network share: losing it loses rotated
//! users, and an old copy re-enables a retired user share. Turn persistence
//! on with [`FrostEd25519Provider::with_user_state`]; from then on every
//! change to that state is written to one sealed file before the call that
//! made it returns, and a restarted provider reloads it.
//!
//! File format: `oic_at_rest::seal(key, USER_STATE_PURPOSE,
//! CanonicalEncode(StoredUsers))` with a write sequence inside, written to `<path>.tmp` with mode 0600,
//! fsynced, renamed over `<path>`, and the directory fsynced. The plaintext
//! names the participant, so one validator's file does not load into
//! another's provider. Every write raises an external high-water mark
//! (`oic_one_time_state_ledger::ExternalHighWater`) to its sequence, and a
//! load below the mark is refused, so restoring an older copy is detected.

use crate::user_share::{AgentState, BackupState, EscrowState, PendingRotation, UserRecord};
use crate::{FrostEd25519Provider, frost_err};
use oic_canonical_encoding::{canonical_bytes, from_canonical_bytes};
use oic_crypto_provider::*;
use oic_domain_types::*;
use oic_one_time_state_ledger::ExternalHighWater;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
#[cfg(unix)]
use std::io::Write as _;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use zeroize::{Zeroize, Zeroizing};

/// Purpose label authenticated with every sealed per-user state file.
pub const USER_STATE_PURPOSE: &str = "OIC/AT_REST/frost-ed25519-user-state/v1";
/// Format tag inside the sealed per-user state plaintext.
pub const USER_STATE_FORMAT: &str = "oic-frost-ed25519-user-state/v2";

pub(crate) type Users = BTreeMap<(KeyId, RootId), UserRecord>;

#[derive(Serialize, Deserialize)]
struct StoredUsers {
    format: String,
    participant: ParticipantId,
    /// Raised by one on every write; checked against the external high-water mark.
    sequence: u64,
    users: Vec<StoredUser>,
}

#[derive(Serialize, Deserialize)]
struct StoredUser {
    network_key_id: KeyId,
    view: crate::user_share::UserKeyView,
    addend: Option<Bytes>,
    retired: Vec<Bytes>,
    agent: Option<StoredAgent>,
    escrow: Option<StoredEscrow>,
    backup: Option<StoredBackup>,
    pending_rotation: Option<StoredRotation>,
}

#[derive(Serialize, Deserialize)]
struct StoredAgent {
    capability: AgentCapability,
    used: u32,
    revoked: bool,
}

#[derive(Serialize, Deserialize)]
struct StoredBackup {
    factor: RecoveryFactor,
    exit: ExitAuthority,
    next_attempt: u64,
    pending: Option<crate::user_share::PendingRecovery>,
    point: Bytes,
    mask_point: Bytes,
    commitment: Bytes,
    share: Bytes,
}

#[derive(Serialize, Deserialize)]
struct StoredRotation {
    deal: crate::user_share::UserDealPublic,
    share: Bytes,
    ready_at: u64,
}

#[derive(Serialize, Deserialize)]
struct StoredEscrow {
    consent: EscrowConsent,
    point: Bytes,
    commitment: Bytes,
    share: Bytes,
    next_attempt: u64,
    pending: Option<crate::user_share::PendingRecovery>,
}

impl Drop for StoredUser {
    fn drop(&mut self) {
        if let Some(a) = self.addend.as_mut() {
            a.0.zeroize();
        }
        if let Some(e) = self.escrow.as_mut() {
            e.share.0.zeroize();
        }
        if let Some(b) = self.backup.as_mut() {
            b.share.0.zeroize();
        }
        if let Some(p) = self.pending_rotation.as_mut() {
            p.share.0.zeroize();
        }
    }
}

fn share32(bytes: &Bytes) -> OicResult<Zeroizing<[u8; 32]>> {
    let arr: [u8; 32] = bytes.as_slice().try_into().map_err(|_| recovery("stored share is not 32 bytes"))?;
    Ok(Zeroizing::new(arr))
}

fn recovery(detail: &str) -> OicError {
    OicError::new(ErrorCode::RecoveryRequired, format!("sealed user state: {detail}"))
}

/// Where and under which key this provider seals its per-user state, and the
/// mark outside that storage that fences it against rollback.
pub(crate) struct UserStateFile {
    path: PathBuf,
    key: oic_at_rest::AtRestKey,
    high_water: Arc<dyn ExternalHighWater>,
    sequence: u64,
}

impl UserStateFile {
    fn read(&self, participant: &ParticipantId) -> OicResult<Option<(u64, Users)>> {
        let sealed = match std::fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(recovery(&format!("unreadable: {}", e.kind()))),
        };
        if !oic_at_rest::is_sealed(&sealed) {
            return Err(recovery("file is not sealed"));
        }
        let plain = Zeroizing::new(oic_at_rest::open(&self.key, USER_STATE_PURPOSE, &sealed)?);
        let stored: StoredUsers = from_canonical_bytes(&plain).map_err(|_| recovery("undecodable"))?;
        if stored.format != USER_STATE_FORMAT {
            return Err(recovery("unknown format"));
        }
        if stored.participant != *participant {
            return Err(OicError::scope("sealed user state belongs to another participant"));
        }
        let mark = self.high_water.load()?;
        if stored.sequence < mark {
            return Err(recovery(&format!(
                "file is at sequence {} but this validator already wrote sequence {mark}: it was restored from an older copy",
                stored.sequence
            )));
        }
        let mut users = Users::new();
        for u in &stored.users {
            let mut retired = BTreeSet::new();
            for p in &u.retired {
                retired.insert(<[u8; 32]>::try_from(p.as_slice()).map_err(|_| recovery("retired point is not 32 bytes"))?);
            }
            let escrow = match &u.escrow {
                None => None,
                Some(e) => Some(EscrowState {
                    consent: e.consent.clone(),
                    point: e.point.clone(),
                    commitment: e.commitment.clone(),
                    share: share32(&e.share)?,
                    next_attempt: e.next_attempt,
                    pending: e.pending,
                }),
            };
            let backup = match &u.backup {
                None => None,
                Some(b) => Some(BackupState {
                    factor: b.factor,
                    exit: b.exit,
                    next_attempt: b.next_attempt,
                    pending: b.pending,
                    point: b.point.clone(),
                    mask_point: b.mask_point.clone(),
                    commitment: b.commitment.clone(),
                    share: share32(&b.share)?,
                }),
            };
            let pending_rotation = match &u.pending_rotation {
                None => None,
                Some(p) => Some(PendingRotation { deal: p.deal.clone(), share: share32(&p.share)?, ready_at: p.ready_at }),
            };
            let record = UserRecord {
                view: u.view.clone(),
                addend: u.addend.as_ref().map(share32).transpose()?,
                retired,
                agent: u.agent.as_ref().map(|a| AgentState { capability: a.capability.clone(), used: a.used, revoked: a.revoked }),
                escrow,
                backup,
                pending_rotation,
            };
            if users.insert((u.network_key_id.clone(), u.view.root_id), record).is_some() {
                return Err(recovery("duplicate user record"));
            }
        }
        Ok(Some((stored.sequence, users)))
    }

    /// Seal `users` at the next sequence, then raise the external mark to it.
    pub(crate) fn write(&mut self, participant: &ParticipantId, users: &Users) -> OicResult<()> {
        let sequence = self.sequence.checked_add(1).ok_or_else(|| recovery("sequence exhausted"))?;
        let stored = StoredUsers {
            format: USER_STATE_FORMAT.into(),
            participant: participant.clone(),
            sequence,
            users: users
                .iter()
                .map(|((key, _), r)| StoredUser {
                    network_key_id: key.clone(),
                    view: r.view.clone(),
                    addend: r.addend.as_ref().map(|a| Bytes(a.to_vec())),
                    retired: r.retired.iter().map(|p| Bytes(p.to_vec())).collect(),
                    agent: r.agent.as_ref().map(|a| StoredAgent { capability: a.capability.clone(), used: a.used, revoked: a.revoked }),
                    escrow: r.escrow.as_ref().map(|e| StoredEscrow {
                        consent: e.consent.clone(),
                        point: e.point.clone(),
                        commitment: e.commitment.clone(),
                        share: Bytes(e.share.to_vec()),
                        next_attempt: e.next_attempt,
                        pending: e.pending,
                    }),
                    backup: r.backup.as_ref().map(|b| StoredBackup {
                        factor: b.factor,
                        exit: b.exit,
                        next_attempt: b.next_attempt,
                        pending: b.pending,
                        point: b.point.clone(),
                        mask_point: b.mask_point.clone(),
                        commitment: b.commitment.clone(),
                        share: Bytes(b.share.to_vec()),
                    }),
                    pending_rotation: r.pending_rotation.as_ref().map(|p| StoredRotation { deal: p.deal.clone(), share: Bytes(p.share.to_vec()), ready_at: p.ready_at }),
                })
                .collect(),
        };
        let plain = Zeroizing::new(canonical_bytes(&stored)?);
        drop(stored);
        // Never replace the only snapshot with one the reader's decode
        // limits would refuse on restart.
        if from_canonical_bytes::<StoredUsers>(&plain).is_err() {
            return Err(OicError::new(ErrorCode::ResourceConflict, "user state would exceed the canonical decoder's limits; not written"));
        }
        let sealed = oic_at_rest::seal(&self.key, USER_STATE_PURPOSE, &plain)?;
        write_atomically(&self.path, &sealed).map_err(|e| OicError::new(ErrorCode::RecoveryRequired, format!("sealed user state not written: {}", e.kind())))?;
        // A crash between the rename and this advance leaves the file one
        // ahead of the mark, which the next read accepts and re-marks.
        self.sequence = sequence;
        self.high_water.advance(sequence)
    }
}

/// Per-user state needs a private (0600) file, so off Unix (for example
/// wasm32, where the super wallet device links this crate but never stores
/// state) the write refuses instead of creating a readable file.
/// Verify: cargo build -p oic-super-wallet-device --target wasm32-unknown-unknown
#[cfg(not(unix))]
fn write_atomically(_path: &Path, _bytes: &[u8]) -> std::io::Result<()> {
    Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "per-user state files need a Unix file system"))
}

#[cfg(unix)]
fn write_atomically(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    let mut file = std::fs::OpenOptions::new().create(true).truncate(true).write(true).mode(0o600).open(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    std::fs::rename(&tmp, path)?;
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::File::open(dir)?.sync_all()?;
    }
    Ok(())
}

impl FrostEd25519Provider {
    /// Seal this validator's per-user state at `path` under `key`, fenced
    /// by `high_water`, and reload what an earlier instance sealed there.
    ///
    /// Use: call it once, right after [`FrostEd25519Provider::new`] and
    /// before [`FrostEd25519Provider::register_user`] or any other per-user
    /// call; load the network share with `CryptoProvider::load_share` as
    /// before (the network share has its own sealing). Keep `key` apart from
    /// every signing key (load it with `oic_at_rest::AtRestKey::load`), and
    /// keep `high_water` outside the storage that holds `path` (for example
    /// `oic_one_time_state_ledger::FileHighWater` on separate storage, or the
    /// authority-backed mark), exactly as for a fenced one-time-state
    /// ledger. From then on registrations, rotation and delegation deals
    /// (including primary rotations held for their delay and their
    /// completion), agent capabilities, their session counts, lowering and
    /// revocation, escrow enrollments, withdrawals, requests, cancellations
    /// and completions, backup enrollments, requests, cancellations and
    /// completions, committee changes
    /// ([`FrostEd25519Provider::reshare_receive`]) and
    /// [`FrostEd25519Provider::erase_key`] are written before they return,
    /// each at a sequence one higher than the last, and the mark is raised
    /// to it; a write failure leaves memory unchanged and returns
    /// `RecoveryRequired`.
    ///
    /// Refuses: a second call or per-user state already in memory
    /// (`Conflict`); a file that does not open with `key`, was modified, or
    /// is not this format (`RecoveryRequired`); a file sealed for another
    /// participant (`ScopeMismatch`); a file whose sequence is below the mark
    /// or a missing file while the mark is above zero, that is a restored
    /// older copy or a deleted file (`RecoveryRequired`), because an older
    /// copy would make a retired user share usable again and refund agent
    /// sessions. A missing file with mark zero starts empty and is created.
    /// Tests: `ac20_per_user_state_survives_a_restart_sealed_at_rest`,
    /// `ac20_restored_older_user_state_is_refused`.
    pub fn with_user_state(self, path: impl Into<PathBuf>, key: oic_at_rest::AtRestKey, high_water: Arc<dyn ExternalHighWater>) -> OicResult<Self> {
        let mut store = UserStateFile { path: path.into(), key, high_water, sequence: 0 };
        {
            let mut slot = self.user_store.lock();
            let mut users = self.users.lock();
            if slot.is_some() || !users.is_empty() {
                return Err(OicError::new(ErrorCode::Conflict, "per-user state is already configured or in memory"));
            }
            match store.read(&self.participant)? {
                Some((sequence, loaded)) => {
                    store.sequence = sequence;
                    store.high_water.advance(sequence)?;
                    *users = loaded;
                }
                None if store.high_water.load()? > 0 => {
                    return Err(recovery("file is missing but this validator already wrote it: it was deleted or restored from before it existed"))
                }
                None => store.write(&self.participant, &users)?,
            }
            *slot = Some(store);
        }
        Ok(self)
    }

    /// Apply `change` to the per-user state: on a copy, which is sealed to
    /// disk (when [`Self::with_user_state`] is set) and only then installed.
    /// An error from `change` or from the write leaves the state unchanged.
    pub(crate) fn update_users<T>(&self, change: impl FnOnce(&mut Users) -> OicResult<T>) -> OicResult<T> {
        let mut users = self.users.lock();
        let mut next = users.clone();
        let out = change(&mut next)?;
        if let Some(store) = self.user_store.lock().as_mut() {
            store.write(&self.participant, &next)?;
        }
        *users = next;
        Ok(out)
    }

    /// The address key `X_u` of a registered user, for
    /// `CryptoProvider::user_address_key`.
    pub(crate) fn registered_address_key(&self, network_key_id: &KeyId, user: &UserKeyId) -> OicResult<PublicKey> {
        if user.scheme != SchemeId::Ed25519Pure {
            return Err(OicError::unsupported(format!("{} holds only Ed25519Pure user keys", crate::BACKEND_ID)));
        }
        let users = self.users.lock();
        let rec = users
            .get(&(network_key_id.clone(), user.root_id))
            .ok_or_else(|| OicError::new(ErrorCode::NotFound, format!("root {} is not registered under {network_key_id}", user.root_id)))?;
        let key = rec.view.address_public_key();
        frost_ed25519::VerifyingKey::deserialize(key.bytes.as_slice()).map_err(|e| frost_err("address key", e))?;
        Ok(key)
    }
}
