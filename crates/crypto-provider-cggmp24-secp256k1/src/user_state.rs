//! Per-user validator state sealed at rest with [`oic_at_rest`].
//!
//! **Not audited; never use with real funds.**
//!
//! How to keep a validator's super wallet state across restarts: call
//! [`Cggmp24Secp256k1Provider::with_user_state`] once, right after creating
//! the provider. From then on every change to its per-user state (a
//! registration, an accepted rotation deal, a completed per-user aux
//! generation, the records a committee change installs, and
//! [`Cggmp24Secp256k1Provider::erase_key`]) is sealed to one file before the
//! call that made it returns, and a restarted provider reloads it.
//!
//! What the file holds, per user and network key: the public
//! [`UserKeyView`](crate::user_share::UserKeyView), this validator's share of
//! the per-user addend, the retired user points, and the completed per-user
//! aux info with its aux epoch (this validator's Paillier primes included,
//! which is why the file is sealed). Losing it loses rotated users and forces
//! a new aux generation; an old copy re-enables a retired user share.
//!
//! What the file never holds: signing sessions. A session's nonces live only
//! in its protocol thread, and its one-time record lives in the signer's
//! fenced `OneTimeStateLedger`, consumed before the first round-3 message.
//! A signing session writes nothing here, so no crash, restore or rollback of
//! this file brings a signing nonce back. Unfinished aux runs are not
//! written either; after a restart, start a new run with a higher aux epoch.
//!
//! File format: `oic_at_rest::seal(key, USER_STATE_PURPOSE,
//! CanonicalEncode(StoredUsers))` with a write sequence inside, the same
//! layout and fencing as the FROST provider's `oic-frost-ed25519-user-state/v2`
//! format. It is written to `<path>.tmp` with mode 0600, fsynced, renamed over
//! `<path>`, and the directory fsynced. The plaintext names the participant
//! and the scheme, so one validator's file does not load into another's
//! provider or into its provider for the other secp256k1 scheme. Every write
//! raises an external high-water mark
//! (`oic_one_time_state_ledger::ExternalHighWater`) to its sequence, and a
//! load below the mark is refused, so restoring an older copy is detected.
//! The canonical decoder caps a file at 4 MiB; each user's aux info takes
//! tens of kilobytes, and a write the reader could not load is refused
//! (`ResourceConflict`) instead of replacing the file.
//!
//! Verify: `cargo test --locked -p oic-crypto-provider-cggmp24-secp256k1 --test user_share ac20`

use crate::user_share::{AuxSlot, UserKeyView, UserRecord};
use crate::wire::Level;
use crate::Cggmp24Secp256k1Provider;
use cggmp24::key_share::AuxInfo;
use oic_canonical_encoding::{canonical_bytes, from_canonical_bytes};
use oic_crypto_provider::RootId;
use oic_domain_types::*;
use oic_one_time_state_ledger::ExternalHighWater;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use zeroize::{Zeroize, Zeroizing};

/// Purpose label authenticated with every sealed per-user state file.
pub const USER_STATE_PURPOSE: &str = "OIC/AT_REST/cggmp24-secp256k1-user-state/v1";
/// Format tag inside the sealed per-user state plaintext.
pub const USER_STATE_FORMAT: &str = "oic-cggmp24-secp256k1-user-state/v1";

pub(crate) type Users = BTreeMap<(KeyId, RootId), UserRecord>;

/// The part of one [`UserRecord`] that is written, borrowed from memory or
/// from the values a change is about to install.
pub(crate) struct Persisted<'a> {
    pub(crate) view: &'a UserKeyView,
    pub(crate) addend: Option<&'a [u8; 32]>,
    pub(crate) retired: &'a BTreeSet<Bytes>,
    pub(crate) aux: Option<(u64, &'a AuxInfo<Level>)>,
}

#[derive(Serialize, Deserialize)]
struct StoredUsers {
    format: String,
    participant: ParticipantId,
    scheme: SchemeId,
    /// Raised by one on every write; checked against the external high-water mark.
    sequence: u64,
    users: Vec<StoredUser>,
}

#[derive(Serialize, Deserialize)]
struct StoredUser {
    /// Names the network key (`view.network_key_id`) and the user (`view.root_id`).
    view: UserKeyView,
    addend: Option<Bytes>,
    retired: Vec<Bytes>,
    aux: Option<StoredAux>,
}

#[derive(Serialize, Deserialize)]
struct StoredAux {
    aux_epoch: u64,
    /// `serde_json` of cggmp24's `AuxInfo` (Paillier primes included).
    info: Bytes,
}

impl Drop for StoredUser {
    fn drop(&mut self) {
        if let Some(a) = self.addend.as_mut() {
            a.0.zeroize();
        }
        if let Some(a) = self.aux.as_mut() {
            a.info.0.zeroize();
        }
    }
}

fn recovery(detail: &str) -> OicError {
    OicError::new(ErrorCode::RecoveryRequired, format!("sealed user state: {detail}"))
}

/// Where and under which key a provider seals its per-user state, and the
/// mark outside that storage that fences it against rollback.
pub(crate) struct UserStateFile {
    path: PathBuf,
    key: oic_at_rest::AtRestKey,
    high_water: Arc<dyn ExternalHighWater>,
    sequence: u64,
}

impl UserStateFile {
    fn read(&self, participant: &ParticipantId, scheme: SchemeId) -> OicResult<Option<(u64, Users)>> {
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
        if stored.participant != *participant || stored.scheme != scheme {
            return Err(OicError::scope("sealed user state belongs to another participant or scheme"));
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
            let addend = match &u.addend {
                None => None,
                Some(b) => Some(Zeroizing::new(<[u8; 32]>::try_from(b.as_slice()).map_err(|_| recovery("stored addend is not 32 bytes"))?)),
            };
            let done = match &u.aux {
                None => None,
                Some(a) => Some((a.aux_epoch, crate::wire::decode::<AuxInfo<Level>>(a.info.as_slice()).map_err(|_| recovery("stored aux info does not decode"))?)),
            };
            let record = UserRecord { view: u.view.clone(), addend, retired: u.retired.iter().cloned().collect(), aux: AuxSlot::restored(done) };
            if users.insert((u.view.network_key_id.clone(), u.view.root_id), record).is_some() {
                return Err(recovery("duplicate user record"));
            }
        }
        Ok(Some((stored.sequence, users)))
    }

    /// Seal `users` at the next sequence, then raise the external mark to it.
    fn write(&mut self, participant: &ParticipantId, scheme: SchemeId, users: &[Persisted<'_>]) -> OicResult<()> {
        let sequence = self.sequence.checked_add(1).ok_or_else(|| recovery("sequence exhausted"))?;
        let mut list = Vec::with_capacity(users.len());
        for u in users {
            list.push(StoredUser {
                view: u.view.clone(),
                addend: u.addend.map(|a| Bytes(a.to_vec())),
                retired: u.retired.iter().cloned().collect(),
                aux: match u.aux {
                    None => None,
                    Some((aux_epoch, info)) => Some(StoredAux { aux_epoch, info: crate::wire::encode(info)? }),
                },
            });
        }
        list.sort_by(|a, b| (&a.view.network_key_id, a.view.root_id).cmp(&(&b.view.network_key_id, b.view.root_id)));
        let stored = StoredUsers { format: USER_STATE_FORMAT.into(), participant: participant.clone(), scheme, sequence, users: list };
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

impl Cggmp24Secp256k1Provider {
    /// Seal this validator's per-user state at `path` under `key`, fenced
    /// by `high_water`, and reload what an earlier instance sealed there.
    ///
    /// Use: call it once, right after [`Cggmp24Secp256k1Provider::new`] (or
    /// `for_scheme`) and before
    /// [`Cggmp24Secp256k1Provider::register_user`] or any other per-user
    /// call; load the network share with `CryptoProvider::load_share` as
    /// before (it has its own sealing). Keep `key` apart from every signing
    /// key (load it with `oic_at_rest::AtRestKey::load`), and keep
    /// `high_water` outside the storage that holds `path` (for example
    /// `oic_one_time_state_ledger::FileHighWater` on separate storage),
    /// exactly as for a fenced one-time-state ledger. From then on
    /// registrations, accepted rotation deals, completed per-user aux
    /// generations, committee changes (the records a reshare installs) and
    /// [`Cggmp24Secp256k1Provider::erase_key`] are written before they
    /// return, each at a sequence one higher than the last, and the mark is
    /// raised to it; a write failure leaves memory unchanged and returns
    /// `RecoveryRequired` (a finished aux run is then dropped: run it again
    /// with a higher aux epoch).
    ///
    /// Refuses: a second call or per-user state already in memory
    /// (`Conflict`); a file that does not open with `key`, was modified, or
    /// is not this format (`RecoveryRequired`); a file sealed for another
    /// participant or scheme (`ScopeMismatch`); a file whose sequence is
    /// below the mark, or a missing file while the mark is above zero, that
    /// is a restored older copy or a deleted file (`RecoveryRequired`),
    /// because an older copy would make a retired user share usable again.
    /// A missing file with mark zero starts empty and is created.
    ///
    /// Verify: `cargo test --locked -p oic-crypto-provider-cggmp24-secp256k1 --test user_share ac20`
    pub fn with_user_state(self, path: impl Into<PathBuf>, key: oic_at_rest::AtRestKey, high_water: Arc<dyn ExternalHighWater>) -> OicResult<Self> {
        let mut store = UserStateFile { path: path.into(), key, high_water, sequence: 0 };
        {
            let mut slot = self.user_store.lock();
            let mut users = self.users.lock();
            if slot.is_some() || !users.is_empty() {
                return Err(OicError::new(ErrorCode::Conflict, "per-user state is already configured or in memory"));
            }
            match store.read(&self.participant, self.scheme)? {
                Some((sequence, loaded)) => {
                    store.sequence = sequence;
                    store.high_water.advance(sequence)?;
                    *users = loaded;
                }
                None if store.high_water.load()? > 0 => {
                    return Err(recovery("file is missing but this validator already wrote it: it was deleted or restored from before it existed"))
                }
                None => store.write(&self.participant, self.scheme, &[])?,
            }
            *slot = Some(store);
        }
        Ok(self)
    }

    /// Seal `users` as the whole per-user state (when
    /// [`Self::with_user_state`] is set). Callers hold the `users` lock and
    /// install the change in memory only after this returns `Ok`.
    pub(crate) fn persist_users(&self, users: &[Persisted<'_>]) -> OicResult<()> {
        match self.user_store.lock().as_mut() {
            Some(store) => store.write(&self.participant, self.scheme, users),
            None => Ok(()),
        }
    }
}
