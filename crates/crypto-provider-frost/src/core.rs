// Shared FROST provider source, compiled once per ciphersuite.
//
// How to use it: a backend crate (`oic-crypto-provider-frost-ed25519`,
// `oic-crypto-provider-frost-secp256k1-tr`) declares `mod suite;` with the
// curve-specific items this code calls (`frost` alias, `Scalar`, `Point`,
// `PointBytes`, scalar and point codecs, constants, `network_chain_key`,
// `chain_key_of_user`, `adhoc_packages`, `verify_native`, `user_helpers`),
// then `include!`s this file, which declares the shared modules by path.
// The crate-level docs live in each backend's `lib.rs`. Not audited; never
// use with real funds.
//
// Verify: cargo test --locked -p oic-crypto-provider-frost-ed25519 -p oic-crypto-provider-frost-secp256k1-tr

#[path = "refresh.rs"]
pub mod refresh;
#[path = "seal.rs"]
mod seal;
#[path = "signed_share.rs"]
pub mod signed_share;
#[path = "user_share.rs"]
pub mod user_share;
#[path = "user_state.rs"]
mod user_state;

pub use suite::{BACKEND_ID, PINNED_VERSIONS, PROTOCOL_VERSION, SECURITY_NOTE, SHARE_FORMAT, USER_STATE_FORMAT, USER_STATE_PURPOSE};

pub use refresh::{run_refresh, run_repair, CeremonyRun, NewShare, RepairContribution};

use suite::frost;
use frost::keys::dkg;
use frost::keys::{KeyPackage, PublicKeyPackage};
use frost::round1::{SigningCommitments, SigningNonces};
use frost::round2::SignatureShare;
use frost::{Identifier, SigningPackage};
use oic_canonical_encoding::{canonical_bytes, from_canonical_bytes, sha256};
use oic_crypto_provider::*;
use oic_domain_types::*;
use parking_lot::Mutex;
use rand_core::{CryptoRngCore, OsRng};
use seal::{SealContext, SealingKey};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::{Zeroize, Zeroizing};

/// Ceremony `recovery_profile` that selects the development-only trusted dealer.
pub const DEALER_PROFILE: &str = "dev-trusted-dealer";
/// Largest committee `n` a ceremony may have; larger ones are refused by
/// `check_topology`.
pub const MAX_PARTICIPANTS: u16 = 16;
/// Smallest threshold `t`; 1-of-n is refused (test
/// `topology_rejects_1_of_1_and_oversize`).
pub const MIN_THRESHOLD: u16 = 2;
/// Released and aborted signing sessions an instance keeps. Starting a
/// session past it drops the oldest of them (by start order): `aggregate`
/// and `session_record_id` then answer `NotFound`, and a replayed message
/// for the session gets `NotFound` and no share. Its one-time record stays
/// consumed in the ledger. Test: `terminal_sessions_are_bounded`.
pub const MAX_TERMINAL_SESSIONS: usize = 1024;

/// Start order of signing sessions, oldest first.
static SESSION_STARTS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn next_session_start() -> u64 {
    SESSION_STARTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

/// Drop the oldest released or aborted sessions beyond
/// [`MAX_TERMINAL_SESSIONS`]. Sessions still awaiting their package stay.
fn reclaim_terminal_sessions(sessions: &mut BTreeMap<SigningSessionId, Session>) {
    if sessions.len() <= MAX_TERMINAL_SESSIONS {
        return;
    }
    let mut terminal: Vec<(u64, &SigningSessionId)> =
        sessions.iter().filter(|(_, s)| s.state != SessionState::AwaitingPackage).map(|(id, s)| (s.started, id)).collect();
    let Some(excess) = terminal.len().checked_sub(MAX_TERMINAL_SESSIONS).filter(|n| *n > 0) else {
        return;
    };
    terminal.sort_unstable();
    let evict: Vec<SigningSessionId> = terminal[..excess].iter().map(|(_, id)| (*id).clone()).collect();
    for id in evict {
        sessions.remove(&id);
    }
}

fn frost_err(what: &str, e: frost::Error) -> OicError {
    OicError::invalid_request(format!("{what}: {e}"))
}

fn not_found(detail: impl Into<String>) -> OicError {
    OicError::new(ErrorCode::NotFound, detail)
}

/// FROST identifier for a participant: `Identifier::derive(participant.as_bytes())`.
pub fn participant_identifier(participant: &ParticipantId) -> OicResult<Identifier> {
    Identifier::derive(participant.as_str().as_bytes()).map_err(|e| frost_err("participant identifier", e))
}

/// Coordinator helper (public data only): build the serialized round-2
/// `SigningPackage` from the participants' round-1 commitment payloads and the
/// exact message to sign.
pub fn build_signing_package(commitments: &[(ParticipantId, Bytes)], message: &[u8]) -> OicResult<Bytes> {
    let mut map = BTreeMap::new();
    for (p, bytes) in commitments {
        let c = SigningCommitments::deserialize(bytes.as_slice()).map_err(|e| frost_err("signing commitments", e))?;
        if map.insert(participant_identifier(p)?, c).is_some() {
            return Err(OicError::invalid_request(format!("duplicate commitments for {p}")));
        }
    }
    let pkg = SigningPackage::new(map, message);
    Ok(Bytes(pkg.serialize().map_err(|e| frost_err("signing package", e))?))
}

/// Sealed-share plaintext.
#[derive(Serialize, Deserialize)]
struct SharePlain {
    format: String,
    key_package: Bytes,
    public_key_package: Bytes,
}

impl Drop for SharePlain {
    fn drop(&mut self) {
        self.key_package.0.zeroize();
    }
}

struct LoadedKey {
    descriptor: KeyDescriptor,
    key_package: KeyPackage,
    public_key_package: PublicKeyPackage,
}

impl Drop for LoadedKey {
    fn drop(&mut self) {
        self.key_package.zeroize();
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum SessionState {
    AwaitingPackage,
    ShareReleased,
    Aborted(String),
}

struct Session {
    key_id: KeyId,
    key_epoch: Epoch,
    payload: NativeSigningPayload,
    /// Session participants → FROST identifier.
    ids: BTreeMap<ParticipantId, Identifier>,
    /// Generation floor per sender, snapshotted from the provider roster at start.
    roster: BTreeMap<ParticipantId, Epoch>,
    record_id: String,
    nonces: Option<SigningNonces>,
    own_commitment: SigningCommitments,
    peer_commitments: BTreeMap<ParticipantId, SigningCommitments>,
    last_sequence: BTreeMap<ParticipantId, u64>,
    signing_package: Option<SigningPackage>,
    state: SessionState,
    /// Present for user-party sessions: ad-hoc packages, user party, peers' identity keys.
    user: Option<user_share::UserSessionCtx>,
    /// [`next_session_start`] at start; orders eviction of terminal sessions.
    started: u64,
}

impl Session {
    fn wipe_nonces(&mut self) {
        if let Some(mut n) = self.nonces.take() {
            n.zeroize();
        }
    }

    fn abort(&mut self, reason: String) {
        self.wipe_nonces();
        self.state = SessionState::Aborted(reason);
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.wipe_nonces();
    }
}

struct DkgRound1 {
    ceremony: KeygenCeremony,
    secret: Option<dkg::round1::SecretPackage>,
}

struct DkgRound2 {
    ceremony: KeygenCeremony,
    secret: dkg::round2::SecretPackage,
}

/// One running ceremony per key and instance: a DKG, a refresh (same
/// round shapes, zero-constant polynomial) or a repair helper's state.
/// A refresh also carries the loaded share set round 1 validated (its
/// source) and the token of the run that started it.
enum DkgState {
    Round1(DkgRound1),
    Round2(DkgRound2),
    RefreshRound1(DkgRound1, RefreshSource, CeremonyRun),
    RefreshRound2(DkgRound2, RefreshSource, CeremonyRun),
    Repair(refresh::RepairHelper),
}

impl Drop for DkgState {
    fn drop(&mut self) {
        match self {
            DkgState::Round1(r) | DkgState::RefreshRound1(r, ..) => {
                if let Some(s) = r.secret.as_mut() {
                    s.zeroize();
                }
            }
            DkgState::Round2(r) | DkgState::RefreshRound2(r, ..) => r.secret.zeroize(),
            // The helper's own delta is `Zeroizing`.
            DkgState::Repair(_) => {}
        }
    }
}

/// The loaded share set a refresh re-shares: its epoch and public key
/// package. Round 3 and the install refuse any other share set, even at
/// the same epoch (an erased, unbound DKG output replaced by another).
#[derive(Clone)]
struct RefreshSource {
    epoch: Epoch,
    package: PublicKeyPackage,
}

/// A refresh output waiting to load: its new epoch, the loaded epoch it
/// re-shared (`None` when only signer-core's staged copy is known, after a
/// restart) and that epoch's public key package, and the run that
/// produced it.
#[derive(Clone)]
struct PendingRefresh {
    epoch: Epoch,
    source: Option<Epoch>,
    source_package: Option<PublicKeyPackage>,
    run: CeremonyRun,
}

/// One participant's FROST(Ed25519) provider instance. See the crate docs.
pub struct FrostProvider {
    participant: ParticipantId,
    identifier: Identifier,
    sealing: SealingKey,
    rng: Mutex<Box<dyn CryptoRngCore + Send>>,
    keys: Mutex<BTreeMap<KeyId, LoadedKey>>,
    sessions: Mutex<BTreeMap<SigningSessionId, Session>>,
    roster: Mutex<BTreeMap<ParticipantId, Epoch>>,
    dkg: Mutex<BTreeMap<KeyId, DkgState>>,
    /// Ed25519 identity key attesting round-1 commitments in user sessions.
    identity: Mutex<Option<ed25519_dalek::SigningKey>>,
    peer_identities: Mutex<BTreeMap<ParticipantId, ed25519_dalek::VerifyingKey>>,
    users: Mutex<BTreeMap<(KeyId, RootId), user_share::UserRecord>>,
    /// Highest key epoch ever loaded per key with `load_share` (or received
    /// in a committee change): an older epoch (a share a refresh retired) is
    /// never installed again, even after `erase_key`. A DKG output does not
    /// raise it until a signer loads it, so an aborted DKG never retires
    /// the confirmed epoch.
    key_floor: Mutex<BTreeMap<KeyId, Epoch>>,
    /// Descriptor and public key package last installed at the floor epoch,
    /// kept after `erase_key` like the floor: a reload at that epoch must
    /// bring exactly this share set. Taken under `key_floor`.
    floor_material: Mutex<BTreeMap<KeyId, (KeyDescriptor, Bytes)>>,
    /// Refreshes past round 3 whose new epoch is not loaded yet, with the
    /// new epoch and the run that produced it; per-user deals stay frozen
    /// until it loads (or the ceremony aborts).
    refresh_pending: Mutex<BTreeMap<KeyId, PendingRefresh>>,
    /// Source of [`CeremonyRun`] tokens: one per refresh round 1 or repair step 1.
    next_run: std::sync::atomic::AtomicU64,
    /// Sealed file the per-user state is written to (see [`Self::with_user_state`]).
    user_store: Mutex<Option<user_state::UserStateFile>>,
    /// Durable copy of `key_floor` (see [`Self::with_epoch_floor`]).
    epoch_floor: Option<std::sync::Arc<dyn oic_one_time_state_ledger::KeyEpochFloor>>,
}

impl FrostProvider {
    /// Create the instance for `participant` with a 32-byte share-sealing key
    /// and an injectable CSPRNG (nonces, DKG polynomials, sealing nonces).
    pub fn new(participant: ParticipantId, sealing_key: [u8; 32], rng: Box<dyn CryptoRngCore + Send>) -> OicResult<Self> {
        Self::build(participant, SealingKey::new(sealing_key), rng)
    }

    /// Create the instance for `participant` with shares sealed by a
    /// key-protection backend, such as `oic_key_protection_pkcs11`'s token
    /// key, so the sealing key never enters this process. Shares it seals
    /// start with `OICSEAL2` and open only through the same backend; shares
    /// sealed by [`Self::new`] do not load here, and the reverse.
    pub fn with_key_protection(participant: ParticipantId, sealing: std::sync::Arc<dyn oic_at_rest::KeyProtection>, rng: Box<dyn CryptoRngCore + Send>) -> OicResult<Self> {
        Self::build(participant, SealingKey::protected(sealing), rng)
    }

    fn build(participant: ParticipantId, sealing: SealingKey, rng: Box<dyn CryptoRngCore + Send>) -> OicResult<Self> {
        let identifier = participant_identifier(&participant)?;
        Ok(FrostProvider {
            participant,
            identifier,
            sealing,
            rng: Mutex::new(rng),
            keys: Mutex::new(BTreeMap::new()),
            sessions: Mutex::new(BTreeMap::new()),
            roster: Mutex::new(BTreeMap::new()),
            dkg: Mutex::new(BTreeMap::new()),
            identity: Mutex::new(None),
            peer_identities: Mutex::new(BTreeMap::new()),
            users: Mutex::new(BTreeMap::new()),
            key_floor: Mutex::new(BTreeMap::new()),
            floor_material: Mutex::new(BTreeMap::new()),
            refresh_pending: Mutex::new(BTreeMap::new()),
            next_run: std::sync::atomic::AtomicU64::new(1),
            user_store: Mutex::new(None),
            epoch_floor: None,
        })
    }

    /// Keep the retired-epoch floor durably in `floor` as well as in
    /// memory (A33): every `load_share` (or committee change) that binds an
    /// epoch raises it before the share is installed, and an epoch below it
    /// is refused (`ResourceConflict`), also in a fresh process restored
    /// from a backup taken before a refresh. Put `floor` on storage that is
    /// not restored with the share store (see
    /// `oic_one_time_state_ledger::FileKeyEpochFloor`). A read or write
    /// failure refuses the load (`AuthorityUnavailable`). Test:
    /// `a33_durable_floor_refuses_a_restored_old_share`.
    pub fn with_epoch_floor(mut self, floor: std::sync::Arc<dyn oic_one_time_state_ledger::KeyEpochFloor>) -> Self {
        self.epoch_floor = Some(floor);
        self
    }

    /// [`Self::new`] with the operating-system CSPRNG.
    pub fn with_os_rng(participant: ParticipantId, sealing_key: [u8; 32]) -> OicResult<Self> {
        Self::new(participant, sealing_key, Box::new(OsRng))
    }

    /// The participant this instance holds a share for.
    pub fn participant(&self) -> &ParticipantId {
        &self.participant
    }

    /// Record the current signer-instance generation of a peer (§6.3). Peer
    /// messages from an older generation are rejected in sessions started
    /// afterwards. Generations only move forward; a lower value is refused.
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

    /// Current roster generation floor for a participant (`Epoch(0)` if unset).
    pub fn roster_generation(&self, participant: &ParticipantId) -> Epoch {
        self.roster.lock().get(participant).copied().unwrap_or_default()
    }

    /// The one-time-state record id allocated for a session.
    pub fn session_record_id(&self, session_id: &SigningSessionId) -> OicResult<String> {
        self.sessions.lock().get(session_id).map(|s| s.record_id.clone()).ok_or_else(|| not_found(format!("unknown session {session_id}")))
    }

    /// Abort a session (e.g. coordinator timeout): wipes its nonces; the
    /// session never produces a share afterwards.
    pub fn abort_session(&self, session_id: &SigningSessionId, reason: &str) -> OicResult<()> {
        let mut sessions = self.sessions.lock();
        let s = sessions.get_mut(session_id).ok_or_else(|| not_found(format!("unknown session {session_id}")))?;
        s.abort(reason.to_string());
        Ok(())
    }

    fn seal_ctx<'a>(&'a self, key_id: &'a KeyId, key_epoch: Epoch, participant: &'a ParticipantId) -> SealContext<'a> {
        SealContext { backend_id: BACKEND_ID, key_id, key_epoch, participant }
    }

    fn seal_share(&self, key_id: &KeyId, key_epoch: Epoch, participant: &ParticipantId, kp: &KeyPackage, pkp: &PublicKeyPackage) -> OicResult<Bytes> {
        let plain = SharePlain {
            format: SHARE_FORMAT.into(),
            key_package: Bytes(kp.serialize().map_err(|e| frost_err("key package", e))?),
            public_key_package: Bytes(pkp.serialize().map_err(|e| frost_err("public key package", e))?),
        };
        let bytes = Zeroizing::new(canonical_bytes(&plain)?);
        let mut rng = self.rng.lock();
        Ok(Bytes(seal::seal(&self.sealing, &mut **rng, &self.seal_ctx(key_id, key_epoch, participant), &bytes)?))
    }

    fn validate_ceremony(&self, ceremony: &KeygenCeremony) -> OicResult<BTreeMap<ParticipantId, Identifier>> {
        check_topology(&self.capabilities(), ceremony.participants.len(), ceremony.threshold)?;
        let mut ids = BTreeMap::new();
        let mut seen = BTreeSet::new();
        for p in &ceremony.participants {
            if is_user_participant(p) {
                return Err(OicError::scope(format!("{p} is a user party; it can never hold or repair a network key share")));
            }
            let id = participant_identifier(p)?;
            if ids.insert(p.clone(), id).is_some() || !seen.insert(id) {
                return Err(OicError::invalid_request(format!("duplicate participant {p}")));
            }
        }
        Ok(ids)
    }

    fn descriptor_for(ceremony: &KeygenCeremony, pkp: &PublicKeyPackage) -> OicResult<KeyDescriptor> {
        let vk = suite::network_chain_key(pkp.verifying_key())?;
        Ok(KeyDescriptor {
            key_id: ceremony.key_id.clone(),
            key_epoch: ceremony.key_epoch,
            scheme: suite::SCHEME,
            public_key: PublicKey { scheme: suite::SCHEME, bytes: Bytes(vk) },
            backend_id: BACKEND_ID.into(),
            backend_commit: PINNED_VERSIONS.into(),
            participants: ceremony.participants.clone(),
            threshold: ceremony.threshold,
            institution_id: ceremony.institution_id.clone(),
            environment_id: ceremony.environment_id.clone(),
            networks: ceremony.networks.clone(),
            recovery_profile: ceremony.recovery_profile.clone(),
        })
    }

    /// Validate key material against a descriptor and install it in memory.
    /// `check_users`: refuse (`UnsupportedCapability`) a share newer than
    /// the users' views while validators hold per-user secret shares for
    /// the key, which only a committee change re-deals (so `load_share`
    /// passes `true`, `reshare_receive` `false`): an aborted refresh's
    /// output then never installs over deals made after the abort.
    ///
    /// `bind`: record this share set as the floor epoch's material, which
    /// survives `erase_key`. `load_share` binds (the share is stored or
    /// loaded by a signer); `dkg_part3` does not, so a DKG output that no
    /// core stored can be erased and the DKG retried at the same epoch.
    fn install(
        &self,
        descriptor: &KeyDescriptor,
        key_package: KeyPackage,
        public_key_package: PublicKeyPackage,
        check_users: bool,
        bind: bool,
    ) -> OicResult<()> {
        if *key_package.identifier() != self.identifier {
            return Err(OicError::scope("key package identifier is not this participant"));
        }
        if key_package.verifying_key() != public_key_package.verifying_key() {
            return Err(OicError::scope("key package and public key package disagree on the group key"));
        }
        let vk = suite::network_chain_key(public_key_package.verifying_key())?;
        if descriptor.public_key.scheme != suite::SCHEME || descriptor.public_key.bytes.as_slice() != vk.as_slice() {
            return Err(OicError::scope("share does not match the descriptor public key"));
        }
        if *key_package.min_signers() != descriptor.threshold {
            return Err(OicError::scope("share threshold does not match the descriptor"));
        }
        let expected: BTreeSet<Identifier> = descriptor.participants.iter().map(participant_identifier).collect::<OicResult<_>>()?;
        let actual: BTreeSet<Identifier> = public_key_package.verifying_shares().keys().copied().collect();
        if expected != actual {
            return Err(OicError::scope("public key package participants do not match the descriptor"));
        }
        if public_key_package.verifying_shares().get(&self.identifier) != Some(key_package.verifying_share()) {
            return Err(OicError::scope("own verifying share does not match the public key package"));
        }
        let pkp_bytes = Bytes(public_key_package.serialize().map_err(|e| frost_err("public key package", e))?);
        // Publish the key with `sessions` held: round 2 of a signing session
        // holds `sessions` from its epoch check through consuming its record
        // and signing, so a new epoch never lands inside that window. Order:
        // `sessions`, `users`, then `key_floor`, `refresh_pending`, `keys`.
        // `users` stays held from the per-user check through the view move,
        // so no deal lands between them.
        let mut sessions = self.sessions.lock();
        let mut users = self.users.lock();
        if check_users
            && users.iter().any(|((k, _), rec)| *k == descriptor.key_id && rec.holds_secret_share() && rec.view.key_epoch < descriptor.key_epoch)
        {
            return Err(OicError::unsupported(format!(
                "key {} has users with per-user validator shares that epoch {} was not dealt for; use a committee change (reshare_deal / reshare_receive)",
                descriptor.key_id, descriptor.key_epoch
            )));
        }
        {
            let mut floor = self.key_floor.lock();
            let current = floor.get(&descriptor.key_id).copied().unwrap_or_default();
            // The durable floor outlives this process: a share a refresh
            // retired before a restart stays retired.
            let durable = match &self.epoch_floor {
                Some(store) => store.load(&descriptor.key_id)?,
                None => Epoch(0),
            };
            if descriptor.key_epoch < durable {
                return Err(OicError::resource_conflict(format!(
                    "epoch {} of key {} was retired by epoch {durable} (durable floor); an older share is never loaded again",
                    descriptor.key_epoch, descriptor.key_id
                )));
            }
            if descriptor.key_epoch < current {
                return Err(OicError::resource_conflict(format!(
                    "epoch {} of key {} was retired by epoch {current}; an older share is never loaded again",
                    descriptor.key_epoch, descriptor.key_id
                )));
            }
            // `refresh_pending` stays held across the key swap, so a deal
            // that checks the freeze sees either the marker or the new key.
            let mut pending = self.refresh_pending.lock();
            // The floor epoch keeps its share set even after `erase_key`.
            let mut material = self.floor_material.lock();
            if descriptor.key_epoch == current {
                if let Some((d, p)) = material.get(&descriptor.key_id).filter(|(d, _)| d.key_epoch == descriptor.key_epoch) {
                    if d != descriptor || *p != pkp_bytes {
                        return Err(OicError::resource_conflict(format!(
                            "epoch {} of key {} was installed with other share material",
                            descriptor.key_epoch, descriptor.key_id
                        )));
                    }
                }
            }
            let mut keys = self.keys.lock();
            // The epoch a refresh output would replace: the loaded one, or
            // the floor once the key was erased.
            let loaded = keys.get(&descriptor.key_id).map_or(current, |k| k.descriptor.key_epoch);
            if let Some(p) = pending.get(&descriptor.key_id) {
                if p.epoch == descriptor.key_epoch && p.source.is_some_and(|s| s != loaded) {
                    return Err(OicError::resource_conflict(format!(
                        "the refresh to epoch {} re-shared epoch {:?}, but epoch {loaded} is loaded now; abort it and refresh again",
                        p.epoch, p.source
                    )));
                }
            }
            // A DKG output never replaces a loaded share: an aborted DKG
            // must leave the confirmed epoch (and its floor) usable. Erase
            // the key first, or refresh it instead.
            if !bind && keys.get(&descriptor.key_id).is_some_and(|k| k.descriptor.key_epoch != descriptor.key_epoch) {
                return Err(OicError::resource_conflict(format!("key {} is already loaded; a DKG never replaces it", descriptor.key_id)));
            }
            // A refresh output installs only over the share set it re-shared.
            let source_package = pending.get(&descriptor.key_id).filter(|p| p.epoch == descriptor.key_epoch).and_then(|p| p.source_package.as_ref());
            if let (Some(source), Some(k)) = (source_package, keys.get(&descriptor.key_id)) {
                if k.descriptor.key_epoch < descriptor.key_epoch && k.public_key_package != *source {
                    return Err(OicError::resource_conflict(format!(
                        "the refresh to epoch {} re-shared another share set of key {} than the loaded one; abort it and refresh again",
                        descriptor.key_epoch, descriptor.key_id
                    )));
                }
            }
            // One share set per installed epoch: an exact reload is fine,
            // other material at the same epoch (a second refresh's output)
            // would split this validator from its peers.
            if let Some(k) = keys.get(&descriptor.key_id).filter(|k| k.descriptor.key_epoch == descriptor.key_epoch) {
                if k.descriptor != *descriptor || k.public_key_package != public_key_package || k.key_package != key_package {
                    return Err(OicError::resource_conflict(format!(
                        "epoch {} of key {} is already loaded with other share material",
                        descriptor.key_epoch, descriptor.key_id
                    )));
                }
            }
            if bind {
                // Durable first: an install the store could not record
                // does not happen.
                if let Some(store) = &self.epoch_floor {
                    store.raise_to(&descriptor.key_id, descriptor.key_epoch)?;
                }
                floor.insert(descriptor.key_id.clone(), descriptor.key_epoch);
                material.insert(descriptor.key_id.clone(), (descriptor.clone(), pkp_bytes.clone()));
            }
            keys.insert(descriptor.key_id.clone(), LoadedKey { descriptor: descriptor.clone(), key_package, public_key_package });
            pending.retain(|k, p| !(k == &descriptor.key_id && p.epoch <= descriptor.key_epoch));
        }
        // A newer epoch retires the old share: its open sessions abort, and
        // registered users' public views move to the new share set. A
        // session start re-checks the epoch under the sessions lock, so none
        // lands after this sweep; `move_to_epoch` never moves a view back, so
        // a slower older install cannot overwrite a newer one's views.
        for s in sessions.values_mut().filter(|s| s.key_id == descriptor.key_id && s.key_epoch < descriptor.key_epoch) {
            s.abort(format!("key {} moved to epoch {}", descriptor.key_id, descriptor.key_epoch));
        }
        drop(sessions);
        // In memory only, not through `update_users`: the views follow from
        // the loaded key, every install (including the one after a restart)
        // moves them again, and the next sealed user-state write stores them.
        for ((k, _), rec) in users.iter_mut() {
            if *k == descriptor.key_id {
                rec.move_to_epoch(descriptor, &pkp_bytes);
            }
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Distributed key generation (per participant)
    // -----------------------------------------------------------------------

    /// DKG round 1: returns this participant's serialized
    /// `dkg::round1::Package`, which must reach every other participant over
    /// an authenticated broadcast.
    pub fn dkg_part1(&self, ceremony: &KeygenCeremony) -> OicResult<Bytes> {
        self.validate_ceremony(ceremony)?;
        if !ceremony.participants.contains(&self.participant) {
            return Err(OicError::scope("this participant is not in the ceremony"));
        }
        if self.keys.lock().contains_key(&ceremony.key_id) {
            return Err(OicError::resource_conflict(format!("key {} is already loaded; erase it before a new DKG, or refresh it", ceremony.key_id)));
        }
        let mut dkg_states = self.dkg.lock();
        if dkg_states.contains_key(&ceremony.key_id) {
            return Err(OicError::resource_conflict(format!("DKG for {} already in progress", ceremony.key_id)));
        }
        let n = ceremony.participants.len() as u16;
        let (secret, package) = {
            let mut rng = self.rng.lock();
            dkg::part1(self.identifier, n, ceremony.threshold, &mut **rng).map_err(|e| frost_err("dkg part1", e))?
        };
        let bytes = package.serialize().map_err(|e| frost_err("dkg round1 package", e))?;
        dkg_states.insert(ceremony.key_id.clone(), DkgState::Round1(DkgRound1 { ceremony: ceremony.clone(), secret: Some(secret) }));
        Ok(Bytes(bytes))
    }

    /// DKG round 2: given every *other* participant's round-1 package, returns
    /// the per-recipient serialized `dkg::round2::Package`s (secret; send only
    /// over encrypted, mutually authenticated channels).
    pub fn dkg_part2(&self, key_id: &KeyId, round1_packages: &BTreeMap<ParticipantId, Bytes>) -> OicResult<BTreeMap<ParticipantId, Bytes>> {
        let mut dkg_states = self.dkg.lock();
        let (ceremony, secret) = match dkg_states.get_mut(key_id) {
            Some(DkgState::Round1(r)) => {
                (r.ceremony.clone(), r.secret.take().ok_or_else(|| OicError::internal("DKG round-1 secret already used"))?)
            }
            _ => return Err(not_found(format!("no DKG round 1 in progress for {key_id}"))),
        };
        // From here the round-1 secret is moved; any failure ends this DKG run.
        let result = (|| {
            let r1 = self.round1_map(&ceremony, round1_packages)?;
            let (secret2, out) = dkg::part2(secret, &r1).map_err(|e| frost_err("dkg part2", e))?;
            let by_id: BTreeMap<Identifier, ParticipantId> =
                ceremony.participants.iter().map(|p| participant_identifier(p).map(|i| (i, p.clone()))).collect::<OicResult<_>>()?;
            let mut msgs = BTreeMap::new();
            for (id, pkg) in out {
                let p = by_id.get(&id).ok_or_else(|| OicError::internal("DKG produced a package for an unknown identifier"))?;
                msgs.insert(p.clone(), Bytes(pkg.serialize().map_err(|e| frost_err("dkg round2 package", e))?));
            }
            Ok((secret2, msgs))
        })();
        match result {
            Ok((secret2, msgs)) => {
                dkg_states.insert(key_id.clone(), DkgState::Round2(DkgRound2 { ceremony, secret: secret2 }));
                Ok(msgs)
            }
            Err(e) => {
                dkg_states.remove(key_id);
                Err(e)
            }
        }
    }

    /// DKG round 3: given the same round-1 packages and the round-2 packages
    /// addressed to this participant, derives this participant's key share,
    /// installs it in memory, and returns the key descriptor and the sealed
    /// share for storage.
    pub fn dkg_part3(
        &self,
        key_id: &KeyId,
        round1_packages: &BTreeMap<ParticipantId, Bytes>,
        round2_packages: &BTreeMap<ParticipantId, Bytes>,
    ) -> OicResult<(KeyDescriptor, Bytes)> {
        let state = {
            let mut dkg_states = self.dkg.lock();
            let st = dkg_states.remove(key_id).ok_or_else(|| not_found(format!("no DKG in progress for {key_id}")))?;
            if !matches!(st, DkgState::Round2(_)) {
                dkg_states.insert(key_id.clone(), st);
                return Err(OicError::invalid_request(format!("DKG for {key_id} is not at round 3")));
            }
            st
        };
        let DkgState::Round2(r) = &state else {
            return Err(OicError::internal("unreachable DKG state"));
        };
        let r1 = self.round1_map(&r.ceremony, round1_packages)?;
        let mut r2 = BTreeMap::new();
        for (p, bytes) in round2_packages {
            self.check_peer(&r.ceremony, p)?;
            let pkg = dkg::round2::Package::deserialize(bytes.as_slice()).map_err(|e| frost_err("dkg round2 package", e))?;
            r2.insert(participant_identifier(p)?, pkg);
        }
        let (kp, pkp) = dkg::part3(&r.secret, &r1, &r2).map_err(|e| frost_err("dkg part3", e))?;
        let descriptor = Self::descriptor_for(&r.ceremony, &pkp)?;
        let sealed = self.seal_share(key_id, r.ceremony.key_epoch, &self.participant, &kp, &pkp)?;
        self.install(&descriptor, kp, pkp, true, false)?;
        Ok((descriptor, sealed))
    }

    /// Drop this participant's in-progress DKG, refresh or repair for
    /// `key_id`, wiping its round secrets, so a failed or timed-out ceremony
    /// does not block a new [`dkg_part1`](Self::dkg_part1),
    /// [`refresh_part1`](Self::refresh_part1) or
    /// [`repair_part1`](Self::repair_part1) for the same key.
    ///
    /// Call it when a networked ceremony aborts (signer-core does so on a
    /// deadline, an equivocating peer or a disagreeing result). Returns
    /// whether a DKG was in progress; never fails. A completed DKG has no
    /// state left here and is unaffected: its share stays installed.
    ///
    /// Takes the `users` lock, which `refresh_part3` holds from taking its
    /// round state to publishing its pending marker, so a concurrent round 3
    /// either finds no state or has its marker removed here: once this
    /// returns, no marker of the aborted run freezes user deals.
    pub fn dkg_abort(&self, key_id: &KeyId) -> bool {
        let _users = self.users.lock();
        self.refresh_pending.lock().remove(key_id);
        self.dkg.lock().remove(key_id).is_some()
    }

    /// Drop this participant's in-progress DKG for `key_id` and nothing
    /// else: a refresh's round state, its pending output and a staged
    /// refresh's deal freeze stay. Use it to clean up a DKG run (signer-core
    /// does on a DKG abort); returns whether a DKG round state was removed.
    pub fn abort_keygen(&self, key_id: &KeyId) -> bool {
        let mut states = self.dkg.lock();
        let ours = matches!(states.get(key_id), Some(DkgState::Round1(_) | DkgState::Round2(_)));
        if ours {
            states.remove(key_id);
        }
        ours
    }

    /// Refuse a session whose key epoch is no longer the loaded one
    /// (`ResourceConflict`; retry on the new epoch). Call it with the
    /// `sessions` lock held: `install` swaps the key only while it holds
    /// that lock, so the epoch that passes here stays loaded until the
    /// caller releases `sessions` (round 2 keeps it through consume and sign).
    fn check_current_epoch(&self, key_id: &KeyId, key_epoch: Epoch) -> OicResult<()> {
        match self.keys.lock().get(key_id) {
            Some(k) if k.descriptor.key_epoch == key_epoch => Ok(()),
            _ => Err(OicError::resource_conflict(format!("key {key_id} moved off epoch {key_epoch}; start a new session"))),
        }
    }

    fn check_peer(&self, ceremony: &KeygenCeremony, p: &ParticipantId) -> OicResult<()> {
        if *p == self.participant || !ceremony.participants.contains(p) {
            return Err(OicError::scope(format!("{p} is not a peer in this ceremony")));
        }
        Ok(())
    }

    fn round1_map(&self, ceremony: &KeygenCeremony, packages: &BTreeMap<ParticipantId, Bytes>) -> OicResult<BTreeMap<Identifier, dkg::round1::Package>> {
        let mut r1 = BTreeMap::new();
        for (p, bytes) in packages {
            self.check_peer(ceremony, p)?;
            let pkg = dkg::round1::Package::deserialize(bytes.as_slice()).map_err(|e| frost_err("dkg round1 package", e))?;
            r1.insert(participant_identifier(p)?, pkg);
        }
        if r1.len() + 1 != ceremony.participants.len() {
            return Err(OicError::invalid_request("DKG requires exactly one round-1 package from every other participant"));
        }
        Ok(r1)
    }
}

/// Development harness: run the FROST DKG across in-process participant
/// instances, routing round-1 packages to everyone and each round-2 package
/// only to its recipient. In production the same per-participant calls run
/// over the authenticated transport. Every instance ends with its share
/// installed; the result carries each share sealed under its own instance's
/// sealing key.
pub fn run_dkg(providers: &[&FrostProvider], ceremony: &KeygenCeremony) -> OicResult<DistributedKeyResult> {
    let mine: BTreeSet<&ParticipantId> = providers.iter().map(|p| &p.participant).collect();
    let wanted: BTreeSet<&ParticipantId> = ceremony.participants.iter().collect();
    if mine != wanted || providers.len() != ceremony.participants.len() {
        return Err(OicError::invalid_request("run_dkg needs exactly one provider per ceremony participant"));
    }
    let mut round1 = BTreeMap::new();
    for p in providers {
        round1.insert(p.participant.clone(), p.dkg_part1(ceremony)?);
    }
    let others = |me: &ParticipantId| -> BTreeMap<ParticipantId, Bytes> {
        round1.iter().filter(|(k, _)| *k != me).map(|(k, v)| (k.clone(), v.clone())).collect()
    };
    // inbox[recipient][sender] = round-2 package
    let mut inbox: BTreeMap<ParticipantId, BTreeMap<ParticipantId, Bytes>> = BTreeMap::new();
    for p in providers {
        for (to, pkg) in p.dkg_part2(&ceremony.key_id, &others(&p.participant))? {
            inbox.entry(to).or_default().insert(p.participant.clone(), pkg);
        }
    }
    let mut descriptor: Option<KeyDescriptor> = None;
    let mut sealed_shares = Vec::new();
    for p in providers {
        let empty = BTreeMap::new();
        let mine = inbox.get(&p.participant).unwrap_or(&empty);
        let (d, sealed) = p.dkg_part3(&ceremony.key_id, &others(&p.participant), mine)?;
        match &descriptor {
            Some(prev) if *prev != d => return Err(OicError::internal("DKG participants derived different group keys")),
            _ => descriptor = Some(d),
        }
        sealed_shares.push((p.participant.clone(), sealed));
    }
    let descriptor = descriptor.ok_or_else(|| OicError::invalid_request("no participants"))?;
    Ok(DistributedKeyResult { descriptor, sealed_shares })
}

/// Aggregate FROST signature shares with identifiable abort, shared by
/// validator sessions and user-share (ad-hoc package) sessions.
///
/// `ids` is the session's signing set, `public` the public key package the
/// shares must verify against (the network package, or the ad-hoc package of
/// a user session), and `shares` one serialized `SignatureShare` per
/// participant in `ids`. Returns the aggregated signature, which frost has
/// already verified under `public`'s group key.
///
/// Refuses (`ScopeMismatch`) a share from outside `ids`, (`InvalidRequest`)
/// a duplicate or a missing share. When aggregation fails because of the
/// shares, every share is checked on its own with frost-core's
/// `verify_signature_share` against the sender's verifying share and the
/// round-1 commitments in `pkg`, and the error is
/// [`ErrorCode::MisbehavingParticipant`] with [`OicError::culprits`] naming
/// every participant whose share is undecodable or fails, not only the
/// first one frost reports. The attribution trusts the `(participant,
/// share)` labels: `aggregate` has already checked each validator's
/// identity signature on its share (see [`signed_share`]), so the label is
/// proven when the instance has an identity key; otherwise the caller must
/// take each share from that participant's authenticated channel. Not
/// audited; never use with real funds.
pub(crate) fn aggregate_attributed(
    pkg: &SigningPackage,
    ids: &BTreeMap<ParticipantId, Identifier>,
    public: &PublicKeyPackage,
    shares: &[(ParticipantId, Bytes)],
) -> OicResult<frost::Signature> {
    let mut map = BTreeMap::new();
    let mut seen = BTreeSet::new();
    let mut culprits = Vec::new();
    for (p, bytes) in shares {
        let id = ids.get(p).ok_or_else(|| OicError::scope(format!("share from {p}, who is not in the signing set")))?;
        if !seen.insert(p) {
            return Err(OicError::invalid_request(format!("duplicate share from {p}")));
        }
        match SignatureShare::deserialize(bytes.as_slice()) {
            Ok(share) => {
                map.insert(*id, share);
            }
            Err(_) => culprits.push(p.clone()),
        }
    }
    if seen.len() != ids.len() {
        return Err(OicError::invalid_request(format!("need shares from all {} session signers, got {}", ids.len(), seen.len())));
    }
    if culprits.is_empty() {
        match frost::aggregate(pkg, &map, public) {
            Ok(sig) => return Ok(sig),
            Err(e) if e.culprit().is_none() => return Err(OicError::invalid_signature(format!("aggregation failed: {e}"))),
            Err(_) => {}
        }
    }
    for (p, id) in ids {
        let Some(share) = map.get(id) else { continue };
        let verifies = public
            .verifying_shares()
            .get(id)
            .is_some_and(|vs| frost_core::verify_signature_share(*id, vs, share, pkg, public.verifying_key()).is_ok());
        if !verifies {
            culprits.push(p.clone());
        }
    }
    if culprits.is_empty() {
        return Err(OicError::invalid_signature("aggregation failed but every share verifies on its own"));
    }
    let names: Vec<&str> = culprits.iter().map(|p| p.as_str()).collect();
    Err(OicError::misbehaving(
        culprits.clone(),
        format!("invalid signature share from {}; each fails verification against its verifying share and round-1 commitment; no signature produced", names.join(", ")),
    ))
}

/// Coordinator helper (public data only): name, from the key's public
/// package and the session's signing package, every participant whose
/// identity-signed signature share is bad, without holding any share or key.
///
/// `public_package` is [`FrostProvider::network_public_package`] of the
/// network key, `signing_package` the round-2 package the coordinator relayed
/// (see [`build_signing_package`]), `identities` the participants' Ed25519
/// identity public keys, and `shares` the `(participant, share)` pairs the
/// coordinator collected from each participant's own endpoint, as released
/// (identity-signed, see [`signed_share`]). Returns the sorted culprits; an
/// empty list means every share is consistent with its sender's verifying
/// share and round-1 commitment.
///
/// Refuses (`ScopeMismatch`) a label without an identity key, (`InvalidSignature`
/// or `InvalidRequest`) a share that is not validly signed by its label, and
/// (`InvalidRequest`) a missing or duplicate share. Those refusals prove
/// nothing against any participant. Not for user sessions, whose ad-hoc
/// package is not public. Not audited; never use with real funds.
pub fn attribute_signed_shares(
    public_package: &[u8],
    signing_package: &[u8],
    session_id: &SigningSessionId,
    key_id: &KeyId,
    key_epoch: Epoch,
    identities: &BTreeMap<ParticipantId, [u8; 32]>,
    shares: &[(ParticipantId, Bytes)],
) -> OicResult<Vec<ParticipantId>> {
    let public = PublicKeyPackage::deserialize(public_package).map_err(|e| frost_err("public key package", e))?;
    let pkg = SigningPackage::deserialize(signing_package).map_err(|e| frost_err("signing package", e))?;
    let mut ids = BTreeMap::new();
    for (p, _) in shares {
        ids.insert(p.clone(), participant_identifier(p)?);
    }
    let opened = signed_share::open_all(
        session_id,
        key_id,
        key_epoch,
        shares,
        |_| false,
        |p| identities.get(p).and_then(|k| ed25519_dalek::VerifyingKey::from_bytes(k).ok()),
    )?;
    match aggregate_attributed(&pkg, &ids, &public, &opened) {
        Ok(_) => Ok(Vec::new()),
        Err(e) if e.code == ErrorCode::MisbehavingParticipant => Ok(e.culprits),
        Err(e) => Err(e),
    }
}

/// Check a final signature the way the chain does: the scheme must be
/// this backend's, then [`suite::verify_native`] (Ed25519 `verify_strict`,
/// or BIP340 against the 32-byte x-only key).
fn native_verify(public_key: &PublicKey, message: &[u8], signature: &SignatureBytes) -> OicResult<()> {
    if public_key.scheme != suite::SCHEME || signature.scheme != suite::SCHEME {
        return Err(OicError::unsupported(format!("{BACKEND_ID} verifies only {:?} keys and signatures", suite::SCHEME)));
    }
    suite::verify_native(public_key.bytes.as_slice(), message, signature.bytes.as_slice())
}

impl CryptoProvider for FrostProvider {
    /// The inherent [`FrostProvider::abort_session`].
    fn abort_session(&self, session_id: &SigningSessionId, reason: &str) -> OicResult<()> {
        FrostProvider::abort_session(self, session_id, reason)
    }

    fn capabilities(&self) -> BackendDescriptor {
        BackendDescriptor {
            backend_id: BACKEND_ID.into(),
            pinned_version: PINNED_VERSIONS.into(),
            license: suite::LICENSE.into(),
            scheme: suite::SCHEME,
            message_convention: suite::MESSAGE_CONVENTION,
            topology: ThresholdTopology::Threshold { max_participants: MAX_PARTICIPANTS, min_threshold: MIN_THRESHOLD },
            supports_refresh: true,
            supports_recover_or_replace: true,
            native_verifier_compatible: true,
            has_one_time_state: true,
            share_producing_round: 2,
            security_note: SECURITY_NOTE.into(),
        }
    }

    /// Trusted-dealer key generation, only when `recovery_profile ==
    /// "dev-trusted-dealer"`. Real deployments use [`run_dkg`] /
    /// `dkg_part1..3`.
    fn generate_distributed_key(&self, ceremony: &KeygenCeremony) -> OicResult<DistributedKeyResult> {
        if ceremony.recovery_profile != DEALER_PROFILE {
            return Err(OicError::unsupported(format!(
                "{BACKEND_ID}: a single instance cannot run a distributed key generation; use run_dkg / dkg_part1..3 \
                 (the trusted dealer is only available with recovery_profile \"{DEALER_PROFILE}\", development only)"
            )));
        }
        let ids = self.validate_ceremony(ceremony)?;
        let id_list: Vec<Identifier> = ceremony.participants.iter().map(|p| ids[p]).collect();
        let n = ceremony.participants.len() as u16;
        let (shares, pkp) = {
            let mut rng = self.rng.lock();
            frost::keys::generate_with_dealer(n, ceremony.threshold, frost::keys::IdentifierList::Custom(&id_list), &mut **rng)
                .map_err(|e| frost_err("trusted dealer", e))?
        };
        let descriptor = Self::descriptor_for(ceremony, &pkp)?;
        let mut sealed_shares = Vec::with_capacity(shares.len());
        for p in &ceremony.participants {
            let share = shares.get(&ids[p]).ok_or_else(|| OicError::internal("dealer omitted a share"))?.clone();
            let mut kp = KeyPackage::try_from(share).map_err(|e| frost_err("dealer share verification", e))?;
            let sealed = self.seal_share(&ceremony.key_id, ceremony.key_epoch, p, &kp, &pkp);
            kp.zeroize();
            sealed_shares.push((p.clone(), sealed?));
        }
        Ok(DistributedKeyResult { descriptor, sealed_shares })
    }

    fn load_share(&self, descriptor: &KeyDescriptor, participant: &ParticipantId, sealed: &Bytes) -> OicResult<()> {
        if descriptor.backend_id != BACKEND_ID {
            return Err(OicError::scope(format!("descriptor backend {} is not {BACKEND_ID}", descriptor.backend_id)));
        }
        if descriptor.scheme != suite::SCHEME {
            return Err(OicError::unsupported(format!("{BACKEND_ID} supports only Ed25519Pure")));
        }
        if *participant != self.participant || !descriptor.participants.contains(participant) {
            return Err(OicError::scope("share is not for this participant instance"));
        }
        let plain = seal::open(&self.sealing, &self.seal_ctx(&descriptor.key_id, descriptor.key_epoch, participant), sealed.as_slice())?;
        let share: SharePlain = from_canonical_bytes(&plain)?;
        if share.format != SHARE_FORMAT {
            return Err(OicError::invalid_request(format!("unknown share format {}", share.format)));
        }
        let kp = KeyPackage::deserialize(share.key_package.as_slice()).map_err(|e| frost_err("key package", e))?;
        let pkp = PublicKeyPackage::deserialize(share.public_key_package.as_slice()).map_err(|e| frost_err("public key package", e))?;
        self.install(descriptor, kp, pkp, true, true)
    }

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
        if payload.scheme_id != suite::SCHEME {
            return Err(OicError::unsupported(format!("{BACKEND_ID} signs only Ed25519Pure payloads")));
        }
        let (key_epoch, signing_share, threshold, members) = {
            let keys = self.keys.lock();
            let k = keys.get(key_id).ok_or_else(|| not_found(format!("no share loaded for key {key_id}")))?;
            (k.descriptor.key_epoch, *k.key_package.signing_share(), k.descriptor.threshold, k.descriptor.participants.clone())
        };
        let mut ids = BTreeMap::new();
        for p in participants {
            if !members.contains(p) {
                return Err(OicError::scope(format!("{p} is not a participant of key {key_id}")));
            }
            if ids.insert(p.clone(), participant_identifier(p)?).is_some() {
                return Err(OicError::invalid_request(format!("duplicate participant {p}")));
            }
        }
        if !ids.contains_key(&self.participant) {
            return Err(OicError::scope("this participant is not in the signing set"));
        }
        if ids.len() < threshold as usize {
            return Err(OicError::invalid_request(format!("signing set of {} is below threshold {threshold}", ids.len())));
        }
        let roster: BTreeMap<ParticipantId, Epoch> = {
            let r = self.roster.lock();
            r.clone()
        };
        let mut sessions = self.sessions.lock();
        if sessions.contains_key(session_id) {
            return Err(OicError::resource_conflict(format!("session {session_id} already exists")));
        }
        self.check_current_epoch(key_id, key_epoch)?;
        let record = ledger.allocate(key_id, key_epoch, signer_generation, session_id)?;
        let (nonces, commitments) = {
            let mut guard = self.rng.lock();
            let mut rng: &mut (dyn CryptoRngCore + Send) = &mut **guard;
            frost::round1::commit(&signing_share, &mut rng)
        };
        let commitment_bytes = commitments.serialize().map_err(|e| frost_err("signing commitments", e))?;
        reclaim_terminal_sessions(&mut sessions);
        sessions.insert(
            session_id.clone(),
            Session {
                key_id: key_id.clone(),
                key_epoch,
                payload: payload.clone(),
                ids,
                roster,
                record_id: record.record_id,
                nonces: Some(nonces),
                own_commitment: commitments,
                peer_commitments: BTreeMap::new(),
                last_sequence: BTreeMap::new(),
                signing_package: None,
                state: SessionState::AwaitingPackage,
                user: None,
                started: next_session_start(),
            },
        );
        Ok(ProtocolStep::Send(vec![PeerMessage {
            session_id: session_id.clone(),
            key_id: key_id.clone(),
            key_epoch,
            from: self.participant.clone(),
            from_generation: signer_generation,
            to: None,
            round: 1,
            sequence: 1,
            protocol_version: PROTOCOL_VERSION.into(),
            payload: Bytes(commitment_bytes),
        }]))
    }

    /// See [`user_share`]: signs for `X_u = A_u + X_net + tau_u*G` with a
    /// registered user ([`FrostProvider::register_user`]). Refuses an
    /// unregistered user (`NotFound`), no identity key (`UnsupportedCapability`),
    /// a peer validator without an identity key, a validator-only set unless
    /// the user opted in to network delegation, fewer than `t` validators, an
    /// agent capability that does not cover the slot's network or is spent,
    /// and public user state that does not add up to the address key. Round
    /// 2 claims `(user.nonce_slot, user.operation)` before consuming the
    /// one-time record: a fee bump of the same operation at the same nonce is
    /// accepted, a different operation at that nonce or the operation at a
    /// second nonce is refused.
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

    /// `X_u` of a user registered with [`FrostProvider::register_user`]
    /// under `network_key_id`; `NotFound` otherwise, `UnsupportedCapability`
    /// for a scheme other than `Ed25519Pure`.
    fn user_address_key(&self, network_key_id: &KeyId, user: &UserKeyId) -> OicResult<PublicKey> {
        self.registered_address_key(network_key_id, user)
    }

    fn advance_protocol(&self, session_id: &SigningSessionId, message: &PeerMessage, ledger: &dyn OneTimeStateLedger) -> OicResult<ProtocolStep> {
        let mut sessions = self.sessions.lock();
        let s = sessions.get_mut(session_id).ok_or_else(|| not_found(format!("unknown session {session_id}")))?;
        match &s.state {
            SessionState::AwaitingPackage => {}
            SessionState::ShareReleased => {
                return Ok(ProtocolStep::Aborted("session already released its share; nonces are consumed and wiped".into()))
            }
            SessionState::Aborted(r) => return Ok(ProtocolStep::Aborted(format!("session aborted: {r}"))),
        }
        // Context binding (§6.4).
        if message.session_id != *session_id || message.key_id != s.key_id || message.key_epoch != s.key_epoch {
            return Err(OicError::scope("peer message session/key/epoch does not match the session"));
        }
        let version = if s.user.is_some() { user_share::USER_PROTOCOL_VERSION } else { PROTOCOL_VERSION };
        if message.protocol_version != version {
            return Err(OicError::invalid_request(format!("protocol_version must be {version}")));
        }
        if message.to.as_ref().is_some_and(|to| *to != self.participant) {
            return Err(OicError::scope("peer message is addressed to another participant"));
        }
        if message.from == self.participant {
            return Err(OicError::scope("peer message claims to be from this participant"));
        }
        let floor = s.roster.get(&message.from).copied().unwrap_or_default();
        if message.from_generation < floor {
            return Err(OicError::scope(format!(
                "message from {} has stale generation {} below roster generation {floor}",
                message.from, message.from_generation
            )));
        }
        if let Some(last) = s.last_sequence.get(&message.from) {
            if message.sequence <= *last {
                return Err(OicError::resource_conflict(format!("non-monotonic sequence {} from {} (last {last})", message.sequence, message.from)));
            }
        }

        match message.round {
            1 => {
                if !s.ids.contains_key(&message.from) {
                    return Err(OicError::scope(format!("{} is not in this signing set", message.from)));
                }
                if s.peer_commitments.contains_key(&message.from) {
                    return Err(OicError::resource_conflict(format!("duplicate round-1 commitment from {}", message.from)));
                }
                let bytes = match &s.user {
                    Some(ctx) => user_share::open_round1(ctx, session_id, &s.key_id, s.payload.message_or_digest.as_slice(), message)?,
                    None => message.payload.clone(),
                };
                let c = SigningCommitments::deserialize(bytes.as_slice()).map_err(|e| frost_err("signing commitments", e))?;
                s.peer_commitments.insert(message.from.clone(), c);
                s.last_sequence.insert(message.from.clone(), message.sequence);
                Ok(ProtocolStep::Waiting)
            }
            2 => {
                let pkg = SigningPackage::deserialize(message.payload.as_slice()).map_err(|e| frost_err("signing package", e))?;
                // Binding checks: all before touching the ledger or nonces.
                if pkg.message().as_slice() != s.payload.message_or_digest.as_slice() {
                    return Err(OicError::scope("signing package message differs from the authorized session payload"));
                }
                let pkg_ids: BTreeSet<Identifier> = pkg.signing_commitments().keys().copied().collect();
                let session_ids: BTreeSet<Identifier> = s.ids.values().copied().collect();
                if pkg_ids != session_ids {
                    return Err(OicError::scope("signing package participant set differs from the session participant set"));
                }
                if pkg.signing_commitment(&self.identifier) != Some(s.own_commitment) {
                    return Err(OicError::scope("signing package does not carry this participant's round-1 commitment"));
                }
                for (p, c) in &s.peer_commitments {
                    if pkg.signing_commitment(&s.ids[p]) != Some(*c) {
                        return Err(OicError::scope(format!("signing package commitment for {p} differs from the one {p} sent")));
                    }
                }
                s.last_sequence.insert(message.from.clone(), message.sequence);

                // A session of a retired epoch never consumes its record.
                if let Err(e) = self.check_current_epoch(&s.key_id, s.key_epoch) {
                    s.abort(e.detail.clone());
                    return Err(e);
                }
                if let Some(ctx) = &s.user {
                    if let Err(e) = self.spend_user_session(&s.key_id, ctx, ledger) {
                        s.abort(format!("user session refused: {}", e.detail));
                        return Err(e);
                    }
                }
                // §6.3: durable consumption precedes the share.
                let message_hash = sha256(s.payload.message_or_digest.as_slice());
                if let Err(e) = ledger.consume(&s.record_id, message_hash) {
                    s.abort(format!("one-time record consume failed: {}", e.detail));
                    return Err(e);
                }
                let Some(nonces) = s.nonces.take() else {
                    s.abort("nonces missing".into());
                    return Err(OicError::internal("session nonces missing"));
                };
                let mut nonces = nonces;
                let signed = match &s.user {
                    Some(ctx) => frost::round2::sign(&pkg, &nonces, &ctx.adhoc.key_package).map_err(|e| frost_err("round2 sign", e)),
                    None => {
                        let keys = self.keys.lock();
                        match keys.get(&s.key_id) {
                            Some(k) if k.descriptor.key_epoch == s.key_epoch => {
                                frost::round2::sign(&pkg, &nonces, &k.key_package).map_err(|e| frost_err("round2 sign", e))
                            }
                            _ => Err(not_found("share unloaded or replaced during session")),
                        }
                    }
                };
                nonces.zeroize();
                match signed {
                    Ok(share) => {
                        s.signing_package = Some(pkg);
                        s.state = SessionState::ShareReleased;
                        // With an identity key the share leaves signed, so the
                        // aggregator can prove who sent it (signed_share).
                        let bytes = share.serialize();
                        match self.identity.lock().as_ref() {
                            Some(identity) => {
                                let header = signed_share::ShareHeader { session_id, key_id: &s.key_id, key_epoch: s.key_epoch, from: &self.participant };
                                signed_share::sign_share(identity, &header, &bytes).map(ProtocolStep::Share)
                            }
                            None => Ok(ProtocolStep::Share(Bytes(bytes))),
                        }
                    }
                    Err(e) => {
                        s.abort(e.detail.clone());
                        Err(e)
                    }
                }
            }
            r => Err(OicError::invalid_request(format!("FROST signing has rounds 1 and 2; got {r}"))),
        }
    }

    /// Combine one serialized signature share per session signer into a
    /// standard Ed25519 signature, verified with `verify_strict`.
    ///
    /// Call it on a participant that released its own share in the session,
    /// with every signer's `ProtocolStep::Share` bytes labelled by the
    /// participant whose authenticated channel delivered them. When a share
    /// is bad the error is `MisbehavingParticipant` and `culprits` names every
    /// participant whose share fails frost-core's per-share check (see
    /// [`aggregate_attributed`]); the test
    /// `malicious_share_is_attributed_to_exactly_its_sender` shows one and two
    /// culprits. FROST is not robust: sign again in a new session without
    /// them.
    fn aggregate(&self, session_id: &SigningSessionId, shares: &[(ParticipantId, Bytes)]) -> OicResult<SignatureBytes> {
        let (pkg, ids, key_id, message, shares) = {
            let sessions = self.sessions.lock();
            let s = sessions.get(session_id).ok_or_else(|| not_found(format!("unknown session {session_id}")))?;
            let pkg = s
                .signing_package
                .clone()
                .ok_or_else(|| OicError::invalid_request("this instance holds no signing package for the session (it has not signed it)"))?;
            let shares = self.open_shares(session_id, s, shares)?;
            if let Some(ctx) = &s.user {
                return user_share::aggregate_adhoc(&pkg, &s.ids, &ctx.adhoc.public, &ctx.address_key, s.payload.message_or_digest.as_slice(), &shares);
            }
            (pkg, s.ids.clone(), s.key_id.clone(), s.payload.message_or_digest.clone(), shares)
        };
        let (pkp, public_key) = {
            let keys = self.keys.lock();
            let k = keys.get(&key_id).ok_or_else(|| not_found(format!("key {key_id} not loaded")))?;
            (k.public_key_package.clone(), k.descriptor.public_key.clone())
        };
        let sig = aggregate_attributed(&pkg, &ids, &pkp, &shares)?;
        let bytes = sig.serialize().map_err(|e| frost_err("signature", e))?;
        let out = SignatureBytes { scheme: suite::SCHEME, bytes: Bytes(bytes) };
        native_verify(&public_key, message.as_slice(), &out)?;
        Ok(out)
    }

    fn verify_result(&self, public_key: &PublicKey, payload: &NativeSigningPayload, signature: &SignatureBytes) -> OicResult<()> {
        if payload.scheme_id != suite::SCHEME {
            return Err(OicError::unsupported(format!("{BACKEND_ID} verifies only Ed25519Pure payloads")));
        }
        native_verify(public_key, payload.message_or_digest.as_slice(), signature)
    }

    /// Refresh is a multi-party protocol, so one instance cannot run it
    /// alone: always `UnsupportedCapability`, naming the per-participant
    /// calls. Every member runs [`FrostProvider::refresh_part1`],
    /// `refresh_part2` and `refresh_part3` ([`run_refresh`] in process;
    /// signer-core's refresh ceremony over `mpc.ceremony` in production).
    fn refresh_shares(&self, _ceremony: &KeygenCeremony) -> OicResult<DistributedKeyResult> {
        Err(OicError::unsupported(format!(
            "{BACKEND_ID}: a single instance cannot refresh alone; every member runs refresh_part1..3 (run_refresh, or the signer-core refresh ceremony)"
        )))
    }

    /// Repair is a multi-party protocol: always `UnsupportedCapability`,
    /// naming the per-participant calls. `t` helpers run
    /// [`FrostProvider::repair_part1`] and `repair_part2`, and the
    /// lost participant runs `repair_part3` ([`run_repair`] in process;
    /// signer-core's repair ceremony in production). Never for a `sw-user:` party.
    fn recover_or_replace(&self, _ceremony: &KeygenCeremony) -> OicResult<DistributedKeyResult> {
        Err(OicError::unsupported(format!(
            "{BACKEND_ID}: a single instance cannot repair alone; t helpers run repair_part1..2 and the lost member runs repair_part3 (run_repair, or the signer-core repair ceremony)"
        )))
    }
}
