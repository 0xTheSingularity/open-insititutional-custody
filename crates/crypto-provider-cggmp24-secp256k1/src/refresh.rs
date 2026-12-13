//! # Proactive share refresh and lost-share repair for cggmp24 secp256k1
//!
//! **Not audited; never use with real funds. Awaiting Naman's specialist
//! cryptography review:** cggmp21/cggmp24 ship no share refresh (cggmp24's
//! `key_refresh` module only regenerates auxiliary info), so the
//! construction below is this repository's own composition of the
//! committee-change reshare ([`Cggmp24Secp256k1Provider::reshare_deal`],
//! [`Cggmp24Secp256k1Provider::reshare_start`]) and cggmp24's aux info
//! generation. Neither has had a specialist review.
//!
//! ## Construction
//!
//! A refresh is a reshare of the network key `X_net` at a higher key epoch
//! onto the same committee or a subset of it, with the same threshold `t`:
//!
//! 1. Each dealer `i` (at least `t` current members) deals its
//!    Lagrange-weighted share `lambda_i * x_i` with a fresh random degree
//!    `t - 1` polynomial and Feldman commitments, at evaluation points
//!    `1..=n'` of the refreshed committee. For every super wallet user with
//!    a per-user addend it deals `lambda_i * e_i` the same way.
//! 2. Each member checks every dealer's constant commitment against that
//!    dealer's public share (`lambda_i * X_i`, and `lambda_i * E_i` per
//!    user), checks its sub-shares against the commitments, sums them into
//!    its new share `x'_j`, and checks that the commitments sum to `X_net`
//!    and that every user's `A_u + D_u + X_net + tau_u*G` still equals the
//!    registered address key. So `X_net`, every address and the threshold
//!    stay the same, while every share, public share and addend share is a
//!    point on a new random polynomial.
//! 3. The refreshed committee runs a new cggmp24 aux info generation
//!    (Paillier keys, ring-Pedersen parameters, with proofs), because a
//!    cggmp24 key share carries every member's aux info by position.
//!
//! An old share lies on the old polynomial, so it does not combine with new
//! shares, and a member left out of the refreshed committee keeps only
//! material that no longer combines with anything (A33). `t` or more old
//! shares together still sign for `X_net`: refresh does not help when a
//! threshold of old shares was stolen (RFC 0001 §7.4 key replacement).
//!
//! **Repair** is a refresh whose committee includes a replacement instance
//! for a lost member: that instance has an empty store, deals nothing, and
//! receives sub-shares from `t` helpers like every other member. Unlike the
//! FROST repairable scheme, every member's share changes and the key epoch
//! rises; the group key and addresses stay the same.
//!
//! ## Lifecycle, as for FROST Ed25519 (A33)
//!
//! * **Staged output.** [`Cggmp24Secp256k1Provider::refresh_start`] runs
//!   the reshare, but the finished step does not install the new share: it
//!   returns the descriptor and a sealed *staged* blob (share and per-user
//!   records) to store durably, and keeps the output in memory.
//! * **Freeze.** From `refresh_start` until the refresh is installed or
//!   aborted, user registrations and rotations under the key are refused
//!   (`ResourceConflict`), so the staged per-user records cannot go stale.
//!   The old epoch keeps signing until the install.
//! * **Install.** Once every member reports the same descriptor,
//!   [`Cggmp24Secp256k1Provider::install_refresh`] on each member installs
//!   the share and the user records, aborts the open sessions of the older
//!   epoch, retires it, and returns the share sealed in the ordinary format
//!   to store as the new epoch's share. It refuses an output that re-shared
//!   an epoch other than the one loaded.
//! * **Abort and resume.** [`Cggmp24Secp256k1Provider::abort_refresh`]
//!   drops a running refresh ceremony or a staged output and lifts the
//!   freeze. A member that stopped after staging (it crashed, or missed the
//!   last message of the install round) loads its old epoch after a restart,
//!   reloads the staged blob with [`Cggmp24Secp256k1Provider::resume_refresh`]
//!   and installs it, so it joins the members that already moved.
//! * **Epoch binding and retirement.** Every install (load, key ceremony,
//!   reshare or refresh) records the newest epoch and a hash of its share
//!   material. Loading an older epoch is refused, and so is other share
//!   material at the newest epoch; an exact reload is accepted. The record
//!   is in memory, like the FROST provider's: a fresh process restored from
//!   an old backup loads the old share.
//!
//! In-process (tests and development): [`run_refresh`].
//!
//! Verify: `cargo test --locked -p oic-crypto-provider-cggmp24-secp256k1 --test refresh`

use crate::user_share::{records_from_staged, staged_users, NetworkPublic, ReshareDeal, StagedUser, UserRecord, UserState};
use crate::wire::Suite;
use crate::{drive_ceremony_outputs, not_found, wire, CeremonyMessage, Cggmp24Secp256k1Provider, Primes};
use cggmp24::KeyShare;
use oic_canonical_encoding::{canonical_bytes, from_canonical_bytes};
use oic_crypto_provider::*;
use oic_domain_types::*;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use zeroize::{Zeroize, Zeroizing};

/// Format tag inside a sealed staged refresh output.
pub const STAGED_FORMAT: &str = "oic-cggmp24-secp256k1-refresh-staged/v1";

/// A finished refresh this instance has not installed yet.
pub(crate) struct Staged {
    descriptor: KeyDescriptor,
    share: KeyShare<Suite>,
    users: Vec<(RootId, UserRecord)>,
    /// The key epoch the refresh re-shared.
    source: Epoch,
    /// This instance's user state the deals re-shared, checked again at
    /// install (see [`Cggmp24Secp256k1Provider::check_refresh_users`]).
    snapshot: Vec<UserState>,
}

#[derive(Serialize, Deserialize)]
struct StagedPlain {
    format: String,
    source_epoch: Epoch,
    /// `serde_json` of the cggmp24 key share.
    key_share: Bytes,
    users: Vec<StagedUser>,
    /// The user state the refresh re-shared (see `Staged::snapshot`).
    source_users: Vec<UserState>,
}

impl Drop for StagedPlain {
    fn drop(&mut self) {
        self.key_share.0.zeroize();
    }
}

impl Cggmp24Secp256k1Provider {
    /// Refresh, dealer side: [`Self::reshare_deal`] onto `committee` (the
    /// current committee or a subset of at least `t` members) with the
    /// current threshold. Give every dealer's deal to every member's
    /// [`Self::refresh_start`]. A dealer left out of `committee` must call
    /// [`Self::erase_key`] once the refresh is installed elsewhere.
    ///
    /// Refuses (`NotFound`) an unloaded key, (`ScopeMismatch`) a committee
    /// with a member outside the current one or below the threshold, and
    /// (`ResourceConflict`) a key with a staged refresh.
    pub fn refresh_deal(&self, key_id: &KeyId, dealers: &[ParticipantId], committee: &[ParticipantId]) -> OicResult<ReshareDeal> {
        let threshold = {
            let keys = self.keys.lock();
            let k = keys.get(key_id).ok_or_else(|| not_found(format!("no share loaded for key {key_id}")))?;
            check_refresh_committee(&k.descriptor, committee, k.descriptor.threshold)?;
            k.descriptor.threshold
        };
        if self.staged.lock().contains_key(key_id) {
            return Err(OicError::resource_conflict(format!("a refresh of {key_id} is staged; install or abort it first")));
        }
        self.reshare_deal(key_id, dealers, committee, threshold)
    }

    /// Refresh (or repair), member side: [`Self::reshare_start`] whose
    /// finished step stages the output instead of installing it. `ceremony`
    /// keeps the key id and threshold, raises the key epoch, and lists the
    /// refreshed committee; `old` is the key's current public state.
    ///
    /// A member that holds the key must hold exactly `old`'s epoch. A member
    /// without the key takes part only as a repair target, an old member
    /// whose share was lost. Feed the rest through [`Self::dkg_receive`];
    /// its finished step returns the descriptor and the sealed staged blob
    /// to store durably. Then call [`Self::install_refresh`].
    ///
    /// Refuses (`ScopeMismatch`) a new member, another threshold or key id,
    /// or a loaded key at another epoch, and (`ResourceConflict`) a key
    /// with a running ceremony or a staged refresh, plus every
    /// [`Self::reshare_start`] refusal.
    pub fn refresh_start(&self, ceremony: &KeygenCeremony, old: &NetworkPublic, deals: &[ReshareDeal], primes: Primes) -> OicResult<Vec<CeremonyMessage>> {
        let od = &old.descriptor;
        if ceremony.key_id != od.key_id || ceremony.threshold != od.threshold {
            return Err(OicError::scope("a refresh keeps the key id and the threshold"));
        }
        check_refresh_committee(od, &ceremony.participants, od.threshold)?;
        if let Some(k) = self.keys.lock().get(&od.key_id) {
            if k.descriptor != *od {
                return Err(OicError::scope(format!(
                    "this instance holds {} at epoch {}, not the epoch {} the refresh re-shares",
                    od.key_id, k.descriptor.key_epoch.0, od.key_epoch.0
                )));
            }
        }
        self.reshare_start_staged(ceremony, old, deals, primes, Some(od.key_epoch))
    }

    /// Called by the finished step of a refresh ceremony, under the
    /// ceremonies lock: keep the output staged and return it sealed.
    pub(crate) fn stage_output(&self, descriptor: KeyDescriptor, share: KeyShare<Suite>, users: Vec<(RootId, UserRecord)>, source: Epoch, snapshot: Vec<UserState>) -> OicResult<(KeyDescriptor, Bytes)> {
        let plain = StagedPlain { format: STAGED_FORMAT.into(), source_epoch: source, key_share: wire::encode(&share)?, users: staged_users(&users), source_users: snapshot.clone() };
        let bytes = Zeroizing::new(canonical_bytes(&plain)?);
        // A blob `resume_refresh` could not decode would be no recovery
        // artifact at all: refuse to stage it.
        if from_canonical_bytes::<StagedPlain>(&bytes).is_err() {
            return Err(OicError::resource_conflict("the staged refresh would exceed the canonical decoder's limits; not staged"));
        }
        let sealed = {
            let mut rng = self.rng.lock();
            Bytes(crate::seal::seal(&self.sealing, &mut **rng, &self.seal_ctx(&descriptor.key_id, descriptor.key_epoch, &self.participant), &bytes)?)
        };
        self.staged.lock().insert(descriptor.key_id.clone(), Staged { descriptor: descriptor.clone(), share, users, source, snapshot });
        Ok((descriptor, sealed))
    }

    /// The descriptor of the refresh staged for `key_id`, if any.
    pub fn staged_refresh(&self, key_id: &KeyId) -> Option<KeyDescriptor> {
        self.staged.lock().get(key_id).map(|s| s.descriptor.clone())
    }

    /// The share loaded for `key_id`, sealed in the ordinary format, when it
    /// is at `epoch`: what [`Self::install_refresh`] returned, for a member
    /// that installed a refresh but failed to store the result. `NotFound`
    /// when nothing or another epoch is loaded.
    pub fn sealed_share(&self, key_id: &KeyId, epoch: Epoch) -> OicResult<Bytes> {
        let (descriptor, share) = self
            .keys
            .lock()
            .get(key_id)
            .filter(|k| k.descriptor.key_epoch == epoch)
            .map(|k| (k.descriptor.clone(), k.share.clone()))
            .ok_or_else(|| not_found(format!("{key_id} is not loaded at epoch {}", epoch.0)))?;
        self.seal_share(&descriptor, &share)
    }

    /// The public state (descriptor, every member's public share and
    /// evaluation point) of the refresh staged for `key_id`, so members can
    /// check they staged the same share set before any installs it.
    /// `NotFound` when nothing is staged.
    pub fn staged_network_public(&self, key_id: &KeyId) -> OicResult<NetworkPublic> {
        let staged = self.staged.lock();
        let s = staged.get(key_id).ok_or_else(|| not_found(format!("no refresh of {key_id} is staged")))?;
        crate::user_share::network_public_of(&crate::LoadedKey { descriptor: s.descriptor.clone(), share: std::sync::Arc::new(s.share.clone()) })
    }

    /// Install the refresh of `key_id` to `epoch` staged here: the new share
    /// and per-user records replace the old ones, open sessions of older
    /// epochs abort, the older epochs are retired, and the user freeze
    /// lifts. Returns the new share sealed in the ordinary format; store it
    /// as the new epoch's share and delete the staged blob and the old
    /// epoch's copy. Users run a new per-user aux generation before signing.
    ///
    /// Call it only once every member reported the same descriptor. Refuses
    /// (`NotFound`) when nothing is staged at `epoch`, and
    /// (`ResourceConflict`) when the loaded epoch is not the one the refresh
    /// re-shared, or when this instance's user records changed since the
    /// deals (a registration or rotation accepted after an abort or a
    /// restart, which installing would undo): abort the refresh and run a
    /// new one; the output stays staged in that case.
    pub fn install_refresh(&self, key_id: &KeyId, epoch: Epoch) -> OicResult<Bytes> {
        // Lock order: ceremonies (user changes take it too), then the rest.
        let _ceremonies = self.ceremonies.lock();
        let mut staged = self.staged.lock();
        let s = staged.get_mut(key_id).filter(|s| s.descriptor.key_epoch == epoch).ok_or_else(|| not_found(format!("no refresh of {key_id} to epoch {} is staged", epoch.0)))?;
        let loaded = self.keys.lock().get(key_id).map(|k| k.descriptor.key_epoch);
        let floor = self.floors.lock().get(key_id).map(|(e, _)| *e);
        match (loaded, floor) {
            (Some(e), _) if e != s.source => {
                return Err(OicError::resource_conflict(format!("the refresh re-shared epoch {} but epoch {} is loaded; abort it and refresh again", s.source.0, e.0)));
            }
            (None, Some(f)) if f > s.source => {
                return Err(OicError::resource_conflict(format!("the refresh re-shared epoch {} but this instance already installed epoch {}", s.source.0, f.0)));
            }
            _ => {}
        }
        self.check_refresh_users(key_id, &s.snapshot, &s.users)?;
        let sealed = self.seal_share(&s.descriptor, &s.share)?;
        // The user records are sealed first and the epoch floor is held
        // until the share is loaded; if either check or the write fails,
        // nothing is installed and the output stays staged for a retry.
        self.install_with_users(&s.descriptor, s.share.clone(), &mut s.users)?;
        staged.remove(key_id);
        Ok(sealed)
    }

    /// Stage a refresh output again from its sealed blob (the second half of
    /// a refresh's finished step) after a restart, so [`Self::install_refresh`]
    /// can finish it. Load the old epoch's share first. The blob opens only
    /// under this instance's sealing key, participant and `descriptor`'s key
    /// id and epoch.
    ///
    /// Refuses (`ResourceConflict`) a key with a running ceremony or a
    /// staged refresh, (`ScopeMismatch`) a blob whose share or users do not
    /// match `descriptor`, and every error of opening the seal.
    pub fn resume_refresh(&self, descriptor: &KeyDescriptor, sealed_staged: &Bytes) -> OicResult<()> {
        let plain = crate::seal::open(&self.sealing, &self.seal_ctx(&descriptor.key_id, descriptor.key_epoch, &self.participant), sealed_staged.as_slice())?;
        let staged: StagedPlain = from_canonical_bytes(&plain)?;
        if staged.format != STAGED_FORMAT {
            return Err(OicError::invalid_request(format!("unknown staged refresh format {}", staged.format)));
        }
        let share: KeyShare<Suite> = wire::decode(staged.key_share.as_slice())?;
        self.check_share(descriptor, &share)?;
        if staged.source_epoch >= descriptor.key_epoch {
            return Err(OicError::scope("a staged refresh must raise the key epoch"));
        }
        let users = records_from_staged(&staged.users, &descriptor.key_id, descriptor.key_epoch)?;
        let ceremonies = self.ceremonies.lock();
        let mut pending = self.staged.lock();
        if ceremonies.contains_key(&descriptor.key_id) || pending.contains_key(&descriptor.key_id) {
            return Err(OicError::resource_conflict(format!("a ceremony or a staged refresh of {} exists here", descriptor.key_id)));
        }
        pending.insert(descriptor.key_id.clone(), Staged { descriptor: descriptor.clone(), share, users, source: staged.source_epoch, snapshot: staged.source_users.clone() });
        Ok(())
    }

    /// Abort the refresh of `key_id` on this instance: drop its running
    /// refresh ceremony and its staged output, and lift the user freeze.
    /// The loaded epoch stays as it was. Returns whether there was anything
    /// to abort. Only abort a staged output when no member installed it;
    /// otherwise resume it ([`Self::resume_refresh`]).
    pub fn abort_refresh(&self, key_id: &KeyId) -> bool {
        let mut ceremonies = self.ceremonies.lock();
        let ceremony = ceremonies.get(key_id).is_some_and(|c| c.stage.is_some()) && ceremonies.remove(key_id).is_some();
        let staged = self.staged.lock().remove(key_id).is_some();
        ceremony || staged
    }
}

/// A refresh committee: distinct members of `old`'s committee, at least
/// `threshold` of them, and no user parties.
fn check_refresh_committee(old: &KeyDescriptor, committee: &[ParticipantId], threshold: u16) -> OicResult<()> {
    if committee.iter().any(|p| !old.participants.contains(p)) {
        return Err(OicError::scope("a refresh never adds a member; use the committee change (reshare) instead"));
    }
    if committee.len() < usize::from(threshold) {
        return Err(OicError::scope("a refresh keeps at least the threshold of members"));
    }
    Ok(())
}

/// Development harness: refresh (or repair) a network key in process.
///
/// Every `dealers` instance deals ([`Cggmp24Secp256k1Provider::refresh_deal`]),
/// every `members` instance (one per `ceremony.participants`, in order, with
/// `primes[i]` for `members[i]`) runs
/// [`Cggmp24Secp256k1Provider::refresh_start`] and the aux generation, and,
/// once all report the same descriptor, installs the output. Returns the
/// new descriptor and each member's installed share, sealed. `old` is the
/// key's public state as read from a current member. For a repair, list the
/// replacement instance in `members` and only holders of the key in
/// `dealers`. Members left out of the committee are not touched: call
/// [`Cggmp24Secp256k1Provider::erase_key`] on them.
pub fn run_refresh(
    dealers: &[&Cggmp24Secp256k1Provider],
    members: &[&Cggmp24Secp256k1Provider],
    ceremony: &KeygenCeremony,
    old: &NetworkPublic,
    primes: Vec<Primes>,
) -> OicResult<DistributedKeyResult> {
    if members.len() != ceremony.participants.len() || primes.len() != members.len() {
        return Err(OicError::invalid_request("run_refresh needs one member instance and one set of primes per committee member"));
    }
    let ids: Vec<ParticipantId> = dealers.iter().map(|d| d.participant().clone()).collect();
    let deals: Vec<ReshareDeal> = dealers.iter().map(|d| d.refresh_deal(&ceremony.key_id, &ids, &ceremony.participants)).collect::<OicResult<_>>()?;
    let mut queue = VecDeque::new();
    for (m, p) in members.iter().zip(primes) {
        queue.extend(m.refresh_start(ceremony, old, &deals, p)?);
    }
    let (descriptor, _staged) = drive_ceremony_outputs(members, ceremony, queue)?;
    let sealed_shares = members
        .iter()
        .map(|m| Ok((m.participant().clone(), m.install_refresh(&ceremony.key_id, ceremony.key_epoch)?)))
        .collect::<OicResult<_>>()?;
    Ok(DistributedKeyResult { descriptor, sealed_shares })
}
