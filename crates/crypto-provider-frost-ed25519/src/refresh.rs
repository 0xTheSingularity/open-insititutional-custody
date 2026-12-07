//! # Proactive share refresh and lost-share repair for FROST(Ed25519)
//!
//! **Not audited; never use with real funds.** Both procedures run the
//! upstream `frost-core` 2.2.0 code unchanged (`keys::refresh` and
//! `keys::repairable`); this module adds the per-participant state, the
//! checks around it, and sealing. Neither the upstream code nor this
//! composition has had a specialist cryptography review.
//!
//! RFC 0001 §6.1 allows `refresh_shares` and `recover_or_replace` only
//! through a reviewed backend protocol, and §7.4 separates them from key
//! replacement. These are the backend halves; signer-core runs them as
//! ceremonies on `mpc.ceremony` (`oic_service_signer_core::ceremony`).
//!
//! ## Refresh: new shares, same group key
//!
//! Every participant of the refreshed committee runs a DKG over a polynomial
//! whose constant term is zero ([`FrostEd25519Provider::refresh_part1`],
//! [`FrostEd25519Provider::refresh_part2`],
//! [`FrostEd25519Provider::refresh_part3`]). Each round-1 package commits to
//! the dealer's non-constant coefficients; every recipient prepends the
//! identity point itself, so a dealer cannot deal a non-zero constant, and
//! checks its round-2 share against that commitment. Each new share is the
//! old share plus the sum of the zero-sharings, so the group key `X_net`
//! stays the same while every verifying share changes.
//!
//! * The refreshed committee keeps the threshold and is the old committee
//!   or a subset of it (at least `t` members). Leaving a member out is how
//!   a removed signer's old share is cut off (A33): an old share does not
//!   combine with new ones, because it lies on the old polynomial.
//! * The new shares get a higher key epoch. The new share is returned
//!   sealed and **not** installed; load it with
//!   [`oic_crypto_provider::CryptoProvider::load_share`] once every
//!   participant agrees on the new public key package. Installing it aborts
//!   every open session of the older epoch, and from then on this instance
//!   refuses to load an older epoch of the key.
//! * Validators that hold per-user secret state for the key (a rotation
//!   addend or a company-escrow share, see [`crate::user_share`]) refuse a
//!   refresh: those shares are not refreshed here, so a removed validator
//!   would keep them. Move such a key with the committee change
//!   (`reshare_deal`/`reshare_receive`), which re-deals them. Registered
//!   users without secret validator state keep signing; their views move to
//!   the new epoch and public key package.
//!
//! What refresh does not do: it does not help when `t` or more old shares
//! were already stolen. Those still sign for `X_net`, so the key must be
//! replaced and assets migrated (RFC 0001 §7.4).
//!
//! ## Repair: rebuild one lost share from `t` helpers
//!
//! The repairable threshold scheme (eprint 2017/1155) as implemented by
//! `frost_core::keys::repairable`. Each helper splits `zeta_i * x_i` (its
//! Lagrange-weighted share at the lost participant's identifier) into random
//! deltas, one per helper ([`FrostEd25519Provider::repair_part1`]); each
//! helper sums the deltas it receives into one sigma for the lost
//! participant ([`FrostEd25519Provider::repair_part2`]); the lost
//! participant sums the sigmas ([`FrostEd25519Provider::repair_part3`]).
//! No single delta or sigma reveals a helper's share. The lost participant
//! checks the result against its verifying share in the public key package,
//! which every helper must report identically, so a wrong delta or sigma
//! aborts the repair (it does not name the culprit). The share, the key
//! epoch and the descriptor stay the same.
//!
//! User participants (`sw-user:*`) are never repaired and never help: a
//! user's share is the user's alone (see [`crate::user_share`]), and the
//! quorum must not be able to rebuild it.

use crate::{frost_err, not_found, participant_identifier, DkgRound1, DkgRound2, DkgState, FrostEd25519Provider};
use crate::user_share::UserRecord;
use curve25519_dalek::scalar::Scalar;
use frost::keys::{dkg, KeyPackage, PublicKeyPackage, SecretShare, SigningShare, VerifiableSecretSharingCommitment, VerifyingShare};
use frost::Identifier;
use frost_ed25519 as frost;
use oic_canonical_encoding::{canonical_bytes, from_canonical_bytes};
use oic_crypto_provider::*;
use oic_domain_types::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use zeroize::{Zeroize, Zeroizing};

/// A share produced by a refresh or a repair: the public descriptor, this
/// participant's share sealed under its own sealing key, and the serialized
/// FROST `PublicKeyPackage` every participant must agree on.
///
/// Use: compare `public_key_package` (or its hash) with every other
/// participant's before loading; then store `sealed_share` next to
/// `descriptor` and call `load_share(&descriptor, me, &sealed_share)`.
#[derive(Clone, PartialEq, Eq)]
pub struct NewShare {
    pub descriptor: KeyDescriptor,
    pub sealed_share: Bytes,
    pub public_key_package: Bytes,
}

impl fmt::Debug for NewShare {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NewShare([REDACTED])")
    }
}

/// One helper's contribution to repairing a lost share, for the lost
/// participant only: its `sigma` (secret) plus the key's public descriptor
/// and public key package, which every helper must report identically.
///
/// Use: [`FrostEd25519Provider::repair_part2`] returns it; send
/// [`RepairContribution::to_bytes`] encrypted to the lost participant, which
/// decodes it with [`RepairContribution::from_bytes`] and passes all of them
/// to [`FrostEd25519Provider::repair_part3`]. `Debug` is redacted.
pub struct RepairContribution {
    pub descriptor: KeyDescriptor,
    pub public_key_package: Bytes,
    pub sigma: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for RepairContribution {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RepairContribution([REDACTED])")
    }
}

#[derive(Serialize, Deserialize)]
struct ContributionWire {
    descriptor: KeyDescriptor,
    public_key_package: Bytes,
    sigma: Bytes,
}

impl Drop for ContributionWire {
    fn drop(&mut self) {
        self.sigma.0.zeroize();
    }
}

impl RepairContribution {
    /// Canonical bytes of the contribution (secret: encrypt to the lost participant).
    pub fn to_bytes(&self) -> OicResult<Zeroizing<Vec<u8>>> {
        let wire = ContributionWire {
            descriptor: self.descriptor.clone(),
            public_key_package: self.public_key_package.clone(),
            sigma: Bytes(self.sigma.to_vec()),
        };
        Ok(Zeroizing::new(canonical_bytes(&wire)?))
    }

    /// Decode [`Self::to_bytes`]. Refuses a sigma that is not 32 bytes.
    pub fn from_bytes(bytes: &[u8]) -> OicResult<RepairContribution> {
        let wire: ContributionWire = from_canonical_bytes(bytes)?;
        let sigma: [u8; 32] = wire.sigma.as_slice().try_into().map_err(|_| OicError::invalid_request("repair sigma must be 32 bytes"))?;
        Ok(RepairContribution { descriptor: wire.descriptor.clone(), public_key_package: wire.public_key_package.clone(), sigma: Zeroizing::new(sigma) })
    }
}

/// Token of one refresh or repair run on one provider instance, unique for
/// the instance's lifetime. [`FrostEd25519Provider::refresh_part1_run`] and
/// [`FrostEd25519Provider::repair_part1_run`] return it; pass it to
/// [`FrostEd25519Provider::abort_refresh`] or
/// [`FrostEd25519Provider::abort_repair`] to abort exactly that run, even
/// when an identical ceremony was started again since.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CeremonyRun(u64);

/// A helper's state between repair parts 1 and 2.
pub(crate) struct RepairHelper {
    ceremony: KeygenCeremony,
    helpers: Vec<ParticipantId>,
    run: CeremonyRun,
    own_delta: Zeroizing<[u8; 32]>,
}

fn empty_commitment() -> OicResult<VerifiableSecretSharingCommitment> {
    VerifiableSecretSharingCommitment::deserialize(Vec::<Vec<u8>>::new()).map_err(|e| frost_err("empty commitment", e))
}

fn scalar(bytes: &[u8]) -> OicResult<Scalar> {
    let arr: [u8; 32] = bytes.try_into().map_err(|_| OicError::invalid_request("repair value must be 32 bytes"))?;
    Option::<Scalar>::from(Scalar::from_canonical_bytes(arr)).ok_or_else(|| OicError::invalid_request("repair value is not a canonical scalar"))
}

/// Refuse (`ResourceConflict`) when `expected` names a run and the stored
/// state belongs to another run; nothing is taken or removed then.
fn check_run(state: Option<&DkgState>, expected: Option<CeremonyRun>) -> OicResult<()> {
    let stored = match state {
        Some(DkgState::RefreshRound1(_, _, r) | DkgState::RefreshRound2(_, _, r)) => Some(*r),
        Some(DkgState::Repair(h)) => Some(h.run),
        _ => None,
    };
    match (expected, stored) {
        (Some(e), Some(r)) if e != r => Err(OicError::resource_conflict("the ceremony state belongs to another run")),
        _ => Ok(()),
    }
}

/// Whether `descriptor` is exactly the key `ceremony` describes (same id,
/// epoch, committee, threshold and bindings).
fn same_key(descriptor: &KeyDescriptor, ceremony: &KeygenCeremony) -> bool {
    descriptor.key_id == ceremony.key_id
        && descriptor.key_epoch == ceremony.key_epoch
        && descriptor.participants == ceremony.participants
        && descriptor.threshold == ceremony.threshold
        && descriptor.institution_id == ceremony.institution_id
        && descriptor.environment_id == ceremony.environment_id
        && descriptor.networks == ceremony.networks
        && descriptor.recovery_profile == ceremony.recovery_profile
}

impl FrostEd25519Provider {
    /// The descriptor of the key loaded under `key_id` (public). `NotFound`
    /// if none is loaded. Signer-core reads it to check that a refresh
    /// starts from the epoch the ceremony names.
    pub fn key_descriptor(&self, key_id: &KeyId) -> OicResult<KeyDescriptor> {
        self.keys.lock().get(key_id).map(|k| k.descriptor.clone()).ok_or_else(|| not_found(format!("no share loaded for key {key_id}")))
    }

    /// Refuse a refresh while this validator holds per-user secret shares
    /// for the key: they would not be refreshed (see the module docs).
    /// Pass the held `users` lock so no user deal lands between this check
    /// and the refresh state that freezes deals (see
    /// [`Self::refuse_during_refresh`]).
    fn refuse_per_user_secrets(users: &BTreeMap<(KeyId, RootId), UserRecord>, key_id: &KeyId) -> OicResult<()> {
        if users.iter().any(|((k, _), rec)| k == key_id && rec.holds_secret_share()) {
            return Err(OicError::unsupported(format!(
                "key {key_id} has users with per-user validator shares (rotation addend, escrow, backup or held rotation); refresh does not re-deal them, use a committee change (reshare_deal / reshare_receive)"
            )));
        }
        Ok(())
    }

    /// Refuse a per-user deal or escrow change while a refresh of `key_id`
    /// runs or waits for its new epoch to load: the refresh checked that no
    /// per-user secret shares exist, and must not install over new ones.
    /// Call it with the `users` lock held. Retry after the refresh loads or
    /// aborts. Verify: `cargo test -p oic-crypto-provider-frost-ed25519 --test refresh user_deals_are_frozen_until_the_refresh_installs`.
    pub(crate) fn refuse_during_refresh(&self, key_id: &KeyId) -> OicResult<()> {
        let running = matches!(self.dkg.lock().get(key_id), Some(DkgState::RefreshRound1(..) | DkgState::RefreshRound2(..)));
        if running || self.refresh_pending.lock().contains_key(key_id) {
            return Err(OicError::resource_conflict(format!("a refresh of key {key_id} is in progress; retry once it installs or aborts")));
        }
        Ok(())
    }

    /// Refresh round 1, run by every member of the refreshed committee.
    ///
    /// `ceremony` describes the key after the refresh: the same key id,
    /// threshold, institution, environment, networks and recovery profile as
    /// the loaded key, a higher key epoch, and a committee that is the loaded
    /// committee or a subset of it with at least `t` members (members left
    /// out lose their signing power). Returns this participant's serialized
    /// round-1 package (commitments to a zero-constant polynomial); deliver
    /// it to every other member over an authenticated broadcast.
    ///
    /// Refusals: a user participant id, a topology the backend does not
    /// support, or this participant missing → `ScopeMismatch`/`UnsupportedCapability`;
    /// no loaded key → `NotFound`; a lower epoch, another threshold or new
    /// members → `InvalidRequest`/`ScopeMismatch`; per-user secret shares
    /// for the key → `UnsupportedCapability`; a ceremony already running for
    /// the key, or an earlier refresh output not yet loaded or aborted →
    /// `ResourceConflict`.
    ///
    /// The loaded epoch checked here is the refresh's source: round 3 refuses
    /// if another epoch was loaded in between, and
    /// [`Self::refresh_source_epoch`] reports it.
    pub fn refresh_part1(&self, ceremony: &KeygenCeremony) -> OicResult<Bytes> {
        self.refresh_part1_run(ceremony).map(|(bytes, _)| bytes)
    }

    /// [`Self::refresh_part1`], also returning the [`CeremonyRun`] token of
    /// the run it started; keep it to abort exactly this run with
    /// [`Self::abort_refresh`].
    pub fn refresh_part1_run(&self, ceremony: &KeygenCeremony) -> OicResult<(Bytes, CeremonyRun)> {
        self.validate_ceremony(ceremony)?;
        if !ceremony.participants.contains(&self.participant) {
            return Err(OicError::scope("this participant is not in the refreshed committee"));
        }
        let current = self.key_descriptor(&ceremony.key_id)?;
        if ceremony.key_epoch <= current.key_epoch {
            return Err(OicError::invalid_request("a refresh must raise the key epoch"));
        }
        if ceremony.threshold != current.threshold {
            return Err(OicError::invalid_request("a refresh keeps the threshold; use a committee change to change it"));
        }
        if ceremony.institution_id != current.institution_id
            || ceremony.environment_id != current.environment_id
            || ceremony.networks != current.networks
            || ceremony.recovery_profile != current.recovery_profile
        {
            return Err(OicError::scope("a refresh changes shares, not the key's bindings"));
        }
        if ceremony.participants.iter().any(|p| !current.participants.contains(p)) {
            return Err(OicError::scope("a refresh can keep or remove members only; add members with a committee change"));
        }
        // The source share set: the one checked above, read again under one lock.
        let source = {
            let keys = self.keys.lock();
            let k = keys.get(&ceremony.key_id).filter(|k| k.descriptor == current);
            let k = k.ok_or_else(|| OicError::resource_conflict("the loaded key changed during refresh round 1; retry"))?;
            crate::RefreshSource { epoch: current.key_epoch, package: k.public_key_package.clone() }
        };
        let users = self.users.lock();
        Self::refuse_per_user_secrets(&users, &ceremony.key_id)?;
        let mut states = self.dkg.lock();
        if states.contains_key(&ceremony.key_id) || self.refresh_pending.lock().contains_key(&ceremony.key_id) {
            return Err(OicError::resource_conflict(format!("a ceremony for {} is already in progress or awaits its install", ceremony.key_id)));
        }
        let n = ceremony.participants.len() as u16;
        let (secret, package) = {
            let mut rng = self.rng.lock();
            frost::keys::refresh::refresh_dkg_part1(self.identifier, n, ceremony.threshold, &mut **rng).map_err(|e| frost_err("refresh part1", e))?
        };
        let bytes = package.serialize().map_err(|e| frost_err("refresh round1 package", e))?;
        let run = self.new_run();
        states.insert(ceremony.key_id.clone(), DkgState::RefreshRound1(DkgRound1 { ceremony: ceremony.clone(), secret: Some(secret) }, source, run));
        Ok((Bytes(bytes), run))
    }

    fn new_run(&self) -> CeremonyRun {
        CeremonyRun(self.next_run.fetch_add(1, std::sync::atomic::Ordering::Relaxed))
    }

    /// Abort refresh run `run` of `key_id` on this instance, and nothing
    /// else: its round state, or its pending output after round 3, if they
    /// carry this run's token. Any other run for the key, including a new
    /// run of an identical ceremony, is left alone. Returns whether
    /// anything was removed; never fails.
    ///
    /// Use it to clean up after one run when another caller may have
    /// started a ceremony for the key since; [`Self::dkg_abort`] drops
    /// whatever runs for the key. Verify: `cargo test -p oic-crypto-provider-frost-ed25519 --test refresh a33_abort_refresh_removes_only_its_own_run`.
    pub fn abort_refresh(&self, key_id: &KeyId, run: CeremonyRun) -> bool {
        // Same order as `refresh_part1` and `refresh_part3`: `users`, `dkg`, `refresh_pending`.
        let _users = self.users.lock();
        let mut states = self.dkg.lock();
        let ours = matches!(states.get(key_id), Some(DkgState::RefreshRound1(_, _, r) | DkgState::RefreshRound2(_, _, r)) if *r == run);
        if ours {
            states.remove(key_id);
        }
        let mut pending = self.refresh_pending.lock();
        let marker = matches!(pending.get(key_id), Some(p) if p.run == run);
        if marker {
            pending.remove(key_id);
        }
        ours || marker
    }

    /// Abort repair run `run` of `key_id` on this helper, and nothing else:
    /// its helper state if it carries this run's token. Returns whether it
    /// was removed; never fails. [`run_repair`] uses it to clean up after a
    /// failure without dropping a ceremony another caller started for the key.
    pub fn abort_repair(&self, key_id: &KeyId, run: CeremonyRun) -> bool {
        let mut states = self.dkg.lock();
        let ours = matches!(states.get(key_id), Some(DkgState::Repair(r)) if r.run == run);
        if ours {
            states.remove(key_id);
        }
        ours
    }

    /// Freeze per-user deals for `key_id` because a refreshed share of
    /// `epoch` waits outside the provider (signer-core's staged copy after a
    /// restart). The freeze lifts when that epoch or a newer one loads, or
    /// on [`Self::dkg_abort`]. A freeze already in place is kept.
    pub fn hold_refresh_freeze(&self, key_id: &KeyId, epoch: Epoch) {
        let _users = self.users.lock();
        let run = self.new_run();
        self.refresh_pending.lock().entry(key_id.clone()).or_insert(crate::PendingRefresh { epoch, source: None, source_package: None, run });
    }

    /// Lift the per-user deal freeze for `key_id` only if it waits for
    /// `epoch`; returns whether it did. Signer-core calls it when it
    /// discards the staged share of `epoch`, so a freeze for another epoch
    /// (or a running refresh) stays in place.
    pub fn lift_refresh_freeze(&self, key_id: &KeyId, epoch: Epoch) -> bool {
        let _users = self.users.lock();
        let mut pending = self.refresh_pending.lock();
        let ours = pending.get(key_id).is_some_and(|p| p.epoch == epoch);
        if ours {
            pending.remove(key_id);
        }
        ours
    }

    /// Refuse (`UnsupportedCapability`) installing a refreshed share of
    /// `key_id` when validators now hold per-user secret shares for it,
    /// which the refresh did not re-deal. Signer-core calls it before it
    /// installs a staged share; the freeze keeps new deals out until then.
    pub fn check_refresh_install(&self, key_id: &KeyId) -> OicResult<()> {
        Self::refuse_per_user_secrets(&self.users.lock(), key_id)
    }

    /// The key epoch a running refresh of `key_id` started from (the one
    /// [`Self::refresh_part1`] checked and round 3 re-shares), or `None` if
    /// no refresh is at round 1 or 2. Signer-core reads it right after
    /// round 1 to know which stored epoch the refresh retires.
    pub fn refresh_source_epoch(&self, key_id: &KeyId) -> Option<Epoch> {
        match self.dkg.lock().get(key_id) {
            Some(DkgState::RefreshRound1(_, source, _) | DkgState::RefreshRound2(_, source, _)) => Some(source.epoch),
            _ => None,
        }
    }

    /// Refresh round 2: given every other member's round-1 package, returns
    /// the per-recipient serialized round-2 packages (secret: send each only
    /// to its recipient, encrypted). Any failure ends this refresh run.
    pub fn refresh_part2(&self, key_id: &KeyId, round1_packages: &BTreeMap<ParticipantId, Bytes>) -> OicResult<BTreeMap<ParticipantId, Bytes>> {
        self.refresh_part2_checked(key_id, None, round1_packages)
    }

    /// [`Self::refresh_part2`] for run `run` only: if the key's refresh
    /// state belongs to another run (this one was aborted and a new one
    /// started), refuses with `ResourceConflict` and leaves that state alone.
    pub fn refresh_part2_run(&self, key_id: &KeyId, run: CeremonyRun, round1_packages: &BTreeMap<ParticipantId, Bytes>) -> OicResult<BTreeMap<ParticipantId, Bytes>> {
        self.refresh_part2_checked(key_id, Some(run), round1_packages)
    }

    fn refresh_part2_checked(&self, key_id: &KeyId, expected: Option<CeremonyRun>, round1_packages: &BTreeMap<ParticipantId, Bytes>) -> OicResult<BTreeMap<ParticipantId, Bytes>> {
        let mut states = self.dkg.lock();
        check_run(states.get(key_id), expected)?;
        let (ceremony, secret, source, run) = match states.get_mut(key_id) {
            Some(DkgState::RefreshRound1(r, source, run)) => {
                (r.ceremony.clone(), r.secret.take().ok_or_else(|| OicError::internal("refresh round-1 secret already used"))?, source.clone(), *run)
            }
            _ => return Err(not_found(format!("no refresh round 1 in progress for {key_id}"))),
        };
        let result = (|| {
            let r1 = self.round1_map(&ceremony, round1_packages)?;
            let (secret2, out) = frost::keys::refresh::refresh_dkg_part2(secret, &r1).map_err(|e| frost_err("refresh part2", e))?;
            let mut msgs = BTreeMap::new();
            for p in ceremony.participants.iter().filter(|p| **p != self.participant) {
                let pkg = out.get(&participant_identifier(p)?).ok_or_else(|| OicError::internal("refresh produced no package for a member"))?;
                msgs.insert(p.clone(), Bytes(pkg.serialize().map_err(|e| frost_err("refresh round2 package", e))?));
            }
            Ok((secret2, msgs))
        })();
        match result {
            Ok((secret2, msgs)) => {
                states.insert(key_id.clone(), DkgState::RefreshRound2(DkgRound2 { ceremony, secret: secret2 }, source, run));
                Ok(msgs)
            }
            Err(e) => {
                states.remove(key_id);
                Err(e)
            }
        }
    }

    /// Refresh round 3: given the same round-1 packages and the round-2
    /// packages addressed to this member, checks each round-2 share against
    /// its sender's commitment (with the zero constant term added here),
    /// adds the zero-sharings to the loaded share, and returns the new share
    /// sealed under the new epoch with the new public key package.
    ///
    /// The new share is **not** installed: once every member reports the
    /// same public key package, load it with `load_share`. Refuses if the
    /// refreshed group key differs from the loaded one (`ScopeMismatch`) or
    /// the loaded epoch is not the one round 1 checked (`ResourceConflict`).
    pub fn refresh_part3(
        &self,
        key_id: &KeyId,
        round1_packages: &BTreeMap<ParticipantId, Bytes>,
        round2_packages: &BTreeMap<ParticipantId, Bytes>,
    ) -> OicResult<NewShare> {
        self.refresh_part3_checked(key_id, None, round1_packages, round2_packages)
    }

    /// [`Self::refresh_part3`] for run `run` only (see [`Self::refresh_part2_run`]).
    pub fn refresh_part3_run(
        &self,
        key_id: &KeyId,
        run: CeremonyRun,
        round1_packages: &BTreeMap<ParticipantId, Bytes>,
        round2_packages: &BTreeMap<ParticipantId, Bytes>,
    ) -> OicResult<NewShare> {
        self.refresh_part3_checked(key_id, Some(run), round1_packages, round2_packages)
    }

    fn refresh_part3_checked(
        &self,
        key_id: &KeyId,
        expected: Option<CeremonyRun>,
        round1_packages: &BTreeMap<ParticipantId, Bytes>,
        round2_packages: &BTreeMap<ParticipantId, Bytes>,
    ) -> OicResult<NewShare> {
        // Held to the end: user deals stay frozen from here until the new
        // epoch loads (`refresh_pending`).
        let users = self.users.lock();
        let state = {
            let mut states = self.dkg.lock();
            check_run(states.get(key_id), expected)?;
            let st = states.remove(key_id).ok_or_else(|| not_found(format!("no refresh in progress for {key_id}")))?;
            if !matches!(st, DkgState::RefreshRound2(..)) {
                states.insert(key_id.clone(), st);
                return Err(OicError::invalid_request(format!("no refresh at round 3 for {key_id}")));
            }
            st
        };
        let DkgState::RefreshRound2(state, source, run) = &state else {
            return Err(OicError::internal("unreachable refresh state"));
        };
        let ceremony = &state.ceremony;
        // Deals were frozen since round 1; check again anyway.
        Self::refuse_per_user_secrets(&users, key_id)?;
        let r1 = self.round1_map(ceremony, round1_packages)?;
        let mut r2 = BTreeMap::new();
        for (p, bytes) in round2_packages {
            self.check_peer(ceremony, p)?;
            r2.insert(participant_identifier(p)?, dkg::round2::Package::deserialize(bytes.as_slice()).map_err(|e| frost_err("refresh round2 package", e))?);
        }
        let (old_kp, old_pkp, old_epoch, old_key) = {
            let keys = self.keys.lock();
            let k = keys.get(key_id).ok_or_else(|| not_found(format!("no share loaded for key {key_id}")))?;
            (k.key_package.clone(), k.public_key_package.clone(), k.descriptor.key_epoch, k.descriptor.public_key.clone())
        };
        if old_epoch != source.epoch || old_pkp != source.package {
            return Err(OicError::resource_conflict("the loaded key changed during the refresh"));
        }
        let refreshed = frost::keys::refresh::refresh_dkg_shares(&state.secret, &r1, &r2, old_pkp, old_kp);
        let (mut kp, pkp) = refreshed.map_err(|e| frost_err("refresh shares", e))?;
        let mut result = (|| {
            let descriptor = Self::descriptor_for(ceremony, &pkp)?;
            if descriptor.public_key != old_key {
                return Err(OicError::scope("refreshed group key differs from the loaded key"));
            }
            let ids: BTreeSet<Identifier> = ceremony.participants.iter().map(participant_identifier).collect::<OicResult<_>>()?;
            if pkp.verifying_shares().keys().copied().collect::<BTreeSet<_>>() != ids {
                return Err(OicError::internal("refreshed public key package does not list exactly the committee"));
            }
            let sealed_share = self.seal_share(key_id, ceremony.key_epoch, &self.participant, &kp, &pkp)?;
            let public_key_package = Bytes(pkp.serialize().map_err(|e| frost_err("public key package", e))?);
            Ok(NewShare { descriptor, sealed_share, public_key_package })
        })();
        kp.zeroize();
        if result.is_ok() {
            // Publish only if the source is still loaded, checked under
            // `key_floor`, which `install` holds across its key swap: an
            // install that superseded the source since must not leave a
            // marker it never clears. `keys` is released before
            // `refresh_pending`, the order `install` takes them in.
            let _floor = self.key_floor.lock();
            let still = self.keys.lock().get(key_id).is_some_and(|k| k.descriptor.key_epoch == source.epoch && k.public_key_package == source.package);
            if !still {
                result = Err(OicError::resource_conflict("the loaded key changed during the refresh"));
            } else {
                let marker = crate::PendingRefresh { epoch: ceremony.key_epoch, source: Some(source.epoch), source_package: Some(source.package.clone()), run: *run };
                self.refresh_pending.lock().insert(key_id.clone(), marker);
            }
        }
        drop(users);
        result
    }

    /// Check a repair plan: no user party anywhere, a valid committee, the
    /// lost participant and the helpers in it, helpers distinct, at least
    /// `t` of them, and the lost participant not among them.
    fn check_repair(&self, ceremony: &KeygenCeremony, helpers: &[ParticipantId], target: &ParticipantId) -> OicResult<()> {
        if is_user_participant(target) || helpers.iter().any(is_user_participant) {
            return Err(OicError::scope("a user party's share is never repaired and a user party never helps repair: only the user holds it"));
        }
        self.validate_ceremony(ceremony)?;
        if !ceremony.participants.contains(target) || helpers.iter().any(|h| !ceremony.participants.contains(h)) {
            return Err(OicError::scope("the lost participant and every helper must be members of the key"));
        }
        let distinct: BTreeSet<&ParticipantId> = helpers.iter().collect();
        if distinct.len() != helpers.len() || distinct.contains(target) {
            return Err(OicError::invalid_request("helpers must be distinct and must not include the lost participant"));
        }
        if helpers.len() < ceremony.threshold as usize {
            return Err(OicError::invalid_request(format!("a repair needs at least t = {} helpers, got {}", ceremony.threshold, helpers.len())));
        }
        Ok(())
    }

    /// Repair step 1, run by each helper: splits this helper's share,
    /// weighted for the lost participant `target`, into one random delta per
    /// helper. Returns the deltas for the *other* helpers (secret: send each
    /// only to its helper, encrypted) and keeps its own for
    /// [`Self::repair_part2`].
    ///
    /// `ceremony` is the key as loaded (same id, epoch, committee, threshold
    /// and bindings), `helpers` lists at least `t` members including this one,
    /// and `target` is the member whose share is lost. Refusals: a `sw-user:`
    /// target or helper, a plan that fails the checks above, or this
    /// participant not a helper → `ScopeMismatch`/`InvalidRequest`; a loaded
    /// key that differs from `ceremony` → `ScopeMismatch`; no loaded key →
    /// `NotFound`; a ceremony already running for the key → `ResourceConflict`.
    pub fn repair_part1(&self, ceremony: &KeygenCeremony, helpers: &[ParticipantId], target: &ParticipantId) -> OicResult<BTreeMap<ParticipantId, Bytes>> {
        self.repair_part1_run(ceremony, helpers, target).map(|(deltas, _)| deltas)
    }

    /// [`Self::repair_part1`], also returning the [`CeremonyRun`] token of
    /// the run it started; keep it to abort exactly this run with
    /// [`Self::abort_repair`].
    pub fn repair_part1_run(
        &self,
        ceremony: &KeygenCeremony,
        helpers: &[ParticipantId],
        target: &ParticipantId,
    ) -> OicResult<(BTreeMap<ParticipantId, Bytes>, CeremonyRun)> {
        self.check_repair(ceremony, helpers, target)?;
        if !helpers.contains(&self.participant) {
            return Err(OicError::scope("this participant is not a helper of the repair"));
        }
        let share = {
            let keys = self.keys.lock();
            let k = keys.get(&ceremony.key_id).ok_or_else(|| not_found(format!("no share loaded for key {}", ceremony.key_id)))?;
            if !same_key(&k.descriptor, ceremony) {
                return Err(OicError::scope("the loaded key differs from the key named for repair"));
            }
            SecretShare::new(self.identifier, *k.key_package.signing_share(), empty_commitment()?)
        };
        let mut states = self.dkg.lock();
        if states.contains_key(&ceremony.key_id) {
            return Err(OicError::resource_conflict(format!("a ceremony for {} is already in progress", ceremony.key_id)));
        }
        let ids: Vec<Identifier> = helpers.iter().map(participant_identifier).collect::<OicResult<_>>()?;
        let target_id = participant_identifier(target)?;
        let mut deltas = {
            let mut guard = self.rng.lock();
            let mut rng: &mut (dyn rand_core::CryptoRngCore + Send) = &mut **guard;
            frost::keys::repairable::repair_share_step_1::<frost::Ed25519Sha512, _>(&ids, &share, &mut rng, target_id)
                .map_err(|e| frost_err("repair step 1", e))?
        };
        drop(share);
        let mut out = BTreeMap::new();
        let mut own = None;
        for (p, id) in helpers.iter().zip(&ids) {
            let mut delta = deltas.remove(id).ok_or_else(|| OicError::internal("repair produced no delta for a helper"))?;
            if *p == self.participant {
                own = Some(Zeroizing::new(delta.to_bytes()));
            } else {
                out.insert(p.clone(), Bytes(delta.to_bytes().to_vec()));
            }
            delta.zeroize();
        }
        let own_delta = own.ok_or_else(|| OicError::internal("repair produced no delta for this helper"))?;
        let run = self.new_run();
        states.insert(ceremony.key_id.clone(), DkgState::Repair(RepairHelper { ceremony: ceremony.clone(), helpers: helpers.to_vec(), run, own_delta }));
        Ok((out, run))
    }

    /// Repair step 2, run by each helper with the delta every other helper
    /// sent it: returns this helper's [`RepairContribution`] for the lost
    /// participant. Refuses a missing, extra or malformed delta
    /// (`InvalidRequest`); any failure ends this repair run.
    pub fn repair_part2(&self, key_id: &KeyId, deltas: &BTreeMap<ParticipantId, Bytes>) -> OicResult<RepairContribution> {
        self.repair_part2_checked(key_id, None, deltas)
    }

    /// [`Self::repair_part2`] for run `run` only (see [`Self::refresh_part2_run`]).
    pub fn repair_part2_run(&self, key_id: &KeyId, run: CeremonyRun, deltas: &BTreeMap<ParticipantId, Bytes>) -> OicResult<RepairContribution> {
        self.repair_part2_checked(key_id, Some(run), deltas)
    }

    fn repair_part2_checked(&self, key_id: &KeyId, expected: Option<CeremonyRun>, deltas: &BTreeMap<ParticipantId, Bytes>) -> OicResult<RepairContribution> {
        let state = {
            let mut states = self.dkg.lock();
            check_run(states.get(key_id), expected)?;
            let st = states.remove(key_id).ok_or_else(|| not_found(format!("no repair in progress for {key_id}")))?;
            if !matches!(st, DkgState::Repair(_)) {
                states.insert(key_id.clone(), st);
                return Err(OicError::invalid_request(format!("the ceremony for {key_id} is not a repair")));
            }
            st
        };
        let DkgState::Repair(state) = &state else {
            return Err(OicError::internal("unreachable repair state"));
        };
        let others: BTreeSet<&ParticipantId> = state.helpers.iter().filter(|h| **h != self.participant).collect();
        if deltas.keys().collect::<BTreeSet<_>>() != others {
            return Err(OicError::invalid_request("a repair needs exactly one delta from every other helper"));
        }
        // Wiped on drop, so an error return below wipes them too.
        let mut values = Zeroizing::new(vec![scalar(state.own_delta.as_slice())?]);
        for bytes in deltas.values() {
            values.push(scalar(bytes.as_slice())?);
        }
        let sigma = Zeroizing::new(frost::keys::repairable::repair_share_step_2(&values));
        drop(values);
        let (descriptor, public_key_package) = {
            let keys = self.keys.lock();
            let k = keys.get(key_id).ok_or_else(|| not_found(format!("no share loaded for key {key_id}")))?;
            if !same_key(&k.descriptor, &state.ceremony) {
                return Err(OicError::resource_conflict("the loaded key changed during the repair"));
            }
            (k.descriptor.clone(), Bytes(k.public_key_package.serialize().map_err(|e| frost_err("public key package", e))?))
        };
        Ok(RepairContribution { descriptor, public_key_package, sigma: Zeroizing::new(sigma.to_bytes()) })
    }

    /// Repair step 3, run by the lost participant (`target`, this instance)
    /// with one [`RepairContribution`] from every helper. Checks that all
    /// helpers report the same descriptor (equal to `ceremony`) and public
    /// key package (matching the descriptor's group key and committee), sums
    /// the sigmas, and accepts the result only if it matches this
    /// participant's verifying share in that package. Returns the share
    /// sealed under this instance's sealing key; it is **not** installed
    /// (load it with `load_share` once the helpers confirm).
    ///
    /// Refusals: a `sw-user:` target or helper, or this instance not the
    /// target → `ScopeMismatch`; a key already loaded here →
    /// `ResourceConflict`; contributions that are missing, extra, or
    /// disagree → `InvalidRequest`/`ScopeMismatch`; a result that does not
    /// match the verifying share (a helper sent a wrong value) → `ScopeMismatch`.
    pub fn repair_part3(
        &self,
        ceremony: &KeygenCeremony,
        helpers: &[ParticipantId],
        contributions: &BTreeMap<ParticipantId, RepairContribution>,
    ) -> OicResult<NewShare> {
        self.check_repair(ceremony, helpers, &self.participant)?;
        if self.keys.lock().contains_key(&ceremony.key_id) {
            return Err(OicError::resource_conflict("this instance already holds a share of the key; repair only a lost share"));
        }
        if contributions.keys().collect::<BTreeSet<_>>() != helpers.iter().collect::<BTreeSet<_>>() {
            return Err(OicError::invalid_request("a repair needs exactly one contribution from every helper"));
        }
        let first = contributions.values().next().ok_or_else(|| OicError::invalid_request("no repair contributions"))?;
        if contributions.values().any(|c| c.descriptor != first.descriptor || c.public_key_package != first.public_key_package) {
            return Err(OicError::scope("helpers report different keys"));
        }
        let descriptor = first.descriptor.clone();
        if !same_key(&descriptor, ceremony) || descriptor.backend_id != crate::BACKEND_ID || descriptor.scheme != SchemeId::Ed25519Pure {
            return Err(OicError::scope("helpers report a key other than the one named for repair"));
        }
        let pkp = PublicKeyPackage::deserialize(first.public_key_package.as_slice()).map_err(|e| frost_err("public key package", e))?;
        let vk = pkp.verifying_key().serialize().map_err(|e| frost_err("verifying key", e))?;
        if vk.as_slice() != descriptor.public_key.bytes.as_slice() {
            return Err(OicError::scope("public key package does not match the descriptor's group key"));
        }
        let ids: BTreeSet<Identifier> = descriptor.participants.iter().map(participant_identifier).collect::<OicResult<_>>()?;
        if pkp.verifying_shares().keys().copied().collect::<BTreeSet<_>>() != ids {
            return Err(OicError::scope("public key package does not list exactly the key's members"));
        }
        let expected = *pkp.verifying_shares().get(&self.identifier).ok_or_else(|| OicError::internal("own verifying share missing"))?;
        let mut sigmas = Zeroizing::new(Vec::with_capacity(helpers.len()));
        for c in contributions.values() {
            sigmas.push(scalar(c.sigma.as_slice())?);
        }
        let repaired = frost::keys::repairable::repair_share_step_3(&sigmas, self.identifier, &empty_commitment()?);
        drop(sigmas);
        let signing: SigningShare = *repaired.signing_share();
        drop(repaired);
        if VerifyingShare::from(signing) != expected {
            return Err(OicError::scope("the repaired share does not match this participant's verifying share; a helper sent a wrong value"));
        }
        let mut kp = KeyPackage::new(self.identifier, signing, expected, *pkp.verifying_key(), descriptor.threshold);
        let sealed = self.seal_share(&descriptor.key_id, descriptor.key_epoch, &self.participant, &kp, &pkp);
        kp.zeroize();
        Ok(NewShare { descriptor, sealed_share: sealed?, public_key_package: first.public_key_package.clone() })
    }
}

/// Development harness: refresh a key across in-process instances, one per
/// member of `ceremony` (the refreshed committee), routing round-1 packages
/// to everyone and each round-2 package only to its recipient. Requires all
/// members to report the same public key package, then loads every new
/// share (which retires the old one on each instance) and returns the new
/// descriptor with each member's sealed share. Members left out of
/// `ceremony` keep their old share until they erase it, and it no longer
/// combines with the new ones. In production signer-core runs the same
/// per-participant calls as a ceremony over `mpc.ceremony`.
///
/// On an error it calls `abort_refresh` with this call's run token on every
/// instance whose round 1 this call started, so none stays frozen or
/// refuses a retry; instances that refused round 1, and any other run
/// started for the key since (even of an identical ceremony), are left alone. It does not roll back: an instance that
/// already loaded the new epoch keeps it.
pub fn run_refresh(providers: &[&FrostEd25519Provider], ceremony: &KeygenCeremony) -> OicResult<DistributedKeyResult> {
    let mine: BTreeSet<&ParticipantId> = providers.iter().map(|p| &p.participant).collect();
    if mine != ceremony.participants.iter().collect() || providers.len() != ceremony.participants.len() {
        return Err(OicError::invalid_request("run_refresh needs exactly one provider per member of the refreshed committee"));
    }
    let mut started: Vec<(&FrostEd25519Provider, CeremonyRun)> = Vec::new();
    let result = refresh_rounds(providers, ceremony, &mut started);
    if result.is_err() {
        for (p, run) in started {
            p.abort_refresh(&ceremony.key_id, run);
        }
    }
    result
}

fn refresh_rounds<'a>(
    providers: &[&'a FrostEd25519Provider],
    ceremony: &KeygenCeremony,
    started: &mut Vec<(&'a FrostEd25519Provider, CeremonyRun)>,
) -> OicResult<DistributedKeyResult> {
    let mut round1 = BTreeMap::new();
    for p in providers {
        let (package, run) = p.refresh_part1_run(ceremony)?;
        started.push((p, run));
        round1.insert(p.participant.clone(), package);
    }
    let others = |me: &ParticipantId| -> BTreeMap<ParticipantId, Bytes> { round1.iter().filter(|(k, _)| *k != me).map(|(k, v)| (k.clone(), v.clone())).collect() };
    let mut inbox: BTreeMap<ParticipantId, BTreeMap<ParticipantId, Bytes>> = BTreeMap::new();
    let runs: Vec<CeremonyRun> = started.iter().map(|(_, r)| *r).collect();
    for (p, run) in providers.iter().zip(&runs) {
        for (to, pkg) in p.refresh_part2_run(&ceremony.key_id, *run, &others(&p.participant))? {
            inbox.entry(to).or_default().insert(p.participant.clone(), pkg);
        }
    }
    let mut shares = Vec::new();
    for (p, run) in providers.iter().zip(&runs) {
        let empty = BTreeMap::new();
        shares.push((p, p.refresh_part3_run(&ceremony.key_id, *run, &others(&p.participant), inbox.get(&p.participant).unwrap_or(&empty))?));
    }
    let (_, first) = shares.first().ok_or_else(|| OicError::invalid_request("no participants"))?;
    if shares.iter().any(|(_, s)| s.descriptor != first.descriptor || s.public_key_package != first.public_key_package) {
        return Err(OicError::internal("refresh participants derived different public key packages"));
    }
    let descriptor = first.descriptor.clone();
    let mut sealed_shares = Vec::new();
    for (p, share) in &shares {
        p.load_share(&descriptor, &p.participant, &share.sealed_share)?;
        sealed_shares.push((p.participant.clone(), share.sealed_share.clone()));
    }
    Ok(DistributedKeyResult { descriptor, sealed_shares })
}

/// Development harness: repair `target`'s lost share with the in-process
/// `helpers` (at least `t` members holding the key described by
/// `ceremony`). Routes each delta only to its helper and each contribution
/// only to the target, then loads the repaired share into `target` and
/// returns the descriptor and the sealed share. In production signer-core
/// runs the same calls as a ceremony over `mpc.ceremony`.
///
/// On an error it calls `abort_repair` with this call's run token on every
/// helper whose step 1 this call started, so none keeps its state and
/// refuses a retry; any other run for the key is left alone.
pub fn run_repair(helpers: &[&FrostEd25519Provider], target: &FrostEd25519Provider, ceremony: &KeygenCeremony) -> OicResult<(KeyDescriptor, Bytes)> {
    let ids: Vec<ParticipantId> = helpers.iter().map(|h| h.participant.clone()).collect();
    let mut started: Vec<(&FrostEd25519Provider, CeremonyRun)> = Vec::new();
    let result = repair_rounds(helpers, target, ceremony, &ids, &mut started);
    if result.is_err() {
        for (h, run) in started {
            h.abort_repair(&ceremony.key_id, run);
        }
    }
    result
}

fn repair_rounds<'a>(
    helpers: &[&'a FrostEd25519Provider],
    target: &FrostEd25519Provider,
    ceremony: &KeygenCeremony,
    ids: &[ParticipantId],
    started: &mut Vec<(&'a FrostEd25519Provider, CeremonyRun)>,
) -> OicResult<(KeyDescriptor, Bytes)> {
    let mut inbox: BTreeMap<ParticipantId, BTreeMap<ParticipantId, Bytes>> = BTreeMap::new();
    for h in helpers {
        let (deltas, run) = h.repair_part1_run(ceremony, ids, &target.participant)?;
        started.push((h, run));
        for (to, delta) in deltas {
            inbox.entry(to).or_default().insert(h.participant.clone(), delta);
        }
    }
    let mut contributions = BTreeMap::new();
    let runs: Vec<CeremonyRun> = started.iter().map(|(_, r)| *r).collect();
    for (h, run) in helpers.iter().zip(&runs) {
        let empty = BTreeMap::new();
        contributions.insert(h.participant.clone(), h.repair_part2_run(&ceremony.key_id, *run, inbox.get(&h.participant).unwrap_or(&empty))?);
    }
    let share = target.repair_part3(ceremony, ids, &contributions)?;
    target.load_share(&share.descriptor, &target.participant, &share.sealed_share)?;
    Ok((share.descriptor, share.sealed_share))
}
