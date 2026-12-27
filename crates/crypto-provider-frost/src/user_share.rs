//! # Super wallet user share for FROST (Ed25519 and BIP340)
//!
//! **Not audited; never use with real funds.** The ad-hoc key packages below
//! are new usage of FROST, outside the RFC 9591 analysis; a specialist
//! cryptography review by Naman (the named reviewer) of this module and the
//! exact `frost-ed25519` and `frost-secp256k1-tr` releases comes before any
//! funded use. That includes the sealed backup deal, which is a new
//! construction.
//!
//! This source is compiled into both FROST backends. `c` below is the
//! backend's curve id `crate::suite::CURVE_ID`: `"ed25519"` (Solana) or
//! `"secp256k1/bip340"` (Bitcoin Taproot). A user's key is
//! `X_u = A_u + X_net + tau_u*G`:
//!
//! * `a_u = H_c("SW/share/v1" || c || root_id || s)`, held only by the
//!   user ([`UserShareKey::derive`]); `A_u = a_u*G`.
//! * `x_net`, shared t-of-n among the validators with the existing FROST
//!   DKG ([`crate::run_dkg`]); `X_net` is the network key.
//! * `tau_u = H_c("SW/tweak/v1" || c || root_id)`, public.
//!
//! `H_c` is SHA-512 over `lp(tag) || lp(c) || lp(field)...`
//! ([`oic_crypto_provider::length_prefixed`]), reduced mod the group order.
//!
//! ## Signing: FROST unmodified on ad-hoc key packages
//!
//! The signing set is `S' = {user} ∪ T` with `|T| >= t` validators. Each
//! party `j` has a weight `w_j`: the user's is `a_u + tau_u`, validator `i`'s
//! is `lambda_i^T * (x_i + e_i)` (`lambda_i^T` its Lagrange coefficient at 0
//! in `T`, `e_i` its share of any per-user addend from a rotation). The
//! weights sum to the discrete log of `X_u`. Each party signs with the FROST
//! signing share `s'_j = w_j * (lambda'_j)^-1`, where `lambda'_j` is its FROST
//! Lagrange coefficient in `S'`, so `round2::sign` and `aggregate` from
//! the FROST crate run unchanged and produce a standard Ed25519 signature
//! under `X_u` (BIP340: under the even-Y, BIP341-tweaked output key of
//! `X_u`; see `crate::suite::adhoc_packages`). Every verifying share `W_j * (lambda'_j)^-1` is computed from
//! public points, so FROST cheater detection names a party that signs with
//! the wrong share. Before signing, each party checks that the public
//! weights add up to the registered address key.
//!
//! Neither side can sign alone: without the user party, validators refuse
//! the session (unless the user opted in to network delegation) and their
//! weights sum to `X_net`, not `X_u`; the user side refuses fewer than `t`
//! validators and its weight alone is `a_u + tau_u`.
//!
//! ## Call sequence
//!
//! 1. Validators run the network DKG and each calls
//!    [`crate::FrostProvider::set_identity_key`] plus
//!    [`crate::FrostProvider::set_peer_identity`] for every peer.
//! 2. The user derives [`ShareSecret`] (wallet signature or passkey PRF),
//!    then [`UserShareKey::derive`], and sends [`UserShareKey::register`]'s
//!    [`UserRegistration`] to every validator's
//!    [`crate::FrostProvider::register_user`], which returns the
//!    public [`UserKeyView`] (address key included).
//! 3. The user builds a [`FrostUserSigner`] from its key and the view.
//! 4. Per payload: each validator runs
//!    `CryptoProvider::start_user_signing_session`, the user runs
//!    [`FrostUserSigner::start_session`] with the payload's
//!    `(chain, account, nonce)` slot and operation id; round-1 messages go to every
//!    party; the coordinator builds the signing package from
//!    [`user_round1_commitments`] with [`crate::build_signing_package`]; each
//!    party answers round 2 with a share; a validator or the user aggregates.
//! 5. The coordinator keeps a [`CoSignRecord`] naming the validators that
//!    took part, each attested with its identity key.
//!
//! Rotation ([`UserShareKey::rotation_deal`]), opt-in network delegation
//! ([`UserShareKey::network_delegation_deal`]), opt-in company escrow
//! recovery with a delay the user can cancel ([`UserShareKey::escrow_deal`],
//! [`crate::FrostProvider::register_user_with_escrow`],
//! [`crate::FrostProvider::withdraw_escrow_consent`]), agent
//! capabilities ([`crate::FrostProvider::grant_agent_capability`],
//! [`crate::FrostProvider::change_agent_capability`]) and committee
//! changes ([`crate::FrostProvider::reshare_deal`] /
//! [`crate::FrostProvider::reshare_receive`]) are below. The test file
//! `tests/user_share.rs` runs each of them end to end.
//!
//! ## Recovery after losing the user's factor, without escrow
//!
//! At enrollment the user may enroll a backup factor (a second wallet or a
//! passkey PRF, [`UserShareKey::backup_deal`],
//! [`crate::FrostProvider::register_user_with_recovery`]) under an
//! [`ExitAuthority`]: `W` (the current share) is primary and rotates at once
//! or after its delay ([`crate::FrostProvider::accept_user_deal_at`]);
//! the backup acts only after a strictly longer delay, and `W` can cancel it
//! meanwhile. The client pre-deals `a_u - a_backup + m_b`: the mask `m_b`
//! comes from `a_backup`, so any `t` validators pooling their shares learn
//! only the masked value. The backup requests with a fresh proof of
//! knowledge over [`recover_statement`]
//! ([`crate::FrostProvider::request_backup_recovery`]); after the
//! delay it reveals `m_b`, and
//! [`crate::FrostProvider::complete_backup_recovery`] unseals the
//! shares, retires the old point and makes `A_backup` the user point. The
//! address does not change.
//!
//! ## Delivering dealt shares through a relay
//!
//! Not audited; never use with real funds. A relay that sees `t` plaintext
//! shares of a deal rebuilds the dealt secret, so a device that sends deals
//! through the API seals them first: [`UserDeal::seal`],
//! [`BackupDeal::seal`] and [`EscrowDeal::seal`] encrypt each share to its
//! validator's identity key (ECIES on Edwards25519, [`SEAL_CONTEXT`]),
//! bound to the validator, root id, deal kind and commitment. Validators
//! open their own share in
//! [`crate::FrostEd25519Provider::accept_sealed_user_deal_at`] and
//! [`crate::FrostEd25519Provider::register_user_with_sealed_recovery`].
//!
//! Verify: `cargo test -p oic-crypto-provider-frost-ed25519 --test user_share sealed`

use crate::{frost_err, not_found, participant_identifier, FrostProvider, SessionState};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
// Validator identity keys are Ed25519 on every signing curve, so sealing a
// share to one uses curve25519 directly, apart from the signing suite.
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar as IdentityScalar;
use frost::keys::{KeyPackage, PublicKeyPackage, SecretShare, SigningShare, VerifiableSecretSharingCommitment, VerifyingShare};
use frost::round1::{SigningCommitments, SigningNonces};
use frost::{Identifier, SigningKey, SigningPackage, VerifyingKey};
use crate::suite::{self, frost, is_identity, mul_base, point_bytes, point_from_bytes, scalar_bytes, scalar_from_bytes, Point, PointBytes, Scalar};
pub use crate::suite::user_helpers::*;
use oic_canonical_encoding::{canonical_bytes, from_canonical_bytes, sha256};
use oic_crypto_provider::*;
use oic_domain_types::*;
use parking_lot::Mutex;
use rand_core::CryptoRngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use zeroize::{Zeroize, Zeroizing};

/// Curve id `c` in the derivations, and the user-session protocol version.
pub use crate::suite::{CURVE_ID, USER_PROTOCOL_VERSION};
/// Context of a rotation authorization.
pub const ROTATE_CONTEXT: &str = "SW/rotate/v1";
/// Context of an opt-in network delegation authorization.
pub const DELEGATE_NETWORK_CONTEXT: &str = "SW/delegate-network/v1";
/// Context of a validator's round-1 co-sign attestation.
pub const CO_SIGN_CONTEXT: &str = "SW/co-sign/v1";
/// Context of the company escrow enrollment statements.
pub const ESCROW_CONTEXT: &str = "SW/escrow/v1";
/// Context of an escrow holder's recovery request.
pub const ESCROW_REQUEST_CONTEXT: &str = "SW/escrow-request/v1";
/// Context of a user's cancellation of a pending escrow recovery.
pub const ESCROW_CANCEL_CONTEXT: &str = "SW/escrow-cancel/v1";
/// Context of a user's withdrawal of its company escrow consent.
pub const ESCROW_WITHDRAW_CONTEXT: &str = "SW/escrow-withdraw/v1";
/// Context of the primary's (`W`'s) cancellation of a pending backup recovery.
pub const BACKUP_CANCEL_CONTEXT: &str = "SW/backup-cancel/v1";
/// Context of the current share's cancellation of a held primary rotation.
pub const ROTATION_CANCEL_CONTEXT: &str = "SW/rotation-cancel/v1";
/// Context of the current share's binding of a new approval passkey.
pub const APPROVAL_PASSKEY_CONTEXT: &str = "SW/approval-passkey/v1";

// ---------------------------------------------------------------------------
// Scalar and point helpers (public data travels as 32-byte encodings)
// ---------------------------------------------------------------------------

fn hash_to_scalar(tag: &str, fields: &[&[u8]]) -> Scalar {
    let mut all: Vec<&[u8]> = vec![tag.as_bytes(), CURVE_ID.as_bytes()];
    all.extend_from_slice(fields);
    let mut input = Zeroizing::new(length_prefixed(&all));
    let wide: [u8; 64] = Sha512::digest(input.as_slice()).into();
    input.zeroize();
    suite::scalar_from_wide(&wide)
}

fn id_scalar(id: &Identifier) -> OicResult<Scalar> {
    scalar_from_bytes(&id.serialize())
}

/// Lagrange coefficient at 0 of `me` within `set`.
fn lagrange_at_zero(set: &BTreeSet<Identifier>, me: &Identifier) -> OicResult<Scalar> {
    let xj = id_scalar(me)?;
    let (mut num, mut den) = (Scalar::ONE, Scalar::ONE);
    for k in set {
        if k == me {
            continue;
        }
        let xk = id_scalar(k)?;
        num *= xk;
        den *= xk - xj;
    }
    if den == Scalar::ZERO {
        return Err(OicError::invalid_request("duplicate identifiers in a signing set"));
    }
    Ok(num * suite::invert(&den))
}

fn public_tweak(root_id: &RootId) -> OicResult<Scalar> {
    let tau = hash_to_scalar(TWEAK_TAG, &[root_id.as_bytes()]);
    if tau == Scalar::ZERO {
        return Err(OicError::invalid_request("public tweak is zero for this root id"));
    }
    Ok(tau)
}

/// The public tweak `tau_u = H_c("SW/tweak/v1" || c || root_id)` as
/// its 32-byte scalar encoding (little-endian for Ed25519, big-endian for BIP340).
///
/// Use: golden vectors and independent re-implementations check their
/// derivation against it (`tests/golden-vectors/vectors/super-wallet.json`).
/// Refuses the (negligible) zero tweak with `InvalidRequest`.
pub fn public_tweak_bytes(root_id: &RootId) -> OicResult<[u8; 32]> {
    Ok(scalar_bytes(&public_tweak(root_id)?))
}

/// `tau_u * G` for `root_id` (public), as 32 bytes.
pub fn public_tweak_point(root_id: &RootId) -> OicResult<PointBytes> {
    Ok(point_bytes(&mul_base(&public_tweak(root_id)?)))
}

fn verify_user_signature(point: &[u8], statement: &[u8], signature: &[u8]) -> OicResult<()> {
    let vk = VerifyingKey::deserialize(point).map_err(|e| frost_err("user point", e))?;
    let sig = frost::Signature::deserialize(signature).map_err(|e| OicError::invalid_signature(format!("user signature: {e}")))?;
    vk.verify(statement, &sig).map_err(|_| OicError::invalid_signature("user signature does not verify under the user point"))
}

fn vss_coefficients(commitment: &[u8]) -> OicResult<(VerifiableSecretSharingCommitment, Vec<Vec<u8>>)> {
    let c = VerifiableSecretSharingCommitment::deserialize_whole(commitment).map_err(|e| frost_err("share commitment", e))?;
    let coeffs = c.serialize().map_err(|e| frost_err("share commitment", e))?;
    Ok((c, coeffs))
}

/// Coefficient-wise sum of two VSS commitments of equal degree.
fn add_commitments(a: &[u8], b: &[u8]) -> OicResult<Bytes> {
    let (_, ac) = vss_coefficients(a)?;
    let (_, bc) = vss_coefficients(b)?;
    if ac.len() != bc.len() {
        return Err(OicError::invalid_request("share commitments have different thresholds"));
    }
    let mut out = Vec::with_capacity(ac.len() * 32);
    for (x, y) in ac.iter().zip(&bc) {
        out.extend_from_slice(&point_bytes(&(point_from_bytes(x)? + point_from_bytes(y)?)));
    }
    Ok(Bytes(out))
}

fn committee_ids(committee: &[ParticipantId]) -> OicResult<BTreeMap<ParticipantId, Identifier>> {
    committee.iter().map(|p| participant_identifier(p).map(|i| (p.clone(), i))).collect()
}

/// Each committee member's 32-byte share of one dealt secret.
type DealtShares = BTreeMap<ParticipantId, Zeroizing<[u8; 32]>>;
/// Picks one dealer's commitment and this member's sub-share.
type PickShare<'a> = &'a dyn Fn(&ReshareDeal) -> OicResult<(Bytes, Zeroizing<[u8; 32]>)>;

/// Split `secret` t-of-n over `committee` with FROST's `split`; returns the
/// whole commitment and each member's share.
fn deal<R: CryptoRngCore + ?Sized>(
    secret: &Scalar,
    committee: &[ParticipantId],
    threshold: u16,
    rng: &mut R,
) -> OicResult<(Bytes, DealtShares)> {
    let ids = committee_ids(committee)?;
    let list: Vec<Identifier> = committee.iter().map(|p| ids[p]).collect();
    let key = SigningKey::deserialize(&scalar_bytes(secret)).map_err(|e| frost_err("dealt secret", e))?;
    let mut r = rng;
    let (shares, _) = frost::keys::split(&key, committee.len() as u16, threshold, frost::keys::IdentifierList::Custom(&list), &mut r)
        .map_err(|e| frost_err("split", e))?;
    let mut commitment = None;
    let mut out = BTreeMap::new();
    for p in committee {
        let s = shares.get(&ids[p]).ok_or_else(|| OicError::internal("split omitted a share"))?;
        commitment = Some(s.commitment().serialize_whole().map_err(|e| frost_err("share commitment", e))?);
        let bytes: [u8; 32] = s.signing_share().serialize().try_into().map_err(|_| OicError::internal("share is not 32 bytes"))?;
        out.insert(p.clone(), Zeroizing::new(bytes));
    }
    Ok((Bytes(commitment.ok_or_else(|| OicError::invalid_request("empty committee"))?), out))
}

/// Check a dealt share against its commitment; returns the share scalar.
fn check_dealt_share(me: Identifier, share: &[u8], commitment: &VerifiableSecretSharingCommitment) -> OicResult<Scalar> {
    let signing = SigningShare::deserialize(share).map_err(|e| frost_err("dealt share", e))?;
    SecretShare::new(me, signing, commitment.clone())
        .verify()
        .map_err(|_| OicError::scope("dealt share does not match the dealer's commitment"))?;
    scalar_from_bytes(share)
}

// ---------------------------------------------------------------------------
// Share secret sources, derivation, registration
// ---------------------------------------------------------------------------

/// The user's Ed25519 share `a_u`. Zeroized on drop; `Debug` is redacted.
///
/// Use: [`UserShareKey::derive`] from the root id and the [`ShareSecret`],
/// then [`UserShareKey::register`] with every validator. Keep it on the
/// user's device (or the agent under an [`AgentCapability`]); never give it
/// to the validators except through the opt-in
/// [`UserShareKey::network_delegation_deal`].
pub struct UserShareKey {
    a: Scalar,
}

impl Drop for UserShareKey {
    fn drop(&mut self) {
        self.a.zeroize();
    }
}

impl fmt::Debug for UserShareKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UserShareKey([REDACTED])")
    }
}

impl UserShareKey {
    /// `a_u = H_c("SW/share/v1" || c || root_id || s)`; refuses a zero result.
    pub fn derive(root_id: &RootId, secret: &ShareSecret) -> OicResult<UserShareKey> {
        let a = hash_to_scalar(SHARE_TAG, &[root_id.as_bytes(), secret.as_bytes()]);
        if a == Scalar::ZERO {
            return Err(OicError::invalid_request("derived user share is zero"));
        }
        Ok(UserShareKey { a })
    }

    /// The user's own `a_u` as its 32-byte scalar encoding (little-endian
    /// for Ed25519, big-endian for BIP340),
    /// wiped on drop.
    ///
    /// Use: only on the user's side, for a golden vector of the derivation
    /// or for the user's own backup. It is the user half of the wallet key:
    /// never send it to a validator (delegation goes through
    /// [`UserShareKey::network_delegation_deal`]).
    pub fn secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(scalar_bytes(&self.a))
    }

    /// `A_u = a_u*G`, 32 bytes.
    pub fn user_point(&self) -> PointBytes {
        point_bytes(&mul_base(&self.a))
    }

    fn signing_key(&self) -> OicResult<SigningKey> {
        SigningKey::deserialize(&scalar_bytes(&self.a)).map_err(|e| frost_err("user share", e))
    }

    fn sign<R: CryptoRngCore + ?Sized>(&self, statement: &[u8], rng: &mut R) -> OicResult<Bytes> {
        let sig = self.signing_key()?.sign(rng, statement);
        Ok(Bytes(sig.serialize().map_err(|e| frost_err("signature", e))?))
    }

    /// The registration: `A_u` plus a Schnorr proof of knowledge of `a_u`
    /// (an Ed25519 or BIP340 signature by `a_u`) over
    /// `lp("SW/register/v1") || lp(c) || lp(root_id) || lp(A_u)`.
    /// The proof stops a rogue point such as `A_u = Y - X_net - tau_u*G`,
    /// whose discrete log the registrant does not know.
    pub fn register<R: CryptoRngCore + ?Sized>(&self, root_id: &RootId, rng: &mut R) -> OicResult<UserRegistration> {
        let point = self.user_point();
        let proof = self.sign(&registration_statement(root_id, &point), rng)?;
        Ok(UserRegistration { root_id: *root_id, user_point: Bytes(point.to_vec()), proof })
    }

    /// Sign an [`AgentCapability`] for
    /// [`crate::FrostProvider::grant_agent_capability`].
    pub fn sign_agent_capability<R: CryptoRngCore + ?Sized>(&self, root_id: &RootId, capability: &AgentCapability, rng: &mut R) -> OicResult<Bytes> {
        self.sign(&capability.statement(root_id), rng)
    }

    /// A uniformly random share, for an escrow holder's key
    /// ([`UserShareKey::escrow_deal`]). User shares come from
    /// [`UserShareKey::derive`].
    pub fn generate<R: CryptoRngCore + ?Sized>(rng: &mut R) -> UserShareKey {
        loop {
            let mut wide = Zeroizing::new([0u8; 64]);
            rng.fill_bytes(wide.as_mut_slice());
            let a = suite::scalar_from_wide(&wide);
            if a != Scalar::ZERO {
                return UserShareKey { a };
            }
        }
    }

    /// Company escrow opt-in, at enrollment only. `self` is the user's new
    /// share `a_u`; `escrow` is the escrow holder's share `a_esc` (from
    /// [`UserShareKey::generate`], kept by the holder). Deals
    /// `a_u - a_esc` t-of-n to the network `committee` with FROST `split`,
    /// signs the holder's proof of `A_esc` with `escrow` and the user's
    /// consent with `self`. Send [`EscrowDeal::public`] plus each validator's
    /// own share, with the user's [`UserRegistration`], to
    /// [`crate::FrostProvider::register_user_with_escrow`] instead of
    /// `register_user`. Validators hold the dealt shares apart from the
    /// signing key until a recovery completes. Refuses a consent that fails
    /// [`EscrowConsent::check`] and `escrow == self`.
    pub fn escrow_deal<R: CryptoRngCore + ?Sized>(
        &self,
        escrow: &UserShareKey,
        root_id: &RootId,
        consent: &EscrowConsent,
        committee: &[ParticipantId],
        threshold: u16,
        rng: &mut R,
    ) -> OicResult<EscrowDeal> {
        check_recovery_factor(RecoveryFactor::CompanyEscrow, Some(consent))?;
        let mut d = self.a - escrow.a;
        if d == Scalar::ZERO {
            return Err(OicError::invalid_request("the escrow share equals the user share"));
        }
        let dealt = deal(&d, committee, threshold, rng);
        d.zeroize();
        let (commitment, shares) = dealt?;
        let escrow_point = Bytes(escrow.user_point().to_vec());
        let holder_proof = escrow.sign(&escrow_holder_statement(root_id, &escrow_point, consent), rng)?;
        let authorization = self.sign(&escrow_user_statement(root_id, &escrow_point, consent, &commitment), rng)?;
        Ok(EscrowDeal {
            public: EscrowEnrollment { root_id: *root_id, consent: consent.clone(), escrow_point, holder_proof, commitment, authorization },
            shares,
        })
    }

    /// The escrow holder's recovery request for the next attempt in `view`
    /// (signed with `a_esc`), for
    /// [`crate::FrostProvider::request_escrow_recovery`]. Refuses a
    /// view without escrow.
    pub fn sign_escrow_request<R: CryptoRngCore + ?Sized>(&self, view: &UserKeyView, rng: &mut R) -> OicResult<Bytes> {
        let e = view.escrow.as_ref().ok_or_else(|| OicError::policy_denied("this user did not opt in to escrow recovery"))?;
        self.sign(&escrow_attempt_statement(ESCROW_REQUEST_CONTEXT, &view.root_id, &e.escrow_point, e.next_attempt), rng)
    }

    /// The user's cancellation of the pending recovery in `view` (signed with
    /// the current share), for
    /// [`crate::FrostProvider::cancel_escrow_recovery`]. Refuses a
    /// view with no pending recovery.
    pub fn sign_escrow_cancel<R: CryptoRngCore + ?Sized>(&self, view: &UserKeyView, rng: &mut R) -> OicResult<Bytes> {
        let e = view.escrow.as_ref().ok_or_else(|| OicError::policy_denied("this user did not opt in to escrow recovery"))?;
        let pending = e.pending.ok_or_else(|| not_found("no escrow recovery is pending"))?;
        self.sign(&escrow_attempt_statement(ESCROW_CANCEL_CONTEXT, &view.root_id, &e.escrow_point, pending.attempt), rng)
    }

    /// The user's withdrawal of its company escrow consent (signed with the
    /// current share), for
    /// [`crate::FrostProvider::withdraw_escrow_consent`]. The
    /// statement binds the escrow point and the current user point. Refuses
    /// a view without escrow.
    pub fn sign_escrow_withdrawal<R: CryptoRngCore + ?Sized>(&self, view: &UserKeyView, rng: &mut R) -> OicResult<Bytes> {
        let e = view.escrow.as_ref().ok_or_else(|| OicError::policy_denied("this user did not opt in to escrow recovery"))?;
        self.sign(&escrow_withdraw_statement(&view.root_id, &e.escrow_point, &view.user_point), rng)
    }

    /// The mask `m_b = H_c("SW/backup-mask/v1" || c || root_id || a_backup)`
    /// that seals a backup deal; `self` is the backup share.
    fn backup_mask(&self, root_id: &RootId) -> OicResult<Scalar> {
        let mut a = scalar_bytes(&self.a);
        let m = hash_to_scalar(BACKUP_MASK_TAG, &[root_id.as_bytes(), &a]);
        a.zeroize();
        if m == Scalar::ZERO {
            return Err(OicError::invalid_request("backup mask is zero"));
        }
        Ok(m)
    }

    /// Backup factor enrollment (no company escrow needed), at enrollment
    /// only. `self` is the user's new share `a_u`; `backup` is `a_backup`,
    /// derived with [`UserShareKey::derive`] under the same root id from the
    /// backup factor's [`ShareSecret`] (a second wallet's signatures of its
    /// own `M(W2)`, or a second passkey's PRF output for [`prf_salt`]);
    /// `factor` names which, and must pass [`check_recovery_factor`] without
    /// escrow (so only [`RecoveryFactor::SecondWallet`] or
    /// [`RecoveryFactor::PasskeyPrf`]). `exit` sets the exit authority order:
    /// `W` (the current share) is primary, the backup acts only after the
    /// strictly longer backup delay, and `W` can cancel it meanwhile
    /// ([`ExitAuthority::check`]).
    ///
    /// Deals the sealed rotation `a_u - a_backup + m_b` t-of-n to the
    /// network `committee` with FROST `split`, where the mask `m_b` comes
    /// from `a_backup` and only `M_b = m_b*G` is published. Any `t`
    /// validators together learn only the masked value, never
    /// `a_u - a_backup`, so the quorum (or the company plus the quorum)
    /// cannot rebuild the backup share or activate it. Also signs the
    /// backup's proof of knowledge of `a_backup` (context
    /// [`BACKUP_CONTEXT`]) and the user's authorization of the factor, the
    /// exit authority and the commitment with `a_u`.
    ///
    /// Send [`BackupDeal::public`] plus each validator's own share, with the
    /// user's [`UserRegistration`], to
    /// [`crate::FrostProvider::register_user_with_recovery`]. Then
    /// forget `backup`: the backup factor rebuilds it at recovery time with
    /// [`UserShareKey::sign_backup_request`] and
    /// [`UserShareKey::backup_unseal_mask`]. Refuses another factor kind
    /// (`PolicyDenied`), a backup delay that is not strictly longer than the
    /// primary delay and `backup == self` (`InvalidRequest`).
    #[allow(clippy::too_many_arguments)]
    pub fn backup_deal<R: CryptoRngCore + ?Sized>(
        &self,
        backup: &UserShareKey,
        factor: RecoveryFactor,
        exit: &ExitAuthority,
        root_id: &RootId,
        committee: &[ParticipantId],
        threshold: u16,
        rng: &mut R,
    ) -> OicResult<BackupDeal> {
        check_recovery_factor(factor, None)?;
        exit.check()?;
        if self.a == backup.a {
            return Err(OicError::invalid_request("the backup share equals the user share; use a different backup factor"));
        }
        let mut m = backup.backup_mask(root_id)?;
        let mask_point = Bytes(point_bytes(&mul_base(&m)).to_vec());
        let mut sealed = self.a - backup.a + m;
        m.zeroize();
        let dealt = deal(&sealed, committee, threshold, rng);
        sealed.zeroize();
        let (commitment, shares) = dealt?;
        let backup_point = Bytes(backup.user_point().to_vec());
        let backup_proof = backup.sign(&backup_factor_statement(root_id, factor, &backup_point, &mask_point), rng)?;
        let authorization = self.sign(&backup_user_statement(root_id, factor, exit, &backup_point, &mask_point, &commitment), rng)?;
        Ok(BackupDeal {
            public: BackupEnrollment { root_id: *root_id, factor, exit: *exit, backup_point, mask_point, backup_proof, commitment, authorization },
            shares,
        })
    }

    /// Recovery after losing the user's factor, step 1: `self` is
    /// `a_backup`, rebuilt from the backup factor. Signs the fresh proof of
    /// knowledge [`recover_statement`] (context [`RECOVER_CONTEXT`], bound to
    /// the root id, the network key, the backup point, the current user
    /// point, the sealed deal's commitment and the view's `next_attempt`),
    /// for [`crate::FrostProvider::request_backup_recovery`], which
    /// starts the backup delay. Refuses a view with no enrolled backup
    /// (`PolicyDenied`) and a key that is not the enrolled backup
    /// (`ScopeMismatch`).
    pub fn sign_backup_request<R: CryptoRngCore + ?Sized>(&self, view: &UserKeyView, rng: &mut R) -> OicResult<Bytes> {
        let b = self.enrolled_backup(view)?;
        self.sign(&recover_statement(&view.root_id, &view.network_key_id, &b.backup_point, &view.user_point, &b.commitment, b.next_attempt), rng)
    }

    /// Recovery step 2, after the backup delay: the mask `m_b` that unseals
    /// the pre-dealt shares (`self` is `a_backup`), for
    /// [`crate::FrostProvider::complete_backup_recovery`]. It is
    /// revealed only at completion, so a cancelled request leaves the seal
    /// closed. Send it to every validator over an encrypted channel. Same
    /// refusals as [`UserShareKey::sign_backup_request`].
    pub fn backup_unseal_mask(&self, view: &UserKeyView) -> OicResult<Zeroizing<[u8; 32]>> {
        self.enrolled_backup(view)?;
        let mut m = self.backup_mask(&view.root_id)?;
        let out = Zeroizing::new(scalar_bytes(&m));
        m.zeroize();
        Ok(out)
    }

    fn enrolled_backup<'v>(&self, view: &'v UserKeyView) -> OicResult<&'v BackupView> {
        let b = view.backup.as_ref().ok_or_else(|| OicError::policy_denied("no backup factor is enrolled for this user"))?;
        if self.user_point().as_slice() != b.backup_point.as_slice() {
            return Err(OicError::scope("this share is not the enrolled backup factor"));
        }
        Ok(b)
    }

    /// The primary's cancellation of the pending backup recovery in `view`
    /// (`self` is the current user share, `W`'s key), for
    /// [`crate::FrostProvider::cancel_backup_recovery`]. Refuses a
    /// view with no backup (`PolicyDenied`) or nothing pending (`NotFound`).
    pub fn sign_backup_cancel<R: CryptoRngCore + ?Sized>(&self, view: &UserKeyView, rng: &mut R) -> OicResult<Bytes> {
        let b = view.backup.as_ref().ok_or_else(|| OicError::policy_denied("no backup factor is enrolled for this user"))?;
        let pending = b.pending.ok_or_else(|| not_found("no backup recovery is pending"))?;
        self.sign(&backup_cancel_statement(&view.root_id, &b.backup_point, pending.attempt), rng)
    }

    /// Lower or revoke the agent capability in `view` with the backup
    /// factor (`self` is `a_backup`, which the agent does not hold), for
    /// [`crate::FrostProvider::change_agent_capability`]. Signs
    /// [`AgentCapabilityChange::statement`] over the current capability, so
    /// the signature is good for this one change. Refuses a view with no
    /// enrolled backup (`PolicyDenied`) or no agent capability (`NotFound`).
    pub fn sign_agent_change<R: CryptoRngCore + ?Sized>(&self, view: &UserKeyView, change: &AgentCapabilityChange, rng: &mut R) -> OicResult<Bytes> {
        let b = view.backup.as_ref().ok_or_else(|| OicError::policy_denied("no backup factor is enrolled for this user"))?;
        let agent = view.agent.as_ref().ok_or_else(|| not_found("no agent capability is in force"))?;
        self.sign(&change.statement(&view.root_id, b.backup_point.as_slice(), &agent.capability), rng)
    }

    /// Cancel the primary rotation `view` shows as pending (not audited;
    /// never use with real funds). `self` is the current user share, the
    /// one the rotation would retire; the signature covers
    /// [`rotation_cancel_statement`] for this root id, network key, current
    /// user point and the pending rotation's new point and `ready_at`, so it
    /// cancels only that rotation. Send it to every validator's
    /// [`crate::FrostEd25519Provider::cancel_user_rotation`] (over the API:
    /// `POST /v1/users/{root}/rotations/cancel`). Refuses a view with no
    /// pending rotation (`NotFound`).
    ///
    /// Verify: `cargo test -p oic-crypto-provider-frost-ed25519 --test user_share rotation_cancel`
    pub fn sign_rotation_cancel<R: CryptoRngCore + ?Sized>(&self, view: &UserKeyView, rng: &mut R) -> OicResult<Bytes> {
        let p = view.pending_rotation.as_ref().ok_or_else(|| not_found("no primary rotation is pending"))?;
        self.sign(&rotation_cancel_statement(&view.root_id, &view.network_key_id, &view.user_point, &p.new_user_point, p.ready_at), rng)
    }

    /// The current share's binding of a new approval passkey (not audited;
    /// never use with real funds): a signature over
    /// [`approval_passkey_statement`] for this root id, the current user
    /// point and the passkey's SEC1 public key. A host that gates user
    /// sessions on an approval passkey checks it with
    /// [`verify_approval_passkey`] before replacing the passkey, for example
    /// after a recovery that lost the old one (`POST /v1/users/{root}/passkeys`).
    ///
    /// Verify: `cargo test -p oic-crypto-provider-frost-ed25519 --test user_share approval_passkey`
    pub fn sign_approval_passkey<R: CryptoRngCore + ?Sized>(&self, view: &UserKeyView, passkey_sec1: &[u8], rng: &mut R) -> OicResult<Bytes> {
        self.sign(&approval_passkey_statement(&view.root_id, &view.user_point, passkey_sec1), rng)
    }

    /// Rotation from this share (`a_old`) to `new` (`a_new`), keeping the
    /// address: deals `d = a_old - a_new` t-of-n to `view.committee` with
    /// FROST `split`, registers `new` with a fresh proof, and authorizes both
    /// with a signature by `a_old`. Send [`UserDeal::public`] to every
    /// validator and each validator only its own entry of
    /// [`UserDeal::shares`], over an encrypted channel; each calls
    /// [`crate::FrostProvider::accept_user_deal`]. Then build a new
    /// [`FrostUserSigner`] from `new` and the returned view. Refuses
    /// `new == self` and users in network delegation. This call needs the
    /// current share; to recover after losing it, use the backup dealt at
    /// enrollment ([`UserShareKey::backup_deal`],
    /// [`UserShareKey::backup_activation`]). Validators refuse a rotation to
    /// the enrolled backup point, so the backup stays a separate factor.
    pub fn rotation_deal<R: CryptoRngCore + ?Sized>(&self, new: &UserShareKey, view: &UserKeyView, rng: &mut R) -> OicResult<UserDeal> {
        if view.network_delegated {
            return Err(OicError::unsupported("rotation of a network-delegated user is not supported"));
        }
        let mut d = self.a - new.a;
        if d == Scalar::ZERO {
            return Err(OicError::invalid_request("the new share equals the old share"));
        }
        let dealt = deal(&d, &view.committee, view.threshold, rng);
        d.zeroize();
        let (commitment, shares) = dealt?;
        let registration = new.register(&view.root_id, rng)?;
        let kind = UserDealKind::Rotation { new_registration: registration };
        let authorization = self.sign(&deal_statement(&view.root_id, &kind, &commitment), rng)?;
        Ok(UserDeal { public: UserDealPublic { root_id: view.root_id, kind, commitment, authorization }, shares })
    }

    /// Opt-in network delegation: deals `a_u` t-of-n to `view.committee`, so
    /// the validators can then sign for `X_u` without the user (the
    /// quorum-trust model). Delivered and accepted like
    /// [`UserShareKey::rotation_deal`]. It cannot be undone except by moving
    /// funds; only call it on an explicit user choice.
    pub fn network_delegation_deal<R: CryptoRngCore + ?Sized>(&self, view: &UserKeyView, rng: &mut R) -> OicResult<UserDeal> {
        if view.network_delegated {
            return Err(OicError::resource_conflict("network delegation is already active"));
        }
        let (commitment, shares) = deal(&self.a, &view.committee, view.threshold, rng)?;
        let kind = UserDealKind::NetworkDelegation;
        let authorization = self.sign(&deal_statement(&view.root_id, &kind, &commitment), rng)?;
        Ok(UserDeal { public: UserDealPublic { root_id: view.root_id, kind, commitment, authorization }, shares })
    }
}

fn registration_statement(root_id: &RootId, point: &[u8]) -> Vec<u8> {
    length_prefixed(&[REGISTER_CONTEXT.as_bytes(), CURVE_ID.as_bytes(), root_id.as_bytes(), point])
}

/// A user's registration of `A_u`: see [`UserShareKey::register`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserRegistration {
    /// Super wallet root id the point is registered for.
    pub root_id: RootId,
    /// `A_u` in the suite's point encoding (32 bytes for Ed25519, 33-byte
    /// compressed SEC1 for BIP340).
    pub user_point: Bytes,
    /// Ed25519 or BIP340 signature by `a_u` over the registration statement, 64 bytes.
    pub proof: Bytes,
}

impl UserRegistration {
    /// Check the proof of knowledge. Refuses (`InvalidSignature` or
    /// `InvalidRequest`) a point that is not a valid prime-order point, or a
    /// proof that does not verify for this root id and point.
    pub fn verify(&self) -> OicResult<()> {
        point_from_bytes(self.user_point.as_slice())?;
        verify_user_signature(self.user_point.as_slice(), &registration_statement(&self.root_id, self.user_point.as_slice()), self.proof.as_slice())
    }
}

/// What a [`UserDeal`] does.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum UserDealKind {
    /// Rotation to the registered new point; the dealt secret is `a_old - a_new`.
    Rotation { new_registration: UserRegistration },
    /// Opt-in network delegation; the dealt secret is `a_u`.
    NetworkDelegation,
}

fn deal_statement(root_id: &RootId, kind: &UserDealKind, commitment: &Bytes) -> Vec<u8> {
    match kind {
        UserDealKind::Rotation { new_registration } => length_prefixed(&[
            ROTATE_CONTEXT.as_bytes(),
            CURVE_ID.as_bytes(),
            root_id.as_bytes(),
            new_registration.user_point.as_slice(),
            commitment.as_slice(),
        ]),
        UserDealKind::NetworkDelegation => {
            length_prefixed(&[DELEGATE_NETWORK_CONTEXT.as_bytes(), CURVE_ID.as_bytes(), root_id.as_bytes(), commitment.as_slice()])
        }
    }
}

fn escrow_holder_statement(root_id: &RootId, escrow_point: &Bytes, consent: &EscrowConsent) -> Vec<u8> {
    let delay = consent.delay_seconds.to_be_bytes();
    length_prefixed(&[ESCROW_CONTEXT.as_bytes(), b"holder", CURVE_ID.as_bytes(), root_id.as_bytes(), escrow_point.as_slice(), consent.holder.as_bytes(), &delay])
}

fn escrow_user_statement(root_id: &RootId, escrow_point: &Bytes, consent: &EscrowConsent, commitment: &Bytes) -> Vec<u8> {
    let delay = consent.delay_seconds.to_be_bytes();
    length_prefixed(&[
        ESCROW_CONTEXT.as_bytes(),
        b"user",
        CURVE_ID.as_bytes(),
        root_id.as_bytes(),
        escrow_point.as_slice(),
        consent.holder.as_bytes(),
        &delay,
        commitment.as_slice(),
    ])
}

fn escrow_attempt_statement(context: &str, root_id: &RootId, escrow_point: &Bytes, attempt: u64) -> Vec<u8> {
    let attempt = attempt.to_be_bytes();
    length_prefixed(&[context.as_bytes(), CURVE_ID.as_bytes(), root_id.as_bytes(), escrow_point.as_slice(), &attempt])
}

fn escrow_withdraw_statement(root_id: &RootId, escrow_point: &Bytes, user_point: &Bytes) -> Vec<u8> {
    length_prefixed(&[ESCROW_WITHDRAW_CONTEXT.as_bytes(), CURVE_ID.as_bytes(), root_id.as_bytes(), escrow_point.as_slice(), user_point.as_slice()])
}

fn backup_factor_statement(root_id: &RootId, factor: RecoveryFactor, backup_point: &Bytes, mask_point: &Bytes) -> Vec<u8> {
    length_prefixed(&[
        BACKUP_CONTEXT.as_bytes(),
        b"backup",
        CURVE_ID.as_bytes(),
        root_id.as_bytes(),
        factor.as_str().as_bytes(),
        backup_point.as_slice(),
        mask_point.as_slice(),
    ])
}

fn backup_user_statement(root_id: &RootId, factor: RecoveryFactor, exit: &ExitAuthority, backup_point: &Bytes, mask_point: &Bytes, commitment: &Bytes) -> Vec<u8> {
    let primary = exit.primary_delay_seconds.to_be_bytes();
    let backup = exit.backup_delay_seconds.to_be_bytes();
    length_prefixed(&[
        BACKUP_CONTEXT.as_bytes(),
        b"user",
        CURVE_ID.as_bytes(),
        root_id.as_bytes(),
        factor.as_str().as_bytes(),
        &primary,
        &backup,
        backup_point.as_slice(),
        mask_point.as_slice(),
        commitment.as_slice(),
    ])
}

fn backup_cancel_statement(root_id: &RootId, backup_point: &Bytes, attempt: u64) -> Vec<u8> {
    let attempt = attempt.to_be_bytes();
    length_prefixed(&[BACKUP_CANCEL_CONTEXT.as_bytes(), CURVE_ID.as_bytes(), root_id.as_bytes(), backup_point.as_slice(), &attempt])
}

/// The statement [`UserShareKey::sign_approval_passkey`] signs:
/// `"SW/approval-passkey/v1" || curve || root_id || user_point || passkey_sec1`,
/// length-prefixed.
pub fn approval_passkey_statement(root_id: &RootId, user_point: &Bytes, passkey_sec1: &[u8]) -> Vec<u8> {
    length_prefixed(&[APPROVAL_PASSKEY_CONTEXT.as_bytes(), CURVE_ID.as_bytes(), root_id.as_bytes(), user_point.as_slice(), passkey_sec1])
}

/// Check that the share behind `view.user_point` signed `passkey_sec1` as
/// this user's approval passkey ([`UserShareKey::sign_approval_passkey`]).
/// Refuses any other signer, root id, user point or passkey
/// (`InvalidSignature`). Not audited; never use with real funds.
///
/// Verify: `cargo test -p oic-crypto-provider-frost-ed25519 --test user_share approval_passkey`
pub fn verify_approval_passkey(view: &UserKeyView, passkey_sec1: &[u8], signature: &[u8]) -> OicResult<()> {
    verify_user_signature(view.user_point.as_slice(), &approval_passkey_statement(&view.root_id, &view.user_point, passkey_sec1), signature)
}

/// Bytes the current user share signs to cancel a held primary rotation:
/// `lp("SW/rotation-cancel/v1") || lp("ed25519") || lp(root_id) ||
/// lp(network key id) || lp(current A_u) || lp(pending new A_u) || lp(u64be(ready_at))`.
///
/// Use: [`UserShareKey::sign_rotation_cancel`] signs it and
/// [`crate::FrostEd25519Provider::cancel_user_rotation`] rebuilds it from
/// its own record, so a cancellation of one pending rotation does not
/// cancel a later one with another point or another `ready_at`.
///
/// Verify: `cargo test -p oic-crypto-provider-frost-ed25519 --test user_share rotation_cancel`
pub fn rotation_cancel_statement(root_id: &RootId, network_key_id: &KeyId, current_user_point: &Bytes, new_user_point: &Bytes, ready_at: u64) -> Vec<u8> {
    let ready_at = ready_at.to_be_bytes();
    length_prefixed(&[
        ROTATION_CANCEL_CONTEXT.as_bytes(),
        CURVE_ID.as_bytes(),
        root_id.as_bytes(),
        network_key_id.as_str().as_bytes(),
        current_user_point.as_slice(),
        new_user_point.as_slice(),
        &ready_at,
    ])
}

/// Bytes the backup factor signs to request a backup recovery:
/// `lp("SW/recover/v1") || lp(c) || lp(root_id) || lp(network key id) ||
/// lp(A_backup) || lp(current A_u) || lp(sealed deal commitment) || lp(u64be(attempt))`.
///
/// Use: [`UserShareKey::sign_backup_request`] signs it; validators rebuild
/// it in [`crate::FrostProvider::request_backup_recovery`]. It binds
/// the current user point, which every rotation or recovery retires for
/// good, and the attempt number, which every request uses up, so a proof is
/// fresh: it cannot be made before the state it changes, and a cancelled
/// request cannot be replayed.
pub fn recover_statement(
    root_id: &RootId,
    network_key_id: &KeyId,
    backup_point: &Bytes,
    current_user_point: &Bytes,
    commitment: &Bytes,
    attempt: u64,
) -> Vec<u8> {
    let attempt = attempt.to_be_bytes();
    length_prefixed(&[
        RECOVER_CONTEXT.as_bytes(),
        CURVE_ID.as_bytes(),
        root_id.as_bytes(),
        network_key_id.as_str().as_bytes(),
        backup_point.as_slice(),
        current_user_point.as_slice(),
        commitment.as_slice(),
        &attempt,
    ])
}

/// Public part of a backup factor enrollment: see [`UserShareKey::backup_deal`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupEnrollment {
    pub root_id: RootId,
    /// Which user-held factor the backup comes from.
    pub factor: RecoveryFactor,
    /// The exit authority order: primary delay, strictly longer backup delay.
    pub exit: ExitAuthority,
    /// `A_backup = a_backup*G`.
    pub backup_point: Bytes,
    /// `M_b = m_b*G`, the public image of the seal mask.
    pub mask_point: Bytes,
    /// Signature by `a_backup` over the backup statement (proof of knowledge).
    pub backup_proof: Bytes,
    /// FROST VSS commitment of the dealt `a_u - a_backup + m_b`; its constant
    /// term is `A_u - A_backup + M_b`.
    pub commitment: Bytes,
    /// Signature by `a_u` over the factor, the exit authority, both points
    /// and the commitment.
    pub authorization: Bytes,
}

/// A backup factor enrollment: public part plus one sealed share per
/// committee member. `Debug` is redacted; there is deliberately no
/// `Serialize`.
pub struct BackupDeal {
    pub public: BackupEnrollment,
    pub shares: DealtShares,
}

impl fmt::Debug for BackupDeal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BackupDeal([REDACTED])")
    }
}

/// The backup part of the wallet record (public), while a backup factor is
/// enrolled and unused. [`UserShareKey::sign_backup_request`] signs over
/// `backup_point`, `commitment` and `next_attempt`. A wallet polls
/// `pending` to tell the primary (`W`) that a backup recovery can still be
/// cancelled.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupView {
    pub factor: RecoveryFactor,
    pub exit: ExitAuthority,
    pub backup_point: Bytes,
    /// Commitment of the sealed deal (under the current committee).
    pub commitment: Bytes,
    /// Attempt number the next backup request must sign.
    pub next_attempt: u64,
    pub pending: Option<PendingRecovery>,
}

/// A primary rotation waiting for the primary delay of the user's
/// [`ExitAuthority`]: the point it moves to and the earliest completion time
/// (Unix seconds, by the validator's clock).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingRotationView {
    pub new_user_point: Bytes,
    pub ready_at: u64,
}

/// The agent part of the wallet record (public): the capability in force
/// and whether the backup factor revoked it. The per-validator session
/// count is not shown, because it differs between validators.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentView {
    pub capability: AgentCapability,
    pub revoked: bool,
}

/// Public part of a company escrow opt-in: see [`UserShareKey::escrow_deal`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscrowEnrollment {
    /// Super wallet root id.
    pub root_id: RootId,
    /// The user's consent: escrow holder and delay.
    pub consent: EscrowConsent,
    /// `A_esc = a_esc*G`, the escrow holder's point.
    pub escrow_point: Bytes,
    /// Signature by `a_esc` over the holder statement (proof of knowledge).
    pub holder_proof: Bytes,
    /// FROST VSS commitment of the dealt `a_u - a_esc`.
    pub commitment: Bytes,
    /// Signature by `a_u` over the consent, the escrow point and the commitment.
    pub authorization: Bytes,
}

/// An escrow opt-in: public part plus one secret share per committee
/// member. `Debug` is redacted; there is deliberately no `Serialize`.
pub struct EscrowDeal {
    /// Public part; every validator receives the same one.
    pub public: EscrowEnrollment,
    /// One secret share per committee member; deliver each only to its member,
    /// encrypted.
    pub shares: DealtShares,
}

impl fmt::Debug for EscrowDeal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EscrowDeal([REDACTED])")
    }
}

/// A requested escrow recovery: which attempt, and the earliest time (Unix
/// seconds, by the validator's clock) it can complete.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingRecovery {
    /// Recovery attempt number the request signed.
    pub attempt: u64,
    /// Unix seconds at which the recovery can complete, unless the user cancels.
    pub ready_at: u64,
}

/// The escrow part of the wallet record (public). A wallet polls it to
/// notify the user of a pending recovery while it can still be cancelled.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscrowView {
    /// Escrow holder's name.
    pub holder: String,
    /// Delay before a recovery completes.
    pub delay_seconds: u64,
    /// `A_esc`, the escrow holder's point.
    pub escrow_point: Bytes,
    /// Attempt number the next recovery request must sign.
    pub next_attempt: u64,
    /// The recovery in progress, if any; the user can cancel it before
    /// `ready_at`.
    pub pending: Option<PendingRecovery>,
}

/// Public part of a user deal: every validator must receive the same one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserDealPublic {
    /// Super wallet root id.
    pub root_id: RootId,
    /// Rotation or network delegation.
    pub kind: UserDealKind,
    /// FROST VSS commitment of the dealt polynomial (`serialize_whole`).
    pub commitment: Bytes,
    /// Signature by the current user share over the deal statement.
    pub authorization: Bytes,
}

/// A user deal: the public part and one secret share per committee member.
/// `Debug` is redacted; there is deliberately no `Serialize`.
pub struct UserDeal {
    /// Public part; every validator receives the same one.
    pub public: UserDealPublic,
    /// One secret share per committee member; deliver each only to its member,
    /// encrypted.
    pub shares: BTreeMap<ParticipantId, Zeroizing<[u8; 32]>>,
}

impl fmt::Debug for UserDeal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UserDeal([REDACTED])")
    }
}

// ---------------------------------------------------------------------------
// Sealed deal delivery (ECIES on Edwards25519). Not audited; never use with
// real funds.
// ---------------------------------------------------------------------------

/// Label of the sealed-share key derivation.
pub const SEAL_CONTEXT: &str = "SW/seal/v1";
/// Length of one sealed share: `E` (32) || ChaCha20-Poly1305 ciphertext (32) and tag (16).
const SEALED_SHARE_LEN: usize = 32 + 32 + 16;
const SEAL_ROTATION: &str = "rotation";
const SEAL_NETWORK_DELEGATION: &str = "network_delegation";
const SEAL_BACKUP: &str = "backup";
const SEAL_ESCROW: &str = "escrow";

fn user_deal_tag(kind: &UserDealKind) -> &'static str {
    match kind {
        UserDealKind::Rotation { .. } => SEAL_ROTATION,
        UserDealKind::NetworkDelegation => SEAL_NETWORK_DELEGATION,
    }
}

/// What a sealed share is bound to: `lp(recipient) || lp(root_id) ||
/// lp(kind) || lp(commitment)`. It is the AEAD's associated data and part
/// of the key derivation, so a sealed share opens only for its validator,
/// user, deal and deal kind.
fn seal_context(recipient: &ParticipantId, root_id: &RootId, kind: &str, commitment: &Bytes) -> Vec<u8> {
    length_prefixed(&[recipient.as_str().as_bytes(), root_id.as_bytes(), kind.as_bytes(), commitment.as_slice()])
}

/// `SHA-256(lp("SW/seal/v1") || lp("ed25519") || lp(E) || lp(V) || lp(S) || lp(context))`.
fn seal_key(ephemeral: &[u8], recipient: &[u8], shared: &[u8], context: &[u8]) -> Zeroizing<[u8; 32]> {
    let input = Zeroizing::new(length_prefixed(&[SEAL_CONTEXT.as_bytes(), b"ed25519", ephemeral, recipient, shared, context]));
    Zeroizing::new(sha2::Sha256::digest(input.as_slice()).into())
}

/// Seal one 32-byte share to the validator identity key `identity`:
/// fresh `e`, `E = e*B`, `S = e*V`, ChaCha20-Poly1305 under [`seal_key`]
/// with an all-zero nonce (the key is unique per `e`) and `context` as AAD.
/// Returns `E || ciphertext`. Refuses an identity key that is not canonical,
/// is the identity or has a small-order component (`InvalidRequest`).
fn seal_share<R: CryptoRngCore + ?Sized>(identity: &[u8; 32], context: &[u8], share: &[u8; 32], rng: &mut R) -> OicResult<Bytes> {
    let v = identity_point(identity).map_err(|e| OicError::invalid_request(format!("validator identity key: {}", e.detail)))?;
    let mut wide = Zeroizing::new([0u8; 64]);
    rng.fill_bytes(wide.as_mut());
    let mut e = IdentityScalar::from_bytes_mod_order_wide(&wide);
    let ephemeral = EdwardsPoint::mul_base(&e).compress().to_bytes();
    let shared = Zeroizing::new((v * e).compress().to_bytes());
    e.zeroize();
    let key = seal_key(&ephemeral, identity, shared.as_slice(), context);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key.as_slice()));
    let ct = cipher
        .encrypt(Nonce::from_slice(&[0u8; 12]), Payload { msg: share.as_slice(), aad: context })
        .map_err(|_| OicError::internal("share sealing failed"))?;
    Ok(Bytes([ephemeral.as_slice(), &ct].concat()))
}

/// An Ed25519 identity point for sealing: canonical, not the identity and
/// torsion-free, so a small-order key cannot force a known shared secret.
fn identity_point(bytes: &[u8]) -> OicResult<EdwardsPoint> {
    let arr: [u8; 32] = bytes.try_into().map_err(|_| OicError::invalid_request("an Ed25519 point is 32 bytes"))?;
    let p = CompressedEdwardsY(arr).decompress().ok_or_else(|| OicError::invalid_request("not an Ed25519 point"))?;
    if p.compress().to_bytes() != arr || p.is_small_order() || !p.is_torsion_free() {
        return Err(OicError::invalid_request("not a canonical prime-order Ed25519 point"));
    }
    Ok(p)
}

/// Open a share sealed by [`seal_share`] with the recipient's identity key:
/// `S = v*E`, `v` the identity key's expanded secret scalar. Refuses a
/// malformed or small-order `E` (`InvalidRequest`) and a ciphertext that
/// does not authenticate under this key and `context` (`InvalidSignature`).
fn open_share(identity: &ed25519_dalek::SigningKey, context: &[u8], sealed: &[u8]) -> OicResult<Zeroizing<[u8; 32]>> {
    if sealed.len() != SEALED_SHARE_LEN {
        return Err(OicError::invalid_request(format!("a sealed share is {SEALED_SHARE_LEN} bytes")));
    }
    let ephemeral = identity_point(&sealed[..32]).map_err(|e| OicError::invalid_request(format!("sealed share ephemeral point: {}", e.detail)))?;
    let mut v = identity.to_scalar();
    let shared = Zeroizing::new((ephemeral * v).compress().to_bytes());
    v.zeroize();
    let key = seal_key(&sealed[..32], identity.verifying_key().as_bytes(), shared.as_slice(), context);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key.as_slice()));
    let plain = Zeroizing::new(
        cipher
            .decrypt(Nonce::from_slice(&[0u8; 12]), Payload { msg: &sealed[32..], aad: context })
            .map_err(|_| OicError::invalid_signature("sealed share does not open for this validator, user, deal and deal kind"))?,
    );
    let share: [u8; 32] = plain.as_slice().try_into().map_err(|_| OicError::invalid_request("sealed share is not 32 bytes"))?;
    Ok(Zeroizing::new(share))
}

fn seal_shares<R: CryptoRngCore + ?Sized>(
    shares: &DealtShares,
    identities: &BTreeMap<ParticipantId, [u8; 32]>,
    root_id: &RootId,
    kind: &str,
    commitment: &Bytes,
    rng: &mut R,
) -> OicResult<BTreeMap<ParticipantId, Bytes>> {
    let mut out = BTreeMap::new();
    for (p, share) in shares {
        let identity = identities.get(p).ok_or_else(|| OicError::invalid_request(format!("no identity key for validator {p}; seal needs one per dealt share")))?;
        out.insert(p.clone(), seal_share(identity, &seal_context(p, root_id, kind, commitment), share, rng)?);
    }
    Ok(out)
}

/// A [`UserDeal`] whose shares are each sealed to their validator's
/// identity key, safe to send through the API. Not audited; never use with
/// real funds.
///
/// How to use: the device calls [`UserDeal::seal`] with the committee's
/// identity keys (`GET /v1/users/{root}` lists them as
/// `validator_identities`) and posts the result; each validator opens its
/// own share with
/// [`crate::FrostEd25519Provider::accept_sealed_user_deal_at`].
///
/// Verify: `cargo test -p oic-crypto-provider-frost-ed25519 --test user_share sealed`
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedUserDeal {
    /// The deal's public part, unchanged.
    pub public: UserDealPublic,
    /// Per validator: `E || ChaCha20-Poly1305(share)`, 80 bytes.
    pub sealed_shares: BTreeMap<ParticipantId, Bytes>,
}

/// A [`BackupDeal`] with each share sealed to its validator. Not audited;
/// never use with real funds.
///
/// How to use: the device calls [`BackupDeal::seal`] and sends the result
/// with the registration; each validator opens its own share with
/// [`crate::FrostEd25519Provider::register_user_with_sealed_recovery`].
///
/// Verify: `cargo test -p oic-crypto-provider-frost-ed25519 --test user_share sealed`
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedBackupDeal {
    /// The enrollment's public part, unchanged.
    pub public: BackupEnrollment,
    /// Per validator: `E || ChaCha20-Poly1305(share)`, 80 bytes.
    pub sealed_shares: BTreeMap<ParticipantId, Bytes>,
}

/// An [`EscrowDeal`] with each share sealed to its validator. Not audited;
/// never use with real funds.
///
/// How to use: the device calls [`EscrowDeal::seal`] and sends the result
/// with the registration; each validator opens its own share with
/// [`crate::FrostEd25519Provider::register_user_with_sealed_recovery`]. The
/// API never sees a plaintext share, so an operator who is also the escrow
/// holder cannot pool `t` of them to rebuild `a_u - a_esc`.
///
/// Verify: `cargo test -p oic-crypto-provider-frost-ed25519 --test user_share sealed`
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedEscrowDeal {
    /// The enrollment's public part, unchanged.
    pub public: EscrowEnrollment,
    /// Per validator: `E || ChaCha20-Poly1305(share)`, 80 bytes.
    pub sealed_shares: BTreeMap<ParticipantId, Bytes>,
}

impl UserDeal {
    /// Seal each share to its validator's Ed25519 identity key (ECIES on
    /// Edwards25519, label `SW/seal/v1`; not audited, never use with real
    /// funds). `identities` maps every dealt validator to its 32-byte
    /// identity public key. Each sealed share is bound to its validator,
    /// the root id, the deal kind (`rotation` or `network_delegation`) and
    /// the commitment. Refuses a missing identity and an identity key that
    /// is non-canonical, small-order or the identity (`InvalidRequest`).
    ///
    /// Verify: `cargo test -p oic-crypto-provider-frost-ed25519 --test user_share sealed`
    pub fn seal<R: CryptoRngCore + ?Sized>(&self, identities: &BTreeMap<ParticipantId, [u8; 32]>, rng: &mut R) -> OicResult<SealedUserDeal> {
        let p = &self.public;
        let sealed_shares = seal_shares(&self.shares, identities, &p.root_id, user_deal_tag(&p.kind), &p.commitment, rng)?;
        Ok(SealedUserDeal { public: p.clone(), sealed_shares })
    }
}

impl BackupDeal {
    /// [`UserDeal::seal`] for a backup enrollment (deal kind `backup`).
    ///
    /// Verify: `cargo test -p oic-crypto-provider-frost-ed25519 --test user_share sealed`
    pub fn seal<R: CryptoRngCore + ?Sized>(&self, identities: &BTreeMap<ParticipantId, [u8; 32]>, rng: &mut R) -> OicResult<SealedBackupDeal> {
        let p = &self.public;
        let sealed_shares = seal_shares(&self.shares, identities, &p.root_id, SEAL_BACKUP, &p.commitment, rng)?;
        Ok(SealedBackupDeal { public: p.clone(), sealed_shares })
    }
}

impl EscrowDeal {
    /// [`UserDeal::seal`] for a company escrow enrollment (deal kind `escrow`).
    ///
    /// Verify: `cargo test -p oic-crypto-provider-frost-ed25519 --test user_share sealed`
    pub fn seal<R: CryptoRngCore + ?Sized>(&self, identities: &BTreeMap<ParticipantId, [u8; 32]>, rng: &mut R) -> OicResult<SealedEscrowDeal> {
        let p = &self.public;
        let sealed_shares = seal_shares(&self.shares, identities, &p.root_id, SEAL_ESCROW, &p.commitment, rng)?;
        Ok(SealedEscrowDeal { public: p.clone(), sealed_shares })
    }
}

// ---------------------------------------------------------------------------
// Public per-user state and the ad-hoc packages
// ---------------------------------------------------------------------------

/// Everything public about one user's key under one network key. Validators
/// return it from [`crate::FrostProvider::register_user`] and
/// [`crate::FrostProvider::user_view`]; the user builds its
/// [`FrostUserSigner`] from it. Fetch it from several validators and
/// compare before trusting it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserKeyView {
    /// Super wallet root id.
    pub root_id: RootId,
    /// Network key the user key is built on.
    pub network_key_id: KeyId,
    /// Epoch of the network key.
    pub key_epoch: Epoch,
    /// Validators holding shares of the network key.
    pub committee: Vec<ParticipantId>,
    /// Validators needed to co-sign, `t`.
    pub threshold: u16,
    /// Serialized FROST `PublicKeyPackage` of the network key.
    pub network_public_package: Bytes,
    /// Current `A_u`.
    pub user_point: Bytes,
    /// `X_u = A_u(at registration) + X_net + tau_u*G`; it never changes.
    pub address_key: Bytes,
    /// VSS commitment of the validators' per-user addend (sum of rotation
    /// deltas and any delegated share); empty when there is none.
    pub addend_commitment: Bytes,
    /// Whether the user opted in to network delegation (validators can sign
    /// without the user).
    pub network_delegated: bool,
    /// Company escrow, when the user opted in at enrollment and has not
    /// withdrawn; `None` otherwise.
    pub escrow: Option<EscrowView>,
    /// The backup factor enrolled at enrollment, until it is used; `None`
    /// otherwise.
    pub backup: Option<BackupView>,
    /// The agent capability in force, if any.
    pub agent: Option<AgentView>,
    /// A primary rotation waiting for the primary delay, if any.
    pub pending_rotation: Option<PendingRotationView>,
    /// The wallet record of who holds which [`KeyPower`] over this key: the
    /// user, the validator quorum, an agent under a capability, an escrow
    /// holder and a backup factor. Filled by the validators' view calls.
    pub key_holders: Vec<KeyHolder>,
}

impl UserKeyView {
    /// The key the chain sees for this user, as a [`PublicKey`] of this
    /// backend's scheme: `X_u` itself for Ed25519 (the Solana address is its
    /// base58), or the 32-byte x-only BIP341 output key of `X_u` for BIP340
    /// (the P2TR address is `OP_1 <key>`). It is computed from `address_key`,
    /// so a view whose `address_key` does not decode yields a key that fails
    /// every verification.
    pub fn address_public_key(&self) -> PublicKey {
        PublicKey { scheme: suite::SCHEME, bytes: Bytes(suite::chain_key_of_user(self.address_key.as_slice())) }
    }

    /// The per-user key id (`required_key_id` of this user's payloads).
    pub fn user_key_id(&self) -> UserKeyId {
        UserKeyId::new(self.root_id, suite::SCHEME)
    }
}

pub(crate) enum OwnWeight<'a> {
    User(&'a Scalar),
    Validator { participant: &'a ParticipantId, share: Scalar, addend: Option<Scalar> },
}

pub(crate) struct Adhoc {
    pub(crate) key_package: KeyPackage,
    pub(crate) public: PublicKeyPackage,
    pub(crate) ids: BTreeMap<ParticipantId, Identifier>,
}

impl Drop for Adhoc {
    fn drop(&mut self) {
        self.key_package.zeroize();
    }
}

/// Build this party's ad-hoc FROST key package and the session's ad-hoc
/// public key package (see the module docs for the math).
pub(crate) fn build_adhoc(view: &UserKeyView, user: Option<&ParticipantId>, validators: &[ParticipantId], me: OwnWeight<'_>) -> OicResult<Adhoc> {
    let tau = public_tweak(&view.root_id)?;
    let net = PublicKeyPackage::deserialize(view.network_public_package.as_slice()).map_err(|e| frost_err("network public key package", e))?;
    let committee = committee_ids(&view.committee)?;
    let addend = if view.addend_commitment.as_slice().is_empty() {
        None
    } else {
        let (c, _) = vss_coefficients(view.addend_commitment.as_slice())?;
        let set: BTreeSet<Identifier> = committee.values().copied().collect();
        Some(PublicKeyPackage::from_commitment(&set, &c).map_err(|e| frost_err("addend commitment", e))?)
    };

    let mut ids = BTreeMap::new();
    let mut t_set = BTreeSet::new();
    for v in validators {
        let id = *committee.get(v).ok_or_else(|| OicError::scope(format!("{v} is not in the network committee")))?;
        if ids.insert(v.clone(), id).is_some() {
            return Err(OicError::invalid_request(format!("duplicate participant {v}")));
        }
        t_set.insert(id);
    }
    if t_set.len() < view.threshold as usize {
        return Err(OicError::invalid_request(format!("{} validators is below the network threshold {}", t_set.len(), view.threshold)));
    }
    let user_id = match user {
        Some(_) if view.network_delegated => {
            return Err(OicError::scope("this user is network-delegated: the validators already hold its share, so it signs without the user party"))
        }
        Some(u) => {
            if *u != user_participant_id(&view.root_id) {
                return Err(OicError::scope("user participant does not belong to this root id"));
            }
            let id = participant_identifier(u)?;
            if t_set.contains(&id) {
                return Err(OicError::scope("user identifier collides with a validator identifier"));
            }
            ids.insert(u.clone(), id);
            Some(id)
        }
        None if view.network_delegated => None,
        None => {
            return Err(OicError::scope(
                "validators cannot sign for this user without the user party; network delegation is opt-in and not active",
            ))
        }
    };

    let tau_g = mul_base(&tau);
    let mut weights: BTreeMap<Identifier, Point> = BTreeMap::new();
    if let Some(uid) = user_id {
        weights.insert(uid, point_from_bytes(view.user_point.as_slice())? + tau_g);
    }
    for id in &t_set {
        let lam = lagrange_at_zero(&t_set, id)?;
        let xi = net.verifying_shares().get(id).ok_or_else(|| OicError::scope("network package lacks a validator's verifying share"))?;
        let mut p = point_from_bytes(&xi.serialize().map_err(|e| frost_err("verifying share", e))?)?;
        if let Some(a) = &addend {
            let ei = a.verifying_shares().get(id).ok_or_else(|| OicError::internal("addend lacks a validator"))?;
            p += point_from_bytes(&ei.serialize().map_err(|e| frost_err("addend share", e))?)?;
        }
        let mut w = p * lam;
        if user_id.is_none() {
            w += tau_g * lam;
        }
        weights.insert(*id, w);
    }
    let sum: Point = weights.values().sum();
    if point_bytes(&sum).as_slice() != view.address_key.as_slice() {
        return Err(OicError::scope("public user key state does not add up to the registered address key"));
    }

    let all: BTreeSet<Identifier> = ids.values().copied().collect();
    let mut inv = BTreeMap::new();
    let mut verifying = BTreeMap::new();
    for id in &all {
        let l = suite::invert(&lagrange_at_zero(&all, id)?);
        let y = weights[id] * l;
        verifying.insert(*id, VerifyingShare::deserialize(&point_bytes(&y)).map_err(|e| frost_err("ad-hoc verifying share", e))?);
        inv.insert(*id, l);
    }
    let vk = VerifyingKey::deserialize(view.address_key.as_slice()).map_err(|e| frost_err("address key", e))?;
    let public = PublicKeyPackage::new(verifying.clone(), vk);

    let (my_id, mut weight) = match me {
        OwnWeight::User(a) => (user_id.ok_or_else(|| OicError::scope("the user party is not in the signing set"))?, a + tau),
        OwnWeight::Validator { participant, share, addend } => {
            let id = *ids.get(participant).ok_or_else(|| OicError::scope("this participant is not in the signing set"))?;
            let lam = lagrange_at_zero(&t_set, &id)?;
            let mut x = share + addend.unwrap_or(Scalar::ZERO);
            if user_id.is_none() {
                x += tau;
            }
            let w = lam * x;
            x.zeroize();
            (id, w)
        }
    };
    let mut secret = weight * inv[&my_id];
    weight.zeroize();
    let own_public = point_bytes(&mul_base(&secret));
    let expected = verifying[&my_id].serialize().map_err(|e| frost_err("ad-hoc verifying share", e))?;
    if own_public.as_slice() != expected.as_slice() {
        secret.zeroize();
        return Err(OicError::scope("this party's share does not match the registered public state"));
    }
    let signing = SigningShare::deserialize(&scalar_bytes(&secret)).map_err(|e| frost_err("ad-hoc signing share", e));
    secret.zeroize();
    let key_package = KeyPackage::new(my_id, signing?, verifying[&my_id], vk, all.len() as u16);
    // BIP340: move both packages to the even-Y key and add the BIP341
    // key-path tweak, so the shares sign for the output key. Ed25519: as is.
    let (key_package, public) = suite::adhoc_packages(key_package, public);
    Ok(Adhoc { key_package, public, ids })
}

// ---------------------------------------------------------------------------
// Round 1 payload and attributable co-signing
// ---------------------------------------------------------------------------

/// Round-1 payload of a user session: the FROST commitments and, from a
/// validator, its identity-key attestation (empty from the user).
#[derive(Serialize, Deserialize)]
struct UserRound1 {
    commitments: Bytes,
    attestation: Bytes,
}

/// The serialized FROST `SigningCommitments` inside a user-session round-1
/// message. Coordinator use: collect these from every party's round-1
/// message and pass them to [`crate::build_signing_package`].
pub fn user_round1_commitments(message: &PeerMessage) -> OicResult<Bytes> {
    Ok(decode_round1(message)?.commitments)
}

fn decode_round1(message: &PeerMessage) -> OicResult<UserRound1> {
    if message.protocol_version != USER_PROTOCOL_VERSION || message.round != 1 {
        return Err(OicError::invalid_request(format!("not a {USER_PROTOCOL_VERSION} round-1 message")));
    }
    from_canonical_bytes(message.payload.as_slice())
}

/// Bytes a validator signs with its identity key in round 1:
/// `lp("SW/co-sign/v1") || lp(session) || lp(network key) || lp(user key id) ||
/// lp(slot id) || lp(operation) || lp(SHA-256(message)) || lp(participant) ||
/// lp(commitments)`.
#[allow(clippy::too_many_arguments)]
pub fn co_sign_statement(
    session_id: &SigningSessionId,
    network_key_id: &KeyId,
    user_key: &UserKeyId,
    slot: &NativeNonceSlot,
    operation: &OperationFamilyId,
    message_hash: &Hash32,
    participant: &ParticipantId,
    commitments: &[u8],
) -> Vec<u8> {
    let user_key = user_key.key_id();
    length_prefixed(&[
        CO_SIGN_CONTEXT.as_bytes(),
        session_id.as_str().as_bytes(),
        network_key_id.as_str().as_bytes(),
        user_key.as_str().as_bytes(),
        slot.slot_id().as_bytes(),
        operation.as_str().as_bytes(),
        &message_hash.0,
        participant.as_str().as_bytes(),
        commitments,
    ])
}

fn verify_identity(identity: &ed25519_dalek::VerifyingKey, statement: &[u8], attestation: &[u8]) -> OicResult<()> {
    let sig = ed25519_dalek::Signature::from_slice(attestation).map_err(|_| OicError::invalid_signature("attestation must be 64 bytes"))?;
    identity.verify_strict(statement, &sig).map_err(|_| OicError::invalid_signature("co-sign attestation does not verify"))
}

/// One validator's attested round-1 commitment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoSignEntry {
    /// Validator that committed.
    pub participant: ParticipantId,
    /// Its serialized FROST round-1 commitments.
    pub commitments: Bytes,
    /// Its identity-key signature over [`co_sign_statement`] (64 bytes).
    pub attestation: Bytes,
}

/// Which validators took part in one user signing session. The
/// destination chain only sees one anonymous Ed25519 signature; this record
/// names the co-signers, each by an Ed25519 identity-key signature over its
/// own commitment ([`co_sign_statement`]).
///
/// Use: after round 1, [`CoSignRecord::collect`] from the round-1 messages;
/// after aggregation, [`CoSignRecord::verify`] against the roster's identity
/// keys and the signing package that produced the signature. Test:
/// `co_sign_record_names_each_validator_and_refuses_forgery`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoSignRecord {
    /// Signing session.
    pub session_id: SigningSessionId,
    /// Network key used.
    pub network_key_id: KeyId,
    /// User key signed for.
    pub user_key: UserKeyId,
    /// Native replay slot the payload spends.
    pub nonce_slot: NativeNonceSlot,
    /// Operation the payload carries out.
    pub operation: OperationFamilyId,
    /// SHA-256 of the signed message.
    pub message_hash: Hash32,
    /// One entry per validator that co-signed.
    pub entries: Vec<CoSignEntry>,
}

impl CoSignRecord {
    /// Build the record from a session's round-1 messages (the user's own
    /// message is skipped). Refuses malformed or duplicate messages.
    pub fn collect(session_id: &SigningSessionId, network_key_id: &KeyId, user: &UserParty, message: &[u8], round1: &[PeerMessage]) -> OicResult<CoSignRecord> {
        let mut entries: BTreeMap<ParticipantId, CoSignEntry> = BTreeMap::new();
        for m in round1.iter().filter(|m| m.from != user.participant) {
            let r = decode_round1(m)?;
            let entry = CoSignEntry { participant: m.from.clone(), commitments: r.commitments, attestation: r.attestation };
            if entries.insert(m.from.clone(), entry).is_some() {
                return Err(OicError::invalid_request(format!("duplicate round-1 message from {}", m.from)));
            }
        }
        Ok(CoSignRecord {
            session_id: session_id.clone(),
            network_key_id: network_key_id.clone(),
            user_key: user.key,
            nonce_slot: user.nonce_slot.clone(),
            operation: user.operation.clone(),
            message_hash: sha256(message),
            entries: entries.into_values().collect(),
        })
    }

    /// Check every attestation against `identities` (participant → Ed25519
    /// identity public key), check that the signing package signs this
    /// message with exactly these commitments plus the user's, and return
    /// the validators that took part. Refuses (`InvalidSignature` or
    /// `ScopeMismatch`) a bad attestation, an unknown validator, a commitment
    /// that differs from the package, or a package participant with no entry.
    pub fn verify(&self, identities: &BTreeMap<ParticipantId, [u8; 32]>, signing_package: &Bytes) -> OicResult<Vec<ParticipantId>> {
        let pkg = SigningPackage::deserialize(signing_package.as_slice()).map_err(|e| frost_err("signing package", e))?;
        if sha256(pkg.message()) != self.message_hash {
            return Err(OicError::scope("signing package signs a different message than the record"));
        }
        let user = user_participant_id(&self.user_key.root_id);
        let mut expected: BTreeSet<Identifier> = pkg.signing_commitments().keys().copied().collect();
        expected.remove(&participant_identifier(&user)?);
        let mut seen = BTreeSet::new();
        for e in &self.entries {
            let key = identities.get(&e.participant).ok_or_else(|| OicError::scope(format!("{} has no identity key in the roster", e.participant)))?;
            let key = ed25519_dalek::VerifyingKey::from_bytes(key).map_err(|_| OicError::invalid_request("invalid identity key"))?;
            let statement =
                co_sign_statement(
                &self.session_id,
                &self.network_key_id,
                &self.user_key,
                &self.nonce_slot,
                &self.operation,
                &self.message_hash,
                &e.participant,
                e.commitments.as_slice(),
            );
            verify_identity(&key, &statement, e.attestation.as_slice())?;
            let id = participant_identifier(&e.participant)?;
            let c = SigningCommitments::deserialize(e.commitments.as_slice()).map_err(|err| frost_err("signing commitments", err))?;
            if pkg.signing_commitment(&id) != Some(c) {
                return Err(OicError::scope(format!("commitment attested by {} is not the one in the signing package", e.participant)));
            }
            seen.insert(id);
        }
        if seen != expected {
            return Err(OicError::scope("a validator in the signing package has no attested commitment"));
        }
        Ok(self.entries.iter().map(|e| e.participant.clone()).collect())
    }
}

// ---------------------------------------------------------------------------
// Passkey approval (user side)
// ---------------------------------------------------------------------------

/// An enrolled passkey whose assertion approves each user-side signing
/// session. The challenge is [`user_session_approval_hash`]; verification is
/// `oic_webauthn::verify_assertion` (UP and UV required, exact RP id and
/// origins, ES256).
///
/// Use: [`PasskeyApprover::new`] at enrollment (refuses an invalid key or
/// configuration), then [`FrostUserSigner::with_passkey`]. This is an
/// approval passkey; the PRF share source, if used, comes from a separate
/// `get` call, because `oic-webauthn` refuses authenticator data with
/// extensions.
#[derive(Clone, Debug)]
pub struct PasskeyApprover {
    public_key_sec1: Vec<u8>,
    rp_id: String,
    allowed_origins: Vec<String>,
}

impl PasskeyApprover {
    /// Enroll a P-256 passkey (SEC1 public key), its RP id and exact origins.
    pub fn new(public_key_sec1: Vec<u8>, rp_id: impl Into<String>, allowed_origins: Vec<String>) -> OicResult<PasskeyApprover> {
        let approver = PasskeyApprover { public_key_sec1, rp_id: rp_id.into(), allowed_origins };
        let origins: Vec<&str> = approver.allowed_origins.iter().map(String::as_str).collect();
        oic_webauthn::validate_credential(&approver.credential(&origins))
            .map_err(|e| OicError::invalid_request(format!("passkey enrollment refused: {e}")))?;
        Ok(approver)
    }

    fn credential<'a>(&'a self, origins: &'a [&'a str]) -> oic_webauthn::EnrolledCredential<'a> {
        oic_webauthn::EnrolledCredential { public_key_sec1: &self.public_key_sec1, rp_id: &self.rp_id, allowed_origins: origins }
    }

    /// Verify an assertion whose challenge is `statement`. Refuses with
    /// `InvalidSignature` and the `oic_webauthn::Error` category.
    pub fn verify(&self, statement: &Hash32, assertion: oic_webauthn::Assertion<'_>) -> OicResult<oic_webauthn::VerifiedAssertion> {
        let origins: Vec<&str> = self.allowed_origins.iter().map(String::as_str).collect();
        oic_webauthn::verify_assertion(&self.credential(&origins), &statement.0, assertion)
            .map_err(|e| OicError::invalid_signature(format!("passkey approval refused: {e}")))
    }

    /// [`Self::verify`] for an assertion in the canonical carrier
    /// (`oic_webauthn::encode_assertion`), the form an approval travels in
    /// between the user's device and the user signer. Refuses a malformed or
    /// oversized carrier the same way (`InvalidSignature`).
    pub fn verify_encoded(&self, statement: &Hash32, encoded: &[u8]) -> OicResult<oic_webauthn::VerifiedAssertion> {
        let origins: Vec<&str> = self.allowed_origins.iter().map(String::as_str).collect();
        oic_webauthn::verify_canonical_assertion(&self.credential(&origins), &statement.0, encoded)
            .map_err(|e| OicError::invalid_signature(format!("passkey approval refused: {e}")))
    }
}

/// A passkey approval handed to [`FrostUserSigner`]: the raw
/// assertion fields, or the canonical carrier `oic_webauthn::encode_assertion`
/// produces.
#[derive(Clone, Copy, Debug)]
pub enum UserApproval<'a> {
    /// Raw assertion fields from the browser's WebAuthn `get` response.
    Assertion(oic_webauthn::Assertion<'a>),
    /// The canonical carrier from `oic_webauthn::encode_assertion`, as it
    /// arrives over a channel (for example a `PasskeyPrompt` reply).
    Encoded(&'a [u8]),
}

// ---------------------------------------------------------------------------
// User side
// ---------------------------------------------------------------------------

struct UserSession {
    party: UserParty,
    message: Bytes,
    adhoc: Adhoc,
    nonces: Option<SigningNonces>,
    own: SigningCommitments,
    peers: BTreeMap<ParticipantId, SigningCommitments>,
    last_sequence: BTreeMap<ParticipantId, u64>,
    package: Option<SigningPackage>,
    state: SessionState,
}

impl UserSession {
    fn abort(&mut self, reason: String) {
        if let Some(mut n) = self.nonces.take() {
            n.zeroize();
        }
        self.state = SessionState::Aborted(reason);
    }
}

impl Drop for UserSession {
    fn drop(&mut self) {
        if let Some(mut n) = self.nonces.take() {
            n.zeroize();
        }
    }
}

/// The user's side of super wallet signing (device or agent): holds `a_u`
/// and co-signs with any `t` validators.
///
/// Use: [`FrostUserSigner::new`] from the derived [`UserShareKey`]
/// and the [`UserKeyView`] the validators returned; optionally
/// [`FrostUserSigner::with_passkey`]. Per payload:
/// [`FrostUserSigner::start_session`] (round-1 message), then
/// [`FrostUserSigner::advance`] with every validator's round-1
/// message and with the coordinator's round-2 signing package (returns the
/// user's share), then [`FrostUserSigner::aggregate`] if the user
/// aggregates. Before its share leaves, it claims the session's
/// [`NativeNonceSlot`] and operation in its own ledger, so it never co-signs
/// a second operation at one `(chain, account, nonce)`, nor one operation at
/// two nonces; fee bumps of the same operation at the same nonce are allowed.
pub struct FrostUserSigner {
    participant: ParticipantId,
    key: UserShareKey,
    view: UserKeyView,
    passkey: Option<PasskeyApprover>,
    /// Validators' identity keys, to check their signed shares in `aggregate`.
    validators: BTreeMap<ParticipantId, ed25519_dalek::VerifyingKey>,
    rng: Mutex<Box<dyn CryptoRngCore + Send>>,
    sessions: Mutex<BTreeMap<SigningSessionId, UserSession>>,
}

impl FrostUserSigner {
    /// Refuses (`ScopeMismatch`) a key whose point is not `view.user_point`.
    pub fn new(key: UserShareKey, view: UserKeyView, rng: Box<dyn CryptoRngCore + Send>) -> OicResult<FrostUserSigner> {
        if key.user_point().as_slice() != view.user_point.as_slice() {
            return Err(OicError::scope("this share is not the registered user share"));
        }
        Ok(FrostUserSigner { participant: user_participant_id(&view.root_id), key, view, passkey: None, validators: BTreeMap::new(), rng: Mutex::new(rng), sessions: Mutex::new(BTreeMap::new()) })
    }

    /// Require a verified passkey assertion for every session.
    pub fn with_passkey(mut self, approver: PasskeyApprover) -> Self {
        self.passkey = Some(approver);
        self
    }

    /// Give the validators' Ed25519 identity public keys (the roster's, the
    /// ones passed to `set_peer_identity`). [`FrostUserSigner::aggregate`]
    /// then checks that each validator's share carries its identity
    /// signature for this session, so a bad share is proven against its
    /// sender (see [`crate::signed_share`]). Without them `aggregate` refuses
    /// signed shares, which every validator with an identity key releases.
    /// Refuses (`InvalidRequest`) a malformed key.
    pub fn with_validator_identities(mut self, identities: &BTreeMap<ParticipantId, [u8; 32]>) -> OicResult<Self> {
        for (p, key) in identities {
            let key = ed25519_dalek::VerifyingKey::from_bytes(key).map_err(|_| OicError::invalid_request(format!("invalid identity public key for {p}")))?;
            self.validators.insert(p.clone(), key);
        }
        Ok(self)
    }

    /// `sw-user:<root hex>`.
    pub fn participant(&self) -> &ParticipantId {
        &self.participant
    }

    /// The public view this signer was built from.
    pub fn view(&self) -> &UserKeyView {
        &self.view
    }

    /// Start the user side of a session. `validators` is the validator part
    /// of the signing set (at least the network threshold); `operation` is the
    /// operation the payload carries out (the same id for its fee bumps). When a passkey is
    /// enrolled, `approval` must be an assertion whose challenge is
    /// [`user_session_approval_hash`] of exactly this session; it is refused
    /// otherwise. Also refuses: a payload not for this user's key id or not
    /// `Ed25519Pure`, unknown validators, and a duplicate session id.
    pub fn start_session(
        &self,
        session_id: &SigningSessionId,
        payload: &NativeSigningPayload,
        validators: &[ParticipantId],
        slot: &NativeNonceSlot,
        operation: &OperationFamilyId,
        approval: Option<oic_webauthn::Assertion<'_>>,
    ) -> OicResult<PeerMessage> {
        self.start_approved_session(session_id, payload, validators, slot, operation, approval.map(UserApproval::Assertion))
    }

    /// [`Self::start_session`] taking the approval in either form of
    /// [`UserApproval`]; a user endpoint that receives the passkey assertion
    /// over a channel uses [`UserApproval::Encoded`]. Same checks and
    /// refusals.
    pub fn start_approved_session(
        &self,
        session_id: &SigningSessionId,
        payload: &NativeSigningPayload,
        validators: &[ParticipantId],
        slot: &NativeNonceSlot,
        operation: &OperationFamilyId,
        approval: Option<UserApproval<'_>>,
    ) -> OicResult<PeerMessage> {
        let party = UserParty::new(self.view.user_key_id(), slot.clone(), operation.clone());
        if payload.scheme_id != suite::SCHEME || payload.required_key_id != party.key.key_id() {
            return Err(OicError::scope("payload is not for this backend's signature scheme and this user key"));
        }
        match (&self.passkey, approval) {
            (Some(p), Some(a)) => {
                let statement = user_session_approval_hash(session_id, &self.view.network_key_id, &party, payload.message_or_digest.as_slice(), validators);
                match a {
                    UserApproval::Assertion(a) => p.verify(&statement, a)?,
                    UserApproval::Encoded(bytes) => p.verify_encoded(&statement, bytes)?,
                };
            }
            (Some(_), None) => return Err(OicError::invalid_signature("a passkey approval is required for this session")),
            (None, Some(_)) => return Err(OicError::invalid_request("no passkey is enrolled to check this approval")),
            (None, None) => {}
        }
        let adhoc = build_adhoc(&self.view, Some(&self.participant), validators, OwnWeight::User(&self.key.a))?;
        let mut sessions = self.sessions.lock();
        if sessions.contains_key(session_id) {
            return Err(OicError::resource_conflict(format!("session {session_id} already exists")));
        }
        let (nonces, commitments) = {
            let mut guard = self.rng.lock();
            let mut rng: &mut (dyn CryptoRngCore + Send) = &mut **guard;
            frost::round1::commit(adhoc.key_package.signing_share(), &mut rng)
        };
        let c = commitments.serialize().map_err(|e| frost_err("signing commitments", e))?;
        let payload_bytes = canonical_bytes(&UserRound1 { commitments: Bytes(c), attestation: Bytes(Vec::new()) })?;
        sessions.insert(
            session_id.clone(),
            UserSession {
                party,
                message: payload.message_or_digest.clone(),
                adhoc,
                nonces: Some(nonces),
                own: commitments,
                peers: BTreeMap::new(),
                last_sequence: BTreeMap::new(),
                package: None,
                state: SessionState::AwaitingPackage,
            },
        );
        Ok(PeerMessage {
            session_id: session_id.clone(),
            key_id: self.view.network_key_id.clone(),
            key_epoch: self.view.key_epoch,
            from: self.participant.clone(),
            from_generation: Epoch(0),
            to: None,
            round: 1,
            sequence: 1,
            protocol_version: USER_PROTOCOL_VERSION.into(),
            payload: Bytes(payload_bytes),
        })
    }

    /// Feed a validator's round-1 message (returns `Waiting`) or the
    /// coordinator's round-2 signing package (returns `Share`). Round 2
    /// refuses a package whose message, participant set or commitments
    /// differ from the session, then claims `(nonce slot, operation)` in
    /// `ledger` before signing. A fee bump (same operation, new bytes, same
    /// nonce) is accepted; a different operation at a claimed nonce, or this
    /// operation at a second nonce, returns `ResourceConflict` and aborts the
    /// session.
    pub fn advance(&self, session_id: &SigningSessionId, message: &PeerMessage, ledger: &dyn OneTimeStateLedger) -> OicResult<ProtocolStep> {
        let mut sessions = self.sessions.lock();
        let s = sessions.get_mut(session_id).ok_or_else(|| not_found(format!("unknown session {session_id}")))?;
        match &s.state {
            SessionState::AwaitingPackage => {}
            SessionState::ShareReleased => return Ok(ProtocolStep::Aborted("session already released its share".into())),
            SessionState::Aborted(r) => return Ok(ProtocolStep::Aborted(format!("session aborted: {r}"))),
        }
        if message.session_id != *session_id || message.key_id != self.view.network_key_id || message.key_epoch != self.view.key_epoch {
            return Err(OicError::scope("peer message session/key/epoch does not match the session"));
        }
        if message.protocol_version != USER_PROTOCOL_VERSION {
            return Err(OicError::invalid_request(format!("protocol_version must be {USER_PROTOCOL_VERSION}")));
        }
        if message.to.as_ref().is_some_and(|to| *to != self.participant) || message.from == self.participant {
            return Err(OicError::scope("peer message is not addressed to the user party"));
        }
        if s.last_sequence.get(&message.from).is_some_and(|last| message.sequence <= *last) {
            return Err(OicError::resource_conflict(format!("non-monotonic sequence from {}", message.from)));
        }
        match message.round {
            1 => {
                if !s.adhoc.ids.contains_key(&message.from) || s.peers.contains_key(&message.from) {
                    return Err(OicError::scope(format!("unexpected round-1 message from {}", message.from)));
                }
                let r = decode_round1(message)?;
                let c = SigningCommitments::deserialize(r.commitments.as_slice()).map_err(|e| frost_err("signing commitments", e))?;
                s.peers.insert(message.from.clone(), c);
                s.last_sequence.insert(message.from.clone(), message.sequence);
                Ok(ProtocolStep::Waiting)
            }
            2 => {
                let pkg = SigningPackage::deserialize(message.payload.as_slice()).map_err(|e| frost_err("signing package", e))?;
                if pkg.message().as_slice() != s.message.as_slice() {
                    return Err(OicError::scope("signing package message differs from the approved payload"));
                }
                let pkg_ids: BTreeSet<Identifier> = pkg.signing_commitments().keys().copied().collect();
                let ids: BTreeSet<Identifier> = s.adhoc.ids.values().copied().collect();
                if pkg_ids != ids {
                    return Err(OicError::scope("signing package participant set differs from the session"));
                }
                if pkg.signing_commitment(s.adhoc.key_package.identifier()) != Some(s.own) {
                    return Err(OicError::scope("signing package does not carry the user's round-1 commitment"));
                }
                for (p, c) in &s.peers {
                    if pkg.signing_commitment(&s.adhoc.ids[p]) != Some(*c) {
                        return Err(OicError::scope(format!("signing package commitment for {p} differs from the one {p} sent")));
                    }
                }
                s.last_sequence.insert(message.from.clone(), message.sequence);
                if let Err(e) = ledger.claim_native_nonce(&s.party.nonce_slot, &s.party.operation) {
                    s.abort(format!("native nonce claim refused: {}", e.detail));
                    return Err(e);
                }
                let Some(mut nonces) = s.nonces.take() else {
                    s.abort("nonces missing".into());
                    return Err(OicError::internal("session nonces missing"));
                };
                let signed = frost::round2::sign(&pkg, &nonces, &s.adhoc.key_package).map_err(|e| frost_err("round2 sign", e));
                nonces.zeroize();
                match signed {
                    Ok(share) => {
                        s.package = Some(pkg);
                        s.state = SessionState::ShareReleased;
                        Ok(ProtocolStep::Share(Bytes(share.serialize())))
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

    /// Abort a session: its nonces are wiped and it never produces a share.
    /// Idempotent; an unknown session is `NotFound`.
    ///
    /// Use: a user endpoint calls it when the coordinator aborts before
    /// release (for example a validator refused the envelope).
    pub fn abort(&self, session_id: &SigningSessionId) -> OicResult<()> {
        let mut sessions = self.sessions.lock();
        let s = sessions.get_mut(session_id).ok_or_else(|| not_found(format!("unknown session {session_id}")))?;
        if matches!(s.state, SessionState::AwaitingPackage) {
            s.abort("aborted by caller".into());
        }
        Ok(())
    }

    /// Aggregate every party's share (after this signer released its own)
    /// into an Ed25519 signature under the address key, checked with
    /// `verify_strict`. A wrong share is named and no signature is produced.
    pub fn aggregate(&self, session_id: &SigningSessionId, shares: &[(ParticipantId, Bytes)]) -> OicResult<SignatureBytes> {
        let sessions = self.sessions.lock();
        let s = sessions.get(session_id).ok_or_else(|| not_found(format!("unknown session {session_id}")))?;
        let pkg = s.package.as_ref().ok_or_else(|| OicError::invalid_request("the user has not signed this session"))?;
        let shares = if self.validators.is_empty() {
            crate::signed_share::refuse_signed(shares)?;
            shares.to_vec()
        } else {
            crate::signed_share::open_all(session_id, &self.view.network_key_id, self.view.key_epoch, shares, |p| *p == self.participant, |p| self.validators.get(p).copied())?
        };
        aggregate_adhoc(pkg, &s.adhoc.ids, &s.adhoc.public, &self.view.address_public_key(), s.message.as_slice(), &shares)
    }
}

pub(crate) fn aggregate_adhoc(
    pkg: &SigningPackage,
    ids: &BTreeMap<ParticipantId, Identifier>,
    public: &PublicKeyPackage,
    address_key: &PublicKey,
    message: &[u8],
    shares: &[(ParticipantId, Bytes)],
) -> OicResult<SignatureBytes> {
    let sig = crate::aggregate_attributed(pkg, ids, public, shares)?;
    let out = SignatureBytes { scheme: suite::SCHEME, bytes: Bytes(sig.serialize().map_err(|e| frost_err("signature", e))?) };
    crate::native_verify(address_key, message, &out)?;
    Ok(out)
}

// ---------------------------------------------------------------------------
// Validator side
// ---------------------------------------------------------------------------

/// One user's state at one validator, per network key.
#[derive(Clone)]
pub(crate) struct UserRecord {
    pub(crate) view: UserKeyView,
    /// This validator's share `e_i` of the per-user addend.
    pub(crate) addend: Option<Zeroizing<[u8; 32]>>,
    pub(crate) retired: BTreeSet<PointBytes>,
    pub(crate) agent: Option<AgentState>,
    pub(crate) escrow: Option<EscrowState>,
    pub(crate) backup: Option<BackupState>,
    pub(crate) pending_rotation: Option<PendingRotation>,
}

/// A primary rotation this validator checked and holds until the primary
/// delay has passed. `share` is its share of the deal.
#[derive(Clone)]
pub(crate) struct PendingRotation {
    pub(crate) deal: UserDealPublic,
    pub(crate) share: Zeroizing<[u8; 32]>,
    pub(crate) ready_at: u64,
}

const REVOKED_AGENT_CANNOT_DELEGATE: &str =
    "the backup factor revoked the agent that holds the current share; that share cannot network-delegate";

/// A validator's agent capability state for one user: the cap, how many
/// sessions this validator co-signed under it, and whether the backup
/// factor revoked it.
#[derive(Clone)]
pub(crate) struct AgentState {
    pub(crate) capability: AgentCapability,
    pub(crate) used: u32,
    pub(crate) revoked: bool,
}

impl AgentState {
    /// Refuse a session on `network` under this capability, or one more
    /// session when the budget is spent.
    fn check(&self, network: &NetworkId) -> OicResult<()> {
        if self.revoked {
            return Err(OicError::policy_denied("the agent capability was revoked with the backup factor; recover with the backup factor to sign again"));
        }
        if !self.capability.allows(network) {
            return Err(OicError::policy_denied("the agent capability does not cover this network"));
        }
        if self.used >= self.capability.max_sessions {
            return Err(OicError::budget("the agent capability's session budget is spent"));
        }
        Ok(())
    }
}

/// A validator's backup factor state for one user. `share` is this
/// validator's share of the sealed `a_u(enrollment) - a_backup + m_b`; it
/// is never part of a signing key until a backup recovery unseals it.
#[derive(Clone)]
pub(crate) struct BackupState {
    pub(crate) factor: RecoveryFactor,
    pub(crate) exit: ExitAuthority,
    pub(crate) next_attempt: u64,
    pub(crate) pending: Option<PendingRecovery>,
    pub(crate) point: Bytes,
    pub(crate) mask_point: Bytes,
    pub(crate) commitment: Bytes,
    pub(crate) share: Zeroizing<[u8; 32]>,
}

/// A validator's company escrow state for one user. `share` is this
/// validator's share of `a_u(enrollment) - a_esc`; it is never part of a
/// signing key until a recovery completes.
#[derive(Clone)]
pub(crate) struct EscrowState {
    pub(crate) consent: EscrowConsent,
    pub(crate) point: Bytes,
    pub(crate) commitment: Bytes,
    pub(crate) share: Zeroizing<[u8; 32]>,
    pub(crate) next_attempt: u64,
    pub(crate) pending: Option<PendingRecovery>,
}

impl UserRecord {
    /// Every check of [`FrostProvider::accept_user_deal`]; returns
    /// this validator's share of the dealt secret. Changes nothing.
    fn check_deal(&self, me: Identifier, deal: &UserDealPublic, share: &[u8; 32]) -> OicResult<Scalar> {
        verify_user_signature(self.view.user_point.as_slice(), &deal_statement(&deal.root_id, &deal.kind, &deal.commitment), deal.authorization.as_slice())?;
        let current = point_from_bytes(self.view.user_point.as_slice())?;
        let (commitment, coeffs) = vss_coefficients(deal.commitment.as_slice())?;
        if coeffs.len() != self.view.threshold as usize {
            return Err(OicError::invalid_request("deal commitment degree does not match the network threshold"));
        }
        let expected = match &deal.kind {
            UserDealKind::Rotation { new_registration } => {
                if self.view.network_delegated {
                    return Err(OicError::unsupported("rotation of a network-delegated user is not supported"));
                }
                new_registration.verify()?;
                if new_registration.root_id != deal.root_id {
                    return Err(OicError::scope("new registration is for another root id"));
                }
                let new = point_from_bytes(new_registration.user_point.as_slice())?;
                if new == current || self.retired.contains(&point_bytes(&new)) {
                    return Err(OicError::resource_conflict("the new user point is current or retired"));
                }
                if self.backup.as_ref().is_some_and(|b| b.point == new_registration.user_point) {
                    return Err(OicError::resource_conflict("the new user point is the enrolled backup factor; keep the backup a separate factor"));
                }
                current - new
            }
            UserDealKind::NetworkDelegation => {
                // A revoked agent holds the current share; delegating would
                // block backup recovery for good.
                if self.agent.as_ref().is_some_and(|a| a.revoked) {
                    return Err(OicError::policy_denied(REVOKED_AGENT_CANNOT_DELEGATE));
                }
                if self.view.network_delegated {
                    return Err(OicError::resource_conflict("network delegation is already active"));
                }
                current
            }
        };
        if coeffs[0].as_slice() != point_bytes(&expected).as_slice() {
            return Err(OicError::scope("deal commitment does not commit to the expected secret"));
        }
        check_dealt_share(me, share, &commitment)
    }

    /// Apply a deal that passed [`UserRecord::check_deal`]; `d` is this
    /// validator's share of it (zeroized here).
    fn apply_deal(&mut self, deal: &UserDealPublic, mut d: Scalar) -> OicResult<()> {
        let current = point_from_bytes(self.view.user_point.as_slice())?;
        let new_commitment = if self.view.addend_commitment.as_slice().is_empty() {
            deal.commitment.clone()
        } else {
            add_commitments(self.view.addend_commitment.as_slice(), deal.commitment.as_slice())?
        };
        let mut e = match &self.addend {
            Some(prev) => scalar_from_bytes(prev.as_slice())? + d,
            None => d,
        };
        d.zeroize();
        self.addend = Some(Zeroizing::new(scalar_bytes(&e)));
        e.zeroize();
        self.view.addend_commitment = new_commitment;
        match &deal.kind {
            UserDealKind::Rotation { new_registration } => {
                self.retired.insert(point_bytes(&current));
                self.view.user_point = new_registration.user_point.clone();
            }
            UserDealKind::NetworkDelegation => self.view.network_delegated = true,
        }
        Ok(())
    }

    fn new(view: UserKeyView, escrow: Option<EscrowState>, backup: Option<BackupState>) -> Self {
        UserRecord { view, addend: None, retired: BTreeSet::new(), agent: None, escrow, backup, pending_rotation: None }
    }

    /// Whether this validator holds a secret share for this user (a
    /// rotation addend, a company-escrow share, a backup share or a held
    /// primary rotation's share). A share refresh does not
    /// re-deal these, so `crate::refresh` refuses to refresh such a key.
    pub(crate) fn holds_secret_share(&self) -> bool {
        self.addend.is_some() || self.escrow.is_some() || self.backup.is_some() || self.pending_rotation.is_some()
    }

    /// Point the public view at a newly installed share set of the network
    /// key (a refresh keeps `X_net`, so the address key is unchanged). An
    /// older epoch than the view's is ignored: two installs that race keep
    /// the newer one's view.
    pub(crate) fn move_to_epoch(&mut self, descriptor: &KeyDescriptor, network_public_package: &Bytes) {
        if descriptor.key_epoch < self.view.key_epoch {
            return;
        }
        self.view.key_epoch = descriptor.key_epoch;
        self.view.committee = descriptor.participants.clone();
        self.view.threshold = descriptor.threshold;
        self.view.network_public_package = network_public_package.clone();
    }

    /// The view handed out: the stored view plus the escrow section and the
    /// key-holder record, derived from the current state.
    fn public_view(&self) -> UserKeyView {
        let mut v = self.view.clone();
        v.escrow = self.escrow.as_ref().map(|e| EscrowView {
            holder: e.consent.holder.clone(),
            delay_seconds: e.consent.delay_seconds,
            escrow_point: e.point.clone(),
            next_attempt: e.next_attempt,
            pending: e.pending,
        });
        v.backup = self.backup.as_ref().map(|b| BackupView {
            factor: b.factor,
            exit: b.exit,
            backup_point: b.point.clone(),
            commitment: b.commitment.clone(),
            next_attempt: b.next_attempt,
            pending: b.pending,
        });
        v.pending_rotation = self.pending_rotation.as_ref().and_then(|p| match &p.deal.kind {
            UserDealKind::Rotation { new_registration } => Some(PendingRotationView { new_user_point: new_registration.user_point.clone(), ready_at: p.ready_at }),
            UserDealKind::NetworkDelegation => None,
        });
        v.agent = self.agent.as_ref().map(|a| AgentView { capability: a.capability.clone(), revoked: a.revoked });
        let mut holders = Vec::new();
        let mut user = Vec::new();
        if !v.network_delegated {
            user.extend([KeyPower::CoSign, KeyPower::Rotate, KeyPower::Delegate]);
        }
        // How a revoked agent's share keeps its veto (owner decision,
        // 2026-12-07): the agent holds the same `a_u` as `W`, so taking the
        // veto from it would also take it from `W`, and a stolen backup
        // factor could revoke and then recover unopposed. A rogue agent can
        // at worst block recovery; it still cannot sign.
        // Verify: cargo test --locked -p oic-crypto-provider-frost-ed25519 --test user_share agent_capability
        if self.escrow.is_some() || self.backup.is_some() {
            user.push(KeyPower::CancelRecovery);
        }
        if self.escrow.is_some() && self.agent.is_none() {
            user.push(KeyPower::WithdrawEscrow);
        }
        if !user.is_empty() {
            holders.push(KeyHolder { holder: user_participant_id(&v.root_id).to_string(), powers: user });
        }
        let quorum = format!("validators {}-of-{} on {}", v.threshold, v.committee.len(), v.network_key_id);
        let power = if v.network_delegated { KeyPower::SignAlone } else { KeyPower::CoSign };
        holders.push(KeyHolder { holder: quorum, powers: vec![power] });
        if let Some(a) = self.agent.as_ref().filter(|a| !a.revoked) {
            let networks: Vec<&str> = a.capability.networks.iter().map(|n| n.as_str()).collect();
            let holder = format!("agent capped at {} sessions on {}", a.capability.max_sessions, networks.join(","));
            holders.push(KeyHolder { holder, powers: vec![KeyPower::CoSign] });
        }
        if let Some(e) = &self.escrow {
            holders.push(KeyHolder { holder: e.consent.holder.clone(), powers: vec![KeyPower::Recover] });
        }
        if let Some(b) = &self.backup {
            let holder = format!("backup factor ({}) of {}", b.factor.as_str(), user_participant_id(&v.root_id));
            holders.push(KeyHolder { holder, powers: vec![KeyPower::Recover, KeyPower::RestrictAgent] });
        }
        v.key_holders = holders;
        v
    }
}

/// A validator's user-session state, kept in its `Session`.
pub(crate) struct UserSessionCtx {
    pub(crate) adhoc: Adhoc,
    pub(crate) party: UserParty,
    pub(crate) user_point: Bytes,
    pub(crate) address_key: PublicKey,
    pub(crate) identities: BTreeMap<ParticipantId, ed25519_dalek::VerifyingKey>,
}

/// Validator-side round-1 handling: decode the user-session payload and,
/// for a validator peer, verify its identity attestation.
pub(crate) fn open_round1(ctx: &UserSessionCtx, session_id: &SigningSessionId, network_key_id: &KeyId, payload_message: &[u8], msg: &PeerMessage) -> OicResult<Bytes> {
    let r = decode_round1(msg)?;
    if msg.from != ctx.party.participant {
        let key = ctx.identities.get(&msg.from).ok_or_else(|| OicError::scope(format!("no identity key for {}", msg.from)))?;
        let statement =
            co_sign_statement(
            session_id,
            network_key_id,
            &ctx.party.key,
            &ctx.party.nonce_slot,
            &ctx.party.operation,
            &sha256(payload_message),
            &msg.from,
            r.commitments.as_slice(),
        );
        verify_identity(key, &statement, r.attestation.as_slice())?;
    }
    Ok(r.commitments)
}

/// One old validator's contribution to moving a network key (and every
/// per-user addend) to a new committee. See
/// [`FrostProvider::reshare_deal`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReshareUser {
    /// Super wallet root id.
    pub root_id: RootId,
    /// Current `A_u`.
    pub user_point: Bytes,
    /// `X_u`, the fixed address key.
    pub address_key: Bytes,
    /// Whether network delegation is on.
    pub network_delegated: bool,
    /// User points retired by rotation or escrow recovery; rotating back to one
    /// is refused.
    pub retired: Vec<Bytes>,
    /// The agent capability in force, if any.
    pub agent: Option<AgentCapability>,
    /// Sessions already signed under that capability.
    pub agent_used: u32,
    /// Whether the backup factor revoked the agent capability.
    pub agent_revoked: bool,
    /// The user's addend commitment under the old committee (empty if none).
    pub old_addend_commitment: Bytes,
    /// This dealer's commitment to `lambda_i * e_i` (empty if no addend).
    pub dealt_commitment: Bytes,
    /// Company escrow state, when the user opted in.
    pub escrow: Option<ReshareEscrow>,
    /// Backup factor state, while a backup is enrolled and unused.
    pub backup: Option<ReshareBackup>,
}

/// The backup part of a [`ReshareUser`]. The sealed deal is reshared like
/// any other dealing; its constant term, and so the seal, does not change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReshareBackup {
    pub factor: RecoveryFactor,
    pub exit: ExitAuthority,
    pub next_attempt: u64,
    /// Validators' clocks differ, so receivers keep the latest `ready_at`.
    pub pending: Option<PendingRecovery>,
    pub backup_point: Bytes,
    pub mask_point: Bytes,
    /// The sealed deal's commitment under the old committee.
    pub old_commitment: Bytes,
    /// This dealer's commitment to `lambda_i * (its sealed share)`.
    pub dealt_commitment: Bytes,
}

/// The escrow part of a [`ReshareUser`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReshareEscrow {
    /// The user's escrow consent.
    pub consent: EscrowConsent,
    /// `A_esc`.
    pub escrow_point: Bytes,
    /// Attempt number the next recovery request must sign.
    pub next_attempt: u64,
    /// Validators' clocks differ, so receivers keep the latest `ready_at`.
    pub pending: Option<PendingRecovery>,
    /// The escrow commitment under the old committee.
    pub old_commitment: Bytes,
    /// This dealer's commitment to `lambda_i * (its escrow share)`.
    pub dealt_commitment: Bytes,
}

impl ReshareUser {
    fn same_state(&self, other: &ReshareUser) -> bool {
        let escrow = |e: &Option<ReshareEscrow>| {
            e.as_ref().map(|e| (e.consent.clone(), e.escrow_point.clone(), e.next_attempt, e.pending.map(|p| p.attempt), e.old_commitment.clone()))
        };
        let backup = |b: &Option<ReshareBackup>| {
            b.as_ref().map(|b| (b.factor, b.exit, b.next_attempt, b.pending.map(|p| p.attempt), b.backup_point.clone(), b.mask_point.clone(), b.old_commitment.clone()))
        };
        (&self.root_id, &self.user_point, &self.address_key, self.network_delegated, &self.retired, &self.agent, self.agent_revoked)
            == (&other.root_id, &other.user_point, &other.address_key, other.network_delegated, &other.retired, &other.agent, other.agent_revoked)
            && (&self.old_addend_commitment, escrow(&self.escrow), backup(&self.backup))
                == (&other.old_addend_commitment, escrow(&other.escrow), backup(&other.backup))
    }
}

/// Public part of a reshare deal; every new member receives every dealer's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResharePublic {
    /// Old committee member that produced this deal.
    pub dealer: ParticipantId,
    /// Every old member dealing in this reshare (at least the old threshold).
    pub dealers: Vec<ParticipantId>,
    /// Members of the new committee.
    pub new_committee: Vec<ParticipantId>,
    /// Threshold of the new committee.
    pub new_threshold: u16,
    /// This dealer's commitment to `lambda_i * x_i`.
    pub network_commitment: Bytes,
    /// Per-user state carried over to the new committee.
    pub users: Vec<ReshareUser>,
}

/// Secret sub-shares for one new member. `Debug` is redacted.
pub struct ReshareShare {
    /// Sub-share of the network key.
    pub network: Zeroizing<[u8; 32]>,
    /// Sub-shares of each user's addend.
    pub users: BTreeMap<RootId, Zeroizing<[u8; 32]>>,
    /// Sub-shares of each opted-in user's escrow dealing.
    pub escrow: BTreeMap<RootId, Zeroizing<[u8; 32]>>,
    /// Sub-shares of each enrolled backup's sealed dealing.
    pub backup: BTreeMap<RootId, Zeroizing<[u8; 32]>>,
}

/// One dealer's reshare output: the public part plus one [`ReshareShare`]
/// per new member (deliver each only to its member, encrypted). `Debug` is
/// redacted; there is deliberately no `Serialize`.
pub struct ReshareDeal {
    /// Public part; every new member receives every dealer's.
    pub public: ResharePublic,
    /// One [`ReshareShare`] per new member.
    pub shares: BTreeMap<ParticipantId, ReshareShare>,
}

impl fmt::Debug for ReshareShare {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ReshareShare([REDACTED])")
    }
}

impl fmt::Debug for ReshareDeal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ReshareDeal([REDACTED])")
    }
}

fn mine<'a>(d: &'a ReshareDeal, me: &ParticipantId) -> OicResult<&'a ReshareShare> {
    d.shares.get(me).ok_or_else(|| OicError::scope(format!("dealer {} sent no share for this member", d.public.dealer)))
}

fn identifier_set(participants: &[ParticipantId]) -> OicResult<BTreeSet<Identifier>> {
    let mut set = BTreeSet::new();
    for p in participants {
        if !set.insert(participant_identifier(p)?) {
            return Err(OicError::invalid_request(format!("duplicate participant {p}")));
        }
    }
    Ok(set)
}

impl FrostProvider {
    /// Install this validator's Ed25519 identity key (32-byte seed). User
    /// sessions refuse to start without it: every round-1 commitment is
    /// attested with it, so co-signing is attributable ([`CoSignRecord`]).
    pub fn set_identity_key(&self, mut seed: [u8; 32]) {
        *self.identity.lock() = Some(ed25519_dalek::SigningKey::from_bytes(&seed));
        seed.zeroize();
    }

    /// The identity public key, for the roster. Refuses before [`Self::set_identity_key`].
    pub fn identity_public_key(&self) -> OicResult<[u8; 32]> {
        self.identity.lock().as_ref().map(|k| k.verifying_key().to_bytes()).ok_or_else(|| OicError::unsupported("no identity key set"))
    }

    /// Record a peer validator's identity public key. User sessions refuse a
    /// validator set containing a peer without one, and refuse a round-1
    /// message whose attestation does not verify under it.
    pub fn set_peer_identity(&self, participant: &ParticipantId, public_key: [u8; 32]) -> OicResult<()> {
        let key = ed25519_dalek::VerifyingKey::from_bytes(&public_key).map_err(|_| OicError::invalid_request("invalid identity public key"))?;
        self.peer_identities.lock().insert(participant.clone(), key);
        Ok(())
    }

    /// Open the signature shares given to `aggregate` for one session (see
    /// [`crate::signed_share`]). With an identity key set, every validator's
    /// share must carry that validator's identity signature for this session
    /// (the user party's share is plain by design); otherwise shares must be
    /// plain. A share that fails the check is refused without a culprit.
    pub(crate) fn open_shares(&self, session_id: &SigningSessionId, s: &crate::Session, shares: &[(ParticipantId, Bytes)]) -> OicResult<Vec<(ParticipantId, Bytes)>> {
        let identity = self.identity.lock();
        let Some(own) = identity.as_ref() else {
            crate::signed_share::refuse_signed(shares)?;
            return Ok(shares.to_vec());
        };
        let own = own.verifying_key();
        let peers = self.peer_identities.lock();
        crate::signed_share::open_all(
            session_id,
            &s.key_id,
            s.key_epoch,
            shares,
            |p| s.user.is_some() && is_user_participant(p),
            |p| if *p == self.participant { Some(own) } else { peers.get(p).copied() },
        )
    }

    /// Serialized FROST `PublicKeyPackage` of a loaded network key (public).
    pub fn network_public_package(&self, key_id: &KeyId) -> OicResult<Bytes> {
        let keys = self.keys.lock();
        let k = keys.get(key_id).ok_or_else(|| not_found(format!("no share loaded for key {key_id}")))?;
        Ok(Bytes(k.public_key_package.serialize().map_err(|e| frost_err("public key package", e))?))
    }

    /// Register a user's `A_u` under network key `key_id` and return the
    /// public [`UserKeyView`] with the address key
    /// `X_u = A_u + X_net + tau_u*G`. Refuses: a proof that does not verify
    /// (`InvalidSignature`), so a rogue point is never accepted; an
    /// unloaded key (`NotFound`); a root id already registered under this key
    /// (`ResourceConflict`; use a rotation). A user registered here has no
    /// company escrow and can never get one: escrow is opt-in at enrollment
    /// only ([`Self::register_user_with_escrow`]). Test:
    /// `ac3_registration_without_a_proof_of_knowledge_is_rejected`.
    pub fn register_user(&self, key_id: &KeyId, registration: &UserRegistration) -> OicResult<UserKeyView> {
        self.register(key_id, registration, None, None)
    }

    /// [`Self::register_user`] for a user who opts in to company escrow
    /// recovery at enrollment. `escrow` comes from
    /// [`UserShareKey::escrow_deal`] and `share` is this validator's entry of
    /// its shares. Checks, before storing anything: the consent passes
    /// [`check_recovery_factor`]; the holder's proof verifies under
    /// `A_esc`; the user's authorization verifies under `A_u`; the
    /// commitment has the network threshold's degree and commits to
    /// `A_u - A_esc`; `share` matches it. The view then names the holder as
    /// a key holder with [`KeyPower::Recover`]. Recovery runs through
    /// [`Self::request_escrow_recovery`], [`Self::cancel_escrow_recovery`]
    /// and [`Self::complete_escrow_recovery`]. Test:
    /// `ac35_escrow_recovery_waits_for_the_delay_and_the_user_can_cancel`.
    pub fn register_user_with_escrow(&self, key_id: &KeyId, registration: &UserRegistration, escrow: &EscrowEnrollment, share: &[u8; 32]) -> OicResult<UserKeyView> {
        self.register_user_with_recovery(key_id, registration, Some((escrow, share)), None)
    }

    /// [`Self::register_user`] with any of the recovery opt-ins, which exist
    /// at enrollment only: company escrow (as in
    /// [`Self::register_user_with_escrow`]) and/or a user-held backup factor.
    /// `backup` comes from [`UserShareKey::backup_deal`] and its `&[u8; 32]`
    /// is this validator's entry of [`BackupDeal::shares`].
    ///
    /// Backup checks, before storing anything: the factor passes
    /// [`check_recovery_factor`] without escrow; the [`ExitAuthority`]'s
    /// backup delay is strictly longer than its primary delay; the backup's
    /// proof of knowledge verifies under `A_backup`; the user's
    /// authorization verifies under `A_u`; `A_backup` differs from `A_u`
    /// and from any escrow point; the commitment has the network threshold's
    /// degree and commits to `A_u - A_backup + M_b`; `share` matches it. The
    /// sealed share is kept apart from the signing key. The view then shows
    /// the backup with [`KeyPower::Recover`] and [`KeyPower::RestrictAgent`],
    /// and gives the user [`KeyPower::CancelRecovery`]. Recovery runs through
    /// [`Self::request_backup_recovery`], [`Self::cancel_backup_recovery`]
    /// and [`Self::complete_backup_recovery`]. Test:
    /// `backup_recovery_waits_for_the_longer_delay_and_keeps_the_address`.
    pub fn register_user_with_recovery(
        &self,
        key_id: &KeyId,
        registration: &UserRegistration,
        escrow: Option<(&EscrowEnrollment, &[u8; 32])>,
        backup: Option<(&BackupEnrollment, &[u8; 32])>,
    ) -> OicResult<UserKeyView> {
        self.register(key_id, registration, escrow, backup)
    }

    fn register(
        &self,
        key_id: &KeyId,
        registration: &UserRegistration,
        escrow: Option<(&EscrowEnrollment, &[u8; 32])>,
        backup: Option<(&BackupEnrollment, &[u8; 32])>,
    ) -> OicResult<UserKeyView> {
        let (key_epoch, rec) = self.prepare_registration(key_id, registration, escrow, backup)?;
        self.update_users(|users| {
            if rec.escrow.is_some() || rec.backup.is_some() {
                self.refuse_during_refresh(key_id)?;
            }
            // `install` swaps the key before it takes `users` to move every
            // view, so a view built from the loaded epoch is either moved by
            // it or refused here; retry the registration on `ResourceConflict`.
            if self.keys.lock().get(key_id).map(|k| k.descriptor.key_epoch) != Some(key_epoch) {
                return Err(OicError::resource_conflict(format!("key {key_id} moved off epoch {} during registration; retry", key_epoch)));
            }
            let slot = (key_id.clone(), registration.root_id);
            if users.contains_key(&slot) {
                return Err(OicError::resource_conflict(format!("root {} is already registered under {key_id}; rotate instead", registration.root_id)));
            }
            let out = rec.public_view();
            users.insert(slot, rec);
            Ok(out)
        })
    }

    /// Check a registration with sealed recovery deals the way
    /// [`Self::register_user_with_sealed_recovery`] would, without changing
    /// any state, and return the view it would register (not audited; never
    /// use with real funds). A host that registers one user on several
    /// validators calls this on every validator first, so a sealed share
    /// that does not open or check for one of them refuses the enrollment
    /// everywhere. When this validator already registered the root (an
    /// interrupted enrollment being resent), it returns the stored view only
    /// if the stored enrollment is this one: same user point, and the same
    /// escrow and backup points and commitments. Any other resend is refused
    /// (`ResourceConflict`), so a regenerated deal cannot mix two
    /// enrollments across validators. Otherwise the same refusals as the
    /// registration.
    ///
    /// Verify: `cargo test -p oic-crypto-provider-frost-ed25519 --test user_share sealed`
    pub fn check_user_registration_with_sealed_recovery(
        &self,
        key_id: &KeyId,
        registration: &UserRegistration,
        escrow: Option<&SealedEscrowDeal>,
        backup: Option<&SealedBackupDeal>,
    ) -> OicResult<UserKeyView> {
        let escrow_share = escrow.map(|e| self.open_sealed_share(&e.sealed_shares, &e.public.root_id, SEAL_ESCROW, &e.public.commitment)).transpose()?;
        let backup_share = backup.map(|b| self.open_sealed_share(&b.sealed_shares, &b.public.root_id, SEAL_BACKUP, &b.public.commitment)).transpose()?;
        let (_, rec) = self.prepare_registration(
            key_id,
            registration,
            escrow.zip(escrow_share.as_ref()).map(|(e, s)| (&e.public, &**s)),
            backup.zip(backup_share.as_ref()).map(|(b, s)| (&b.public, &**s)),
        )?;
        if let Some(stored) = self.users.lock().get(&(key_id.clone(), registration.root_id)) {
            let same = stored.view.user_point == rec.view.user_point
                && stored.escrow.as_ref().map(|e| (&e.point, &e.commitment)) == rec.escrow.as_ref().map(|e| (&e.point, &e.commitment))
                && stored.backup.as_ref().map(|b| (&b.point, &b.commitment)) == rec.backup.as_ref().map(|b| (&b.point, &b.commitment));
            return if same {
                Ok(stored.public_view())
            } else {
                Err(OicError::resource_conflict(format!("root {} is registered here with another enrollment", registration.root_id)))
            };
        }
        if rec.escrow.is_some() || rec.backup.is_some() {
            self.refuse_during_refresh(key_id)?;
        }
        Ok(rec.public_view())
    }

    /// Everything [`Self::register`] checks, as the record it would insert
    /// and the key epoch it was built from; no state changes.
    fn prepare_registration(
        &self,
        key_id: &KeyId,
        registration: &UserRegistration,
        escrow: Option<(&EscrowEnrollment, &[u8; 32])>,
        backup: Option<(&BackupEnrollment, &[u8; 32])>,
    ) -> OicResult<(Epoch, UserRecord)> {
        registration.verify()?;
        let (desc, pkp) = {
            let keys = self.keys.lock();
            let k = keys.get(key_id).ok_or_else(|| not_found(format!("no share loaded for key {key_id}")))?;
            (k.descriptor.clone(), k.public_key_package.clone())
        };
        let x_net = point_from_bytes(&pkp.verifying_key().serialize().map_err(|e| frost_err("network key", e))?)?;
        let a = point_from_bytes(registration.user_point.as_slice())?;
        let address = a + x_net + mul_base(&public_tweak(&registration.root_id)?);
        if is_identity(&address) {
            return Err(OicError::invalid_request("address key would be the identity"));
        }
        let escrow = match escrow {
            None => None,
            Some((e, share)) => {
                check_recovery_factor(RecoveryFactor::CompanyEscrow, Some(&e.consent))?;
                if e.root_id != registration.root_id {
                    return Err(OicError::scope("escrow enrollment is for another root id"));
                }
                let esc = point_from_bytes(e.escrow_point.as_slice())?;
                if esc == a {
                    return Err(OicError::invalid_request("the escrow point equals the user point"));
                }
                verify_user_signature(e.escrow_point.as_slice(), &escrow_holder_statement(&e.root_id, &e.escrow_point, &e.consent), e.holder_proof.as_slice())?;
                verify_user_signature(
                    registration.user_point.as_slice(),
                    &escrow_user_statement(&e.root_id, &e.escrow_point, &e.consent, &e.commitment),
                    e.authorization.as_slice(),
                )?;
                let (commitment, coeffs) = vss_coefficients(e.commitment.as_slice())?;
                if coeffs.len() != desc.threshold as usize || coeffs[0].as_slice() != point_bytes(&(a - esc)).as_slice() {
                    return Err(OicError::scope("escrow commitment does not commit to A_u - A_esc at the network threshold"));
                }
                let mut d = check_dealt_share(self.identifier, share, &commitment)?;
                let share = Zeroizing::new(scalar_bytes(&d));
                d.zeroize();
                Some(EscrowState { consent: e.consent.clone(), point: e.escrow_point.clone(), commitment: e.commitment.clone(), share, next_attempt: 0, pending: None })
            }
        };
        let backup = match backup {
            None => None,
            Some((b, share)) => {
                check_recovery_factor(b.factor, None)?;
                b.exit.check()?;
                if b.root_id != registration.root_id {
                    return Err(OicError::scope("backup enrollment is for another root id"));
                }
                let bp = point_from_bytes(b.backup_point.as_slice())?;
                let mp = point_from_bytes(b.mask_point.as_slice())?;
                if bp == a || escrow.as_ref().is_some_and(|e| e.point == b.backup_point) {
                    return Err(OicError::invalid_request("the backup point equals the user point or the escrow point"));
                }
                verify_user_signature(b.backup_point.as_slice(), &backup_factor_statement(&b.root_id, b.factor, &b.backup_point, &b.mask_point), b.backup_proof.as_slice())?;
                verify_user_signature(
                    registration.user_point.as_slice(),
                    &backup_user_statement(&b.root_id, b.factor, &b.exit, &b.backup_point, &b.mask_point, &b.commitment),
                    b.authorization.as_slice(),
                )?;
                let (commitment, coeffs) = vss_coefficients(b.commitment.as_slice())?;
                if coeffs.len() != desc.threshold as usize || coeffs[0].as_slice() != point_bytes(&(a - bp + mp)).as_slice() {
                    return Err(OicError::scope("backup commitment does not commit to A_u - A_backup + M_b at the network threshold"));
                }
                let mut d = check_dealt_share(self.identifier, share, &commitment)?;
                let share = Zeroizing::new(scalar_bytes(&d));
                d.zeroize();
                Some(BackupState {
                    factor: b.factor,
                    exit: b.exit,
                    next_attempt: 0,
                    pending: None,
                    point: b.backup_point.clone(),
                    mask_point: b.mask_point.clone(),
                    commitment: b.commitment.clone(),
                    share,
                })
            }
        };
        let view = UserKeyView {
            root_id: registration.root_id,
            network_key_id: key_id.clone(),
            key_epoch: desc.key_epoch,
            committee: desc.participants.clone(),
            threshold: desc.threshold,
            network_public_package: Bytes(pkp.serialize().map_err(|e| frost_err("public key package", e))?),
            user_point: registration.user_point.clone(),
            address_key: Bytes(point_bytes(&address).to_vec()),
            addend_commitment: Bytes(Vec::new()),
            network_delegated: false,
            escrow: None,
            backup: None,
            agent: None,
            pending_rotation: None,
            key_holders: Vec::new(),
        };
        Ok((desc.key_epoch, UserRecord::new(view, escrow, backup)))
    }

    /// An escrow holder asks to recover a user who opted in. `signature`
    /// comes from [`UserShareKey::sign_escrow_request`] by `a_esc` for the
    /// view's `next_attempt`. Starts the delay: the recovery can complete at
    /// `now + delay_seconds` (`now` in Unix seconds from this validator's
    /// clock), and the user can cancel until then; the returned view shows
    /// the pending recovery so the wallet can notify the user. Refuses a user
    /// without escrow (`PolicyDenied`), a recovery already pending
    /// (`ResourceConflict`), and a signature that is not the holder's for this
    /// attempt (`InvalidSignature`), so an old request cannot be replayed.
    pub fn request_escrow_recovery(&self, key_id: &KeyId, root_id: &RootId, signature: &Bytes, now: u64) -> OicResult<UserKeyView> {
        self.update_users(|users| {
            let rec = users.get_mut(&(key_id.clone(), *root_id)).ok_or_else(|| not_found(format!("root {root_id} is not registered")))?;
            let e = rec.escrow.as_mut().ok_or_else(|| {
                OicError::policy_denied("this user did not opt in to escrow recovery; the company plus the quorum can never rebuild its share")
            })?;
            if e.pending.is_some() {
                return Err(OicError::resource_conflict("an escrow recovery is already pending"));
            }
            verify_user_signature(e.point.as_slice(), &escrow_attempt_statement(ESCROW_REQUEST_CONTEXT, root_id, &e.point, e.next_attempt), signature.as_slice())?;
            let ready_at = now.checked_add(e.consent.delay_seconds).ok_or_else(|| OicError::invalid_request("clock value overflows"))?;
            e.pending = Some(PendingRecovery { attempt: e.next_attempt, ready_at });
            e.next_attempt += 1;
            Ok(rec.public_view())
        })
    }

    /// The user cancels a pending escrow recovery. `signature` comes from
    /// [`UserShareKey::sign_escrow_cancel`] by the current user share (the
    /// holder cannot cancel). Refuses when nothing is pending (`NotFound`),
    /// the signature is not the current user's for the pending attempt
    /// (`InvalidSignature`). A share whose agent capability the backup
    /// revoked can still cancel: it is also `W`'s share.
    pub fn cancel_escrow_recovery(&self, key_id: &KeyId, root_id: &RootId, signature: &Bytes) -> OicResult<UserKeyView> {
        self.update_users(|users| {
            let rec = users.get_mut(&(key_id.clone(), *root_id)).ok_or_else(|| not_found(format!("root {root_id} is not registered")))?;
            let user_point = rec.view.user_point.clone();
            let e = rec.escrow.as_mut().ok_or_else(|| OicError::policy_denied("this user did not opt in to escrow recovery"))?;
            let pending = e.pending.ok_or_else(|| not_found("no escrow recovery is pending"))?;
            verify_user_signature(user_point.as_slice(), &escrow_attempt_statement(ESCROW_CANCEL_CONTEXT, root_id, &e.point, pending.attempt), signature.as_slice())?;
            e.pending = None;
            Ok(rec.public_view())
        })
    }

    /// Complete a pending escrow recovery once `now >= ready_at`: the
    /// validators' per-user addend becomes the escrowed `a_u - a_esc`, the
    /// current user point is retired, and `A_esc` becomes the user point, so
    /// the escrow holder co-signs with any `t` validators for the same
    /// address and the old user share is refused. The escrow is used up (it
    /// leaves the key-holder record). The holder then hands the user a new
    /// share with an ordinary [`UserShareKey::rotation_deal`]. Refuses before
    /// the delay (`PolicyDenied`), with nothing pending (`NotFound`), and for
    /// a network-delegated user (`UnsupportedCapability`).
    pub fn complete_escrow_recovery(&self, key_id: &KeyId, root_id: &RootId, now: u64) -> OicResult<UserKeyView> {
        self.update_users(|users| {
            self.refuse_during_refresh(key_id)?;
            let rec = users.get_mut(&(key_id.clone(), *root_id)).ok_or_else(|| not_found(format!("root {root_id} is not registered")))?;
            let e = rec.escrow.as_ref().ok_or_else(|| OicError::policy_denied("this user did not opt in to escrow recovery"))?;
            let pending = e.pending.ok_or_else(|| not_found("no escrow recovery is pending"))?;
            if now < pending.ready_at {
                return Err(OicError::policy_denied(format!("escrow recovery delay has not elapsed; it can complete at {}", pending.ready_at)));
            }
            if rec.view.network_delegated {
                return Err(OicError::unsupported("escrow recovery of a network-delegated user is not supported"));
            }
            let e = rec.escrow.take().ok_or_else(|| OicError::internal("escrow vanished"))?;
            let current = point_from_bytes(rec.view.user_point.as_slice())?;
            rec.retired.insert(point_bytes(&current));
            rec.addend = Some(e.share.clone());
            rec.view.addend_commitment = e.commitment.clone();
            rec.view.user_point = e.point.clone();
            // A rotation queued by the retired share must not delay the handoff.
            rec.pending_rotation = None;
            Ok(rec.public_view())
        })
    }

    /// The current public view of a registered user (`NotFound` otherwise).
    pub fn user_view(&self, key_id: &KeyId, root_id: &RootId) -> OicResult<UserKeyView> {
        self.users.lock().get(&(key_id.clone(), *root_id)).map(|r| r.public_view()).ok_or_else(|| not_found(format!("root {root_id} is not registered")))
    }

    /// The root ids of every user registered under network key `key_id`,
    /// in order. A node calls it at start, after
    /// [`Self::with_user_state`] reloaded the sealed state and the network
    /// key is loaded, to call `oic_signer::Signer::load_user_key` for each.
    ///
    /// Verify: `cargo test -p oic-service-node-runner users`
    pub fn registered_users(&self, key_id: &KeyId) -> Vec<RootId> {
        self.users.lock().keys().filter(|(k, _)| k == key_id).map(|(_, root)| *root).collect()
    }

    /// Put a user under agent delegation: from now on this validator
    /// co-signs for the user only on `capability.networks` and at most
    /// `capability.max_sessions` times. `signature` comes from
    /// [`UserShareKey::sign_agent_capability`] by the current share. Refuses
    /// an empty capability, a signature that does not verify, or replacing an
    /// existing capability (`ResourceConflict`: the agent holds the share and
    /// could otherwise raise its own cap). To lower or revoke it later, use
    /// [`Self::change_agent_capability`] with the backup factor. Test:
    /// `agent_capability_caps_sessions_and_networks`.
    pub fn grant_agent_capability(&self, key_id: &KeyId, root_id: &RootId, capability: &AgentCapability, signature: &Bytes) -> OicResult<()> {
        if capability.networks.is_empty() || capability.max_sessions == 0 {
            return Err(OicError::invalid_request("an agent capability needs at least one network and one session"));
        }
        self.update_users(|users| {
            let rec = users.get_mut(&(key_id.clone(), *root_id)).ok_or_else(|| not_found(format!("root {root_id} is not registered")))?;
            verify_user_signature(rec.view.user_point.as_slice(), &capability.statement(root_id), signature.as_slice())?;
            if rec.agent.is_some() {
                return Err(OicError::resource_conflict("an agent capability is already in force for this user"));
            }
            rec.agent = Some(AgentState { capability: capability.clone(), used: 0, revoked: false });
            Ok(())
        })
    }

    /// Lower or revoke a user's agent capability with a factor the agent
    /// does not hold: the backup factor enrolled at enrollment. `signature`
    /// comes from [`UserShareKey::sign_agent_change`] by `a_backup` over
    /// [`AgentCapabilityChange::statement`] for the capability in force.
    /// [`AgentCapabilityChange::Lower`] must pass
    /// [`AgentCapability::check_lowering`]; [`AgentCapabilityChange::Revoke`]
    /// makes this validator refuse every session of the current share, and
    /// of any share it rotates to, until a backup recovery completes (which
    /// clears the capability). Narrowing applies at once; it does not wait
    /// for the backup delay. Refuses: no backup enrolled (`PolicyDenied`; the
    /// share alone never lowers its own cap), no capability (`NotFound`), a
    /// revoked capability (`ResourceConflict`), a signature that is not the
    /// backup's over this change of this capability (`InvalidSignature`).
    /// Test: `agent_capability_is_lowered_or_revoked_only_with_the_backup_factor`.
    pub fn change_agent_capability(&self, key_id: &KeyId, root_id: &RootId, change: &AgentCapabilityChange, signature: &Bytes) -> OicResult<UserKeyView> {
        self.update_users(|users| {
            let rec = users.get_mut(&(key_id.clone(), *root_id)).ok_or_else(|| not_found(format!("root {root_id} is not registered")))?;
            let backup = rec.backup.as_ref().ok_or_else(|| {
                OicError::policy_denied("no backup factor is enrolled, so no factor the agent does not hold can change its capability")
            })?;
            let agent = rec.agent.as_mut().ok_or_else(|| not_found("no agent capability is in force"))?;
            if agent.revoked {
                return Err(OicError::resource_conflict("the agent capability is revoked; recover with the backup factor"));
            }
            verify_user_signature(backup.point.as_slice(), &change.statement(root_id, backup.point.as_slice(), &agent.capability), signature.as_slice())?;
            match change {
                AgentCapabilityChange::Lower(lower) => {
                    agent.capability.check_lowering(lower)?;
                    agent.capability = lower.clone();
                }
                AgentCapabilityChange::Revoke => agent.revoked = true,
            }
            Ok(rec.public_view())
        })
    }

    /// Withdraw a user's company escrow consent with the user's factor:
    /// `signature` comes from [`UserShareKey::sign_escrow_withdrawal`] by the
    /// current user share. The escrow dealing is erased (zeroized), any
    /// pending escrow recovery ends, and the holder leaves the key-holder
    /// record. There is no way to opt in again. Refuses: a user without
    /// escrow (`PolicyDenied`); a user under an agent capability
    /// (`PolicyDenied`: the agent holds the share and must not remove the
    /// user's recovery path); a signature that is not the current share's
    /// (`InvalidSignature`), so neither the holder nor a retired share can
    /// withdraw. Test: `escrow_consent_is_withdrawn_only_with_the_user_share`.
    pub fn withdraw_escrow_consent(&self, key_id: &KeyId, root_id: &RootId, signature: &Bytes) -> OicResult<UserKeyView> {
        self.update_users(|users| {
            let rec = users.get_mut(&(key_id.clone(), *root_id)).ok_or_else(|| not_found(format!("root {root_id} is not registered")))?;
            let e = rec.escrow.as_ref().ok_or_else(|| OicError::policy_denied("this user did not opt in to escrow recovery"))?;
            if rec.agent.is_some() {
                return Err(OicError::policy_denied("an agent holds the user share under a capability; it cannot withdraw the user's escrow recovery path"));
            }
            verify_user_signature(
                rec.view.user_point.as_slice(),
                &escrow_withdraw_statement(root_id, &e.point, &rec.view.user_point),
                signature.as_slice(),
            )?;
            rec.escrow = None;
            Ok(rec.public_view())
        })
    }

    /// Backup recovery, step 1: the backup factor asks to take over the user
    /// position. `proof` comes from [`UserShareKey::sign_backup_request`]:
    /// a fresh proof of knowledge of `a_backup` over [`recover_statement`]
    /// (context [`RECOVER_CONTEXT`], this root id and network key, the
    /// current user point and the view's `next_attempt`). Starts the backup
    /// delay of the user's [`ExitAuthority`]: the recovery can complete at
    /// `now + backup_delay_seconds` (Unix seconds by this validator's clock),
    /// and the primary (`W`) can cancel it until then
    /// ([`Self::cancel_backup_recovery`]). The view shows the pending
    /// recovery so the wallet can tell `W`. Nothing is unsealed yet.
    /// Refuses: no backup enrolled (`PolicyDenied`: the quorum, or the
    /// company plus the quorum, can never start one), a network-delegated
    /// user (`UnsupportedCapability`), a recovery already pending
    /// (`ResourceConflict`), and a proof that is not the enrolled backup's
    /// over this exact statement (`InvalidSignature`).
    pub fn request_backup_recovery(&self, key_id: &KeyId, root_id: &RootId, proof: &Bytes, now: u64) -> OicResult<UserKeyView> {
        self.update_users(|users| {
            let rec = users.get_mut(&(key_id.clone(), *root_id)).ok_or_else(|| not_found(format!("root {root_id} is not registered")))?;
            if rec.view.network_delegated {
                return Err(OicError::unsupported("backup recovery of a network-delegated user is not supported"));
            }
            let user_point = rec.view.user_point.clone();
            let b = rec.backup.as_mut().ok_or_else(|| {
                OicError::policy_denied("no backup factor was enrolled for this user; the quorum alone can never recover its share")
            })?;
            if b.pending.is_some() {
                return Err(OicError::resource_conflict("a backup recovery is already pending"));
            }
            verify_user_signature(
                b.point.as_slice(),
                &recover_statement(root_id, key_id, &b.point, &user_point, &b.commitment, b.next_attempt),
                proof.as_slice(),
            )?;
            let ready_at = now.checked_add(b.exit.backup_delay_seconds).ok_or_else(|| OicError::invalid_request("clock value overflows"))?;
            b.pending = Some(PendingRecovery { attempt: b.next_attempt, ready_at });
            b.next_attempt += 1;
            Ok(rec.public_view())
        })
    }

    /// The primary (`W`, the current user share) cancels a pending backup
    /// recovery during the backup delay. `signature` comes from
    /// [`UserShareKey::sign_backup_cancel`]. The used attempt number is not
    /// reused, so the cancelled request cannot be replayed. Refuses: no
    /// backup (`PolicyDenied`), nothing pending (`NotFound`), and a signature
    /// that is not the current share's for the pending attempt
    /// (`InvalidSignature`; the backup cannot cancel itself into a retry
    /// loop, and a retired share cannot cancel). A share whose agent
    /// capability the backup revoked can still cancel: it is also `W`'s
    /// share, and a stolen backup must not be able to revoke and then
    /// recover unopposed.
    pub fn cancel_backup_recovery(&self, key_id: &KeyId, root_id: &RootId, signature: &Bytes) -> OicResult<UserKeyView> {
        self.update_users(|users| {
            let rec = users.get_mut(&(key_id.clone(), *root_id)).ok_or_else(|| not_found(format!("root {root_id} is not registered")))?;
            let user_point = rec.view.user_point.clone();
            let b = rec.backup.as_mut().ok_or_else(|| OicError::policy_denied("no backup factor is enrolled for this user"))?;
            let pending = b.pending.ok_or_else(|| not_found("no backup recovery is pending"))?;
            verify_user_signature(user_point.as_slice(), &backup_cancel_statement(root_id, &b.point, pending.attempt), signature.as_slice())?;
            b.pending = None;
            Ok(rec.public_view())
        })
    }

    /// Backup recovery, step 2, once `now >= ready_at`: `mask` is `m_b` from
    /// [`UserShareKey::backup_unseal_mask`]. Checks `m_b*G == M_b`, unseals
    /// this validator's share (`share - m_b` is its share of
    /// `a_u(enrollment) - a_backup`, checked against the unsealed
    /// commitment), makes it the per-user addend, retires the current user
    /// point and makes `A_backup` the user point. The address does not
    /// change; the lost share is refused at aggregation; the backup is used
    /// up (it leaves the record); any agent capability ends, because the
    /// share the agent held is retired; a pending primary rotation is
    /// dropped. Refuses: before the delay (`PolicyDenied`), nothing pending
    /// (`NotFound`), a mask that does not open the seal (`ScopeMismatch`),
    /// a network-delegated user (`UnsupportedCapability`).
    pub fn complete_backup_recovery(&self, key_id: &KeyId, root_id: &RootId, mask: &[u8; 32], now: u64) -> OicResult<UserKeyView> {
        self.update_users(|users| {
            self.refuse_during_refresh(key_id)?;
            let rec = users.get_mut(&(key_id.clone(), *root_id)).ok_or_else(|| not_found(format!("root {root_id} is not registered")))?;
            let b = rec.backup.as_ref().ok_or_else(|| OicError::policy_denied("no backup factor is enrolled for this user"))?;
            let pending = b.pending.ok_or_else(|| not_found("no backup recovery is pending"))?;
            if now < pending.ready_at {
                return Err(OicError::policy_denied(format!("the backup delay has not elapsed; the recovery can complete at {}", pending.ready_at)));
            }
            if rec.view.network_delegated {
                return Err(OicError::unsupported("backup recovery of a network-delegated user is not supported"));
            }
            let mut m = scalar_from_bytes(mask)?;
            let mask_point = point_from_bytes(b.mask_point.as_slice())?;
            if mul_base(&m) != mask_point {
                m.zeroize();
                return Err(OicError::scope("the mask does not open the sealed backup deal"));
            }
            let (_, coeffs) = vss_coefficients(b.commitment.as_slice())?;
            let mut unsealed = point_bytes(&(point_from_bytes(&coeffs[0])? - mask_point)).to_vec();
            for c in &coeffs[1..] {
                unsealed.extend_from_slice(c);
            }
            let unsealed = Bytes(unsealed);
            let (commitment, _) = vss_coefficients(unsealed.as_slice())?;
            let mut s = scalar_from_bytes(b.share.as_slice())? - m;
            m.zeroize();
            let share = Zeroizing::new(scalar_bytes(&s));
            s.zeroize();
            check_dealt_share(self.identifier, share.as_slice(), &commitment)?;
            let current = point_from_bytes(rec.view.user_point.as_slice())?;
            let b = rec.backup.take().ok_or_else(|| OicError::internal("backup vanished"))?;
            rec.retired.insert(point_bytes(&current));
            rec.addend = Some(share);
            rec.view.addend_commitment = unsealed;
            rec.view.user_point = b.point.clone();
            rec.agent = None;
            rec.pending_rotation = None;
            Ok(rec.public_view())
        })
    }

    /// Accept a user's rotation or network-delegation deal. `share` is this
    /// validator's entry of [`UserDeal::shares`]. Checks, all before any
    /// state changes: the authorization verifies under the current user
    /// point; the commitment has the network threshold's degree; this share
    /// matches the commitment; the commitment's constant term is
    /// `A_old - A_new` (rotation, with a valid registration proof for a new
    /// point that is neither retired nor the enrolled backup point) or `A_u`
    /// (delegation). Then adds the share to this validator's per-user
    /// addend, and for a rotation retires the old point, so a session with
    /// the old share fails at aggregation. Returns the updated view.
    ///
    /// When the user's [`ExitAuthority`] has a non-zero primary delay, a
    /// rotation (the primary's exit) is refused here (`PolicyDenied`): use
    /// [`Self::accept_user_deal_at`], which holds it for that delay. Also
    /// refuses any deal while a primary rotation is pending
    /// (`ResourceConflict`). Test:
    /// `rotation_keeps_the_address_and_refuses_the_old_share`.
    pub fn accept_user_deal(&self, key_id: &KeyId, deal: &UserDealPublic, share: &[u8; 32]) -> OicResult<UserKeyView> {
        self.accept_deal(key_id, deal, share, None)
    }

    /// [`Self::accept_user_deal`] with this validator's clock `now` (Unix
    /// seconds). A rotation for a user whose [`ExitAuthority`] has a
    /// non-zero primary delay is checked in full now and held until
    /// `now + primary_delay_seconds`; the view shows it as
    /// `pending_rotation`. Complete it with [`Self::complete_user_rotation`].
    /// Any other deal applies at once, as with `accept_user_deal`.
    pub fn accept_user_deal_at(&self, key_id: &KeyId, deal: &UserDealPublic, share: &[u8; 32], now: u64) -> OicResult<UserKeyView> {
        self.accept_deal(key_id, deal, share, Some(now))
    }

    /// Open this validator's share of a [`SealedUserDeal`] with its identity
    /// key, then run [`Self::accept_user_deal_at`] (not audited; never use
    /// with real funds). Use it when the deal came through an untrusted
    /// relay such as the API. Refuses: no identity key
    /// (`UnsupportedCapability`); no sealed share for this validator or a
    /// malformed one (`InvalidRequest`); a share sealed to another
    /// validator, root id, deal kind or commitment, or a tampered ciphertext
    /// (`InvalidSignature`); then everything `accept_user_deal_at` refuses.
    ///
    /// Verify: `cargo test -p oic-crypto-provider-frost-ed25519 --test user_share sealed`
    pub fn accept_sealed_user_deal_at(&self, key_id: &KeyId, deal: &SealedUserDeal, now: u64) -> OicResult<UserKeyView> {
        let p = &deal.public;
        let share = self.open_sealed_share(&deal.sealed_shares, &p.root_id, user_deal_tag(&p.kind), &p.commitment)?;
        self.accept_user_deal_at(key_id, p, &share, now)
    }

    /// Check a [`SealedUserDeal`] the way [`Self::accept_sealed_user_deal_at`]
    /// would, without changing any state (not audited; never use with real
    /// funds). A host that applies one deal to several validators calls this
    /// on every validator first, so a share that does not open or check for
    /// one of them refuses the deal everywhere instead of rotating some
    /// validators and not others. Same refusals as `accept_sealed_user_deal_at`,
    /// except the clock-dependent hold.
    ///
    /// Verify: `cargo test -p oic-crypto-provider-frost-ed25519 --test user_share sealed`
    pub fn check_sealed_user_deal(&self, key_id: &KeyId, deal: &SealedUserDeal) -> OicResult<()> {
        let p = &deal.public;
        let share = self.open_sealed_share(&deal.sealed_shares, &p.root_id, user_deal_tag(&p.kind), &p.commitment)?;
        self.refuse_during_refresh(key_id)?;
        let users = self.users.lock();
        let rec = users.get(&(key_id.clone(), p.root_id)).ok_or_else(|| not_found(format!("root {} is not registered", p.root_id)))?;
        if rec.pending_rotation.is_some() {
            return Err(OicError::resource_conflict("a primary rotation is pending; complete it first"));
        }
        rec.check_deal(self.identifier, p, &share)?.zeroize();
        Ok(())
    }

    /// [`Self::register_user_with_recovery`] with sealed deals: opens this
    /// validator's share of each given deal with its identity key, then
    /// registers (not audited; never use with real funds). Same refusals as
    /// [`Self::accept_sealed_user_deal_at`] for each sealed share, then
    /// those of `register_user_with_recovery`.
    ///
    /// Verify: `cargo test -p oic-crypto-provider-frost-ed25519 --test user_share sealed`
    pub fn register_user_with_sealed_recovery(
        &self,
        key_id: &KeyId,
        registration: &UserRegistration,
        escrow: Option<&SealedEscrowDeal>,
        backup: Option<&SealedBackupDeal>,
    ) -> OicResult<UserKeyView> {
        let escrow_share = escrow.map(|e| self.open_sealed_share(&e.sealed_shares, &e.public.root_id, SEAL_ESCROW, &e.public.commitment)).transpose()?;
        let backup_share = backup.map(|b| self.open_sealed_share(&b.sealed_shares, &b.public.root_id, SEAL_BACKUP, &b.public.commitment)).transpose()?;
        self.register_user_with_recovery(
            key_id,
            registration,
            escrow.zip(escrow_share.as_ref()).map(|(e, s)| (&e.public, &**s)),
            backup.zip(backup_share.as_ref()).map(|(b, s)| (&b.public, &**s)),
        )
    }

    fn open_sealed_share(&self, sealed: &BTreeMap<ParticipantId, Bytes>, root_id: &RootId, kind: &str, commitment: &Bytes) -> OicResult<Zeroizing<[u8; 32]>> {
        let mine = sealed.get(&self.participant).ok_or_else(|| OicError::invalid_request(format!("the deal carries no sealed share for {}", self.participant)))?;
        let identity = self.identity.lock();
        let identity = identity.as_ref().ok_or_else(|| OicError::unsupported("no identity key set; sealed deals open with it"))?;
        open_share(identity, &seal_context(&self.participant, root_id, kind, commitment), mine.as_slice())
    }

    /// Cancel a primary rotation held by [`Self::accept_user_deal_at`]
    /// before it completes (not audited; never use with real funds).
    /// `signature` comes from [`UserShareKey::sign_rotation_cancel`] by the
    /// current user share over [`rotation_cancel_statement`], rebuilt here
    /// from this validator's record. The held deal and its share are
    /// dropped and the change is written to the sealed per-user state. A
    /// stolen share that queued a rotation cannot complete it once the user
    /// cancels; the user then rotates or recovers as usual. Refuses: no
    /// rotation pending (`NotFound`); a signature by any other key (the new
    /// share included) or over another pending rotation
    /// (`InvalidSignature`).
    ///
    /// Verify: `cargo test -p oic-crypto-provider-frost-ed25519 --test user_share rotation_cancel`
    pub fn cancel_user_rotation(&self, key_id: &KeyId, root_id: &RootId, signature: &Bytes) -> OicResult<UserKeyView> {
        self.update_users(|users| {
            let rec = users.get_mut(&(key_id.clone(), *root_id)).ok_or_else(|| not_found(format!("root {root_id} is not registered")))?;
            let p = rec.pending_rotation.as_ref().ok_or_else(|| not_found("no primary rotation is pending"))?;
            let UserDealKind::Rotation { new_registration } = &p.deal.kind else {
                return Err(OicError::internal("a held deal that is not a rotation"));
            };
            let statement = rotation_cancel_statement(root_id, key_id, &rec.view.user_point, &new_registration.user_point, p.ready_at);
            verify_user_signature(rec.view.user_point.as_slice(), &statement, signature.as_slice())?;
            rec.pending_rotation = None;
            Ok(rec.public_view())
        })
    }

    /// Apply a primary rotation held by [`Self::accept_user_deal_at`] once
    /// `now >= ready_at`. The deal is checked again against the current
    /// state, so it fails (and is dropped) if the user point changed since,
    /// for example after a backup or escrow recovery. Refuses before the
    /// primary delay (`PolicyDenied`) and with nothing pending (`NotFound`).
    pub fn complete_user_rotation(&self, key_id: &KeyId, root_id: &RootId, now: u64) -> OicResult<UserKeyView> {
        self.update_users(|users| {
            self.refuse_during_refresh(key_id)?;
            let rec = users.get_mut(&(key_id.clone(), *root_id)).ok_or_else(|| not_found(format!("root {root_id} is not registered")))?;
            let ready_at = rec.pending_rotation.as_ref().ok_or_else(|| not_found("no primary rotation is pending"))?.ready_at;
            if now < ready_at {
                return Err(OicError::policy_denied(format!("the primary delay has not elapsed; the rotation can complete at {ready_at}")));
            }
            let p = rec.pending_rotation.take().ok_or_else(|| OicError::internal("pending rotation vanished"))?;
            // A deal that no longer checks is dropped, and the drop is
            // committed, so a stale rotation cannot block later deals.
            let d = match rec.check_deal(self.identifier, &p.deal, &p.share) {
                Ok(d) => d,
                Err(e) => return Ok(Err(e)),
            };
            rec.apply_deal(&p.deal, d)?;
            Ok(Ok(rec.public_view()))
        })?
    }

    fn accept_deal(&self, key_id: &KeyId, deal: &UserDealPublic, share: &[u8; 32], now: Option<u64>) -> OicResult<UserKeyView> {
        self.update_users(|users| {
            self.refuse_during_refresh(key_id)?;
            let rec = users.get_mut(&(key_id.clone(), deal.root_id)).ok_or_else(|| not_found(format!("root {} is not registered", deal.root_id)))?;
            if rec.pending_rotation.is_some() {
                return Err(OicError::resource_conflict("a primary rotation is pending; complete it first"));
            }
            let mut d = rec.check_deal(self.identifier, deal, share)?;
            let delay = match deal.kind {
                UserDealKind::Rotation { .. } => rec.backup.as_ref().map_or(0, |b| b.exit.primary_delay_seconds),
                UserDealKind::NetworkDelegation => 0,
            };
            if delay == 0 {
                rec.apply_deal(deal, d)?;
                return Ok(rec.public_view());
            }
            d.zeroize();
            let now = now.ok_or_else(|| {
                OicError::policy_denied(format!("this user's exit authority holds primary rotations for {delay} s; use accept_user_deal_at"))
            })?;
            let ready_at = now.checked_add(delay).ok_or_else(|| OicError::invalid_request("clock value overflows"))?;
            rec.pending_rotation = Some(PendingRotation { deal: deal.clone(), share: Zeroizing::new(*share), ready_at });
            Ok(rec.public_view())
        })
    }

    /// Committee change, dealer side: called by each validator in `dealers`
    /// (at least the old threshold, all holding the key). Deals
    /// `lambda_i * x_i` and, for every user with an addend,
    /// `lambda_i * e_i`, `new_threshold`-of-`new_committee`. Give every
    /// dealer's deal to every new member's [`Self::reshare_receive`]. The
    /// network key and every user address stay the same; users do nothing.
    /// Every opted-in user's escrow dealing is reshared too. Departing
    /// validators must then call [`Self::erase_key`]: their old shares stay
    /// valid for `X_net`. Refuses a dealer set below the
    /// threshold or not containing this validator, a new committee outside
    /// the declared topology, and user participant ids. Test:
    /// `committee_change_reshares_network_and_per_user_state`.
    pub fn reshare_deal(&self, key_id: &KeyId, dealers: &[ParticipantId], new_committee: &[ParticipantId], new_threshold: u16) -> OicResult<ReshareDeal> {
        let (desc, mut x) = {
            let keys = self.keys.lock();
            let k = keys.get(key_id).ok_or_else(|| not_found(format!("no share loaded for key {key_id}")))?;
            (k.descriptor.clone(), scalar_from_bytes(&k.key_package.signing_share().serialize())?)
        };
        if dealers.iter().any(|d| !desc.participants.contains(d)) || !dealers.contains(&self.participant) {
            return Err(OicError::scope("dealers must be current members and include this validator"));
        }
        let t_set = identifier_set(dealers)?;
        if t_set.len() < desc.threshold as usize {
            return Err(OicError::invalid_request("dealer set is below the current threshold"));
        }
        check_topology(&self.capabilities(), new_committee.len(), new_threshold)?;
        identifier_set(new_committee)?;
        if new_committee.iter().any(is_user_participant) {
            return Err(OicError::scope("a user party can never join a network committee"));
        }
        let lam = lagrange_at_zero(&t_set, &self.identifier)?;
        // `users` before `rng`, the order `refresh_part1` takes them in.
        let records = self.users.lock();
        let mut rng = self.rng.lock();
        let mut secret = lam * x;
        x.zeroize();
        let dealt = deal(&secret, new_committee, new_threshold, &mut **rng);
        secret.zeroize();
        let (network_commitment, mut network_shares) = dealt?;
        let mut user_shares: BTreeMap<RootId, DealtShares> = BTreeMap::new();
        let mut escrow_shares: BTreeMap<RootId, DealtShares> = BTreeMap::new();
        let mut backup_shares: BTreeMap<RootId, DealtShares> = BTreeMap::new();
        let mut users_public = Vec::new();
        for ((k, root), rec) in records.iter() {
            if k != key_id {
                continue;
            }
            let dealt_commitment = match &rec.addend {
                Some(e) => {
                    let mut s = lam * scalar_from_bytes(e.as_slice())?;
                    let r = deal(&s, new_committee, new_threshold, &mut **rng);
                    s.zeroize();
                    let (c, shares) = r?;
                    user_shares.insert(*root, shares);
                    c
                }
                None => Bytes(Vec::new()),
            };
            let escrow = match &rec.escrow {
                Some(e) => {
                    let mut s = lam * scalar_from_bytes(e.share.as_slice())?;
                    let r = deal(&s, new_committee, new_threshold, &mut **rng);
                    s.zeroize();
                    let (c, shares) = r?;
                    escrow_shares.insert(*root, shares);
                    Some(ReshareEscrow {
                        consent: e.consent.clone(),
                        escrow_point: e.point.clone(),
                        next_attempt: e.next_attempt,
                        pending: e.pending,
                        old_commitment: e.commitment.clone(),
                        dealt_commitment: c,
                    })
                }
                None => None,
            };
            let backup = match &rec.backup {
                Some(b) => {
                    let mut s = lam * scalar_from_bytes(b.share.as_slice())?;
                    let r = deal(&s, new_committee, new_threshold, &mut **rng);
                    s.zeroize();
                    let (c, shares) = r?;
                    backup_shares.insert(*root, shares);
                    Some(ReshareBackup {
                        factor: b.factor,
                        exit: b.exit,
                        next_attempt: b.next_attempt,
                        pending: b.pending,
                        backup_point: b.point.clone(),
                        mask_point: b.mask_point.clone(),
                        old_commitment: b.commitment.clone(),
                        dealt_commitment: c,
                    })
                }
                None => None,
            };
            users_public.push(ReshareUser {
                root_id: *root,
                user_point: rec.view.user_point.clone(),
                address_key: rec.view.address_key.clone(),
                network_delegated: rec.view.network_delegated,
                retired: rec.retired.iter().map(|p| Bytes(p.to_vec())).collect(),
                agent: rec.agent.as_ref().map(|a| a.capability.clone()),
                agent_used: rec.agent.as_ref().map(|a| a.used).unwrap_or(0),
                agent_revoked: rec.agent.as_ref().is_some_and(|a| a.revoked),
                old_addend_commitment: rec.view.addend_commitment.clone(),
                dealt_commitment,
                escrow,
                backup,
            });
        }
        let mut shares = BTreeMap::new();
        for p in new_committee {
            let network = network_shares.remove(p).ok_or_else(|| OicError::internal("missing network sub-share"))?;
            let mut users = BTreeMap::new();
            for (root, per) in user_shares.iter_mut() {
                users.insert(*root, per.remove(p).ok_or_else(|| OicError::internal("missing user sub-share"))?);
            }
            let mut escrow = BTreeMap::new();
            for (root, per) in escrow_shares.iter_mut() {
                escrow.insert(*root, per.remove(p).ok_or_else(|| OicError::internal("missing escrow sub-share"))?);
            }
            let mut backup = BTreeMap::new();
            for (root, per) in backup_shares.iter_mut() {
                backup.insert(*root, per.remove(p).ok_or_else(|| OicError::internal("missing backup sub-share"))?);
            }
            shares.insert(p.clone(), ReshareShare { network, users, escrow, backup });
        }
        let mut sorted = dealers.to_vec();
        sorted.sort();
        Ok(ReshareDeal {
            public: ResharePublic {
                dealer: self.participant.clone(),
                dealers: sorted,
                new_committee: new_committee.to_vec(),
                new_threshold,
                network_commitment,
                users: users_public,
            },
            shares,
        })
    }

    /// Committee change, new-member side. `ceremony` names the same key id,
    /// a higher key epoch, the new committee and threshold;
    /// `old_descriptor` and `old_public_package` are the key's current
    /// public state. Checks that each dealer dealt exactly its weighted
    /// share (constant term `lambda_i * X_i`, and `lambda_i * E_i` per user),
    /// that this member's sub-shares match the commitments, that every dealer
    /// reports the same per-user state, and that the new group key equals the
    /// old one; then installs the new share and per-user records and returns
    /// the new descriptor and this member's sealed share. Each opted-in
    /// user's escrow dealing and each enrolled backup's sealed dealing is
    /// reshared the same way (the seal stays closed: dealers reshare masked
    /// shares), a pending primary rotation is dropped (the user deals it
    /// again for the new committee), and a pending escrow or backup
    /// recovery keeps its attempt and the latest `ready_at` any dealer
    /// reported. Users fetch a fresh [`UserKeyView`] with [`Self::user_view`]
    /// afterwards.
    pub fn reshare_receive(
        &self,
        ceremony: &KeygenCeremony,
        old_descriptor: &KeyDescriptor,
        old_public_package: &Bytes,
        deals: &[ReshareDeal],
    ) -> OicResult<(KeyDescriptor, Bytes)> {
        let new_ids = self.validate_ceremony(ceremony)?;
        if !ceremony.participants.contains(&self.participant) {
            return Err(OicError::scope("this participant is not in the new committee"));
        }
        if ceremony.key_id != old_descriptor.key_id || ceremony.key_epoch <= old_descriptor.key_epoch {
            return Err(OicError::invalid_request("reshare must keep the key id and raise the key epoch"));
        }
        let old_pkp = PublicKeyPackage::deserialize(old_public_package.as_slice()).map_err(|e| frost_err("old public key package", e))?;
        let old_key = old_pkp.verifying_key().serialize().map_err(|e| frost_err("verifying key", e))?;
        if suite::network_chain_key(old_pkp.verifying_key())?.as_slice() != old_descriptor.public_key.bytes.as_slice() {
            return Err(OicError::scope("old public key package does not match the old descriptor"));
        }
        let first = &deals.first().ok_or_else(|| OicError::invalid_request("no reshare deals"))?.public;
        let dealer_set: BTreeSet<&ParticipantId> = deals.iter().map(|d| &d.public.dealer).collect();
        if dealer_set.len() != deals.len() || dealer_set != first.dealers.iter().collect() {
            return Err(OicError::invalid_request("exactly one deal from every listed dealer is required"));
        }
        if first.dealers.iter().any(|d| !old_descriptor.participants.contains(d)) || first.dealers.len() < old_descriptor.threshold as usize {
            return Err(OicError::scope("dealers must be at least the old threshold of old members"));
        }
        for d in deals {
            let p = &d.public;
            if p.dealers != first.dealers || p.new_committee != ceremony.participants || p.new_threshold != ceremony.threshold {
                return Err(OicError::invalid_request(format!("deal from {} disagrees on dealers or the new committee", p.dealer)));
            }
            if p.users.len() != first.users.len() || p.users.iter().zip(&first.users).any(|(a, b)| !a.same_state(b)) {
                return Err(OicError::scope(format!("deal from {} reports different per-user state", p.dealer)));
            }
        }
        let t_set = identifier_set(&first.dealers)?;
        let old_set = identifier_set(&old_descriptor.participants)?;
        let new_set: BTreeSet<Identifier> = new_ids.values().copied().collect();
        let t = ceremony.threshold as usize;

        // Sum this member's sub-shares of one secret over all dealers, checking
        // each dealer's constant term against `lambda_i * expected_i`.
        let combine = |pick: PickShare<'_>,
                       weighted: &dyn Fn(&Identifier) -> OicResult<Point>|
         -> OicResult<(Zeroizing<[u8; 32]>, Bytes)> {
            let mut sum = Scalar::ZERO;
            let mut commitment: Option<Bytes> = None;
            for d in deals {
                let id = participant_identifier(&d.public.dealer)?;
                let (c_bytes, share) = pick(d)?;
                let (c, coeffs) = vss_coefficients(c_bytes.as_slice())?;
                if coeffs.len() != t || coeffs[0].as_slice() != point_bytes(&(weighted(&id)? * lagrange_at_zero(&t_set, &id)?)).as_slice() {
                    return Err(OicError::scope(format!("dealer {} did not deal its own weighted share", d.public.dealer)));
                }
                sum += check_dealt_share(self.identifier, share.as_slice(), &c)?;
                commitment = Some(match commitment {
                    None => c_bytes,
                    Some(prev) => add_commitments(prev.as_slice(), c_bytes.as_slice())?,
                });
            }
            let out = Zeroizing::new(scalar_bytes(&sum));
            sum.zeroize();
            Ok((out, commitment.ok_or_else(|| OicError::invalid_request("no deals"))?))
        };
        let me = &self.participant;

        let (x, net_commitment) = combine(
            &|d| Ok((d.public.network_commitment.clone(), mine(d, me)?.network.clone())),
            &|id| {
                let vs = old_pkp.verifying_shares().get(id).ok_or_else(|| OicError::scope("dealer has no old verifying share"))?;
                point_from_bytes(&vs.serialize().map_err(|e| frost_err("verifying share", e))?)
            },
        )?;
        let (c, _) = vss_coefficients(net_commitment.as_slice())?;
        let pkp = PublicKeyPackage::from_commitment(&new_set, &c).map_err(|e| frost_err("new public key package", e))?;
        if pkp.verifying_key().serialize().map_err(|e| frost_err("verifying key", e))? != old_key {
            return Err(OicError::scope("reshared group key differs from the old network key"));
        }
        let vs = *pkp.verifying_shares().get(&self.identifier).ok_or_else(|| OicError::internal("own verifying share missing"))?;
        let signing = SigningShare::deserialize(x.as_slice()).map_err(|e| frost_err("reshared share", e))?;
        let kp = KeyPackage::new(self.identifier, signing, vs, *pkp.verifying_key(), ceremony.threshold);
        let pkp_bytes = Bytes(pkp.serialize().map_err(|e| frost_err("public key package", e))?);

        let mut records = Vec::new();
        for (idx, u) in first.users.iter().enumerate() {
            let (addend, addend_commitment) = if u.old_addend_commitment.as_slice().is_empty() {
                if deals.iter().any(|d| !d.public.users[idx].dealt_commitment.as_slice().is_empty()) {
                    return Err(OicError::scope("a dealer dealt an addend for a user without one"));
                }
                (None, Bytes(Vec::new()))
            } else {
                let (old_c, _) = vss_coefficients(u.old_addend_commitment.as_slice())?;
                let old_addend = PublicKeyPackage::from_commitment(&old_set, &old_c).map_err(|e| frost_err("old addend commitment", e))?;
                let root = u.root_id;
                let (e, c) = combine(
                    &|d| {
                        let share = mine(d, me)?.users.get(&root).ok_or_else(|| OicError::scope("dealer sent no user sub-share"))?;
                        Ok((d.public.users[idx].dealt_commitment.clone(), share.clone()))
                    },
                    &|id| {
                        let vs = old_addend.verifying_shares().get(id).ok_or_else(|| OicError::scope("dealer has no old addend share"))?;
                        point_from_bytes(&vs.serialize().map_err(|e| frost_err("addend share", e))?)
                    },
                )?;
                (Some(e), c)
            };
            let escrow = match &u.escrow {
                None => None,
                Some(esc) => {
                    let (old_c, _) = vss_coefficients(esc.old_commitment.as_slice())?;
                    let old_escrow = PublicKeyPackage::from_commitment(&old_set, &old_c).map_err(|e| frost_err("old escrow commitment", e))?;
                    let root = u.root_id;
                    let (share, commitment) = combine(
                        &|d| {
                            let dealt = d.public.users[idx].escrow.as_ref().ok_or_else(|| OicError::scope("dealer dropped a user's escrow"))?;
                            let share = mine(d, me)?.escrow.get(&root).ok_or_else(|| OicError::scope("dealer sent no escrow sub-share"))?;
                            Ok((dealt.dealt_commitment.clone(), share.clone()))
                        },
                        &|id| {
                            let vs = old_escrow.verifying_shares().get(id).ok_or_else(|| OicError::scope("dealer has no old escrow share"))?;
                            point_from_bytes(&vs.serialize().map_err(|e| frost_err("escrow share", e))?)
                        },
                    )?;
                    let ready_at = deals.iter().filter_map(|d| d.public.users[idx].escrow.as_ref().and_then(|e| e.pending)).map(|p| p.ready_at).max();
                    Some(EscrowState {
                        consent: esc.consent.clone(),
                        point: esc.escrow_point.clone(),
                        commitment,
                        share,
                        next_attempt: esc.next_attempt,
                        pending: esc.pending.map(|p| PendingRecovery { attempt: p.attempt, ready_at: ready_at.unwrap_or(p.ready_at) }),
                    })
                }
            };
            let backup = match &u.backup {
                None => None,
                Some(bk) => {
                    let (old_c, _) = vss_coefficients(bk.old_commitment.as_slice())?;
                    let old_backup = PublicKeyPackage::from_commitment(&old_set, &old_c).map_err(|e| frost_err("old backup commitment", e))?;
                    let root = u.root_id;
                    let (share, commitment) = combine(
                        &|d| {
                            let dealt = d.public.users[idx].backup.as_ref().ok_or_else(|| OicError::scope("dealer dropped a user's backup"))?;
                            let share = mine(d, me)?.backup.get(&root).ok_or_else(|| OicError::scope("dealer sent no backup sub-share"))?;
                            Ok((dealt.dealt_commitment.clone(), share.clone()))
                        },
                        &|id| {
                            let vs = old_backup.verifying_shares().get(id).ok_or_else(|| OicError::scope("dealer has no old backup share"))?;
                            point_from_bytes(&vs.serialize().map_err(|e| frost_err("backup share", e))?)
                        },
                    )?;
                    let ready_at = deals.iter().filter_map(|d| d.public.users[idx].backup.as_ref().and_then(|b| b.pending)).map(|p| p.ready_at).max();
                    Some(BackupState {
                        factor: bk.factor,
                        exit: bk.exit,
                        next_attempt: bk.next_attempt,
                        pending: bk.pending.map(|p| PendingRecovery { attempt: p.attempt, ready_at: ready_at.unwrap_or(p.ready_at) }),
                        point: bk.backup_point.clone(),
                        mask_point: bk.mask_point.clone(),
                        commitment,
                        share,
                    })
                }
            };
            let used = deals.iter().map(|d| d.public.users[idx].agent_used).max().unwrap_or(0);
            let mut retired = BTreeSet::new();
            for p in &u.retired {
                retired.insert(point_bytes(&point_from_bytes(p.as_slice())?));
            }
            let view = UserKeyView {
                root_id: u.root_id,
                network_key_id: ceremony.key_id.clone(),
                key_epoch: ceremony.key_epoch,
                committee: ceremony.participants.clone(),
                threshold: ceremony.threshold,
                network_public_package: pkp_bytes.clone(),
                user_point: u.user_point.clone(),
                address_key: u.address_key.clone(),
                addend_commitment,
                network_delegated: u.network_delegated,
                escrow: None,
                backup: None,
                agent: None,
                pending_rotation: None,
                key_holders: Vec::new(),
            };
            let agent = u.agent.clone().map(|capability| AgentState { capability, used, revoked: u.agent_revoked });
            records.push((u.root_id, UserRecord { view, addend, retired, agent, escrow, backup, pending_rotation: None }));
        }

        let descriptor = Self::descriptor_for(ceremony, &pkp)?;
        let sealed = self.seal_share(&ceremony.key_id, ceremony.key_epoch, &self.participant, &kp, &pkp)?;
        self.install(&descriptor, kp, pkp, false, true)?;
        self.update_users(|users| {
            users.retain(|(k, _), _| *k != ceremony.key_id);
            for (root, rec) in records {
                users.insert((ceremony.key_id.clone(), root), rec);
            }
            Ok((descriptor, sealed))
        })
    }

    /// Erase a network key's share and every per-user addend for it from this
    /// instance (memory is zeroized on drop) and abort its open sessions. A
    /// departing validator calls this after a committee change. Sealed copies
    /// held elsewhere must be destroyed by the operator. `NotFound` if the key
    /// is not loaded.
    pub fn erase_key(&self, key_id: &KeyId) -> OicResult<()> {
        let mut sessions = self.sessions.lock();
        if !self.keys.lock().contains_key(key_id) {
            return Err(not_found(format!("no share loaded for key {key_id}")));
        }
        // Persist the user records' removal first: if that write fails, the
        // key stays loaded and erase_key can be retried.
        self.update_users(|users| {
            users.retain(|(k, _), _| k != key_id);
            Ok(())
        })?;
        self.keys.lock().remove(key_id);
        for s in sessions.values_mut().filter(|s| s.key_id == *key_id) {
            s.abort("key erased".into());
        }
        Ok(())
    }

    /// Validator side of `CryptoProvider::start_user_signing_session`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn start_user_session(
        &self,
        session_id: &SigningSessionId,
        key_id: &KeyId,
        payload: &NativeSigningPayload,
        participants: &[ParticipantId],
        user: &UserParty,
        ledger: &dyn OneTimeStateLedger,
        signer_generation: Epoch,
    ) -> OicResult<ProtocolStep> {
        if user.key.scheme != suite::SCHEME || payload.scheme_id != suite::SCHEME {
            return Err(OicError::unsupported(format!("{} signs only {:?} user keys", crate::BACKEND_ID, suite::SCHEME)));
        }
        if payload.required_key_id != user.key.key_id() {
            return Err(OicError::scope("payload required_key_id is not the user's key id"));
        }
        if user.participant != user_participant_id(&user.key.root_id) {
            return Err(OicError::scope("user participant does not belong to the user key"));
        }
        let (key_epoch, mut x) = {
            let keys = self.keys.lock();
            let k = keys.get(key_id).ok_or_else(|| not_found(format!("no share loaded for key {key_id}")))?;
            (k.descriptor.key_epoch, scalar_from_bytes(&k.key_package.signing_share().serialize())?)
        };
        let identity = self.identity.lock().clone().ok_or_else(|| OicError::unsupported("set_identity_key first: user sessions are attributable"));
        let record = {
            let users = self.users.lock();
            users.get(&(key_id.clone(), user.key.root_id)).map(|r| {
                (r.view.clone(), r.addend.as_ref().map(|e| scalar_from_bytes(e.as_slice())), r.agent.clone())
            })
        };
        let result = (|| {
            let identity = identity?;
            let (view, addend, agent) = record.ok_or_else(|| not_found(format!("root {} is not registered under {key_id}", user.key.root_id)))?;
            // The share and the view were read under separate locks: an
            // install in between leaves them at different epochs. Report it
            // as the epoch check does, so the caller starts a new session.
            if view.key_epoch != key_epoch {
                return Err(OicError::resource_conflict(format!("key {key_id} moved off epoch {key_epoch}; start a new session")));
            }
            if let Some(a) = &agent {
                a.check(&user.nonce_slot.network)?;
            }
            let mut validators = Vec::new();
            let mut user_present = false;
            for p in participants {
                if *p == user.participant {
                    user_present = true;
                } else if is_user_participant(p) {
                    return Err(OicError::scope(format!("{p} is another user's party")));
                } else {
                    validators.push(p.clone());
                }
            }
            if !validators.contains(&self.participant) {
                return Err(OicError::scope("this participant is not in the signing set"));
            }
            let addend = addend.transpose()?;
            let adhoc = build_adhoc(
                &view,
                user_present.then_some(&user.participant),
                &validators,
                OwnWeight::Validator { participant: &self.participant, share: x, addend },
            )?;
            let mut identities = BTreeMap::new();
            {
                let peers = self.peer_identities.lock();
                for v in validators.iter().filter(|v| **v != self.participant) {
                    identities.insert(v.clone(), *peers.get(v).ok_or_else(|| OicError::scope(format!("no identity key for {v}")))?);
                }
            }
            Ok((view, adhoc, identity, identities))
        })();
        x.zeroize();
        let (view, adhoc, identity, identities) = result?;
        let roster = self.roster.lock().clone();
        let mut sessions = self.sessions.lock();
        if sessions.contains_key(session_id) {
            return Err(OicError::resource_conflict(format!("session {session_id} already exists")));
        }
        self.check_current_epoch(key_id, key_epoch)?;
        let rec = ledger.allocate(key_id, key_epoch, signer_generation, session_id)?;
        let (nonces, commitments) = {
            let mut guard = self.rng.lock();
            let mut rng: &mut (dyn CryptoRngCore + Send) = &mut **guard;
            frost::round1::commit(adhoc.key_package.signing_share(), &mut rng)
        };
        let c = commitments.serialize().map_err(|e| frost_err("signing commitments", e))?;
        let statement = co_sign_statement(
            session_id,
            key_id,
            &user.key,
            &user.nonce_slot,
            &user.operation,
            &sha256(payload.message_or_digest.as_slice()),
            &self.participant,
            &c,
        );
        let attestation = ed25519_dalek::Signer::sign(&identity, &statement).to_bytes().to_vec();
        let body = canonical_bytes(&UserRound1 { commitments: Bytes(c), attestation: Bytes(attestation) })?;
        let ids = adhoc.ids.clone();
        crate::reclaim_terminal_sessions(&mut sessions);
        sessions.insert(
            session_id.clone(),
            crate::Session {
                key_id: key_id.clone(),
                key_epoch,
                payload: payload.clone(),
                ids,
                roster,
                record_id: rec.record_id,
                nonces: Some(nonces),
                own_commitment: commitments,
                peer_commitments: BTreeMap::new(),
                last_sequence: BTreeMap::new(),
                signing_package: None,
                state: SessionState::AwaitingPackage,
                user: Some(UserSessionCtx { adhoc, party: user.clone(), user_point: view.user_point.clone(), address_key: view.address_public_key(), identities }),
                started: crate::next_session_start(),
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
            protocol_version: USER_PROTOCOL_VERSION.into(),
            payload: Bytes(body),
        }]))
    }

    /// Round-2 gate of a user session, before the one-time record is
    /// consumed: the user point must still be current (a rotation since the
    /// start aborts), an agent capability must not be revoked or lowered
    /// below this session, its budget is charged, and the
    /// `(nonce slot, operation)` pair is claimed.
    pub(crate) fn spend_user_session(&self, key_id: &KeyId, ctx: &UserSessionCtx, ledger: &dyn OneTimeStateLedger) -> OicResult<()> {
        // The agent budget is charged, and persisted when a store is set,
        // before the share can leave: a restart never refunds a session.
        self.update_users(|users| {
            let rec = users.get_mut(&(key_id.clone(), ctx.party.key.root_id)).ok_or_else(|| not_found("user is no longer registered"))?;
            if rec.view.user_point != ctx.user_point {
                return Err(OicError::scope("the user rotated since this session started"));
            }
            if let Some(a) = rec.agent.as_mut() {
                a.check(&ctx.party.nonce_slot.network)?;
                a.used += 1;
            }
            Ok(())
        })?;
        ledger.claim_native_nonce(&ctx.party.nonce_slot, &ctx.party.operation)
    }
}
