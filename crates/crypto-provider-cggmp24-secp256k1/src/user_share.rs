//! # Super wallet user share for threshold ECDSA (cggmp24, secp256k1)
//!
//! **Not audited; never use with real funds.** The ad-hoc additive key
//! shares below are new usage of cggmp24, outside the analysis of the
//! CGGMP24 paper; so are the per-user auxiliary info, the Feldman rotation
//! deals and the committee reshare. Naman is the specialist cryptography
//! reviewer; this label stays until his review of this module and of the
//! exact cggmp24 0.7.0 release is done.
//!
//! A user's key for one scheme (`EcdsaSecp256k1Keccak256Prehashed` for EVM,
//! `EcdsaSecp256k1Sha256dPrehashed` for Bitcoin P2WPKH,
//! `EcdsaSecp256k1Sha256Prehashed` for Cosmos) is
//! `X_u = A_u + X_net + tau_u*G`:
//!
//! * `a_u = H_c("SW/share/v1" || "secp256k1" || root_id || s)`, held only by
//!   the user ([`UserShareKey::derive`]); `A_u = a_u*G`.
//! * `x_net`, shared t-of-n among the validators by the cggmp24 key
//!   ceremony ([`crate::run_dkg`]); one network key per scheme.
//! * `tau_u = H_c("SW/tweak/v2" || "secp256k1" || root_id || A_u)`, public,
//!   with the `A_u` of the first registration
//!   ([`UserKeyView::first_user_point`]). A rotation does not change it.
//!   The tweak hashes `A_u` so that a registrant cannot choose
//!   `a_u + tau_u`; `docs/super-wallet-ecdsa-findings.md` section 5 says
//!   why that matters under ECDSA.
//!
//! The share, the tweak and the registration proof are those of
//! [`oic_user_share::secp256k1`], which links no signing backend. A verifier
//! outside OIC, such as ETO's registration checks, uses that crate and
//! accepts exactly the registrations that [`Cggmp24Secp256k1Provider::register_user`]
//! accepts. The curve id is `secp256k1` for every ECDSA scheme: a user has
//! one share `a_u`, one point `A_u` and one proof. Each scheme has its own
//! network key, so the user still has one `X_u` per scheme.
//!
//! ## Signing: cggmp24 n-of-n signing over an ad-hoc additive set
//!
//! The signing set is the user plus exactly `t` validators `Q` (cggmp24
//! signs with exactly the threshold). Each party gets an additive weight:
//!
//! | Party | Secret weight | Public weight |
//! |---|---|---|
//! | user | `a_u + tau_u` | `A_u + tau_u*G` |
//! | validator `i` in `Q` | `lambda_i * (x_i + e_i)` | `lambda_i * (X_i + E_i)` |
//!
//! `lambda_i` is the Lagrange coefficient at 0 over `Q`'s evaluation points;
//! `e_i` is the validator's share of the per-user addend that rotations add
//! ([`UserShareKey::rotation_deal`]). Each party builds a non-VSS
//! `IncompleteKeyShare` with `IncompleteKeyShare::from_parts`, whose check
//! refuses the set unless the public weights sum to the registered address
//! key, and completes it with its per-user auxiliary info restricted to the
//! signing set. cggmp24's own signing then runs unchanged, and the result
//! verifies with `k256` under `X_u`.
//!
//! Neither side signs alone: validators refuse a user session without the
//! user party (there is no network delegation for this backend) and their
//! own key signs for `X_net`; the user side refuses a set without exactly `t`
//! committee validators.
//!
//! ## Per-user auxiliary info
//!
//! cggmp24 needs each signer's Paillier key and ring-Pedersen parameters,
//! proved to every other signer. An aux record is bound to one ordered party
//! set, so each user runs one `aux_info_gen` with the whole committee
//! ([`UserKeyView::aux_parties`]: the user, then the committee in descriptor
//! order) after registration and again after every committee change; any
//! `t` validators then sign with the record restricted to the signing set.
//! Every party passes its own pregenerated primes for the run. Whether a
//! validator may reuse one Paillier key across the runs of different users is
//! open (see `docs/super-wallet-ecdsa-findings.md` §2).
//!
//! ## Call sequence
//!
//! 1. Validators run the network key ceremony for the scheme.
//! 2. The user derives [`ShareSecret`], then [`UserShareKey::derive`], and
//!    sends [`UserShareKey::register`]'s [`UserRegistration`] to every
//!    validator's [`Cggmp24Secp256k1Provider::register_user`], which returns
//!    the public [`UserKeyView`].
//! 3. The user builds a [`Cggmp24UserSigner`] from its key and the view and
//!    sets its identity key ([`Cggmp24UserSigner::set_identity_key`]);
//!    every validator pins it with
//!    [`Cggmp24Secp256k1Provider::set_peer_identity`] for the user party, and
//!    the user pins the validators' keys
//!    ([`Cggmp24UserSigner::set_peer_identity`]). Then the user and every
//!    validator run the per-user aux generation
//!    ([`Cggmp24UserSigner::aux_start`] / [`Cggmp24UserSigner::aux_receive`],
//!    [`Cggmp24Secp256k1Provider::user_aux_start`] /
//!    [`Cggmp24Secp256k1Provider::user_aux_receive`]; [`run_user_aux`] in
//!    process).
//! 4. Per payload: each of `t` validators runs
//!    `CryptoProvider::start_user_signing_session`, the user runs
//!    [`Cggmp24UserSigner::start_session`] with the same participant list,
//!    `(chain, account, nonce)` slot and operation id; messages travel like
//!    validator-only cggmp24 messages (protocol version
//!    [`USER_PROTOCOL_VERSION`]), each signed with its sender's identity
//!    key; each party returns its signed partial signature; a validator or
//!    the user aggregates. A bad partial fails with
//!    `MisbehavingParticipant` naming its sender, the user party included
//!    ([`crate::attribution`]).
//!
//! Before releasing its partial signature, each party claims
//! `(slot, operation)` in its own ledger: a fee bump (same operation, new
//! bytes, same nonce) is accepted; a different operation at a claimed nonce,
//! or the same operation at a second nonce, is refused.
//!
//! Rotation ([`UserShareKey::rotation_deal`],
//! [`Cggmp24Secp256k1Provider::accept_user_deal`]) and committee changes
//! ([`Cggmp24Secp256k1Provider::reshare_deal`],
//! [`Cggmp24Secp256k1Provider::reshare_start`]) keep every address.

use crate::wire::{AuxMsg, Curve, Level, Suite, UserSigningContext};
use crate::user_state::Persisted;
use crate::worker::{Progress, Worker};
use crate::{fresh_rng, not_found, Cggmp24Secp256k1Provider, CeremonyMessage, IdentityKey, IdentityPublicKey, LoadedKey, Primes, Session};
use cggmp24::generic_ec::serde::CurveName;
use cggmp24::generic_ec::{NonZero, Point, Scalar, SecretScalar};
use cggmp24::key_share::{AuxInfo, DirtyAuxInfo, DirtyKeyInfo, IncompleteKeyShare, Valid, VssSetup};
use cggmp24::round_based::{Incoming, MessageDestination, MessageType};
use cggmp24::{ExecutionId, KeyShare};
use oic_crypto_provider::*;
use oic_domain_types::*;
use parking_lot::Mutex;
use rand_chacha::ChaCha20Rng;
use rand_core::CryptoRngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::sync::Arc;
use zeroize::{Zeroize, Zeroizing};

/// `PeerMessage.protocol_version` of user-party signing sessions.
pub const USER_PROTOCOL_VERSION: &str = "cggmp24-secp256k1-user/1";
/// Context of a rotation authorization.
pub const ROTATE_CONTEXT: &str = "SW/rotate/v1";
/// Domain tag of the Schnorr proofs and authorizations by a user share.
pub const SCHNORR_TAG: &str = "SW/schnorr/secp256k1/v1";

type S = Scalar<Curve>;
type P = Point<Curve>;

// ---------------------------------------------------------------------------
// Scalar and point helpers (public data travels as SEC1 / big-endian bytes)
// ---------------------------------------------------------------------------

/// The label of one secp256k1 scheme in a rotation authorization:
/// `secp256k1/keccak256` (EVM), `secp256k1/sha256d` (Bitcoin P2WPKH) or
/// `secp256k1/sha256` (Cosmos SDK), so an authorization for one scheme's
/// deal is not valid for another's.
/// The share, the tweak and the registration proof do not use it: their
/// curve id is [`oic_user_share::secp256k1::CURVE_ID`] for every scheme.
/// Any other scheme is refused with `UnsupportedCapability`.
pub fn curve_id(scheme: SchemeId) -> OicResult<&'static str> {
    match scheme {
        SchemeId::EcdsaSecp256k1Keccak256Prehashed => Ok("secp256k1/keccak256"),
        SchemeId::EcdsaSecp256k1Sha256dPrehashed => Ok("secp256k1/sha256d"),
        SchemeId::EcdsaSecp256k1Sha256Prehashed => Ok("secp256k1/sha256"),
        other => Err(OicError::unsupported(format!("{} has no user share for {other:?}", crate::BACKEND_ID))),
    }
}

fn point_bytes(p: &P) -> Bytes {
    Bytes(p.to_bytes(true).as_ref().to_vec())
}

/// Decode a 33-byte compressed SEC1 point that is not the identity.
fn point_from_bytes(bytes: &[u8]) -> OicResult<P> {
    if bytes.len() != 33 {
        return Err(OicError::invalid_request("point must be 33-byte compressed SEC1"));
    }
    let p = P::from_bytes(bytes).map_err(|_| OicError::invalid_request("point does not decode"))?;
    if p.is_zero() {
        return Err(OicError::invalid_request("point is the identity"));
    }
    Ok(p)
}

fn scalar_bytes(s: &S) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(s.to_be_bytes().as_ref());
    out
}

fn scalar_from_bytes(bytes: &[u8]) -> OicResult<S> {
    if bytes.len() != 32 {
        return Err(OicError::invalid_request("scalar must be 32 bytes"));
    }
    S::from_be_bytes(bytes).map_err(|_| OicError::invalid_request("scalar is not canonical"))
}

/// `tau_u` ([`oic_user_share::secp256k1::public_tweak`]) for the user whose
/// first registered point is `first_point`.
fn public_tweak(scheme: SchemeId, root_id: &RootId, first_point: &P) -> OicResult<S> {
    curve_id(scheme)?;
    scalar_from_bytes(&oic_user_share::secp256k1::public_tweak(root_id, point_bytes(first_point).as_slice())?)
}

/// `tau_u * G` for `root_id` under `scheme`, 33-byte compressed. Public.
/// `first_user_point` is the `A_u` of the user's first registration
/// ([`UserKeyView::first_user_point`]), 33-byte compressed.
pub fn public_tweak_point(scheme: SchemeId, root_id: &RootId, first_user_point: &[u8]) -> OicResult<Bytes> {
    Ok(point_bytes(&(P::generator() * public_tweak(scheme, root_id, &point_from_bytes(first_user_point)?)?)))
}

fn schnorr_challenge(r: &P, a: &P, statement: &[u8]) -> S {
    let mut h = Sha256::new();
    h.update(length_prefixed(&[SCHNORR_TAG.as_bytes(), point_bytes(r).as_slice(), point_bytes(a).as_slice(), statement]));
    S::from_be_bytes_mod_order(h.finalize())
}

/// Schnorr signature by `secret` over `statement`: `R (33) || s (32)` with
/// `s = k + c*secret`, `c = SHA-256(lp(tag) || lp(R) || lp(A) || lp(statement))`.
fn schnorr_sign<R: CryptoRngCore + ?Sized>(secret: &S, statement: &[u8], rng: &mut R) -> Bytes {
    let mut k = S::random(&mut RngRef(rng));
    let r = P::generator() * k;
    let c = schnorr_challenge(&r, &(P::generator() * *secret), statement);
    let mut s = k + c * *secret;
    k.zeroize();
    let mut out = point_bytes(&r).0;
    out.extend_from_slice(s.to_be_bytes().as_ref());
    s.zeroize();
    Bytes(out)
}

fn schnorr_verify(point: &[u8], statement: &[u8], signature: &[u8]) -> OicResult<()> {
    let a = point_from_bytes(point)?;
    if signature.len() != 65 {
        return Err(OicError::invalid_signature("Schnorr signature must be 65 bytes R || s"));
    }
    let r = point_from_bytes(&signature[..33]).map_err(|_| OicError::invalid_signature("Schnorr R does not decode"))?;
    let s = scalar_from_bytes(&signature[33..]).map_err(|_| OicError::invalid_signature("Schnorr s is not canonical"))?;
    if P::generator() * s != r + a * schnorr_challenge(&r, &a, statement) {
        return Err(OicError::invalid_signature("Schnorr signature does not verify under the user point"));
    }
    Ok(())
}

/// Adapts `&mut dyn CryptoRngCore` to the `RngCore` generic bound.
struct RngRef<'a, R: ?Sized>(&'a mut R);

impl<R: CryptoRngCore + ?Sized> rand_core::RngCore for RngRef<'_, R> {
    fn next_u32(&mut self) -> u32 {
        self.0.next_u32()
    }
    fn next_u64(&mut self) -> u64 {
        self.0.next_u64()
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.0.fill_bytes(dest)
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.0.try_fill_bytes(dest)
    }
}

impl<R: CryptoRngCore + ?Sized> rand_core::CryptoRng for RngRef<'_, R> {}

fn lagrange_at_zero(points: &[S], j: usize) -> OicResult<S> {
    generic_ec_zkp::polynomial::lagrange_coefficient_at_zero::<Curve>(j, points)
        .map(|l| *l)
        .ok_or_else(|| OicError::invalid_request("duplicate evaluation points in a signing or dealer set"))
}

/// `sum_m C_m * x^m`.
fn eval_commitment(commitment: &[P], x: &S) -> P {
    let mut acc = P::zero();
    let mut pow = S::one();
    for c in commitment {
        acc += *c * pow;
        pow *= *x;
    }
    acc
}

fn decode_commitment(c: &[Bytes]) -> OicResult<Vec<P>> {
    c.iter()
        .map(|b| P::from_bytes(b.as_slice()).map_err(|_| OicError::invalid_request("commitment point does not decode")))
        .collect()
}

fn encode_commitment(c: &[P]) -> Vec<Bytes> {
    c.iter().map(point_bytes).collect()
}

/// Coefficient-wise sum of two Feldman commitments of equal degree.
fn add_commitments(a: &[Bytes], b: &[Bytes]) -> OicResult<Vec<Bytes>> {
    if a.len() != b.len() {
        return Err(OicError::invalid_request("commitments have different thresholds"));
    }
    let (a, b) = (decode_commitment(a)?, decode_commitment(b)?);
    Ok(a.iter().zip(&b).map(|(x, y)| point_bytes(&(*x + *y))).collect())
}

/// Feldman dealing of `secret` with threshold `t` at evaluation points
/// `xs`: the commitment `C_m = coef_m * G` and each point's share.
fn deal<R: CryptoRngCore + ?Sized>(secret: &S, xs: &[S], t: u16, rng: &mut R) -> (Vec<P>, Vec<Zeroizing<[u8; 32]>>) {
    let mut coefs = vec![*secret];
    for _ in 1..t {
        coefs.push(S::random(&mut RngRef(&mut *rng)));
    }
    let commitment = coefs.iter().map(|c| P::generator() * *c).collect();
    let shares = xs
        .iter()
        .map(|x| {
            let mut acc = S::zero();
            for c in coefs.iter().rev() {
                acc = acc * *x + *c;
            }
            let out = scalar_bytes(&acc);
            acc.zeroize();
            out
        })
        .collect();
    coefs.iter_mut().for_each(|c| c.zeroize());
    (commitment, shares)
}

/// Check a dealt share against its commitment at `x`; returns the share.
fn check_dealt_share(share: &[u8], commitment: &[P], x: &S) -> OicResult<S> {
    let s = scalar_from_bytes(share)?;
    if P::generator() * s != eval_commitment(commitment, x) {
        return Err(OicError::scope("dealt share does not match the dealer's commitment"));
    }
    Ok(s)
}

/// Evaluation point of the `k`-th member (0-based) of a reshared committee: `k + 1`.
fn reshare_point(k: usize) -> S {
    S::from(k as u64 + 1)
}

// ---------------------------------------------------------------------------
// Share key, registration, deals
// ---------------------------------------------------------------------------

/// The user's secp256k1 share `a_u` for one scheme. Zeroized on drop;
/// `Debug` is redacted.
///
/// Use: [`UserShareKey::derive`] from the scheme, the root id and the
/// [`ShareSecret`], then [`UserShareKey::register`] with every validator of
/// that scheme's network key. Keep it on the user's device.
pub struct UserShareKey {
    scheme: SchemeId,
    a: S,
    /// The same share in the backend-free crate, which makes the
    /// registration proof. Zeroized on its own drop.
    pure: oic_user_share::secp256k1::UserShareKey,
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
    /// `a_u = H_c("SW/share/v1" || "secp256k1" || root_id || s)`
    /// ([`oic_user_share::secp256k1::UserShareKey::derive`]). The same secret
    /// always gives the same share, so the same address, and the same share
    /// for every ECDSA scheme. Refuses a scheme other than the three secp256k1
    /// ECDSA schemes and a zero result.
    pub fn derive(scheme: SchemeId, root_id: &RootId, secret: &ShareSecret) -> OicResult<UserShareKey> {
        curve_id(scheme)?;
        let pure = oic_user_share::secp256k1::UserShareKey::derive(root_id, secret)?;
        let a = scalar_from_bytes(pure.expose_secret().as_slice())?;
        Ok(UserShareKey { scheme, a, pure })
    }

    /// The scheme this share signs for.
    pub fn scheme(&self) -> SchemeId {
        self.scheme
    }

    /// `A_u = a_u*G`, 33-byte compressed SEC1.
    pub fn user_point(&self) -> Bytes {
        point_bytes(&(P::generator() * self.a))
    }

    /// The registration: `A_u` plus the 64-byte Schnorr proof of knowledge
    /// `c || s` of `a_u` over
    /// `lp("SW/register/v1") || lp("secp256k1") || lp(root_id) || lp(A_u)`
    /// ([`oic_user_share::secp256k1::UserShareKey::register`]). The proof
    /// stops a rogue point such as `A_u = Y - X_net - tau_u*G`, whose
    /// discrete log the registrant does not know. A registrant who knows
    /// `a_u` and chose it from an earlier signature is stopped by the
    /// tweak, which hashes `A_u`: see `docs/super-wallet-ecdsa-findings.md`,
    /// section 5.
    pub fn register<R: CryptoRngCore + ?Sized>(&self, root_id: &RootId, rng: &mut R) -> OicResult<UserRegistration> {
        let reg = self.pure.register(root_id, rng)?;
        Ok(UserRegistration { scheme: self.scheme, root_id: reg.root_id, user_point: reg.user_point, proof: reg.proof })
    }

    /// Rotation from this share (`a_old`) to `new` (`a_new`), keeping the
    /// address: deals `d = a_old - a_new` t-of-n to `view.committee` at the
    /// network key's evaluation points (Feldman commitments), registers
    /// `new` with a fresh proof, and authorizes both with a Schnorr signature
    /// by `a_old`. `tau_u` is unchanged; the validators absorb `d` into their
    /// per-user addend. Send [`UserDeal::public`] to every validator and each
    /// validator only its own entry of [`UserDeal::shares`], over an
    /// encrypted channel; each calls
    /// [`Cggmp24Secp256k1Provider::accept_user_deal`]. Then build a new
    /// [`Cggmp24UserSigner`] from `new` and the returned view and rerun nothing
    /// else: the per-user aux info does not depend on the share. Refuses
    /// `new == self` and a share of another scheme.
    pub fn rotation_deal<R: CryptoRngCore + ?Sized>(&self, new: &UserShareKey, view: &UserKeyView, rng: &mut R) -> OicResult<UserDeal> {
        if new.scheme != self.scheme || view.scheme != self.scheme {
            return Err(OicError::scope("rotation must stay within one scheme"));
        }
        let mut d = self.a - new.a;
        if d.is_zero() {
            return Err(OicError::invalid_request("the new share equals the old share"));
        }
        let xs = view.points()?;
        let (commitment, shares) = deal(&d, &xs, view.threshold, rng);
        d.zeroize();
        let commitment = encode_commitment(&commitment);
        let new_registration = new.register(&view.root_id, rng)?;
        let authorization = schnorr_sign(&self.a, &rotation_statement(self.scheme, &view.root_id, &new_registration.user_point, &commitment), rng);
        let shares = view.committee.iter().cloned().zip(shares).collect();
        Ok(UserDeal { public: UserDealPublic { root_id: view.root_id, new_registration, commitment, authorization }, shares })
    }
}

fn rotation_statement(scheme: SchemeId, root_id: &RootId, new_point: &Bytes, commitment: &[Bytes]) -> Vec<u8> {
    let c = curve_id(scheme).unwrap_or("unsupported");
    let mut fields: Vec<&[u8]> = vec![ROTATE_CONTEXT.as_bytes(), c.as_bytes(), root_id.as_bytes(), new_point.as_slice()];
    fields.extend(commitment.iter().map(|b| b.as_slice()));
    length_prefixed(&fields)
}

/// A user's registration of `A_u` for one scheme: see [`UserShareKey::register`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserRegistration {
    /// The scheme this share signs for (EVM or Bitcoin sha256d).
    pub scheme: SchemeId,
    /// The super wallet's root id; the proof is bound to it.
    pub root_id: RootId,
    /// `A_u`, 33-byte compressed SEC1.
    pub user_point: Bytes,
    /// Schnorr proof of knowledge of `a_u`: `c || s`, 64 bytes.
    pub proof: Bytes,
}

impl UserRegistration {
    /// Check the proof of knowledge with
    /// [`oic_user_share::secp256k1::verify_proof_of_knowledge`]. Refuses
    /// (`UnsupportedCapability`) a scheme other than the three secp256k1 ECDSA
    /// schemes, (`InvalidRequest`) a point that is not a 33-byte compressed
    /// SEC1 point on the curve, and (`InvalidSignature`) a proof that does
    /// not verify for this root id and point. The proof does not name the
    /// scheme, so one registration is valid for every scheme.
    pub fn verify(&self) -> OicResult<()> {
        curve_id(self.scheme)?;
        oic_user_share::secp256k1::verify_proof_of_knowledge(&self.root_id, self.user_point.as_slice(), self.proof.as_slice())
    }
}

/// Public part of a rotation deal: every validator must receive the same one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserDealPublic {
    /// The super wallet whose share rotates.
    pub root_id: RootId,
    /// Registration of the new share `a_new`.
    pub new_registration: UserRegistration,
    /// Feldman commitment to the dealt polynomial; `commitment[0] = A_old - A_new`.
    pub commitment: Vec<Bytes>,
    /// Schnorr signature by `a_old` over the rotation statement.
    pub authorization: Bytes,
}

/// A rotation deal: the public part and one secret share per committee
/// member. `Debug` is redacted; there is deliberately no `Serialize`.
pub struct UserDeal {
    /// Send this, unchanged, to every committee member.
    pub public: UserDealPublic,
    /// Each member's secret share of `d = a_old - a_new`; send each only to
    /// its member, encrypted.
    pub shares: BTreeMap<ParticipantId, Zeroizing<[u8; 32]>>,
}

impl fmt::Debug for UserDeal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UserDeal([REDACTED])")
    }
}

// ---------------------------------------------------------------------------
// Public per-user state and the ad-hoc key share
// ---------------------------------------------------------------------------

/// Everything public about one user's key under one network key. Validators
/// return it from [`Cggmp24Secp256k1Provider::register_user`] and
/// [`Cggmp24Secp256k1Provider::user_view`]; the user builds its
/// [`Cggmp24UserSigner`] from it. Fetch it from several validators and
/// compare before trusting it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserKeyView {
    /// The super wallet's root id.
    pub root_id: RootId,
    /// The scheme of the network key and of `X_u`.
    pub scheme: SchemeId,
    /// The network key (`x_net`) this user key builds on.
    pub network_key_id: KeyId,
    /// The network key's epoch; it changes with a reshare.
    pub key_epoch: Epoch,
    /// Network committee in descriptor order.
    pub committee: Vec<ParticipantId>,
    /// `t`: exactly this many validators sign with the user.
    pub threshold: u16,
    /// `X_net`, 33-byte compressed.
    pub network_public_key: Bytes,
    /// Each committee member's public share `X_i`, in committee order.
    pub network_public_shares: Vec<Bytes>,
    /// Each committee member's VSS evaluation point `I_i` (32-byte big-endian), in committee order.
    pub evaluation_points: Vec<Bytes>,
    /// Current `A_u`.
    pub user_point: Bytes,
    /// `X_u = A_u(at registration) + X_net + tau_u*G`, with `tau_u` a hash of
    /// the root id and of that first `A_u`; it never changes.
    pub address_key: Bytes,
    /// Feldman commitment of the validators' per-user addend (sum of
    /// rotation deltas); empty when there is none.
    pub addend_commitment: Vec<Bytes>,
}

impl UserKeyView {
    /// The address key as a [`PublicKey`] of this view's scheme. EVM: the
    /// address is the last 20 bytes of Keccak-256 of its uncompressed form;
    /// Bitcoin: its P2WPKH script is `OP_0 <HASH160(address_key)>`.
    pub fn address_public_key(&self) -> PublicKey {
        PublicKey { scheme: self.scheme, bytes: self.address_key.clone() }
    }

    /// `A_u` of the first registration, 33-byte compressed: the current
    /// point plus the constant term of the addend commitment, which is the
    /// sum of every rotation's `A_old - A_new`. The public tweak `tau_u`
    /// hashes this point, so it does not change with a rotation or a
    /// reshare.
    pub fn first_user_point(&self) -> OicResult<Bytes> {
        Ok(point_bytes(&self.first_point()?))
    }

    fn first_point(&self) -> OicResult<P> {
        let current = point_from_bytes(self.user_point.as_slice())?;
        match self.addend_commitment.first() {
            Some(d0) => Ok(current + P::from_bytes(d0.as_slice()).map_err(|_| OicError::invalid_request("commitment point does not decode"))?),
            None => Ok(current),
        }
    }

    /// `tau_u` of this user.
    fn tweak(&self) -> OicResult<S> {
        public_tweak(self.scheme, &self.root_id, &self.first_point()?)
    }

    /// The per-user key id (`required_key_id` of this user's payloads).
    pub fn user_key_id(&self) -> UserKeyId {
        UserKeyId::new(self.root_id, self.scheme)
    }

    /// The ordered party set of the per-user aux generation: the user
    /// party, then the committee in descriptor order.
    pub fn aux_parties(&self) -> Vec<ParticipantId> {
        let mut out = vec![user_participant_id(&self.root_id)];
        out.extend(self.committee.iter().cloned());
        out
    }

    fn points(&self) -> OicResult<Vec<S>> {
        self.evaluation_points.iter().map(|b| scalar_from_bytes(b.as_slice())).collect()
    }

    /// Public weight of committee member `k` before its Lagrange coefficient: `X_k + E_k`.
    fn member_point(&self, k: usize, xs: &[S], addend: Option<&[P]>) -> OicResult<P> {
        let x = point_from_bytes(self.network_public_shares.get(k).ok_or_else(|| OicError::internal("missing public share"))?.as_slice())?;
        Ok(match addend {
            Some(c) => x + eval_commitment(c, &xs[k]),
            None => x,
        })
    }
}

/// The checked shape of one user signing set, in session order.
struct SigningSet {
    /// Committee index of each session position; `None` for the user.
    members: Vec<Option<usize>>,
    /// Lagrange coefficient at 0 over the validators, by session position.
    lambdas: Vec<Option<S>>,
}

fn signing_set(view: &UserKeyView, participants: &[ParticipantId]) -> OicResult<SigningSet> {
    let user = user_participant_id(&view.root_id);
    let distinct: BTreeSet<&ParticipantId> = participants.iter().collect();
    if distinct.len() != participants.len() {
        return Err(OicError::invalid_request("signing set contains duplicates"));
    }
    let mut members = Vec::new();
    for p in participants {
        if *p == user {
            members.push(None);
        } else if is_user_participant(p) {
            return Err(OicError::scope(format!("{p} is another user's party")));
        } else {
            members.push(Some(view.committee.iter().position(|q| q == p).ok_or_else(|| OicError::scope(format!("{p} is not in the network committee")))?));
        }
    }
    if !members.contains(&None) {
        return Err(OicError::scope("validators cannot sign for this user without the user party; this backend has no network delegation"));
    }
    let validators: Vec<usize> = members.iter().flatten().copied().collect();
    if validators.len() != usize::from(view.threshold) {
        return Err(OicError::invalid_request(format!(
            "cggmp24 signs with exactly the network threshold of {} validators plus the user; got {} validators",
            view.threshold,
            validators.len()
        )));
    }
    let xs = view.points()?;
    let q: Vec<S> = validators.iter().map(|k| xs[*k]).collect();
    let mut lambdas = Vec::new();
    let mut j = 0;
    for m in &members {
        lambdas.push(match m {
            Some(_) => {
                let l = lagrange_at_zero(&q, j)?;
                j += 1;
                Some(l)
            }
            None => None,
        });
    }
    Ok(SigningSet { members, lambdas })
}

/// Build this party's ad-hoc key share for `participants` (session order):
/// non-VSS public weights checked against the address key, its own secret
/// weight `own`, and its per-user aux restricted to the signing set.
fn adhoc_share(view: &UserKeyView, set: &SigningSet, participants: &[ParticipantId], me: &ParticipantId, mut own: S, aux: &AuxInfo<Level>) -> OicResult<(Arc<KeyShare<Suite>>, u16)> {
    let result = (|| {
        let xs = view.points()?;
        let addend = if view.addend_commitment.is_empty() { None } else { Some(decode_commitment(&view.addend_commitment)?) };
        let tau = view.tweak()?;
        let mut shares = Vec::new();
        for (m, l) in set.members.iter().zip(&set.lambdas) {
            let w = match (m, l) {
                (Some(k), Some(l)) => view.member_point(*k, &xs, addend.as_deref())? * *l,
                _ => point_from_bytes(view.user_point.as_slice())? + P::generator() * tau,
            };
            shares.push(NonZero::from_point(w).ok_or_else(|| OicError::invalid_request("a party's public weight is the identity"))?);
        }
        let address = NonZero::from_point(point_from_bytes(view.address_key.as_slice())?).ok_or_else(|| OicError::internal("identity address"))?;
        let key_info = DirtyKeyInfo { curve: CurveName::new(), shared_public_key: address, public_shares: shares, vss_setup: None };
        let i = participants.iter().position(|p| p == me).ok_or_else(|| OicError::scope("this party is not in the signing set"))?;
        let x = NonZero::from_secret_scalar(SecretScalar::new(&mut own)).ok_or_else(|| OicError::invalid_request("own weight is zero"))?;
        let core = IncompleteKeyShare::<Curve>::from_parts((i as u16, key_info, x))
            .map_err(|e| OicError::scope(format!("public user key state does not add up to the address key, or this party's share does not match it: {}", e.error())))?;
        let parties = view.aux_parties();
        let mut n = Vec::new();
        let mut pedersen = Vec::new();
        for p in participants {
            let j = parties.iter().position(|q| q == p).ok_or_else(|| OicError::internal("signer outside the aux party set"))?;
            n.push(aux.N.get(j).cloned().ok_or_else(|| OicError::scope("per-user aux info has fewer parties than the view"))?);
            pedersen.push(aux.pedersen_params[j].clone());
        }
        let dirty = DirtyAuxInfo::<Level> { p: aux.p.clone(), q: aux.q.clone(), N: n, pedersen_params: pedersen, security_level: std::marker::PhantomData };
        let aux = Valid::validate(dirty).map_err(|e| OicError::scope(format!("restricted aux info is invalid: {}", e.error())))?;
        let share = KeyShare::<Suite>::from_parts((core, aux)).map_err(|e| OicError::scope(format!("per-user aux info does not belong to this party: {}", e.error())))?;
        Ok((Arc::new(share), i as u16))
    })();
    own.zeroize();
    result
}

// ---------------------------------------------------------------------------
// Per-user auxiliary info generation
// ---------------------------------------------------------------------------

/// One message of a per-user aux generation run. Deliver it unchanged to
/// `to`, or to every other party of [`UserKeyView::aux_parties`] when `to`
/// is `None`, over an authenticated channel. `Debug` is redacted and there
/// is no `Serialize`.
#[derive(Clone, PartialEq, Eq)]
pub struct UserAuxMessage {
    /// The network key the run belongs to.
    pub network_key_id: KeyId,
    /// The network key's epoch; a reshare needs a new run.
    pub key_epoch: Epoch,
    /// The user key (root id plus scheme) the run is for.
    pub user_key: UserKeyId,
    /// The run's aux epoch; a failed run is retried with a higher one.
    pub aux_epoch: u64,
    /// The sending party (the user party or a validator).
    pub from: ParticipantId,
    /// The one recipient, or `None` for a broadcast to every other party.
    pub to: Option<ParticipantId>,
    /// `serde_json` encoding of the cggmp24 aux message.
    pub payload: Bytes,
}

impl fmt::Debug for UserAuxMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UserAuxMessage([REDACTED])")
    }
}

/// One party's running per-user aux generation.
pub(crate) struct AuxRun {
    view: UserKeyView,
    me: ParticipantId,
    parties: Vec<ParticipantId>,
    aux_epoch: u64,
    worker: Option<Worker<AuxMsg, AuxInfo<Level>>>,
    next_incoming_id: u64,
    output: Option<AuxInfo<Level>>,
}

impl AuxRun {
    fn start(view: &UserKeyView, me: &ParticipantId, aux_epoch: u64, primes: Primes, mut rng: ChaCha20Rng) -> OicResult<(AuxRun, Vec<UserAuxMessage>)> {
        let parties = view.aux_parties();
        let i = parties.iter().position(|p| p == me).ok_or_else(|| OicError::scope("this party is not in the aux party set"))? as u16;
        let n = parties.len() as u16;
        let eid = crate::wire::user_aux_execution_id(&view.network_key_id, view.key_epoch, &view.user_key_id().key_id(), aux_epoch, &parties)?;
        let mut worker = Worker::spawn("cggmp24-user-aux", move |driver| {
            let eid = ExecutionId::new(&eid.0);
            driver.run(cggmp24::aux_info_gen(eid, i, n, primes).into_state_machine(&mut rng));
        })?;
        let first = worker.start();
        let mut run = AuxRun { view: view.clone(), me: me.clone(), parties, aux_epoch, worker: Some(worker), next_incoming_id: 0, output: None };
        let out = run.absorb(first)?;
        Ok((run, out))
    }

    fn absorb(&mut self, p: Progress<AuxMsg, AuxInfo<Level>>) -> OicResult<Vec<UserAuxMessage>> {
        let mut out = Vec::new();
        for m in p.outgoing {
            let to = match m.recipient {
                MessageDestination::AllParties => None,
                MessageDestination::OneParty(j) => Some(self.parties.get(usize::from(j)).cloned().ok_or_else(|| OicError::internal("cggmp24 addressed an unknown party"))?),
            };
            out.push(UserAuxMessage {
                network_key_id: self.view.network_key_id.clone(),
                key_epoch: self.view.key_epoch,
                user_key: self.view.user_key_id(),
                aux_epoch: self.aux_epoch,
                from: self.me.clone(),
                to,
                payload: crate::wire::encode(&m.msg)?,
            });
        }
        match p.output {
            None => {}
            Some(Ok(aux)) => {
                self.worker = None;
                self.output = Some(aux);
            }
            Some(Err(e)) => return Err(OicError::invalid_request(format!("cggmp24 per-user aux generation failed: {e}"))),
        }
        Ok(out)
    }

    fn receive(&mut self, m: &UserAuxMessage) -> OicResult<Vec<UserAuxMessage>> {
        if m.network_key_id != self.view.network_key_id || m.key_epoch != self.view.key_epoch || m.user_key != self.view.user_key_id() || m.aux_epoch != self.aux_epoch {
            return Err(OicError::scope("aux message is for another user, network key, key epoch or aux epoch"));
        }
        if m.to.as_ref().is_some_and(|to| *to != self.me) {
            return Err(OicError::scope("aux message is addressed to another party"));
        }
        let sender = self.parties.iter().position(|p| *p == m.from && *p != self.me).ok_or_else(|| OicError::scope(format!("{} is not a peer in this aux run", m.from)))? as u16;
        let msg: AuxMsg = crate::wire::decode(m.payload.as_slice())?;
        let worker = self.worker.as_mut().ok_or_else(|| OicError::invalid_request("this aux run already finished"))?;
        let id = self.next_incoming_id;
        self.next_incoming_id += 1;
        let msg_type = if m.to.is_some() { MessageType::P2P } else { MessageType::Broadcast };
        let progress = worker.feed(Incoming { id, sender, msg_type, msg });
        self.absorb(progress)
    }
}

/// A party's aux slot: the finished record and any run in progress.
#[derive(Default)]
pub(crate) struct AuxSlot {
    done: Option<(u64, AuxInfo<Level>)>,
    run: Option<AuxRun>,
}

impl AuxSlot {
    /// A slot holding the completed aux info read back from sealed state.
    pub(crate) fn restored(done: Option<(u64, AuxInfo<Level>)>) -> AuxSlot {
        AuxSlot { done, run: None }
    }

    /// The completed aux info and its aux epoch, if any.
    pub(crate) fn done(&self) -> Option<(u64, &AuxInfo<Level>)> {
        self.done.as_ref().map(|(e, a)| (*e, a))
    }

    /// The output of a run that finished but is not installed yet.
    fn pending(&self) -> Option<(u64, &AuxInfo<Level>)> {
        self.run.as_ref().and_then(|r| r.output.as_ref().map(|o| (r.aux_epoch, o)))
    }

    /// Start a run at `aux_epoch`. An unfinished run at a lower aux epoch
    /// is superseded: it is dropped first, which closes its worker's inbox,
    /// so the thread exits and drops its primes and partial state.
    fn start(&mut self, view: &UserKeyView, me: &ParticipantId, aux_epoch: u64, primes: Primes, rng: ChaCha20Rng) -> OicResult<Vec<UserAuxMessage>> {
        let out = self.start_pending(view, me, aux_epoch, primes, rng)?;
        self.finish();
        Ok(out)
    }

    /// [`Self::start`] without installing a run that finished at once; see
    /// [`Self::pending`].
    fn start_pending(&mut self, view: &UserKeyView, me: &ParticipantId, aux_epoch: u64, primes: Primes, rng: ChaCha20Rng) -> OicResult<Vec<UserAuxMessage>> {
        if self.run.as_ref().is_some_and(|r| r.aux_epoch >= aux_epoch) {
            return Err(OicError::resource_conflict("a per-user aux run at this or a higher aux epoch is already in progress"));
        }
        if self.done.as_ref().is_some_and(|(e, _)| *e >= aux_epoch) {
            return Err(OicError::resource_conflict("aux epoch must be higher than the last completed one"));
        }
        self.run = None;
        let (run, out) = AuxRun::start(view, me, aux_epoch, primes, rng)?;
        self.run = Some(run);
        Ok(out)
    }

    fn receive(&mut self, m: &UserAuxMessage) -> OicResult<Vec<UserAuxMessage>> {
        let out = self.receive_pending(m)?;
        self.finish();
        Ok(out)
    }

    /// [`Self::receive`] without installing a run that just finished; see
    /// [`Self::pending`].
    fn receive_pending(&mut self, m: &UserAuxMessage) -> OicResult<Vec<UserAuxMessage>> {
        let run = self.run.as_mut().ok_or_else(|| not_found("no per-user aux run in progress"))?;
        match run.receive(m) {
            Ok(out) => Ok(out),
            Err(e) => {
                if e.code != ErrorCode::ScopeMismatch {
                    self.run = None;
                }
                Err(e)
            }
        }
    }

    fn finish(&mut self) {
        if self.run.as_ref().is_some_and(|r| r.output.is_some()) {
            if let Some(mut r) = self.run.take() {
                if let Some(out) = r.output.take() {
                    self.done = Some((r.aux_epoch, out));
                }
            }
        }
    }

    fn get(&self) -> OicResult<(u64, &AuxInfo<Level>)> {
        self.done.as_ref().map(|(e, a)| (*e, a)).ok_or_else(|| not_found("no per-user aux info: run the per-user aux generation first"))
    }
}

// ---------------------------------------------------------------------------
// Signing sessions (both sides)
// ---------------------------------------------------------------------------

/// What a user-party session remembers about the user (both sides).
pub(crate) struct UserSessionCtx {
    pub(crate) party: UserParty,
    /// The user point the session started with; a validator refuses to
    /// release its share if the user rotated since.
    pub(crate) user_point: Bytes,
}

/// A checked, not yet launched user-party session.
struct Prepared {
    session: Session,
    eid: Hash32,
    i: u16,
    indexes: Vec<u16>,
    share: Arc<KeyShare<Suite>>,
    digest: [u8; 32],
}

#[allow(clippy::too_many_arguments)]
fn prepare(
    view: &UserKeyView,
    set: &SigningSet,
    participants: &[ParticipantId],
    me: &ParticipantId,
    own: S,
    aux: (u64, &AuxInfo<Level>),
    session_id: &SigningSessionId,
    payload: &NativeSigningPayload,
    party: &UserParty,
    identities: (IdentityKey, BTreeMap<ParticipantId, IdentityPublicKey>),
) -> OicResult<Prepared> {
    let digest: [u8; 32] = payload.message_or_digest.as_slice().try_into().map_err(|_| OicError::invalid_request("prehashed secp256k1 payload must be exactly a 32-byte digest"))?;
    let (share, i) = adhoc_share(view, set, participants, me, own, aux.1)?;
    let slot_id = party.nonce_slot.slot_id();
    let user_key = view.user_key_id().key_id();
    let eid = crate::wire::user_signing_execution_id(
        session_id,
        &UserSigningContext {
            network_key_id: &view.network_key_id,
            key_epoch: view.key_epoch,
            user_key: &user_key,
            aux_epoch: aux.0,
            user_point: &view.user_point,
            slot_id: &slot_id,
            operation: &party.operation,
            participants,
            message: &payload.message_or_digest,
        },
    )?;
    let (identity, peer_keys) = identities;
    let mut session = Session::fresh(view.network_key_id.clone(), view.key_epoch, payload.clone(), view.address_public_key(), participants.to_vec(), identity, peer_keys);
    session.protocol_version = USER_PROTOCOL_VERSION;
    session.user = Some(UserSessionCtx { party: party.clone(), user_point: view.user_point.clone() });
    let indexes = (0..participants.len() as u16).collect();
    Ok(Prepared { session, eid, i, indexes, share, digest })
}

/// The user party of one Bitcoin (UTXO) input spending outpoint
/// `(txid, vout)` (`txid` in internal byte order, as in the transaction).
///
/// UTXO chains have no account nonce, so the replay slot is the spent
/// outpoint, built with [`NativeNonceSlot::from_resources`] exactly as a
/// signer derives it from the Bitcoin adapter's `BitcoinUtxo` claim: hex
/// txid as `account`, `vout` as `nonce`. The operation is
/// `"<operation>/<h>"` with `h` the first 16 hex characters of the slot id,
/// so one operation id per input. A fee bump (RBF) of the same operation
/// re-spends the same outpoint under the same id and is accepted; a
/// different operation spending a claimed outpoint is refused. For the
/// pre-signed exit sweep use [`exit_utxo_party`] instead. Refuses
/// (`InvalidRequest`) an operation id that would exceed the id length limit.
pub fn utxo_party(key: UserKeyId, network: &NetworkId, txid: &[u8; 32], vout: u32, operation: &OperationFamilyId) -> OicResult<UserParty> {
    let slot = NativeNonceSlot::from_resources(&[NativeResource::BitcoinUtxo { network_id: network.clone(), txid: Bytes(txid.to_vec()), vout }])?;
    per_input_party(key, slot, operation)
}

/// [`utxo_party`] for an input of the pre-signed exit sweep
/// (`oic_adapter_bitcoin::exit`): the same slot with `account` prefixed by
/// `exit:`, so pre-signing the exit claims a slot of its own and does not
/// block spending the UTXO normally. The chain then confirms only one of
/// the two spends.
pub fn exit_utxo_party(key: UserKeyId, network: &NetworkId, txid: &[u8; 32], vout: u32, operation: &OperationFamilyId) -> OicResult<UserParty> {
    let mut slot = NativeNonceSlot::from_resources(&[NativeResource::BitcoinUtxo { network_id: network.clone(), txid: Bytes(txid.to_vec()), vout }])?;
    slot.account = format!("exit:{}", slot.account);
    per_input_party(key, slot, operation)
}

fn per_input_party(key: UserKeyId, slot: NativeNonceSlot, operation: &OperationFamilyId) -> OicResult<UserParty> {
    let op = OperationFamilyId::new(format!("{}/{}", operation, &slot.slot_id()[..16]))
        .ok_or_else(|| OicError::invalid_request("per-input operation id is too long; use a shorter operation id"))?;
    Ok(UserParty::new(key, slot, op))
}

fn check_party(scheme: SchemeId, payload: &NativeSigningPayload, user: &UserParty) -> OicResult<()> {
    if user.key.scheme != scheme || payload.scheme_id != scheme {
        return Err(OicError::unsupported(format!("this {} instance signs only {scheme:?} user keys", crate::BACKEND_ID)));
    }
    if payload.required_key_id != user.key.key_id() {
        return Err(OicError::scope("payload required_key_id is not the user's key id"));
    }
    if user.participant != user_participant_id(&user.key.root_id) {
        return Err(OicError::scope("user participant does not belong to the user key"));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// User side
// ---------------------------------------------------------------------------

/// The user's side of super wallet signing (device or agent): holds `a_u`
/// and its per-user aux info, and co-signs with exactly `t` validators.
///
/// Use: [`Cggmp24UserSigner::new`] from the derived [`UserShareKey`] and the
/// [`UserKeyView`] the validators returned; run the per-user aux generation
/// with [`Cggmp24UserSigner::aux_start`] and [`Cggmp24UserSigner::aux_receive`]
/// (or [`run_user_aux`]). Per payload: [`Cggmp24UserSigner::start_session`],
/// then [`Cggmp24UserSigner::advance`] with every message addressed to the
/// user until it returns `Share`, then [`Cggmp24UserSigner::aggregate`] if
/// the user aggregates. Before its share leaves, it claims the session's
/// [`NativeNonceSlot`] and operation in its own ledger, so it never co-signs
/// a second operation at one `(chain, account, nonce)`, nor one operation at
/// two nonces; fee bumps of the same operation at the same nonce are allowed.
/// The aux info (with the user's Paillier primes) lives in memory only.
pub struct Cggmp24UserSigner {
    participant: ParticipantId,
    key: UserShareKey,
    view: UserKeyView,
    rng: Mutex<Box<dyn CryptoRngCore + Send>>,
    aux: Mutex<AuxSlot>,
    sessions: Mutex<BTreeMap<SigningSessionId, Session>>,
    live: Mutex<VecDeque<SigningSessionId>>,
    identity: Mutex<Option<IdentityKey>>,
    peer_identities: Mutex<BTreeMap<ParticipantId, IdentityPublicKey>>,
}

impl Cggmp24UserSigner {
    /// Refuses (`ScopeMismatch`) a key whose point is not `view.user_point`
    /// or whose scheme is not the view's.
    pub fn new(key: UserShareKey, view: UserKeyView, rng: Box<dyn CryptoRngCore + Send>) -> OicResult<Cggmp24UserSigner> {
        if key.scheme != view.scheme || key.user_point() != view.user_point {
            return Err(OicError::scope("this share is not the registered user share"));
        }
        Ok(Cggmp24UserSigner {
            participant: user_participant_id(&view.root_id),
            key,
            view,
            rng: Mutex::new(rng),
            aux: Mutex::new(AuxSlot::default()),
            sessions: Mutex::new(BTreeMap::new()),
            live: Mutex::new(VecDeque::new()),
            identity: Mutex::new(None),
            peer_identities: Mutex::new(BTreeMap::new()),
        })
    }

    /// Set the Ed25519 identity key (from a 32-byte seed) that signs every
    /// round message and the partial signature of the user's sessions, as
    /// [`Cggmp24Secp256k1Provider::set_identity_key`] does for a validator.
    /// Sessions refuse to start without it. Give
    /// [`Self::identity_public_key`] to every committee validator, which
    /// pins it with `set_peer_identity(sw-user:<root hex>, ..)`; a bad
    /// partial signature or round message from the user is then attributed
    /// to the user party (`MisbehavingParticipant`). The seed is wiped.
    pub fn set_identity_key(&self, mut seed: [u8; 32]) {
        *self.identity.lock() = Some(IdentityKey::from_bytes(&seed));
        seed.zeroize();
    }

    /// The user's identity public key; `UnsupportedCapability` before
    /// [`Self::set_identity_key`].
    pub fn identity_public_key(&self) -> OicResult<[u8; 32]> {
        self.identity.lock().as_ref().map(|k| k.verifying_key().to_bytes()).ok_or_else(|| OicError::unsupported("no identity key set"))
    }

    /// Pin a committee validator's identity public key (the one in the
    /// roster). Sessions refuse a validator without one, and refuse
    /// (`InvalidSignature`) its messages not signed by it. `InvalidRequest`
    /// for bytes that are not an Ed25519 public key.
    pub fn set_peer_identity(&self, participant: &ParticipantId, public_key: [u8; 32]) -> OicResult<()> {
        let key = IdentityPublicKey::from_bytes(&public_key).map_err(|_| OicError::invalid_request("invalid identity public key"))?;
        self.peer_identities.lock().insert(participant.clone(), key);
        Ok(())
    }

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

    /// `sw-user:<root hex>`.
    pub fn participant(&self) -> &ParticipantId {
        &self.participant
    }

    /// The public view this signer was built from.
    pub fn view(&self) -> &UserKeyView {
        &self.view
    }

    /// Start the user's part of the per-user aux generation with its own
    /// pregenerated primes; returns the first messages. A stalled run at a
    /// lower aux epoch is dropped and replaced (its worker stops); messages
    /// of the old run then get `ScopeMismatch`. Refuses (`ResourceConflict`)
    /// an `aux_epoch` not above a run in progress or the last completed one.
    pub fn aux_start(&self, aux_epoch: u64, primes: Primes) -> OicResult<Vec<UserAuxMessage>> {
        let rng = fresh_rng(&self.rng);
        self.aux.lock().start(&self.view, &self.participant, aux_epoch, primes, rng)
    }

    /// Feed one aux message addressed to the user (or broadcast). A cggmp24
    /// failure ends the run (`InvalidRequest`); restart with a higher aux epoch.
    pub fn aux_receive(&self, message: &UserAuxMessage) -> OicResult<Vec<UserAuxMessage>> {
        self.aux.lock().receive(message)
    }

    /// The signer for the user's new share after a rotation, keeping this
    /// signer's per-user aux info (it depends on the party set, not on the
    /// share). `new` must be the share the validators' returned `view`
    /// names, and `view` must keep this signer's network key, key epoch and
    /// committee; otherwise `ScopeMismatch`. Run it after every validator
    /// accepted the rotation deal. The identity key and pinned validator
    /// identities carry over too.
    pub fn rotated(&self, new: UserShareKey, view: UserKeyView, rng: Box<dyn CryptoRngCore + Send>) -> OicResult<Cggmp24UserSigner> {
        if (view.root_id, &view.network_key_id, view.key_epoch, &view.committee) != (self.view.root_id, &self.view.network_key_id, self.view.key_epoch, &self.view.committee) {
            return Err(OicError::scope("the rotated view is for another user, network key, epoch or committee; run a new aux generation"));
        }
        let signer = Cggmp24UserSigner::new(new, view, rng)?;
        signer.aux.lock().done = self.aux.lock().done.clone();
        *signer.identity.lock() = self.identity.lock().clone();
        *signer.peer_identities.lock() = self.peer_identities.lock().clone();
        Ok(signer)
    }

    /// The aux epoch of the completed per-user aux info, if any.
    pub fn aux_epoch(&self) -> Option<u64> {
        self.aux.lock().get().ok().map(|(e, _)| e)
    }

    /// Start the user side of a session. `participants` is the whole
    /// signing set in session order (the user party and exactly `t`
    /// committee validators), identical to what the validators get;
    /// `slot` and `operation` are the payload's nonce slot and operation
    /// (the same id for its fee bumps). Returns `Send` with the user's first
    /// messages. Refuses: a payload not for this user's key id or scheme
    /// (`ScopeMismatch` / `UnsupportedCapability`), a set without the user or
    /// without exactly `t` committee validators, no completed aux info
    /// (`NotFound`), no identity key or a validator without a pinned
    /// identity (`UnsupportedCapability`), and a duplicate session id
    /// (`ResourceConflict`).
    pub fn start_session(
        &self,
        session_id: &SigningSessionId,
        payload: &NativeSigningPayload,
        participants: &[ParticipantId],
        slot: &NativeNonceSlot,
        operation: &OperationFamilyId,
    ) -> OicResult<ProtocolStep> {
        let party = UserParty::new(self.view.user_key_id(), slot.clone(), operation.clone());
        check_party(self.view.scheme, payload, &party)?;
        let set = signing_set(&self.view, participants)?;
        let tau = self.view.tweak()?;
        let identities = self.session_identities(participants)?;
        let prepared = {
            let aux = self.aux.lock();
            prepare(&self.view, &set, participants, &self.participant, self.key.a + tau, aux.get()?, session_id, payload, &party, identities)?
        };
        let mut sessions = self.sessions.lock();
        if sessions.contains_key(session_id) {
            return Err(OicError::resource_conflict(format!("session {session_id} already exists")));
        }
        crate::launch(&self.participant, &self.rng, &self.live, &mut sessions, session_id, prepared.session, prepared.eid, prepared.i, prepared.indexes, prepared.share, prepared.digest)
    }

    /// Feed one message addressed to the user (or broadcast); same checks
    /// as a validator's `advance_protocol`. Before the first round-3 message
    /// reaches the protocol, claims `(nonce slot, operation)` in `ledger`;
    /// a different operation at a claimed nonce, or this operation at a
    /// second nonce, returns `ResourceConflict` and aborts the session. The
    /// step after the last round-3 message is `Share`.
    pub fn advance(&self, session_id: &SigningSessionId, message: &PeerMessage, ledger: &dyn OneTimeStateLedger) -> OicResult<ProtocolStep> {
        let mut sessions = self.sessions.lock();
        let s = sessions.get_mut(session_id).ok_or_else(|| not_found(format!("unknown session {session_id}")))?;
        s.advance(&self.participant, session_id, message, &mut |s: &Session| match &s.user {
            Some(ctx) => ledger.claim_native_nonce(&ctx.party.nonce_slot, &ctx.party.operation),
            None => Err(OicError::internal("user session without its party")),
        })
    }

    /// Combine every party's partial signature (each a signed round-4
    /// message, after this signer released its own) into a low-s signature
    /// of [`crate::signature_len`] bytes (`r || s || recid` for EVM, or
    /// `r || s` for Bitcoin and Cosmos) verified with `k256` under the
    /// address key. As on a validator ([`CryptoProvider::aggregate`]), each
    /// partial is first checked against its sender's signed round-3 values;
    /// a bad one fails with `MisbehavingParticipant` naming exactly its
    /// senders.
    pub fn aggregate(&self, session_id: &SigningSessionId, shares: &[(ParticipantId, Bytes)]) -> OicResult<SignatureBytes> {
        let mut sessions = self.sessions.lock();
        let s = sessions.get_mut(session_id).ok_or_else(|| not_found(format!("unknown session {session_id}")))?;
        s.aggregate(&self.participant, session_id, shares)
    }

    /// Abort one of the user's sessions, for example when the coordinator
    /// gives up on it before release: its protocol thread stops and the
    /// session never releases a partial signature afterwards. `NotFound` for
    /// an unknown session.
    ///
    /// Verify: `cargo test --locked -p oic-service-coordinator --test user_share_ecdsa ac05`
    pub fn abort(&self, session_id: &SigningSessionId) -> OicResult<()> {
        let mut sessions = self.sessions.lock();
        let s = sessions.get_mut(session_id).ok_or_else(|| not_found(format!("unknown session {session_id}")))?;
        s.abort("aborted by the user side".into());
        Ok(())
    }

    /// The signed round-2 and round-3 messages one of the user's sessions
    /// sent and accepted: the transcript
    /// [`crate::attribution::partial_signature_culprits`] reads. `NotFound`
    /// for an unknown session.
    pub fn session_transcript(&self, session_id: &SigningSessionId) -> OicResult<Vec<PeerMessage>> {
        self.sessions.lock().get(session_id).map(|s| s.transcript.clone()).ok_or_else(|| not_found(format!("unknown session {session_id}")))
    }
}

/// Development harness: run one per-user aux generation in process between
/// the user and every committee validator. `validators` must be exactly the
/// committee of `user.view()` (any order); `validator_primes[i]` belongs to
/// `validators[i]`. In production the same `aux_start`/`aux_receive` and
/// `user_aux_start`/`user_aux_receive` calls run over authenticated
/// transport (point-to-point messages encrypted).
pub fn run_user_aux(validators: &[&Cggmp24Secp256k1Provider], user: &Cggmp24UserSigner, aux_epoch: u64, validator_primes: Vec<Primes>, user_primes: Primes) -> OicResult<()> {
    let view = user.view();
    let mine: BTreeSet<&ParticipantId> = validators.iter().map(|v| v.participant()).collect();
    if mine != view.committee.iter().collect() || validators.len() != view.committee.len() || validator_primes.len() != validators.len() {
        return Err(OicError::invalid_request("run_user_aux needs exactly one provider and one set of primes per committee member"));
    }
    let mut queue: VecDeque<UserAuxMessage> = VecDeque::new();
    queue.extend(user.aux_start(aux_epoch, user_primes)?);
    for (v, p) in validators.iter().zip(validator_primes) {
        queue.extend(v.user_aux_start(&view.network_key_id, &view.root_id, aux_epoch, p)?);
    }
    while let Some(m) = queue.pop_front() {
        if m.from != *user.participant() && m.to.as_ref().is_none_or(|to| to == user.participant()) {
            queue.extend(user.aux_receive(&m)?);
        }
        for v in validators.iter().filter(|v| *v.participant() != m.from && m.to.as_ref().is_none_or(|to| to == v.participant())) {
            queue.extend(v.user_aux_receive(&view.network_key_id, &m)?);
        }
    }
    if user.aux_epoch() != Some(aux_epoch) {
        return Err(OicError::internal("the user did not finish the aux run"));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Validator side
// ---------------------------------------------------------------------------

/// Refuse (`ResourceConflict`) a user change under `key_id` while a reshare
/// of it runs here, or while a refresh of it is staged; it ends when the
/// ceremony finishes, fails or is aborted
/// ([`Cggmp24Secp256k1Provider::ceremony_abort`]), and for a staged
/// refresh when it is installed or aborted
/// ([`Cggmp24Secp256k1Provider::install_refresh`],
/// [`Cggmp24Secp256k1Provider::abort_refresh`]).
fn refuse_during_reshare(provider: &Cggmp24Secp256k1Provider, ceremonies: &BTreeMap<KeyId, crate::Ceremony>, key_id: &KeyId) -> OicResult<()> {
    if ceremonies.get(key_id).is_some_and(|c| c.reshare_snapshot.is_some()) {
        return Err(OicError::resource_conflict(format!("a reshare of {key_id} is running; retry after it finishes")));
    }
    if provider.staged.lock().contains_key(key_id) {
        return Err(OicError::resource_conflict(format!("a refresh of {key_id} is staged; retry after it is installed or aborted")));
    }
    Ok(())
}

/// One user's state at one validator, per network key.
pub(crate) struct UserRecord {
    pub(crate) view: UserKeyView,
    /// This validator's share `e_i` of the per-user addend.
    pub(crate) addend: Option<Zeroizing<[u8; 32]>>,
    pub(crate) retired: BTreeSet<Bytes>,
    pub(crate) aux: AuxSlot,
}

impl UserRecord {
    /// What [`crate::user_state`] writes for this record.
    pub(crate) fn persisted(&self) -> Persisted<'_> {
        Persisted { view: &self.view, addend: self.addend.as_deref(), retired: &self.retired, aux: self.aux.done() }
    }
}

/// The written form of every record in `users` except the one at `skip`.
fn persisted_except<'a>(users: &'a BTreeMap<(KeyId, RootId), UserRecord>, skip: &(KeyId, RootId)) -> Vec<Persisted<'a>> {
    users.iter().filter(|(k, _)| *k != skip).map(|(_, r)| r.persisted()).collect()
}

/// One user's record in a staged refresh, as sealed with the staged share
/// ([`crate::refresh`]): the view at the new epoch, this validator's new
/// addend share, and the retired user points. Per-user aux info is not
/// kept: every user runs a new per-user aux generation after a refresh.
#[derive(Serialize, Deserialize)]
pub(crate) struct StagedUser {
    view: UserKeyView,
    addend: Option<Bytes>,
    retired: Vec<Bytes>,
}

impl Drop for StagedUser {
    fn drop(&mut self) {
        if let Some(a) = self.addend.as_mut() {
            a.0.zeroize();
        }
    }
}

/// The sealable form of staged user records.
pub(crate) fn staged_users(records: &[(RootId, UserRecord)]) -> Vec<StagedUser> {
    records
        .iter()
        .map(|(_, r)| StagedUser { view: r.view.clone(), addend: r.addend.as_ref().map(|a| Bytes(a.to_vec())), retired: r.retired.iter().cloned().collect() })
        .collect()
}

/// Staged user records back from their sealed form; refuses (`ScopeMismatch`)
/// a view for another key or epoch.
pub(crate) fn records_from_staged(users: &[StagedUser], key_id: &KeyId, epoch: Epoch) -> OicResult<Vec<(RootId, UserRecord)>> {
    users
        .iter()
        .map(|u| {
            if u.view.network_key_id != *key_id || u.view.key_epoch != epoch {
                return Err(OicError::scope("a staged user record is for another key or epoch"));
            }
            let addend = match &u.addend {
                Some(b) => Some(Zeroizing::new(<[u8; 32]>::try_from(b.as_slice()).map_err(|_| OicError::invalid_request("staged addend is not 32 bytes"))?)),
                None => None,
            };
            Ok((u.view.root_id, UserRecord { view: u.view.clone(), addend, retired: u.retired.iter().cloned().collect(), aux: AuxSlot::default() }))
        })
        .collect()
}

/// The public state of a network key that new committee members need for
/// a reshare: its descriptor, each member's public share and VSS evaluation
/// point (both in committee order). Get it from
/// [`Cggmp24Secp256k1Provider::network_public`] on several old members and
/// compare.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkPublic {
    /// The old committee's key descriptor (`X_net`, threshold, members).
    pub descriptor: KeyDescriptor,
    /// Each old member's public share `X_i`, 33-byte compressed.
    pub public_shares: Vec<Bytes>,
    /// Each old member's VSS evaluation point, 32-byte big-endian.
    pub evaluation_points: Vec<Bytes>,
}

/// One user's state in a reshare deal; every dealer must report the same.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReshareUser {
    /// The super wallet's root id.
    pub root_id: RootId,
    /// The current `A_u`, 33-byte compressed.
    pub user_point: Bytes,
    /// `X_u`, 33-byte compressed; the reshare must keep it.
    pub address_key: Bytes,
    /// User points retired by earlier rotations; they stay refused.
    pub retired: Vec<Bytes>,
    /// The user's addend commitment under the old committee (empty if none).
    pub old_addend_commitment: Vec<Bytes>,
    /// This dealer's commitment to `lambda_i * e_i` (empty if no addend).
    pub dealt_commitment: Vec<Bytes>,
}

/// Public part of one dealer's reshare deal; every new member receives
/// every dealer's.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResharePublic {
    /// The old member that dealt this.
    pub dealer: ParticipantId,
    /// The dealer set, sorted.
    pub dealers: Vec<ParticipantId>,
    /// The new committee, in the order of its new evaluation points 1..n'.
    pub new_committee: Vec<ParticipantId>,
    /// The new threshold `t'`.
    pub new_threshold: u16,
    /// This dealer's Feldman commitment to `lambda_i * x_i`.
    pub network_commitment: Vec<Bytes>,
    /// Every registered user, sorted by root id.
    pub users: Vec<ReshareUser>,
}

/// Secret sub-shares for one new member. `Debug` is redacted.
pub struct ReshareShare {
    /// The dealer's sub-share of `x_net` for this member, 32-byte big-endian.
    pub network: Zeroizing<[u8; 32]>,
    /// The dealer's sub-share of each user's rotation offset, by root id.
    pub users: BTreeMap<RootId, Zeroizing<[u8; 32]>>,
}

impl fmt::Debug for ReshareShare {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ReshareShare([REDACTED])")
    }
}

/// One dealer's reshare output: the public part plus one [`ReshareShare`]
/// per new member (deliver each only to its member, encrypted). `Debug` is
/// redacted; there is deliberately no `Serialize`.
pub struct ReshareDeal {
    /// Send this, unchanged, to every new member.
    pub public: ResharePublic,
    /// Each new member's sub-shares; send each only to its member, encrypted.
    pub shares: BTreeMap<ParticipantId, ReshareShare>,
}

impl fmt::Debug for ReshareDeal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ReshareDeal([REDACTED])")
    }
}

fn mine<'a>(d: &'a ReshareDeal, me: &ParticipantId) -> OicResult<&'a ReshareShare> {
    d.shares.get(me).ok_or_else(|| OicError::scope(format!("dealer {} sent no share for this member", d.public.dealer)))
}

/// One user's state that a reshare carries over: root id, user point,
/// address key, retired points (sorted) and addend commitment.
pub(crate) type UserState = (RootId, Bytes, Bytes, Vec<Bytes>, Vec<Bytes>);

fn user_state(root: &RootId, r: &UserRecord) -> UserState {
    (*root, r.view.user_point.clone(), r.view.address_key.clone(), r.retired.iter().cloned().collect(), r.view.addend_commitment.clone())
}

impl ReshareUser {
    fn state(&self) -> UserState {
        (self.root_id, self.user_point.clone(), self.address_key.clone(), self.retired.clone(), self.old_addend_commitment.clone())
    }

    fn same_state(&self, other: &ReshareUser) -> bool {
        (&self.root_id, &self.user_point, &self.address_key, &self.retired, &self.old_addend_commitment)
            == (&other.root_id, &other.user_point, &other.address_key, &other.retired, &other.old_addend_commitment)
    }
}

pub(crate) fn network_public_of(k: &LoadedKey) -> OicResult<NetworkPublic> {
    let vss = k.share.core.vss_setup.as_ref().ok_or_else(|| OicError::internal("network key share without VSS setup"))?;
    Ok(NetworkPublic {
        descriptor: k.descriptor.clone(),
        public_shares: k.share.core.public_shares.iter().map(|p| point_bytes(p)).collect(),
        evaluation_points: vss.I.iter().map(|x| Bytes(x.to_be_bytes().as_ref().to_vec())).collect(),
    })
}

impl Cggmp24Secp256k1Provider {
    /// The public state of a loaded network key (see [`NetworkPublic`]).
    /// `NotFound` if the key is not loaded.
    pub fn network_public(&self, key_id: &KeyId) -> OicResult<NetworkPublic> {
        let keys = self.keys.lock();
        network_public_of(keys.get(key_id).ok_or_else(|| not_found(format!("no share loaded for key {key_id}")))?)
    }

    /// Register a user's `A_u` under network key `key_id` and return the
    /// public [`UserKeyView`] with the address key
    /// `X_u = A_u + X_net + tau_u*G`. Refuses: a registration of another
    /// scheme (`UnsupportedCapability`; each scheme has its own network key);
    /// a proof that does not verify (`InvalidSignature`), so a rogue point is
    /// never accepted; an unloaded key (`NotFound`); a root id already
    /// registered under this key or a reshare of the key running on this
    /// instance (`ResourceConflict`; rotate instead, or retry later). The
    /// user then runs the per-user aux generation with every validator.
    pub fn register_user(&self, key_id: &KeyId, registration: &UserRegistration) -> OicResult<UserKeyView> {
        let ceremonies = self.ceremonies.lock();
        refuse_during_reshare(self, &ceremonies, key_id)?;
        if registration.scheme != self.scheme {
            return Err(OicError::unsupported(format!("this instance serves {:?} keys, not {:?}", self.scheme, registration.scheme)));
        }
        registration.verify()?;
        let public = self.network_public(key_id)?;
        let x_net = point_from_bytes(public.descriptor.public_key.bytes.as_slice())?;
        let a = point_from_bytes(registration.user_point.as_slice())?;
        let address = a + x_net + P::generator() * public_tweak(self.scheme, &registration.root_id, &a)?;
        if address.is_zero() {
            return Err(OicError::invalid_request("address key would be the identity"));
        }
        let view = UserKeyView {
            root_id: registration.root_id,
            scheme: self.scheme,
            network_key_id: key_id.clone(),
            key_epoch: public.descriptor.key_epoch,
            committee: public.descriptor.participants.clone(),
            threshold: public.descriptor.threshold,
            network_public_key: public.descriptor.public_key.bytes.clone(),
            network_public_shares: public.public_shares,
            evaluation_points: public.evaluation_points,
            user_point: registration.user_point.clone(),
            address_key: point_bytes(&address),
            addend_commitment: Vec::new(),
        };
        let mut users = self.users.lock();
        let slot = (key_id.clone(), registration.root_id);
        if users.contains_key(&slot) {
            return Err(OicError::resource_conflict(format!("root {} is already registered under {key_id}; rotate instead", registration.root_id)));
        }
        let record = UserRecord { view: view.clone(), addend: None, retired: BTreeSet::new(), aux: AuxSlot::default() };
        let mut written = persisted_except(&users, &slot);
        written.push(record.persisted());
        self.persist_users(&written)?;
        drop(written);
        users.insert(slot, record);
        Ok(view)
    }

    /// The root ids of every user registered under network key `key_id`,
    /// in order. A signer core calls it after a refresh or repair installed
    /// a new epoch, to call `oic_signer::Signer::load_user_key` for each at
    /// that epoch.
    pub fn registered_users(&self, key_id: &KeyId) -> Vec<RootId> {
        self.users.lock().keys().filter(|(k, _)| k == key_id).map(|(_, root)| *root).collect()
    }

    /// The current public view of a registered user (`NotFound` otherwise).
    pub fn user_view(&self, key_id: &KeyId, root_id: &RootId) -> OicResult<UserKeyView> {
        self.users.lock().get(&(key_id.clone(), *root_id)).map(|r| r.view.clone()).ok_or_else(|| not_found(format!("root {root_id} is not registered")))
    }

    /// Start this validator's part of a user's per-user aux generation with
    /// its own pregenerated primes for this run; returns the first messages.
    /// A stalled run at a lower aux epoch (say a party restarted and lost
    /// its state) is dropped and replaced, and its worker stops. Refuses an
    /// unregistered user (`NotFound`) and an aux epoch not above a run in
    /// progress or the last completed one (`ResourceConflict`).
    pub fn user_aux_start(&self, key_id: &KeyId, root_id: &RootId, aux_epoch: u64, primes: Primes) -> OicResult<Vec<UserAuxMessage>> {
        let rng = fresh_rng(&self.rng);
        let mut users = self.users.lock();
        let slot = (key_id.clone(), *root_id);
        let rec = users.get_mut(&slot).ok_or_else(|| not_found(format!("root {root_id} is not registered")))?;
        let view = rec.view.clone();
        let out = rec.aux.start_pending(&view, &self.participant, aux_epoch, primes, rng)?;
        self.install_aux(&mut users, &slot)?;
        Ok(out)
    }

    /// Feed one per-user aux message addressed to this validator (or
    /// broadcast). A cggmp24 failure ends the run (`InvalidRequest`).
    pub fn user_aux_receive(&self, key_id: &KeyId, message: &UserAuxMessage) -> OicResult<Vec<UserAuxMessage>> {
        let mut users = self.users.lock();
        let slot = (key_id.clone(), message.user_key.root_id);
        let rec = users.get_mut(&slot).ok_or_else(|| not_found("user is not registered"))?;
        let out = rec.aux.receive_pending(message)?;
        self.install_aux(&mut users, &slot)?;
        Ok(out)
    }

    /// Seal and install the aux info of a run under `slot` that just
    /// finished; nothing when it has not. If the write fails, the finished
    /// run is dropped and the previous aux info stays (`RecoveryRequired`):
    /// run the aux generation again with a higher aux epoch.
    fn install_aux(&self, users: &mut BTreeMap<(KeyId, RootId), UserRecord>, slot: &(KeyId, RootId)) -> OicResult<()> {
        let written = {
            let Some(rec) = users.get(slot) else { return Ok(()) };
            let Some(aux) = rec.aux.pending() else { return Ok(()) };
            let mut written = persisted_except(users, slot);
            written.push(Persisted { aux: Some(aux), ..rec.persisted() });
            self.persist_users(&written)
        };
        let rec = users.get_mut(slot).ok_or_else(|| OicError::internal("user record vanished"))?;
        match written {
            Ok(()) => {
                rec.aux.finish();
                Ok(())
            }
            Err(e) => {
                rec.aux.run = None;
                Err(e)
            }
        }
    }

    /// Accept a user's rotation deal. `share` is this validator's entry of
    /// [`UserDeal::shares`]. Checks, all before any state changes: the
    /// authorization verifies under the current user point; the new
    /// registration's proof verifies and its point is neither current nor
    /// retired; the commitment has the network threshold's degree and its
    /// constant term is `A_old - A_new`; this share matches the commitment at
    /// this validator's evaluation point. Then adds the share to this
    /// validator's per-user addend and retires the old point, so a session
    /// with the old share fails. Every running session of this user under
    /// `key_id` is aborted in the same step: it started with the old share,
    /// and one already past its round-3 gate would otherwise still release
    /// a partial signature. The address key is unchanged. Returns the
    /// updated view. Refused (`ResourceConflict`) while a reshare of
    /// `key_id` runs on this instance: the reshare installs the user state
    /// its deals reported and would undo the rotation.
    pub fn accept_user_deal(&self, key_id: &KeyId, deal: &UserDealPublic, share: &[u8; 32]) -> OicResult<UserKeyView> {
        // Lock order: ceremonies, sessions, then users (as in
        // `dkg_receive` and `advance_protocol`).
        let ceremonies = self.ceremonies.lock();
        refuse_during_reshare(self, &ceremonies, key_id)?;
        let mut sessions = self.sessions.lock();
        let mut users = self.users.lock();
        let slot = (key_id.clone(), deal.root_id);
        let rec = users.get(&slot).ok_or_else(|| not_found(format!("root {} is not registered", deal.root_id)))?;
        let view = &rec.view;
        schnorr_verify(
            view.user_point.as_slice(),
            &rotation_statement(view.scheme, &deal.root_id, &deal.new_registration.user_point, &deal.commitment),
            deal.authorization.as_slice(),
        )?;
        let reg = &deal.new_registration;
        if reg.scheme != view.scheme || reg.root_id != deal.root_id {
            return Err(OicError::scope("new registration is for another scheme or root id"));
        }
        reg.verify()?;
        if reg.user_point == view.user_point || rec.retired.contains(&reg.user_point) {
            return Err(OicError::resource_conflict("the new user point is current or retired"));
        }
        let commitment = decode_commitment(&deal.commitment)?;
        if commitment.len() != usize::from(view.threshold) {
            return Err(OicError::invalid_request("deal commitment degree does not match the network threshold"));
        }
        let current = point_from_bytes(view.user_point.as_slice())?;
        if commitment[0] != current - point_from_bytes(reg.user_point.as_slice())? {
            return Err(OicError::scope("deal commitment does not commit to A_old - A_new"));
        }
        let k = view.committee.iter().position(|p| *p == self.participant).ok_or_else(|| OicError::scope("this validator is not in the committee"))?;
        let mut d = check_dealt_share(share, &commitment, &view.points()?[k])?;
        let mut e = match &rec.addend {
            Some(prev) => scalar_from_bytes(prev.as_slice())? + d,
            None => d,
        };
        d.zeroize();
        let new_commitment = if view.addend_commitment.is_empty() { deal.commitment.clone() } else { add_commitments(&view.addend_commitment, &deal.commitment)? };
        let addend = scalar_bytes(&e);
        e.zeroize();
        let mut retired = rec.retired.clone();
        retired.insert(rec.view.user_point.clone());
        let mut next = rec.view.clone();
        next.addend_commitment = new_commitment;
        next.user_point = reg.user_point.clone();
        // Sealed before anything changes in memory.
        let mut written = persisted_except(&users, &slot);
        written.push(Persisted { view: &next, addend: Some(&*addend), retired: &retired, aux: rec.aux.done() });
        self.persist_users(&written)?;
        drop(written);
        let rec = users.get_mut(&slot).ok_or_else(|| OicError::internal("user record vanished"))?;
        rec.addend = Some(addend);
        rec.retired = retired;
        rec.view = next;
        for s in sessions.values_mut() {
            if s.key_id == *key_id && s.state == crate::SessionState::Running && s.user.as_ref().is_some_and(|c| c.party.key.root_id == deal.root_id) {
                s.abort("the user rotated their share".into());
            }
        }
        Ok(rec.view.clone())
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
        check_party(self.scheme, payload, user)?;
        let (key_epoch, x) = {
            let keys = self.keys.lock();
            let k = keys.get(key_id).ok_or_else(|| not_found(format!("no share loaded for key {key_id}")))?;
            let x: S = *k.share.core.x.as_ref();
            (k.descriptor.key_epoch, x)
        };
        let prepared = {
            let users = self.users.lock();
            let rec = users.get(&(key_id.clone(), user.key.root_id)).ok_or_else(|| not_found(format!("root {} is not registered under {key_id}", user.key.root_id)))?;
            if rec.view.key_epoch != key_epoch {
                return Err(OicError::scope("the user's view is for another key epoch"));
            }
            let set = signing_set(&rec.view, participants)?;
            let identities = self.session_identities(participants)?;
            let me = participants.iter().position(|p| *p == self.participant).ok_or_else(|| OicError::scope("this participant is not in the signing set"))?;
            let lambda = set.lambdas[me].ok_or_else(|| OicError::internal("validator without a Lagrange coefficient"))?;
            let e = match &rec.addend {
                Some(b) => scalar_from_bytes(b.as_slice())?,
                None => S::zero(),
            };
            let mut xe = x + e;
            let own = lambda * xe;
            xe.zeroize();
            prepare(&rec.view, &set, participants, &self.participant, own, rec.aux.get()?, session_id, payload, user, identities)?
        };
        let roster = self.roster.lock().clone();
        let mut sessions = self.sessions.lock();
        if sessions.contains_key(session_id) {
            return Err(OicError::resource_conflict(format!("session {session_id} already exists")));
        }
        self.require_loaded_epoch(key_id, key_epoch)?;
        let record = ledger.allocate(key_id, key_epoch, signer_generation, session_id)?;
        let s = Session { generation: signer_generation, roster, record_id: record.record_id, ..prepared.session };
        crate::launch(&self.participant, &self.rng, &self.live, &mut sessions, session_id, s, prepared.eid, prepared.i, prepared.indexes, prepared.share, prepared.digest)
    }

    /// Round-3 gate of a validator's user session, before its one-time
    /// record is consumed: the user point must still be current (a rotation
    /// since the start refuses), and `(nonce slot, operation)` is claimed.
    pub(crate) fn spend_user_session(&self, key_id: &KeyId, ctx: &UserSessionCtx, ledger: &dyn OneTimeStateLedger) -> OicResult<()> {
        {
            let users = self.users.lock();
            let rec = users.get(&(key_id.clone(), ctx.party.key.root_id)).ok_or_else(|| not_found("user is no longer registered"))?;
            if rec.view.user_point != ctx.user_point {
                return Err(OicError::scope("the user rotated since this session started"));
            }
        }
        ledger.claim_native_nonce(&ctx.party.nonce_slot, &ctx.party.operation)
    }

    /// Committee change, dealer side (the Feldman-checked design of
    /// `docs/super-wallet-ecdsa-findings.md` §4): called by each validator
    /// in `dealers` (at least the old threshold of old members, including
    /// this one). Deals `lambda_i * x_i` and, for every user with an
    /// addend, `lambda_i * e_i`, `new_threshold`-of-`new_committee` at
    /// evaluation points `1..=n'`, with Feldman commitments. Give every
    /// dealer's deal to every new member's [`Self::reshare_start`]. The network
    /// key and every user address stay the same. Departing validators must
    /// then call [`Self::erase_key`]: their old shares stay valid for `X_net`,
    /// and nothing cryptographic forces the erasure. Refuses a dealer set
    /// below the threshold or without this validator, a new committee outside
    /// the declared topology, and user participant ids.
    pub fn reshare_deal(&self, key_id: &KeyId, dealers: &[ParticipantId], new_committee: &[ParticipantId], new_threshold: u16) -> OicResult<ReshareDeal> {
        let (public, mut x) = {
            let keys = self.keys.lock();
            let k = keys.get(key_id).ok_or_else(|| not_found(format!("no share loaded for key {key_id}")))?;
            let x: S = *k.share.core.x.as_ref();
            (network_public_of(k)?, x)
        };
        let result = (|| {
            let old = &public.descriptor;
            let mut sorted = dealers.to_vec();
            sorted.sort();
            sorted.dedup();
            if sorted.len() != dealers.len() || dealers.iter().any(|d| !old.participants.contains(d)) || !dealers.contains(&self.participant) {
                return Err(OicError::scope("dealers must be distinct current members and include this validator"));
            }
            if dealers.len() < usize::from(old.threshold) {
                return Err(OicError::invalid_request("dealer set is below the current threshold"));
            }
            check_topology(&self.capabilities(), new_committee.len(), new_threshold)?;
            let distinct: BTreeSet<&ParticipantId> = new_committee.iter().collect();
            if distinct.len() != new_committee.len() {
                return Err(OicError::invalid_request("new committee contains duplicates"));
            }
            if new_committee.iter().any(is_user_participant) {
                return Err(OicError::scope("a user party can never join a network committee"));
            }
            let old_points: Vec<S> = public.evaluation_points.iter().map(|b| scalar_from_bytes(b.as_slice())).collect::<OicResult<_>>()?;
            let dealer_points: Vec<S> = sorted.iter().map(|d| old_points[old.participants.iter().position(|p| p == d).unwrap_or(0)]).collect();
            let me = sorted.iter().position(|d| *d == self.participant).ok_or_else(|| OicError::internal("dealer vanished"))?;
            let lam = lagrange_at_zero(&dealer_points, me)?;
            let ys: Vec<S> = (0..new_committee.len()).map(reshare_point).collect();
            let mut rng = self.rng.lock();
            let mut secret = lam * x;
            let (network_commitment, mut network_shares) = deal(&secret, &ys, new_threshold, &mut **rng);
            secret.zeroize();
            let mut user_shares: BTreeMap<RootId, Vec<Zeroizing<[u8; 32]>>> = BTreeMap::new();
            let mut users_public = Vec::new();
            for ((k, root), rec) in self.users.lock().iter() {
                if k != key_id {
                    continue;
                }
                let dealt_commitment = match &rec.addend {
                    Some(e) => {
                        let mut s = lam * scalar_from_bytes(e.as_slice())?;
                        let (c, shares) = deal(&s, &ys, new_threshold, &mut **rng);
                        s.zeroize();
                        user_shares.insert(*root, shares);
                        encode_commitment(&c)
                    }
                    None => Vec::new(),
                };
                users_public.push(ReshareUser {
                    root_id: *root,
                    user_point: rec.view.user_point.clone(),
                    address_key: rec.view.address_key.clone(),
                    retired: rec.retired.iter().cloned().collect(),
                    old_addend_commitment: rec.view.addend_commitment.clone(),
                    dealt_commitment,
                });
            }
            let mut shares = BTreeMap::new();
            for (idx, p) in new_committee.iter().enumerate() {
                let network = std::mem::take(&mut network_shares[idx]);
                let users = user_shares.iter_mut().map(|(r, v)| (*r, std::mem::take(&mut v[idx]))).collect();
                shares.insert(p.clone(), ReshareShare { network, users });
            }
            Ok(ReshareDeal {
                public: ResharePublic {
                    dealer: self.participant.clone(),
                    dealers: sorted,
                    new_committee: new_committee.to_vec(),
                    new_threshold,
                    network_commitment: encode_commitment(&network_commitment),
                    users: users_public,
                },
                shares,
            })
        })();
        x.zeroize();
        result
    }

    /// Committee change, new-member side. `ceremony` names the same key id
    /// with a higher key epoch, the new committee and threshold; `old` is the
    /// key's current public state ([`Self::network_public`]); `deals` holds
    /// one deal from every dealer; `primes` are this member's own primes for
    /// the new committee's aux generation. Checks that each dealer dealt
    /// exactly its weighted share (constant term `lambda_i * X_i`, and
    /// `lambda_i * E_i` per user), that this member's sub-shares match the
    /// commitments, that every dealer reports the same per-user state, that
    /// the reshared group key equals `X_net`, and that every user's address
    /// key still adds up. Then starts the new committee's aux generation and
    /// returns its first messages: feed the rest through
    /// [`Self::dkg_receive`], whose finished step installs the new share and
    /// per-user records and returns the new descriptor and sealed share.
    /// Every user then runs a new per-user aux generation with the new
    /// committee before signing again.
    ///
    /// If this instance holds user records for the key, they must equal the
    /// state the deals report (`ResourceConflict` otherwise: deal again).
    /// From here until the ceremony finishes, fails or is aborted
    /// ([`Self::ceremony_abort`]), rotations and
    /// registrations under the key are refused (`ResourceConflict`), and the
    /// finished step installs nothing if the records changed anyway. An
    /// instance with a durable epoch floor (`with_epoch_floor`) refuses
    /// (`UnsupportedCapability`); it re-shares through the staged refresh.
    pub fn reshare_start(&self, ceremony: &KeygenCeremony, old: &NetworkPublic, deals: &[ReshareDeal], primes: Primes) -> OicResult<Vec<CeremonyMessage>> {
        // This path installs its output as it finishes. With a durable floor
        // that would raise the floor before the user records are written,
        // and a failed write would then leave neither epoch loadable; such
        // an instance re-shares only through the staged refresh
        // (`install_refresh`), which keeps a recoverable output first.
        if self.epoch_floor.is_some() {
            return Err(OicError::unsupported("an instance with a durable epoch floor re-shares only through the staged refresh"));
        }
        self.reshare_start_staged(ceremony, old, deals, primes, None)
    }

    /// [`Self::reshare_start`]; with `stage = Some(source epoch)` the
    /// finished step stages its output for [`Self::install_refresh`]
    /// instead of installing it.
    pub(crate) fn reshare_start_staged(&self, ceremony: &KeygenCeremony, old: &NetworkPublic, deals: &[ReshareDeal], primes: Primes, stage: Option<Epoch>) -> OicResult<Vec<CeremonyMessage>> {
        let i = self.validate_ceremony(ceremony)?;
        let od = &old.descriptor;
        if od.scheme != self.scheme || od.backend_id != crate::BACKEND_ID {
            return Err(OicError::scope("old descriptor is for another scheme or backend"));
        }
        if ceremony.key_id != od.key_id || ceremony.key_epoch <= od.key_epoch {
            return Err(OicError::invalid_request("reshare must keep the key id and raise the key epoch"));
        }
        if old.public_shares.len() != od.participants.len() || old.evaluation_points.len() != od.participants.len() {
            return Err(OicError::invalid_request("old public state does not match the old committee"));
        }
        let first = &deals.first().ok_or_else(|| OicError::invalid_request("no reshare deals"))?.public;
        let dealer_set: BTreeSet<&ParticipantId> = deals.iter().map(|d| &d.public.dealer).collect();
        if dealer_set.len() != deals.len() || dealer_set != first.dealers.iter().collect() {
            return Err(OicError::invalid_request("exactly one deal from every listed dealer is required"));
        }
        if first.dealers.iter().any(|d| !od.participants.contains(d)) || first.dealers.len() < usize::from(od.threshold) {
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
        let old_points: Vec<S> = old.evaluation_points.iter().map(|b| scalar_from_bytes(b.as_slice())).collect::<OicResult<_>>()?;
        let old_index = |d: &ParticipantId| od.participants.iter().position(|p| p == d).ok_or_else(|| OicError::scope("dealer is not an old member"));
        let mut dealer_points = Vec::new();
        for d in &first.dealers {
            dealer_points.push(old_points[old_index(d)?]);
        }
        let t = usize::from(ceremony.threshold);
        let ys: Vec<S> = (0..ceremony.participants.len()).map(reshare_point).collect();
        let my_y = ys[usize::from(i)];
        let me = &self.participant;

        // Sum this member's sub-shares of one secret over all dealers, checking
        // each dealer's constant term against `lambda_i * expected_i`.
        type Pick<'a> = &'a dyn Fn(&ReshareDeal) -> OicResult<(Vec<Bytes>, Zeroizing<[u8; 32]>)>;
        let combine = |pick: Pick<'_>, expected: &dyn Fn(usize) -> OicResult<P>| -> OicResult<(Zeroizing<[u8; 32]>, Vec<P>)> {
            let mut sum = S::zero();
            let mut total: Option<Vec<P>> = None;
            for d in deals {
                let j = first.dealers.iter().position(|x| *x == d.public.dealer).ok_or_else(|| OicError::internal("dealer vanished"))?;
                let (c_bytes, share) = pick(d)?;
                let c = decode_commitment(&c_bytes)?;
                if c.len() != t || c[0] != expected(old_index(&d.public.dealer)?)? * lagrange_at_zero(&dealer_points, j)? {
                    return Err(OicError::scope(format!("dealer {} did not deal its own weighted share", d.public.dealer)));
                }
                sum += check_dealt_share(share.as_slice(), &c, &my_y)?;
                total = Some(match total {
                    None => c,
                    Some(prev) => prev.iter().zip(&c).map(|(a, b)| *a + *b).collect(),
                });
            }
            let out = scalar_bytes(&sum);
            sum.zeroize();
            Ok((out, total.ok_or_else(|| OicError::invalid_request("no deals"))?))
        };

        let (x, net_c) = combine(&|d| Ok((d.public.network_commitment.clone(), mine(d, me)?.network.clone())), &|k| point_from_bytes(old.public_shares[k].as_slice()))?;
        let x_net = point_from_bytes(od.public_key.bytes.as_slice())?;
        if net_c[0] != x_net {
            return Err(OicError::scope("reshared group key differs from the old network key"));
        }
        let new_shares: Vec<P> = ys.iter().map(|y| eval_commitment(&net_c, y)).collect();
        let mut records = Vec::new();
        for (idx, u) in first.users.iter().enumerate() {
            let (addend, addend_commitment) = if u.old_addend_commitment.is_empty() {
                if deals.iter().any(|d| !d.public.users[idx].dealt_commitment.is_empty()) {
                    return Err(OicError::scope("a dealer dealt an addend for a user without one"));
                }
                (None, Vec::new())
            } else {
                let old_c = decode_commitment(&u.old_addend_commitment)?;
                let root = u.root_id;
                let (e, c) = combine(
                    &|d| {
                        let share = mine(d, me)?.users.get(&root).ok_or_else(|| OicError::scope("dealer sent no user sub-share"))?;
                        Ok((d.public.users[idx].dealt_commitment.clone(), share.clone()))
                    },
                    &|k| Ok(eval_commitment(&old_c, &old_points[k])),
                )?;
                (Some(e), c)
            };
            let d0 = addend_commitment.first().copied().unwrap_or_else(P::zero);
            let first = point_from_bytes(u.user_point.as_slice())? + d0;
            let tau = public_tweak(self.scheme, &u.root_id, &first)?;
            if first + x_net + P::generator() * tau != point_from_bytes(u.address_key.as_slice())? {
                return Err(OicError::scope(format!("user {} does not add up to its address key after the reshare", u.root_id)));
            }
            let view = UserKeyView {
                root_id: u.root_id,
                scheme: self.scheme,
                network_key_id: ceremony.key_id.clone(),
                key_epoch: ceremony.key_epoch,
                committee: ceremony.participants.clone(),
                threshold: ceremony.threshold,
                network_public_key: od.public_key.bytes.clone(),
                network_public_shares: new_shares.iter().map(point_bytes).collect(),
                evaluation_points: ys.iter().map(|y| Bytes(y.to_be_bytes().as_ref().to_vec())).collect(),
                user_point: u.user_point.clone(),
                address_key: u.address_key.clone(),
                addend_commitment: encode_commitment(&addend_commitment),
            };
            records.push((u.root_id, UserRecord { view, addend, retired: u.retired.iter().cloned().collect(), aux: AuxSlot::default() }));
        }

        let mut xs = scalar_from_bytes(x.as_slice())?;
        let key_info = DirtyKeyInfo {
            curve: CurveName::new(),
            shared_public_key: NonZero::from_point(x_net).ok_or_else(|| OicError::internal("identity network key"))?,
            public_shares: new_shares.iter().map(|p| NonZero::from_point(*p).ok_or_else(|| OicError::invalid_request("a reshared public share is the identity"))).collect::<OicResult<_>>()?,
            vss_setup: Some(VssSetup { min_signers: ceremony.threshold, I: ys.iter().map(|y| NonZero::from_scalar(*y).ok_or_else(|| OicError::internal("zero evaluation point"))).collect::<OicResult<_>>()? }),
        };
        let secret = NonZero::from_secret_scalar(SecretScalar::new(&mut xs)).ok_or_else(|| OicError::invalid_request("reshared share is zero"));
        let core = IncompleteKeyShare::<Curve>::from_parts((i, key_info, secret?)).map_err(|e| OicError::scope(format!("reshared share is inconsistent: {}", e.error())))?;
        let snapshot = first.users.iter().map(ReshareUser::state).collect();
        crate::start_aux_ceremony(self, ceremony, i, core, records, snapshot, primes, stage)
    }

    /// Refuse (`ResourceConflict`) when this instance holds user records
    /// under `key_id` that differ from `snapshot`, the state a reshare's
    /// deals reported: a rotation or registration accepted after the deals
    /// would be undone by installing the reshared records. An instance
    /// without records for the key (a new member) has nothing to compare.
    pub(crate) fn check_user_snapshot(&self, key_id: &KeyId, snapshot: &[UserState]) -> OicResult<()> {
        let local = self.local_user_states(key_id);
        if !local.is_empty() && local != snapshot {
            return Err(OicError::resource_conflict("this instance's user records changed since the reshare deals; deal again"));
        }
        Ok(())
    }

    /// Before installing a staged refresh: refuse (`ResourceConflict`) when
    /// this instance's user records under `key_id` are neither the state the
    /// refresh re-shared (`snapshot`) nor the refreshed records themselves
    /// (`staged`, already sealed by an install that stopped before it
    /// loaded the share). The freeze lives in memory, so after an abort or a
    /// restart a registration or rotation can land first, and installing
    /// would undo it.
    pub(crate) fn check_refresh_users(&self, key_id: &KeyId, snapshot: &[UserState], staged: &[(RootId, UserRecord)]) -> OicResult<()> {
        let local = self.local_user_states(key_id);
        let mut refreshed: Vec<UserState> = staged.iter().map(|(root, r)| user_state(root, r)).collect();
        refreshed.sort_by_key(|u| u.0);
        if local.is_empty() || local == snapshot || local == refreshed {
            return Ok(());
        }
        Err(OicError::resource_conflict("this instance's user records changed since the refresh deals; abort it and refresh again"))
    }

    fn local_user_states(&self, key_id: &KeyId) -> Vec<UserState> {
        self.users.lock().iter().filter(|((k, _), _)| k == key_id).map(|((_, root), r)| user_state(root, r)).collect()
    }

    /// Erase a network key's share and every per-user record for it from
    /// this instance, drop any key ceremony (key generation, reshare or
    /// refresh) running for it and any staged refresh, so it cannot install the key again, and abort its
    /// open sessions. A departing validator calls this after a committee
    /// change; sealed copies held elsewhere must be destroyed by the
    /// operator. `NotFound` if neither a share nor a ceremony exists for the
    /// key.
    pub fn erase_key(&self, key_id: &KeyId) -> OicResult<()> {
        // Lock order: ceremonies, sessions, users.
        let mut ceremonies = self.ceremonies.lock();
        let mut sessions = self.sessions.lock();
        let has_staged = self.staged.lock().contains_key(key_id);
        if !self.keys.lock().contains_key(key_id) && !ceremonies.contains_key(key_id) && !has_staged {
            return Err(not_found(format!("no share loaded for key {key_id}")));
        }
        // Seal the records' removal first: if that write fails, the key
        // and its ceremony stay and erase_key can be retried.
        {
            let mut users = self.users.lock();
            let written: Vec<Persisted<'_>> = users.iter().filter(|((k, _), _)| k != key_id).map(|(_, r)| r.persisted()).collect();
            self.persist_users(&written)?;
            drop(written);
            users.retain(|(k, _), _| k != key_id);
        }
        ceremonies.remove(key_id);
        self.staged.lock().remove(key_id);
        self.keys.lock().remove(key_id);
        for s in sessions.values_mut().filter(|s| s.key_id == *key_id) {
            s.abort("key erased".into());
        }
        Ok(())
    }

    /// Replace every user record under `key_id` with `records` (a finished
    /// reshare or refresh), sealed first; a write failure installs nothing
    /// and leaves `records` as they were, so a staged refresh stays staged.
    pub(crate) fn install_users(&self, key_id: &KeyId, records: &mut Vec<(RootId, UserRecord)>) -> OicResult<()> {
        let mut users = self.users.lock();
        {
            let mut written: Vec<Persisted<'_>> = users.iter().filter(|((k, _), _)| k != key_id).map(|(_, r)| r.persisted()).collect();
            written.extend(records.iter().map(|(_, r)| r.persisted()));
            self.persist_users(&written)?;
        }
        users.retain(|(k, _), _| k != key_id);
        for (root, rec) in records.drain(..) {
            users.insert((key_id.clone(), root), rec);
        }
        Ok(())
    }
}

/// Development harness for a committee change: every `dealers` instance
/// deals ([`Cggmp24Secp256k1Provider::reshare_deal`]), every `members`
/// instance (one per `ceremony.participants`, `primes[i]` for `members[i]`)
/// runs [`Cggmp24Secp256k1Provider::reshare_start`] and the new committee's
/// aux generation. Returns the new descriptor and sealed shares. `old` is the
/// key's public state as read from an old member.
pub fn run_reshare(
    dealers: &[&Cggmp24Secp256k1Provider],
    members: &[&Cggmp24Secp256k1Provider],
    ceremony: &KeygenCeremony,
    old: &NetworkPublic,
    primes: Vec<Primes>,
) -> OicResult<DistributedKeyResult> {
    let ids: Vec<ParticipantId> = dealers.iter().map(|d| d.participant().clone()).collect();
    let deals: Vec<ReshareDeal> = dealers.iter().map(|d| d.reshare_deal(&ceremony.key_id, &ids, &ceremony.participants, ceremony.threshold)).collect::<OicResult<_>>()?;
    if members.len() != ceremony.participants.len() || primes.len() != members.len() {
        return Err(OicError::invalid_request("run_reshare needs one member instance and one set of primes per new committee member"));
    }
    let mut queue = VecDeque::new();
    for (m, p) in members.iter().zip(primes) {
        queue.extend(m.reshare_start(ceremony, old, &deals, p)?);
    }
    crate::drive_ceremony(members, ceremony, queue)
}
