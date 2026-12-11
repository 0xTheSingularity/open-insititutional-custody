//! # secp256k1 user share and its registration proof
//!
//! **Not audited; never use with real funds.**
//!
//! The user's secp256k1 key, for EVM and for Bitcoin segwit v0 (P2WPKH, ECDSA
//! over sha256d), is `X_u = A_u + X_net + tau_u*G`. This module holds the
//! user's side of it that needs no signing backend:
//!
//! * `a_u = H_c("SW/share/v1" || "secp256k1" || root_id || s)`
//!   ([`UserShareKey::derive`]), held only by the user, and `A_u = a_u*G` as
//!   a 33-byte compressed SEC1 point ([`UserShareKey::user_point`]).
//! * The registration: `A_u` and a Schnorr proof of knowledge of `a_u`
//!   ([`UserShareKey::register`]), checked by [`UserRegistration::verify`] or
//!   [`verify_proof_of_knowledge`].
//! * The public tweak
//!   `tau_u = H_c("SW/tweak/v2" || "secp256k1" || root_id || A_u)`
//!   ([`public_tweak`]) and the account key `X_u` itself, from `A_u` and a
//!   network key `X_net` ([`account_key`]). `A_u` here is the point of the
//!   first registration: a rotation keeps `tau_u` and `X_u`.
//!   `tests/vectors/secp256k1_account_keys.json` pins `A_u`, `tau_u`, `X_u`
//!   and their EVM and P2WPKH addresses for test network keys, and
//!   `reference.py` derives them again.
//!
//! `H_c` is SHA-512 over `lp(tag) || lp("secp256k1") || lp(field)...`
//! ([`oic_crypto_provider::length_prefixed`]), read as a big-endian integer
//! and reduced mod the group order `n`. It is the Ed25519 rule of
//! `oic-crypto-provider-frost-ed25519` with this curve's id and byte order.
//!
//! ## The proof of knowledge
//!
//! The proof binds `A_u` to the root id, the curve and the registration
//! context through the statement
//! `stmt = lp("SW/register/v1") || lp("secp256k1") || lp(root_id) || lp(A_u)`
//! ([`registration_statement`]), the layout of the Ed25519 registration.
//!
//! * Prover: `R = k*G`, `c = H(R, A_u, stmt)`, `s = k + c*a_u mod n`. The
//!   proof is `c || s`, two 32-byte big-endian scalars, 64 bytes.
//! * `H(R, A, stmt) = int(SHA-256(lp("SW/pok/secp256k1/v1") || lp(R) || lp(A)
//!   || lp(stmt))) mod n`, over 33-byte compressed points.
//! * Verifier: refuse `c` or `s` that is not below `n`, compute
//!   `R = s*G - c*A_u`, refuse the identity, and accept only if
//!   `H(R, A_u, stmt) = c`.
//!
//! ETO's registration verifier defines the same proof.
//! `tests/vectors/secp256k1_registration.json` lists 17 registrations with
//! this verifier's verdict (2 accepted, 15 refused), for verifiers outside
//! OIC to replay. ETO's verifier, compiled from ETO's source, gave the same
//! 17 verdicts on 2026-12-06. `reference.py` re-derives every vector with
//! hand-written curve arithmetic and Python's `hashlib`.
//!
//! One refused vector has `R` equal to the identity and `c` equal to the
//! challenge over the identity's SEC1 encoding `00`. A verifier that skips
//! the identity check, and encodes the identity as `00`, accepts it.
//!
//! A registrant cannot pick the rogue point `A_u = Y - X_net - tau_u*G`,
//! which would let it sign alone, because it cannot prove knowledge of that
//! point's discrete log. The proof is a Schnorr proof and not an ECDSA
//! signature on purpose: ECDSA does not hash the public key, so one ECDSA
//! signature can be re-read as a valid signature under a related key, and a
//! user who co-signs digests of its choosing could turn a co-signed
//! signature into a "proof" for a rogue point. The Schnorr challenge hashes
//! `A_u`, so that transfer fails.
//!
//! The nonce `k` is hedged: `k = H_c("SW/pok-nonce/v1" || "secp256k1" ||
//! a_u || stmt || rand)` with 32 fresh random bytes `rand`. It differs for
//! every statement even when the random source repeats, and it is
//! unpredictable when the random source is good. Verifiers cannot tell how
//! `k` was chosen; they check only the proof.
//!
//! ## Related keys
//!
//! The proof shows that the registrant knows `a_u`. It does not show how
//! `a_u` was chosen. ECDSA does not hash the public key, so a signature
//! `(r, s)` that is valid under a key `Q` on a digest `z` is also valid
//! under `Q + d*G` on `z - r*d`. Two rules follow, and
//! `docs/super-wallet-ecdsa-findings.md` section 5 gives the detail.
//!
//! * **The tweak commits to the point.** With the version 1 tweak
//!   `H_c("SW/tweak/v1" || c || root_id)`, a user with one co-signed
//!   signature of an earlier wallet `v` picked a digest `z_u` and then
//!   registered `a_u = a_v + tau_v - tau_u + (z_v - z_u)/r`. The old
//!   signature was then valid under the new `X_u` on `z_u`, with no
//!   validator. An EVM transaction digest does not commit to the sender, so
//!   this was one transaction from `X_u`. Version 2 hashes `A_u` into
//!   `tau_u`, so the registrant cannot choose `a_u + tau_u`. Test
//!   `an_earlier_signature_is_not_valid_under_a_later_account_key_on_a_chosen_digest`
//!   forges with version 1 and fails with version 2.
//! * **`X_net` never authorizes a raw digest.** The user knows
//!   `w = a_u + tau_u`. A signature under `X_u` on `z` is one under `X_net`
//!   on `z + r*w`, and a signature under `X_net` on `z'` is one under `X_u`
//!   on `z' - r*w`. Nobody knows a message that hashes to the shifted
//!   digest. A verifier that takes a raw 32-byte digest under `X_net`, or
//!   validators that sign a caller's raw digest under `X_net` alone, would
//!   give that protection away. Test
//!   `a_signature_under_the_account_key_is_one_under_the_network_key_on_a_shifted_digest`
//!   pins the relation.

use k256::elliptic_curve::ops::Reduce;
use k256::elliptic_curve::sec1::ToSec1Point;
use k256::elliptic_curve::PrimeField;
use k256::{FieldBytes, ProjectivePoint, PublicKey, Scalar, WideBytes};
use oic_crypto_provider::{length_prefixed, RootId, ShareSecret, REGISTER_CONTEXT, SHARE_TAG};
use oic_domain_types::{Bytes, OicError, OicResult};
use rand_core::CryptoRngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use std::fmt;
use zeroize::{Zeroize, Zeroizing};

/// Curve id `c` in the derivations and the registration statement.
pub const CURVE_ID: &str = "secp256k1";
/// Domain tag of the public tweak `tau_u`. Version 2 hashes the registered
/// point `A_u` as well as the root id. Version 1 (`SW/tweak/v1`, root id
/// only) let a registrant choose `a_u` so that an earlier ECDSA signature
/// was valid under the new account key on a digest of the registrant's
/// choice (see the module documentation, "Related keys"). Never use
/// version 1 for a secp256k1 key.
pub const TWEAK_TAG_V2: &str = "SW/tweak/v2";
/// Domain tag of the challenge hash `H`.
pub const POK_TAG: &str = "SW/pok/secp256k1/v1";
/// Domain tag of the hedged proof nonce.
pub const NONCE_TAG: &str = "SW/pok-nonce/v1";
/// Length of `A_u`: a compressed SEC1 point.
pub const POINT_LEN: usize = 33;
/// Length of a proof `c || s`.
pub const PROOF_LEN: usize = 64;

/// `int(SHA-512(lp(tag) || lp("secp256k1") || lp(field)...)) mod n`.
fn hash_to_scalar(tag: &str, fields: &[&[u8]]) -> Scalar {
    let mut all: Vec<&[u8]> = vec![tag.as_bytes(), CURVE_ID.as_bytes()];
    all.extend_from_slice(fields);
    let mut input = Zeroizing::new(length_prefixed(&all));
    let wide: [u8; 64] = Sha512::digest(input.as_slice()).into();
    input.zeroize();
    <Scalar as Reduce<WideBytes>>::reduce(&WideBytes::from(wide))
}

/// `int(SHA-256(lp("SW/pok/secp256k1/v1") || lp(R) || lp(A) || lp(stmt))) mod n`.
fn challenge(commitment: &[u8], point: &[u8], statement: &[u8]) -> Scalar {
    let digest: [u8; 32] = Sha256::digest(length_prefixed(&[
        POK_TAG.as_bytes(),
        commitment,
        point,
        statement,
    ]))
    .into();
    <Scalar as Reduce<FieldBytes>>::reduce(&FieldBytes::from(digest))
}

/// A 32-byte big-endian scalar, refused unless it is below `n`.
fn scalar_from_be(bytes: &[u8]) -> Option<Scalar> {
    let repr: [u8; 32] = bytes.try_into().ok()?;
    Option::from(Scalar::from_repr(FieldBytes::from(repr)))
}

/// The 33-byte compressed SEC1 encoding of `p`, which must not be the identity.
fn compress(p: &ProjectivePoint) -> [u8; POINT_LEN] {
    let encoded = p.to_affine().to_sec1_point(true);
    let mut out = [0u8; POINT_LEN];
    out.copy_from_slice(encoded.as_bytes());
    out
}

/// Decode a point such as `A_u` or `X_net`: exactly 33 bytes, compressed
/// SEC1, on the curve.
pub(crate) fn point_from_bytes(bytes: &[u8]) -> OicResult<ProjectivePoint> {
    if bytes.len() != POINT_LEN || !matches!(bytes[0], 0x02 | 0x03) {
        return Err(OicError::invalid_request(
            "secp256k1 point must be a 33-byte compressed SEC1 point",
        ));
    }
    let key = PublicKey::from_sec1_bytes(bytes)
        .map_err(|_| OicError::invalid_request("secp256k1 point is not on the curve"))?;
    Ok(key.to_projective())
}

/// `tau_u` as a scalar. Refuses a point that is not a 33-byte compressed
/// SEC1 point on the curve, and a zero result.
fn tweak_scalar(root_id: &RootId, registered_point: &[u8]) -> OicResult<Scalar> {
    point_from_bytes(registered_point)?;
    let tau = hash_to_scalar(TWEAK_TAG_V2, &[root_id.as_bytes(), registered_point]);
    if tau == Scalar::ZERO {
        return Err(OicError::invalid_request(
            "public tweak is zero for this root id and point",
        ));
    }
    Ok(tau)
}

/// `tau_u = H_c("SW/tweak/v2" || "secp256k1" || root_id || A_u)`, the public
/// tweak of the user's account key, as a 32-byte big-endian scalar.
///
/// `registered_point` is the `A_u` of the user's first registration, 33
/// bytes. The tweak is fixed then: after a rotation the validators hold the
/// difference between the first point and the current one, and `tau_u` and
/// `X_u` do not change. Because `tau_u` is a hash of `A_u`, a registrant
/// cannot choose `a_u + tau_u`, the scalar that separates `X_u` from
/// `X_net`. Refuses (`InvalidRequest`) a point that is not a 33-byte
/// compressed SEC1 point on the curve, and a zero result, which has
/// probability below 2^-255.
pub fn public_tweak(root_id: &RootId, registered_point: &[u8]) -> OicResult<[u8; 32]> {
    Ok(tweak_scalar(root_id, registered_point)?.to_bytes().into())
}

/// The user's account key `X_u = A_u + X_net + tau_u*G` for one network
/// key, from public data only, as a 33-byte compressed SEC1 point.
///
/// `user_point` is the `A_u` of the user's first registration (see
/// [`public_tweak`]) and `network_key` is the scheme's network key `X_net`. EVM and Bitcoin each have their own network key, so
/// one user has one account key per scheme; [`crate::address`] turns them
/// into an EVM address and a P2WPKH witness program. Refuses
/// (`InvalidRequest`) a point that is not a 33-byte compressed SEC1 point on
/// the curve, and a sum equal to the identity.
pub fn account_key(
    root_id: &RootId,
    user_point: &[u8],
    network_key: &[u8],
) -> OicResult<[u8; POINT_LEN]> {
    let sum = point_from_bytes(user_point)?
        + point_from_bytes(network_key)?
        + ProjectivePoint::GENERATOR * tweak_scalar(root_id, user_point)?;
    if sum == ProjectivePoint::IDENTITY {
        return Err(OicError::invalid_request(
            "account key A_u + X_net + tau_u*G is the identity",
        ));
    }
    Ok(compress(&sum))
}

/// The proof `c || s` of knowledge of `a` for `point` (`= a*G`) under nonce `k`.
fn prove(a: &Scalar, point: &[u8; POINT_LEN], root_id: &RootId, k: &Scalar) -> [u8; PROOF_LEN] {
    let commitment = compress(&(ProjectivePoint::GENERATOR * k));
    let c = challenge(&commitment, point, &registration_statement(root_id, point));
    let s = *k + c * a;
    let mut proof = [0u8; PROOF_LEN];
    proof[..32].copy_from_slice(&c.to_bytes());
    proof[32..].copy_from_slice(&s.to_bytes());
    proof
}

/// The message a proof is bound to:
/// `lp("SW/register/v1") || lp("secp256k1") || lp(root_id) || lp(point)`.
pub fn registration_statement(root_id: &RootId, point: &[u8]) -> Vec<u8> {
    length_prefixed(&[
        REGISTER_CONTEXT.as_bytes(),
        CURVE_ID.as_bytes(),
        root_id.as_bytes(),
        point,
    ])
}

/// Check `A_u` (`point`, 33 bytes) and its proof of knowledge (`proof`,
/// `c || s`) for `root_id`.
///
/// Refuses with `InvalidRequest` a point that is not a 33-byte compressed
/// SEC1 point on the curve, and with `InvalidSignature` a proof that is not
/// 64 bytes, has `c` or `s` not below `n`, gives the identity as `R`, or
/// does not verify for this root id and point.
pub fn verify_proof_of_knowledge(root_id: &RootId, point: &[u8], proof: &[u8]) -> OicResult<()> {
    let user = point_from_bytes(point)?;
    if proof.len() != PROOF_LEN {
        return Err(OicError::invalid_signature(
            "secp256k1 registration proof must be 64 bytes (c || s)",
        ));
    }
    let (Some(c), Some(s)) = (scalar_from_be(&proof[..32]), scalar_from_be(&proof[32..])) else {
        return Err(OicError::invalid_signature(
            "secp256k1 registration proof scalar is not below the group order",
        ));
    };
    let commitment = ProjectivePoint::GENERATOR * s - user * c;
    if commitment == ProjectivePoint::IDENTITY {
        return Err(OicError::invalid_signature(
            "secp256k1 registration proof commits to the identity",
        ));
    }
    if challenge(
        &compress(&commitment),
        point,
        &registration_statement(root_id, point),
    ) != c
    {
        return Err(OicError::invalid_signature(
            "secp256k1 registration proof does not verify for this root id and point",
        ));
    }
    Ok(())
}

/// The user's secp256k1 share `a_u`. Zeroized on drop; `Debug` is redacted.
///
/// Use: [`UserShareKey::derive`] from the root id and the [`ShareSecret`],
/// then send [`UserShareKey::register`]'s [`UserRegistration`] to every
/// verifier. Keep the key on the user's device.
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
    /// `a_u = H_c("SW/share/v1" || "secp256k1" || root_id || s)`; refuses a zero result.
    pub fn derive(root_id: &RootId, secret: &ShareSecret) -> OicResult<UserShareKey> {
        let a = hash_to_scalar(SHARE_TAG, &[root_id.as_bytes(), secret.as_bytes()]);
        if a == Scalar::ZERO {
            return Err(OicError::invalid_request("derived user share is zero"));
        }
        Ok(UserShareKey { a })
    }

    /// `A_u = a_u*G`, 33 bytes (compressed SEC1).
    pub fn user_point(&self) -> [u8; POINT_LEN] {
        compress(&(ProjectivePoint::GENERATOR * self.a))
    }

    /// `a_u` as a 32-byte big-endian scalar, for the signing backend on the
    /// user's own device: it adds `tau_u` and signs as the user party. Never
    /// send it anywhere. A holder of `a_u` and a validator quorum together
    /// hold the whole account key.
    pub fn expose_secret(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.a.to_bytes().into())
    }

    /// The registration: `A_u` and the Schnorr proof of knowledge of `a_u`
    /// over [`registration_statement`], with the hedged nonce described in
    /// the module documentation. `rng` supplies the 32 fresh bytes.
    pub fn register<R: CryptoRngCore + ?Sized>(
        &self,
        root_id: &RootId,
        rng: &mut R,
    ) -> OicResult<UserRegistration> {
        let point = self.user_point();
        let statement = registration_statement(root_id, &point);
        let mut fresh = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(fresh.as_mut_slice());
        let share = Zeroizing::new(<[u8; 32]>::from(self.a.to_bytes()));
        let mut k = hash_to_scalar(NONCE_TAG, &[share.as_slice(), &statement, fresh.as_slice()]);
        if k == Scalar::ZERO {
            return Err(OicError::internal("registration proof nonce is zero"));
        }
        let proof = prove(&self.a, &point, root_id, &k);
        k.zeroize();
        Ok(UserRegistration {
            root_id: *root_id,
            user_point: Bytes(point.to_vec()),
            proof: Bytes(proof.to_vec()),
        })
    }
}

/// A user's registration of `A_u`: see [`UserShareKey::register`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserRegistration {
    pub root_id: RootId,
    /// `A_u`, 33 bytes (compressed SEC1).
    pub user_point: Bytes,
    /// `c || s`, 64 bytes.
    pub proof: Bytes,
}

impl UserRegistration {
    /// [`verify_proof_of_knowledge`] for this registration.
    pub fn verify(&self) -> OicResult<()> {
        verify_proof_of_knowledge(&self.root_id, &self.user_point.0, &self.proof.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oic_domain_types::ErrorCode;
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng;

    /// Anvil's (and Hardhat's) public test account 0, as an EVM wallet.
    const EVM_WALLET: &str = "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266";
    /// The Solana wallet of OIC's other user share tests.
    const SOLANA_WALLET: &str = "7EcDhSYGxXyscszYEp35KHN8vvw3svAuLKTzXwCFLtV";

    fn root(seed: u8) -> RootId {
        RootId::from_canonical_address(&format!("0x{}", hex::encode([seed; 20]))).unwrap()
    }

    fn key(seed: u8) -> UserShareKey {
        UserShareKey::derive(&root(seed), &ShareSecret::from_prf_output([seed; 32])).unwrap()
    }

    fn rng(seed: u64) -> ChaCha20Rng {
        ChaCha20Rng::seed_from_u64(seed)
    }

    fn code(r: OicResult<()>) -> ErrorCode {
        r.unwrap_err().code
    }

    /// protects=the user's registration verifies, and the statement keeps the
    /// Ed25519 layout with this curve's id;
    /// fails_when=derive, register or verify disagree.
    #[test]
    fn registration_round_trip_verifies() {
        let registration = key(1).register(&root(1), &mut rng(1)).unwrap();
        assert_eq!(registration.user_point.0, key(1).user_point());
        assert_eq!(registration.proof.0.len(), PROOF_LEN);
        registration.verify().unwrap();
        assert_eq!(
            registration_statement(&root(1), &key(1).user_point()),
            length_prefixed(&[
                b"SW/register/v1",
                b"secp256k1",
                root(1).as_bytes(),
                &key(1).user_point()
            ])
        );
    }

    /// protects=a_u depends on the root id and on the share secret;
    /// fails_when=either input stops feeding the derivation.
    #[test]
    fn share_depends_on_root_and_secret() {
        let base = key(1).user_point();
        let other_root =
            UserShareKey::derive(&root(2), &ShareSecret::from_prf_output([1; 32])).unwrap();
        let other_secret =
            UserShareKey::derive(&root(1), &ShareSecret::from_prf_output([2; 32])).unwrap();
        assert_ne!(other_root.user_point(), base);
        assert_ne!(other_secret.user_point(), base);
    }

    /// protects=rogue keys are refused: a prover that knows only `y` cannot
    /// prove a point other than `y*G`, such as `Y - X_net - tau_u*G`;
    /// fails_when=the verifier accepts a proof for a point the prover does not know.
    #[test]
    fn rogue_point_is_refused() {
        let y = Scalar::from(42u64);
        let x_net = ProjectivePoint::GENERATOR * Scalar::from(7u64);
        let rogue = compress(&(ProjectivePoint::GENERATOR * y - x_net));
        let honest_k = Scalar::from(99u64);
        let forged = prove(&y, &rogue, &root(1), &honest_k);
        assert_eq!(
            code(verify_proof_of_knowledge(&root(1), &rogue, &forged)),
            ErrorCode::InvalidSignature
        );
    }

    /// protects=the proof is bound to its root id;
    /// fails_when=a proof replayed for another root id verifies.
    #[test]
    fn proof_for_another_root_is_refused() {
        let registration = key(1).register(&root(1), &mut rng(1)).unwrap();
        assert_eq!(
            code(verify_proof_of_knowledge(
                &root(2),
                &registration.user_point.0,
                &registration.proof.0
            )),
            ErrorCode::InvalidSignature
        );
        let moved = UserRegistration {
            root_id: root(2),
            ..registration
        };
        assert_eq!(
            moved.verify().unwrap_err().code,
            ErrorCode::InvalidSignature
        );
    }

    /// protects=every bit of the proof matters;
    /// fails_when=a changed `c` or `s`, or swapped halves, verify.
    #[test]
    fn tampered_proofs_are_refused() {
        let registration = key(1).register(&root(1), &mut rng(1)).unwrap();
        let point = registration.user_point.0.clone();
        for byte in [0, 31, 32, 63] {
            let mut proof = registration.proof.0.clone();
            proof[byte] ^= 1;
            assert_eq!(
                code(verify_proof_of_knowledge(&root(1), &point, &proof)),
                ErrorCode::InvalidSignature,
                "byte {byte}"
            );
        }
        let mut swapped = registration.proof.0[32..].to_vec();
        swapped.extend_from_slice(&registration.proof.0[..32]);
        assert_eq!(
            code(verify_proof_of_knowledge(&root(1), &point, &swapped)),
            ErrorCode::InvalidSignature
        );
        for len in [0, 63, 65] {
            assert_eq!(
                code(verify_proof_of_knowledge(&root(1), &point, &vec![1; len])),
                ErrorCode::InvalidSignature,
                "length {len}"
            );
        }
    }

    /// protects=scalars are canonical: `c` and `s` must be below `n`, so a proof
    /// has one encoding (`s + n` would otherwise verify like `s`);
    /// fails_when=a value at or above `n` parses, or a proof carrying one verifies.
    #[test]
    fn scalars_not_below_the_order_are_refused() {
        let a = Scalar::from(5u64);
        let point = compress(&(ProjectivePoint::GENERATOR * a));
        let proof = prove(&a, &point, &root(1), &Scalar::from(11u64));
        verify_proof_of_knowledge(&root(1), &point, &proof).unwrap();
        // n = FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFE BAAEDCE6 AF48A03B BFD25E8C D0364141.
        let n: [u8; 32] =
            hex::decode("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141")
                .unwrap()
                .try_into()
                .unwrap();
        let mut n_minus_1 = n;
        n_minus_1[31] -= 1;
        let mut n_plus_1 = n;
        n_plus_1[31] += 1;
        assert!(scalar_from_be(&n_minus_1).is_some());
        for value in [n, n_plus_1, [0xff; 32]] {
            assert!(scalar_from_be(&value).is_none());
        }
        let mut c_is_n = proof;
        c_is_n[..32].copy_from_slice(&n);
        assert_eq!(
            code(verify_proof_of_knowledge(&root(1), &point, &c_is_n)),
            ErrorCode::InvalidSignature
        );
        let mut s_is_n = proof;
        s_is_n[32..].copy_from_slice(&n);
        assert_eq!(
            code(verify_proof_of_knowledge(&root(1), &point, &s_is_n)),
            ErrorCode::InvalidSignature
        );
        let mut all_ones = proof;
        all_ones[32..].copy_from_slice(&[0xff; 32]);
        assert_eq!(
            code(verify_proof_of_knowledge(&root(1), &point, &all_ones)),
            ErrorCode::InvalidSignature
        );
    }

    /// protects=a proof whose `R = s*G - c*A_u` is the identity is refused
    /// before hashing, as ETO's verifier does. `s = c*a_u` makes `R` the
    /// identity, and `c` is the challenge over the identity's SEC1 encoding
    /// `00`, so a verifier that skipped the check and encoded `R` as `00`
    /// would accept the proof; fails_when=the identity check is dropped.
    #[test]
    fn identity_commitment_is_refused() {
        let user = key(1);
        let point = user.user_point();
        let c = challenge(&[0x00], &point, &registration_statement(&root(1), &point));
        let mut proof = [0u8; PROOF_LEN];
        proof[..32].copy_from_slice(&c.to_bytes());
        proof[32..].copy_from_slice(&(c * user.a).to_bytes());
        assert_eq!(
            code(verify_proof_of_knowledge(&root(1), &point, &proof)),
            ErrorCode::InvalidSignature
        );
    }

    /// protects=`A_u` has one encoding: 33-byte compressed SEC1 on the curve;
    /// fails_when=another length, an uncompressed or identity encoding, an
    /// x-coordinate off the curve or not below p is accepted.
    #[test]
    fn bad_points_are_refused() {
        let registration = key(1).register(&root(1), &mut rng(1)).unwrap();
        let proof = registration.proof.0.clone();
        let good = registration.user_point.0.clone();
        let mut uncompressed = vec![0x04];
        uncompressed.extend_from_slice(&[0u8; 64]);
        let full = ProjectivePoint::GENERATOR
            .to_affine()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec();
        let mut prefix_04 = good.clone();
        prefix_04[0] = 0x04;
        let mut x_off_curve = vec![0x02];
        x_off_curve.extend_from_slice(&[0u8; 31]);
        x_off_curve.push(5); // x = 5: x^3 + 7 = 132 is not a square mod p.
        let mut x_not_below_p = vec![0x02];
        x_not_below_p.extend_from_slice(&[0xff; 32]);
        for (name, point) in [
            ("empty", vec![]),
            ("identity", vec![0x00]),
            ("32 bytes", good[1..].to_vec()),
            ("34 bytes", [good.clone(), vec![0]].concat()),
            ("uncompressed generator", full),
            ("uncompressed zero", uncompressed),
            ("prefix 04 in 33 bytes", prefix_04),
            ("x off the curve", x_off_curve),
            ("x not below p", x_not_below_p),
        ] {
            assert_eq!(
                code(verify_proof_of_knowledge(&root(1), &point, &proof)),
                ErrorCode::InvalidRequest,
                "{name}"
            );
        }
    }

    /// protects=the hedged nonce: the same random bytes give the same proof,
    /// fresh ones give another proof, and every proof verifies;
    /// fails_when=the nonce ignores its random input or its statement.
    #[test]
    fn nonce_is_hedged() {
        let user = key(1);
        let first = user.register(&root(1), &mut rng(7)).unwrap();
        assert_eq!(user.register(&root(1), &mut rng(7)).unwrap(), first);
        let fresh = user.register(&root(1), &mut rng(8)).unwrap();
        assert_ne!(fresh.proof, first.proof);
        fresh.verify().unwrap();
        // Same random bytes, other statement: another nonce, so another commitment.
        let other_root = user.register(&root(2), &mut rng(7)).unwrap();
        assert_ne!(other_root.proof.0[..32], first.proof.0[..32]);
    }

    /// protects=the share never prints;
    /// fails_when=Debug shows key material.
    #[test]
    fn debug_is_redacted() {
        assert_eq!(format!("{:?}", key(1)), "UserShareKey([REDACTED])");
    }

    /// The vectors file that `reference.py` and verifiers outside OIC check.
    const VECTORS_PATH: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/secp256k1_registration.json"
    );
    /// The group order `n`, big-endian.
    const ORDER: &str = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141";

    /// A registration vector: name, root id, `A_u`, proof and expected verdict.
    type Case = (
        &'static str,
        RootId,
        [u8; POINT_LEN],
        [u8; PROOF_LEN],
        &'static str,
    );

    fn verdict(result: OicResult<()>) -> &'static str {
        match result {
            Ok(()) => "accept",
            Err(e) if e.code == ErrorCode::InvalidRequest => "InvalidRequest",
            Err(e) if e.code == ErrorCode::InvalidSignature => "InvalidSignature",
            Err(e) => panic!("unexpected refusal {e:?}"),
        }
    }

    /// Every vector, with the verdict its author expects. Fixed sizes only
    /// (33-byte points, 64-byte proofs), so a verifier that takes arrays can
    /// run all of them.
    fn registration_vectors() -> serde_json::Value {
        let evm_root = RootId::from_canonical_address(EVM_WALLET).unwrap();
        let sol_root = RootId::from_canonical_address(SOLANA_WALLET).unwrap();
        let passkey = ShareSecret::from_prf_output([0x07; 32]);
        let wallet = ShareSecret::from_wallet_signatures(&[0x5a; 65], &[0x5a; 65]).unwrap();
        let derivations: Vec<serde_json::Value> = [(evm_root, &passkey), (sol_root, &wallet), (root(0xab), &passkey)]
            .iter()
            .map(|(root_id, secret)| {
                serde_json::json!({
                    "root_id": root_id.to_hex(),
                    "share_secret": hex::encode(secret.as_bytes()),
                    "user_point": hex::encode(UserShareKey::derive(root_id, secret).unwrap().user_point()),
                })
            })
            .collect();

        let evm_share = UserShareKey::derive(&evm_root, &passkey).unwrap();
        let evm = evm_share.register(&evm_root, &mut rng(1)).unwrap();
        let sol = UserShareKey::derive(&sol_root, &wallet)
            .unwrap()
            .register(&sol_root, &mut rng(2))
            .unwrap();
        let point_of = |r: &UserRegistration| -> [u8; POINT_LEN] {
            r.user_point.0.clone().try_into().unwrap()
        };
        let evm_point = point_of(&evm);
        let evm_proof: [u8; PROOF_LEN] = evm.proof.0.clone().try_into().unwrap();
        let changed = |f: &dyn Fn(&mut [u8; PROOF_LEN])| {
            let mut proof = evm_proof;
            f(&mut proof);
            proof
        };
        let n: [u8; 32] = hex::decode(ORDER).unwrap().try_into().unwrap();
        // A rogue point Y - X_net, "proved" by someone who knows only y.
        let y = Scalar::from(42u64);
        let rogue = compress(
            &(ProjectivePoint::GENERATOR * y - ProjectivePoint::GENERATOR * Scalar::from(7u64)),
        );
        let rogue_proof = prove(&y, &rogue, &evm_root, &Scalar::from(99u64));
        // For A = 5*G, c = 3 and s = 15 make R = s*G - c*A the identity.
        let five_g = compress(&(ProjectivePoint::GENERATOR * Scalar::from(5u64)));
        let mut identity_proof = [0u8; PROOF_LEN];
        identity_proof[31] = 3;
        identity_proof[63] = 15;
        // s = c*a_u makes R the identity, and c is the challenge over the
        // identity's SEC1 encoding 00: a verifier that skips the identity
        // check and encodes R as 00 accepts this proof.
        let c = challenge(
            &[0x00],
            &evm_point,
            &registration_statement(&evm_root, &evm_point),
        );
        let mut identity_sec1_proof = [0u8; PROOF_LEN];
        identity_sec1_proof[..32].copy_from_slice(&c.to_bytes());
        identity_sec1_proof[32..].copy_from_slice(&(c * evm_share.a).to_bytes());
        let point = |prefix: u8, x: [u8; 32]| -> [u8; POINT_LEN] {
            let mut out = [prefix; POINT_LEN];
            out[1..].copy_from_slice(&x);
            out
        };
        let mut x_is_5 = [0u8; 32];
        x_is_5[31] = 5;

        let sol_point = point_of(&sol);
        let sol_proof: [u8; PROOF_LEN] = sol.proof.0.clone().try_into().unwrap();
        let uncompressed_prefix = point(0x04, evm_point[1..].try_into().unwrap());
        #[rustfmt::skip]
        let cases: Vec<Case> = vec![
            ("evm root, passkey share", evm_root, evm_point, evm_proof, "accept"),
            ("solana root, wallet-signature share", sol_root, sol_point, sol_proof, "accept"),
            ("proof replayed for another root id", sol_root, evm_point, evm_proof, "InvalidSignature"),
            ("proof presented with another share's point", evm_root, sol_point, evm_proof, "InvalidSignature"),
            ("rogue point Y - X_net proved with y", evm_root, rogue, rogue_proof, "InvalidSignature"),
            ("c changed", evm_root, evm_point, changed(&|p| p[0] ^= 1), "InvalidSignature"),
            ("s changed", evm_root, evm_point, changed(&|p| p[63] ^= 1), "InvalidSignature"),
            ("c and s swapped", evm_root, evm_point, changed(&|p| p.rotate_left(32)), "InvalidSignature"),
            ("c = n", evm_root, evm_point, changed(&|p| p[..32].copy_from_slice(&n)), "InvalidSignature"),
            ("s = n", evm_root, evm_point, changed(&|p| p[32..].copy_from_slice(&n)), "InvalidSignature"),
            ("all-zero proof", evm_root, evm_point, [0; PROOF_LEN], "InvalidSignature"),
            ("commitment R is the identity", evm_root, five_g, identity_proof, "InvalidSignature"),
            ("R is the identity and c is the challenge over its SEC1 encoding 00", evm_root, evm_point, identity_sec1_proof, "InvalidSignature"),
            ("no curve point has x = 5", evm_root, point(0x02, x_is_5), evm_proof, "InvalidRequest"),
            ("x not below p", evm_root, point(0x02, [0xff; 32]), evm_proof, "InvalidRequest"),
            ("uncompressed prefix 04 in 33 bytes", evm_root, uncompressed_prefix, evm_proof, "InvalidRequest"),
            ("all-zero point", evm_root, [0; POINT_LEN], evm_proof, "InvalidRequest"),
        ];
        let registrations: Vec<serde_json::Value> = cases
            .into_iter()
            .map(|(name, root_id, point, proof, expected)| {
                assert_eq!(
                    verdict(verify_proof_of_knowledge(&root_id, &point, &proof)),
                    expected,
                    "{name}"
                );
                serde_json::json!({
                    "name": name,
                    "root_id": root_id.to_hex(),
                    "user_point": hex::encode(point),
                    "proof": hex::encode(proof),
                    "verdict": expected,
                })
            })
            .collect();
        serde_json::json!({
            "about": "secp256k1 user share vectors of oic-user-share: derivations of A_u from (root_id, share secret), and registrations (A_u, proof c || s) with the verdict of verify_proof_of_knowledge. Regenerate with OIC_REGENERATE_VECTORS=1 cargo test -p oic-user-share registration_vectors; check independently with reference.py.",
            "derivations": derivations,
            "registrations": registrations,
        })
    }

    /// protects=the pinned vectors that outside verifiers check against this
    /// crate: every derivation and registration verdict, and the prover's
    /// output for fixed random bytes; fails_when=the derivation, the
    /// statement, the challenge, the nonce rule or a refusal changes. Set
    /// `OIC_REGENERATE_VECTORS=1` to rewrite the file after a deliberate change.
    #[test]
    fn registration_vectors_match_the_pinned_file() {
        let text = serde_json::to_string_pretty(&registration_vectors()).unwrap() + "\n";
        if std::env::var("OIC_REGENERATE_VECTORS").as_deref() == Ok("1") {
            std::fs::write(VECTORS_PATH, &text).unwrap();
            return;
        }
        let pinned = std::fs::read_to_string(VECTORS_PATH).unwrap_or_default();
        assert!(pinned == text, "{VECTORS_PATH} is stale; run `OIC_REGENERATE_VECTORS=1 cargo test -p oic-user-share registration_vectors` and review the diff");
    }

    const ACCOUNT_VECTORS_PATH: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/secp256k1_account_keys.json"
    );

    /// A test network key: `int(SHA-256("oic-user-share test network key " ||
    /// label)) mod n` times `G`. Stands in for a scheme's `X_net`.
    fn network_key(label: &str) -> [u8; POINT_LEN] {
        let digest: [u8; 32] =
            Sha256::digest(format!("oic-user-share test network key {label}")).into();
        let k = <Scalar as Reduce<FieldBytes>>::reduce(&FieldBytes::from(digest));
        compress(&(ProjectivePoint::GENERATOR * k))
    }

    fn wallet_secret() -> ShareSecret {
        ShareSecret::from_wallet_signatures(&[0x5a; 65], &[0x5a; 65]).unwrap()
    }

    /// The EVM address under the EVM network key and the P2WPKH program
    /// under the Bitcoin network key, for one share secret.
    fn account_addresses(root_id: &RootId, secret: &ShareSecret) -> ([u8; 20], [u8; 20]) {
        let user_point = UserShareKey::derive(root_id, secret).unwrap().user_point();
        let evm = account_key(root_id, &user_point, &network_key("evm")).unwrap();
        let bitcoin = account_key(root_id, &user_point, &network_key("bitcoin")).unwrap();
        (
            crate::address::evm_address(&evm).unwrap(),
            crate::address::p2wpkh_program(&bitcoin).unwrap(),
        )
    }

    /// protects=the user's EVM and Bitcoin addresses: deriving twice from one share secret gives the
    /// same EVM address and P2WPKH program, and another share secret gives other ones;
    /// fails_when=the account key stops depending on the share secret or the root id, or a
    /// derivation is not repeatable.
    #[test]
    fn account_addresses_repeat_for_one_share_secret_and_change_with_another() {
        let evm_root = RootId::from_canonical_address(EVM_WALLET).unwrap();
        let prf = |byte: u8| ShareSecret::from_prf_output([byte; 32]);
        for secret in [wallet_secret, || ShareSecret::from_prf_output([0x07; 32])] {
            assert_eq!(
                account_addresses(&evm_root, &secret()),
                account_addresses(&evm_root, &secret()),
                "a fresh enrollment from the same share secret"
            );
        }
        let (evm_1, bitcoin_1) = account_addresses(&evm_root, &prf(0x07));
        for other in [prf(0x17), wallet_secret()] {
            let (evm_2, bitcoin_2) = account_addresses(&evm_root, &other);
            assert_ne!(evm_1, evm_2, "another share secret, EVM address");
            assert_ne!(bitcoin_1, bitcoin_2, "another share secret, P2WPKH program");
        }
        let solana_root = RootId::from_canonical_address(SOLANA_WALLET).unwrap();
        let (evm_3, bitcoin_3) = account_addresses(&solana_root, &prf(0x07));
        assert_ne!(evm_1, evm_3, "another root id, EVM address");
        assert_ne!(bitcoin_1, bitcoin_3, "another root id, P2WPKH program");
    }

    /// protects=X_u is exactly A_u + X_net + tau_u*G, with tau_u from the root id and A_u, and
    /// each scheme's network key gives its own account key;
    /// fails_when=a term of the sum is dropped or doubled, or the tweak stops depending on the
    /// root id or on the registered point.
    #[test]
    fn account_key_is_the_sum_of_its_three_terms() {
        let root_id = root(3);
        let a = key(3);
        let user_point = point_from_bytes(&a.user_point()).unwrap();
        let tau = tweak_scalar(&root_id, &a.user_point()).unwrap();
        assert_eq!(
            public_tweak(&root_id, &a.user_point()).unwrap(),
            <[u8; 32]>::from(tau.to_bytes())
        );
        assert_ne!(
            public_tweak(&root(4), &a.user_point()).unwrap(),
            public_tweak(&root_id, &a.user_point()).unwrap(),
            "another root id"
        );
        assert_ne!(
            public_tweak(&root_id, &key(4).user_point()).unwrap(),
            public_tweak(&root_id, &a.user_point()).unwrap(),
            "another registered point"
        );
        assert_eq!(
            public_tweak(&root_id, &[0x02; 32]).unwrap_err().code,
            ErrorCode::InvalidRequest,
            "a point of the wrong length"
        );
        for label in ["evm", "bitcoin"] {
            let net = point_from_bytes(&network_key(label)).unwrap();
            let expected = compress(&(user_point + net + ProjectivePoint::GENERATOR * tau));
            assert_eq!(
                account_key(&root_id, &a.user_point(), &network_key(label)).unwrap(),
                expected
            );
        }
        assert_ne!(
            account_key(&root_id, &a.user_point(), &network_key("evm")).unwrap(),
            account_key(&root_id, &a.user_point(), &network_key("bitcoin")).unwrap()
        );
        // The secret that the signing backend adds tau_u to is a_u itself.
        let secret =
            Option::<Scalar>::from(Scalar::from_repr(FieldBytes::from(*a.expose_secret())))
                .unwrap();
        assert_eq!(
            compress(&(ProjectivePoint::GENERATOR * secret)),
            a.user_point()
        );
    }

    /// protects=the account key reads only valid points and never returns the identity;
    /// fails_when=a malformed A_u or X_net is accepted, or a sum equal to the identity
    /// becomes an account key.
    #[test]
    fn account_key_refuses_bad_points_and_the_identity() {
        let root_id = root(5);
        let user_point = key(5).user_point();
        let net = network_key("evm");
        let mut off_curve = net;
        off_curve[1..].copy_from_slice(&[0xff; 32]);
        for bad in [&net[..32], &off_curve[..], &[0x04; 33][..]] {
            assert_eq!(
                code(account_key(&root_id, bad, &net).map(|_| ())),
                ErrorCode::InvalidRequest
            );
            assert_eq!(
                code(account_key(&root_id, &user_point, bad).map(|_| ())),
                ErrorCode::InvalidRequest
            );
        }
        // A network key equal to -(A_u + tau_u*G) makes the sum the identity.
        let cancelling = compress(
            &-(point_from_bytes(&user_point).unwrap()
                + ProjectivePoint::GENERATOR * tweak_scalar(&root_id, &user_point).unwrap()),
        );
        assert_eq!(
            code(account_key(&root_id, &user_point, &cancelling).map(|_| ())),
            ErrorCode::InvalidRequest
        );
    }

    /// Every account vector: A_u, tau_u, and the account key with its
    /// address under each test network key, for 4 (root id, share secret)
    /// pairs. Two pairs differ only in the share secret, as in a rotation.
    fn account_key_vectors() -> serde_json::Value {
        let evm_root = RootId::from_canonical_address(EVM_WALLET).unwrap();
        let solana_root = RootId::from_canonical_address(SOLANA_WALLET).unwrap();
        let cases = [
            (
                "evm root, wallet-signature share",
                evm_root,
                wallet_secret(),
            ),
            (
                "evm root, passkey share",
                evm_root,
                ShareSecret::from_prf_output([0x07; 32]),
            ),
            (
                "evm root, another passkey share",
                evm_root,
                ShareSecret::from_prf_output([0x17; 32]),
            ),
            (
                "solana root, passkey share",
                solana_root,
                ShareSecret::from_prf_output([0x07; 32]),
            ),
        ];
        let (evm_net, bitcoin_net) = (network_key("evm"), network_key("bitcoin"));
        let accounts: Vec<serde_json::Value> = cases
            .iter()
            .map(|(name, root_id, secret)| {
                let user_point = UserShareKey::derive(root_id, secret).unwrap().user_point();
                let evm = account_key(root_id, &user_point, &evm_net).unwrap();
                let bitcoin = account_key(root_id, &user_point, &bitcoin_net).unwrap();
                serde_json::json!({
                    "name": name,
                    "root_id": root_id.to_hex(),
                    "share_secret": hex::encode(secret.as_bytes()),
                    "user_point": hex::encode(user_point),
                    "tweak": hex::encode(public_tweak(root_id, &user_point).unwrap()),
                    "account_key_evm": hex::encode(evm),
                    "evm_address": hex::encode(crate::address::evm_address(&evm).unwrap()),
                    "account_key_bitcoin": hex::encode(bitcoin),
                    "p2wpkh_program": hex::encode(crate::address::p2wpkh_program(&bitcoin).unwrap()),
                })
            })
            .collect();
        serde_json::json!({
            "about": "secp256k1 account keys of oic-user-share: user_point = A_u = H_c(\"SW/share/v1\" || \"secp256k1\" || root_id || share_secret)*G, tweak = tau_u = H_c(\"SW/tweak/v2\" || \"secp256k1\" || root_id || user_point), account_key = X_u = A_u + X_net + tau_u*G under each network key below (test points, not real network keys), evm_address and p2wpkh_program of those keys. Regenerate with OIC_REGENERATE_VECTORS=1 cargo test -p oic-user-share account_key_vectors; check independently with reference.py.",
            "network_keys": { "evm": hex::encode(evm_net), "bitcoin": hex::encode(bitcoin_net) },
            "accounts": accounts,
        })
    }

    /// protects=the pinned account keys that verifiers outside OIC derive addresses against;
    /// fails_when=the tweak, the sum or an address rule changes. Set
    /// `OIC_REGENERATE_VECTORS=1` to rewrite the file after a deliberate change.
    #[test]
    fn account_key_vectors_match_the_pinned_file() {
        let text = serde_json::to_string_pretty(&account_key_vectors()).unwrap() + "\n";
        if std::env::var("OIC_REGENERATE_VECTORS").as_deref() == Ok("1") {
            std::fs::write(ACCOUNT_VECTORS_PATH, &text).unwrap();
            return;
        }
        let pinned = std::fs::read_to_string(ACCOUNT_VECTORS_PATH).unwrap_or_default();
        assert!(pinned == text, "{ACCOUNT_VECTORS_PATH} is stale; run `OIC_REGENERATE_VECTORS=1 cargo test -p oic-user-share account_key_vectors` and review the diff");
    }

    // -----------------------------------------------------------------
    // Related keys under ECDSA (docs/super-wallet-ecdsa-findings.md, section 5)
    // -----------------------------------------------------------------

    /// `int(x(P)) mod n` of a point that is not the identity.
    fn x_mod_n(p: &ProjectivePoint) -> Scalar {
        let mut x = [0u8; 32];
        x.copy_from_slice(&compress(p)[1..]);
        <Scalar as Reduce<FieldBytes>>::reduce(&FieldBytes::from(x))
    }

    fn inverse(x: &Scalar) -> Scalar {
        Option::<Scalar>::from(x.invert()).expect("nonzero scalar")
    }

    /// A textbook ECDSA signature `(r, s)` by the key `x` on the digest `z`
    /// with the nonce `k`.
    fn ecdsa_sign(x: &Scalar, z: &Scalar, k: &Scalar) -> (Scalar, Scalar) {
        let r = x_mod_n(&(ProjectivePoint::GENERATOR * k));
        (r, inverse(k) * (*z + r * x))
    }

    /// Textbook ECDSA verification of `(r, s)` on the digest `z` under a
    /// 33-byte key.
    fn ecdsa_verifies(key: &[u8], z: &Scalar, r: &Scalar, s: &Scalar) -> bool {
        if *r == Scalar::ZERO || *s == Scalar::ZERO {
            return false;
        }
        let w = inverse(s);
        let point =
            ProjectivePoint::GENERATOR * (*z * w) + point_from_bytes(key).unwrap() * (*r * w);
        point != ProjectivePoint::IDENTITY && x_mod_n(&point) == *r
    }

    fn digest_of(message: &str) -> Scalar {
        let digest: [u8; 32] = Sha256::digest(message.as_bytes()).into();
        <Scalar as Reduce<FieldBytes>>::reduce(&FieldBytes::from(digest))
    }

    fn share_scalar(key: &UserShareKey) -> Scalar {
        scalar_from_be(key.expose_secret().as_slice()).unwrap()
    }

    /// A network key for the related-key tests. The tests know its secret
    /// only to stand in for the validators' co-signing.
    fn test_network() -> (Scalar, [u8; POINT_LEN]) {
        let x_net = hash_to_scalar("test/related-keys/x-net", &[]);
        (x_net, compress(&(ProjectivePoint::GENERATOR * x_net)))
    }

    /// protects=the rule that the network key `X_net` never authorizes a raw
    /// 32-byte digest, and that validators never sign a caller's raw digest
    /// under `X_net` alone: the user knows `w = a_u + tau_u`, so a signature
    /// `(r, s)` under `X_u` on `z` is also a signature under `X_net` on
    /// `z + r*w`, and one under `X_net` on `z'` is also one under `X_u` on
    /// `z' - r*w`. The user computes both digests with no validator;
    /// fails_when=the account key stops being `X_net` plus a scalar that the
    /// user knows. Then read findings section 5 again and decide whether the
    /// rule still stands.
    #[test]
    fn a_signature_under_the_account_key_is_one_under_the_network_key_on_a_shifted_digest() {
        let (x_net, network_key) = test_network();
        let user = key(1);
        let w = share_scalar(&user) + tweak_scalar(&root(1), &user.user_point()).unwrap();
        let account = account_key(&root(1), &user.user_point(), &network_key).unwrap();

        // The user and the quorum sign a digest under X_u.
        let z = digest_of("a transfer that the user and the quorum signed");
        let (r, s) = ecdsa_sign(&(x_net + w), &z, &Scalar::from(0x5eed_u64));
        assert!(ecdsa_verifies(&account, &z, &r, &s));
        assert!(!ecdsa_verifies(&network_key, &z, &r, &s));
        // The same (r, s) under X_net, on a digest that only the user computes.
        let shifted = z + r * w;
        assert_ne!(shifted, z);
        assert!(ecdsa_verifies(&network_key, &shifted, &r, &s));

        // The other way: validators alone sign a caller's digest under X_net.
        let z_net = digest_of("a caller-supplied raw digest");
        let (r, s) = ecdsa_sign(&x_net, &z_net, &Scalar::from(0xfeed_u64));
        assert!(ecdsa_verifies(&network_key, &z_net, &r, &s));
        assert!(ecdsa_verifies(&account, &(z_net - r * w), &r, &s));
    }

    /// The version 1 tweak, `H_c("SW/tweak/v1" || "secp256k1" || root_id)`.
    /// It is here only so the regression test below can show the forgery
    /// that it allowed. It ignores the point.
    fn tweak_v1(root_id: &RootId, _point: &[u8; POINT_LEN]) -> Scalar {
        hash_to_scalar("SW/tweak/v1", &[root_id.as_bytes()])
    }

    fn tweak_v2(root_id: &RootId, point: &[u8; POINT_LEN]) -> Scalar {
        tweak_scalar(root_id, point).unwrap()
    }

    /// The related-key forgery against `X_u = A_u + X_net + tweak*G`, for
    /// one tweak rule. A user holds one co-signed signature of wallet `v`
    /// (root 1). It picks the digest `z_u`, then looks for a share `a_u` of
    /// a second wallet (root 2) with
    /// `a_u + tweak(root_2, a_u*G) = a_v + tweak_v + (z_v - z_u)/r`.
    /// It starts from a guess of `A_u` and corrects `a_u` 16 times with the
    /// tweak of the point it reached. Returns whether the old signature is
    /// valid under the second wallet's key on `z_u`, after checking that
    /// the second wallet's registration proof verifies. With `crate_rule`,
    /// it also checks that the key under attack is [`account_key`]'s.
    fn old_signature_forges(
        tweak: fn(&RootId, &[u8; POINT_LEN]) -> Scalar,
        crate_rule: bool,
    ) -> bool {
        let (x_net, network_key) = test_network();
        let x_net_point = point_from_bytes(&network_key).unwrap();
        let v = key(1);
        let w_v = share_scalar(&v) + tweak(&root(1), &v.user_point());
        let z_v = digest_of("an ordinary transfer of wallet v");
        let (r, s) = ecdsa_sign(&(x_net + w_v), &z_v, &Scalar::from(0x5eed_u64));
        let account_v = compress(&(x_net_point + ProjectivePoint::GENERATOR * w_v));
        assert!(ecdsa_verifies(&account_v, &z_v, &r, &s));

        // The user never uses x_net below this line.
        let z_u = digest_of("EIP-7702 authorization: delegate X_u to the user's contract");
        let target = w_v + (z_v - z_u) * inverse(&r);
        let mut point_u = key(2).user_point();
        let mut a_u = Scalar::ZERO;
        for _ in 0..16 {
            a_u = target - tweak(&root(2), &point_u);
            point_u = compress(&(ProjectivePoint::GENERATOR * a_u));
        }
        let proof = prove(&a_u, &point_u, &root(2), &Scalar::from(0xabcd_u64));
        verify_proof_of_knowledge(&root(2), &point_u, &proof)
            .expect("the proof of knowledge is honest: the user knows a_u");
        let account_u = compress(
            &(point_from_bytes(&point_u).unwrap()
                + x_net_point
                + ProjectivePoint::GENERATOR * tweak(&root(2), &point_u)),
        );
        if crate_rule {
            assert_eq!(
                account_u,
                account_key(&root(2), &point_u, &network_key).unwrap()
            );
        }
        assert_ne!(account_u, account_v);
        ecdsa_verifies(&account_u, &z_u, &r, &s)
    }

    /// protects=the user alone cannot sign: a user who holds one co-signed
    /// signature of an earlier wallet does not get a valid signature under a
    /// later wallet's key on a digest of the user's choice. The first
    /// assertion shows the forgery under the version 1 tweak, where the user
    /// solves `a_u` in one step and the honest proof of knowledge does not
    /// stop it. The second shows that it fails under the tweak this crate
    /// uses;
    /// fails_when=the tweak of `account_key` stops committing to `A_u`.
    #[test]
    fn an_earlier_signature_is_not_valid_under_a_later_account_key_on_a_chosen_digest() {
        assert!(
            old_signature_forges(tweak_v1, false),
            "the version 1 tweak allowed this forgery; if it no longer does, this test no longer shows the flaw"
        );
        assert!(
            !old_signature_forges(tweak_v2, true),
            "wallet v's signature is valid under a later X_u on a digest the user chose"
        );
    }
}
