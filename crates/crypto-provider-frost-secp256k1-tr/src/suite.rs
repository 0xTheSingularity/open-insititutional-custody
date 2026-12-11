//! secp256k1 / BIP340 items the shared FROST provider code calls (see the
//! crate docs, "Source layout").
//!
//! How to use it: nothing to call directly. The shared code in
//! `crates/crypto-provider-frost/src` reaches the curve only through these
//! names, so this file is the whole secp256k1-specific surface:
//!
//! * Scalars are 32-byte big-endian and points 33-byte compressed SEC1, as
//!   `frost-secp256k1-tr` serializes them. A point decodes only if it is on
//!   the curve, not the identity, and in its canonical compressed form.
//! * The key a chain sees is x-only (BIP340): [`network_chain_key`] for a
//!   network key, [`chain_key_of_user`] for a super wallet user key.
//! * [`adhoc_packages`] applies the BIP341 key-path tweak to a user
//!   session's ad-hoc packages with `frost-secp256k1-tr`'s own `Tweak`, so
//!   the shares sign for the same output key [`chain_key_of_user`] returns.
//! * [`verify_native`] checks a final signature with `k256`'s BIP340
//!   verifier, independently of frost.
//!
//! Not audited; never use with real funds.
//!
//! Verify: `cargo test --locked -p oic-crypto-provider-frost-secp256k1-tr`

use k256::elliptic_curve::bigint::U512;
use k256::elliptic_curve::ops::Reduce;
use k256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use k256::elliptic_curve::PrimeField;
use k256::{AffinePoint, EncodedPoint, ProjectivePoint};
use oic_crypto_provider::MessageConvention;
use oic_domain_types::*;
use std::collections::BTreeMap;

pub use frost_secp256k1_tr as frost;
pub use k256::Scalar;

/// The FROST ciphersuite: FROST(secp256k1, SHA-256) with BIP340 signatures.
pub type Suite = frost_secp256k1_tr::Secp256K1Sha256TR;
/// A curve point.
pub type Point = ProjectivePoint;
/// A point's wire encoding (compressed SEC1, 33 bytes).
pub type PointBytes = [u8; 33];

/// Signature scheme of every key and payload.
pub const SCHEME: SchemeId = SchemeId::SchnorrBip340;
/// Curve id `c` in the super wallet derivations. It differs from the
/// cggmp24 backend's `secp256k1/...` ids, so a BIP340 user share is never
/// the same scalar as an ECDSA one from the same share secret.
pub const CURVE_ID: &str = "secp256k1/bip340";
/// `BackendDescriptor.backend_id` of this provider; also bound into every
/// sealed share, so a share sealed by another backend does not load.
pub const BACKEND_ID: &str = "frost-secp256k1-tr";
/// `PeerMessage.protocol_version` for both signing rounds.
pub const PROTOCOL_VERSION: &str = "frost-secp256k1-tr/1";
/// `PeerMessage.protocol_version` of user-party sessions (both rounds).
pub const USER_PROTOCOL_VERSION: &str = "frost-secp256k1-tr-user/1";
/// Pinned upstream crate versions (as resolved in the workspace `Cargo.lock`).
pub const PINNED_VERSIONS: &str = "frost-secp256k1-tr=2.2.0;frost-core=2.2.0;k256=0.13.4;ed25519-dalek=2.2.0;chacha20poly1305=0.10.1";
/// `BackendDescriptor.license`.
pub const LICENSE: &str = "MIT OR Apache-2.0 (frost-secp256k1-tr); Apache-2.0 (this crate)";
/// `BackendDescriptor.message_convention`: the caller passes the BIP340
/// message (for Taproot, the 32-byte BIP341 sighash) and the backend applies
/// BIP340's own challenge hash.
pub const MESSAGE_CONVENTION: MessageConvention = MessageConvention::PureMessage;
/// `BackendDescriptor.security_note`; operator tooling must show it.
pub const SECURITY_NOTE: &str = "FROST(secp256k1, SHA-256) t-of-n threshold signing with BIP340 Schnorr signatures (frost-secp256k1-tr 2.x). \
The DKG output key carries BIP341's unspendable-script-path tweak; super wallet user keys are BIP341-tweaked per session. \
Use distributed key generation; the trusted-dealer profile is development only and its key is untweaked. Share refresh and \
lost-share repair run frost-core 2.2.0 code per participant. Not audited, never use with real funds. Refresh cannot undo a \
theft of t or more old shares. Requires authenticated broadcast and encrypted point-to-point transport.";
/// Format tag inside a sealed share's plaintext.
pub const SHARE_FORMAT: &str = "oic-frost-secp256k1-tr-share/v1";
/// Purpose label authenticated with every sealed per-user state file.
pub const USER_STATE_PURPOSE: &str = "OIC/AT_REST/frost-secp256k1-tr-user-state/v1";
/// Format tag inside the sealed per-user state plaintext.
pub const USER_STATE_FORMAT: &str = "oic-frost-secp256k1-tr-user-state/v2";

/// 32-byte big-endian encoding, as `frost-secp256k1-tr` serializes scalars.
pub fn scalar_bytes(s: &Scalar) -> [u8; 32] {
    s.to_bytes().into()
}

/// Decode a canonical (below the group order) 32-byte big-endian scalar.
pub fn scalar_from_bytes(bytes: &[u8]) -> OicResult<Scalar> {
    let arr: [u8; 32] = bytes.try_into().map_err(|_| OicError::invalid_request("scalar must be 32 bytes"))?;
    Option::<Scalar>::from(Scalar::from_repr(arr.into())).ok_or_else(|| OicError::invalid_request("scalar is not canonical"))
}

/// Reduce a 64-byte hash output (big-endian) mod the group order.
pub fn scalar_from_wide(wide: &[u8; 64]) -> Scalar {
    <Scalar as Reduce<U512>>::reduce_bytes(&k256::WideBytes::clone_from_slice(wide))
}

/// Inverse of a non-zero scalar (callers check for zero first; zero maps to zero).
pub fn invert(s: &Scalar) -> Scalar {
    Option::<Scalar>::from(s.invert()).unwrap_or(Scalar::ZERO)
}

/// Decode a public point: 33-byte compressed SEC1, on the curve, not the
/// identity, canonical (re-encoding gives the same bytes).
pub fn point_from_bytes(bytes: &[u8]) -> OicResult<Point> {
    if bytes.len() != 33 || !matches!(bytes[0], 0x02 | 0x03) {
        return Err(OicError::invalid_request("point must be 33-byte compressed SEC1"));
    }
    let enc = EncodedPoint::from_bytes(bytes).map_err(|_| OicError::invalid_request("point does not decode"))?;
    let affine = Option::<AffinePoint>::from(AffinePoint::from_encoded_point(&enc)).ok_or_else(|| OicError::invalid_request("point is not on secp256k1"))?;
    let p = ProjectivePoint::from(affine);
    if is_identity(&p) || point_bytes(&p).as_slice() != bytes {
        return Err(OicError::invalid_request("point is the identity or not canonical"));
    }
    Ok(p)
}

/// Compressed SEC1 encoding of a point; the identity encodes as 33 zero
/// bytes, which [`point_from_bytes`] refuses.
pub fn point_bytes(p: &Point) -> PointBytes {
    let mut out = [0u8; 33];
    if !is_identity(p) {
        out.copy_from_slice(p.to_affine().to_encoded_point(true).as_bytes());
    }
    out
}

/// `s*G`.
pub fn mul_base(s: &Scalar) -> Point {
    ProjectivePoint::GENERATOR * s
}

/// Whether `p` is the identity.
pub fn is_identity(p: &Point) -> bool {
    *p == ProjectivePoint::IDENTITY
}

/// `KeyDescriptor.public_key` bytes of a network key: the 32-byte x-only
/// BIP340 key. A DKG key already carries BIP341's unspendable-script-path
/// tweak (`frost-secp256k1-tr`'s `post_dkg`), so this is a Taproot output
/// key and a P2TR script is `OP_1 <these 32 bytes>`.
pub fn network_chain_key(vk: &frost::VerifyingKey) -> OicResult<Vec<u8>> {
    let sec1 = vk.serialize().map_err(|e| OicError::invalid_request(format!("verifying key: {e}")))?;
    Ok(sec1[1..].to_vec())
}

/// The key the chain sees for a user with address key `X_u` (33-byte
/// compressed): the x-only BIP341 output key `Q = even(X_u) + t*G`,
/// `t = hash_TapTweak(x(X_u))`, computed with `frost-secp256k1-tr`'s own
/// `Tweak`, so it is the key [`adhoc_packages`] signs for. A P2TR script is
/// `OP_1 <Q>`. Returns an empty key, which every check refuses, when
/// `address_key` does not decode.
pub fn chain_key_of_user(address_key: &[u8]) -> Vec<u8> {
    use frost::keys::Tweak;
    let Ok(vk) = frost::VerifyingKey::deserialize(address_key) else {
        return Vec::new();
    };
    let tweaked = frost::keys::PublicKeyPackage::new(BTreeMap::new(), vk).tweak(None::<&[u8]>);
    network_chain_key(tweaked.verifying_key()).unwrap_or_default()
}

/// Apply the BIP341 key-path tweak (no script tree) to a user session's
/// ad-hoc key package and public key package. `Tweak` first moves both to
/// the even-Y key, then adds `t` to every signing share and `t*G` to every
/// verifying share; the Lagrange weights of any signing set sum to one, so
/// the shares then sign for `Q`.
pub fn adhoc_packages(key_package: frost::keys::KeyPackage, public: frost::keys::PublicKeyPackage) -> (frost::keys::KeyPackage, frost::keys::PublicKeyPackage) {
    use frost::keys::Tweak;
    (key_package.tweak(None::<&[u8]>), public.tweak(None::<&[u8]>))
}

/// Native check of a final signature: BIP340 verification of the 64-byte
/// signature over `message` under the 32-byte x-only key, with `k256`'s
/// `schnorr` verifier (not frost).
pub fn verify_native(public_key: &[u8], message: &[u8], signature: &[u8]) -> OicResult<()> {
    let vk = k256::schnorr::VerifyingKey::from_bytes(public_key).map_err(|_| OicError::invalid_request("BIP340 public key must be a 32-byte x-only key"))?;
    let sig = k256::schnorr::Signature::try_from(signature).map_err(|_| OicError::invalid_signature("BIP340 signature must be 64 bytes"))?;
    vk.verify_raw(message, &sig).map_err(|_| OicError::invalid_signature("BIP340 verification failed"))
}

/// BIP340-only user-share helpers, re-exported from [`crate::user_share`].
pub mod user_helpers {
    use oic_domain_types::Bytes;

    /// This crate's user signer: `FrostUserSigner` over FROST(secp256k1, BIP340).
    pub type FrostTaprootUserSigner = crate::user_share::FrostUserSigner;

    /// The P2TR scriptPubKey `OP_1 <32-byte output key>` of a user view:
    /// what the Bitcoin adapter stores as the wallet address. It is the same
    /// for the user's whole life: rotation, committee changes and recovery
    /// keep `X_u`, and so the output key.
    pub fn p2tr_script(view: &crate::user_share::UserKeyView) -> Bytes {
        let key = view.address_public_key().bytes;
        let mut s = vec![0x51, 0x20];
        s.extend_from_slice(key.as_slice());
        Bytes(s)
    }
}
