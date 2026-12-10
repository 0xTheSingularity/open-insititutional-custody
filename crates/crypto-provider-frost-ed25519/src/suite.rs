//! Ed25519 items the shared FROST provider code calls (see the crate docs,
//! "Source layout").
//!
//! How to use it: nothing to call directly. The shared code in
//! `crates/crypto-provider-frost/src` reaches the curve only through these
//! names, so this file is the whole Ed25519-specific surface: point and
//! scalar codecs (canonical, prime-order, little-endian as `frost-ed25519`
//! serializes them), the backend constants, and `verify_strict` as the
//! native verifier. Not audited; never use with real funds.
//!
//! Verify: `cargo test --locked -p oic-crypto-provider-frost-ed25519`

use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::traits::IsIdentity;
use oic_crypto_provider::MessageConvention;
use oic_domain_types::*;

pub use curve25519_dalek::scalar::Scalar;
pub use frost_ed25519 as frost;

/// The FROST ciphersuite.
pub type Suite = frost_ed25519::Ed25519Sha512;
/// A curve point.
pub type Point = EdwardsPoint;
/// A point's wire encoding (compressed Edwards Y).
pub type PointBytes = [u8; 32];

/// Signature scheme of every key and payload.
pub const SCHEME: SchemeId = SchemeId::Ed25519Pure;
/// Curve id `c` in the super wallet derivations.
pub const CURVE_ID: &str = "ed25519";
/// `BackendDescriptor.backend_id` of this provider; also bound into every
/// sealed share, so a share sealed by another backend does not load.
pub const BACKEND_ID: &str = "frost-ed25519";
/// `PeerMessage.protocol_version` for both signing rounds.
pub const PROTOCOL_VERSION: &str = "frost-ed25519/2";
/// `PeerMessage.protocol_version` of user-party sessions (both rounds).
pub const USER_PROTOCOL_VERSION: &str = "frost-ed25519-user/1";
/// Pinned upstream crate versions (as resolved in the workspace `Cargo.lock`).
pub const PINNED_VERSIONS: &str = "frost-ed25519=2.2.0;frost-core=2.2.0;ed25519-dalek=2.2.0;chacha20poly1305=0.10.1";
/// `BackendDescriptor.license`.
pub const LICENSE: &str = "MIT OR Apache-2.0 (frost-ed25519); Apache-2.0 (this crate)";
/// `BackendDescriptor.message_convention`: Ed25519 signs the whole message.
pub const MESSAGE_CONVENTION: MessageConvention = MessageConvention::PureMessage;
/// `BackendDescriptor.security_note`; operator tooling must show it.
pub const SECURITY_NOTE: &str = "FROST(Ed25519, SHA-512) t-of-n threshold signing (RFC 9591) via frost-ed25519 2.x. \
Signatures are standard Ed25519. Use distributed key generation; the trusted-dealer profile is development only. \
Share refresh (zero-constant re-sharing, same group key) and lost-share repair (repairable threshold scheme) run \
frost-core 2.2.0 code per participant; not audited, never use with real funds. Refresh cannot undo a theft of t or more \
old shares. Requires authenticated broadcast and encrypted point-to-point transport.";
/// Format tag inside a sealed share's plaintext.
pub const SHARE_FORMAT: &str = "oic-frost-ed25519-share/v1";
/// Purpose label authenticated with every sealed per-user state file.
pub const USER_STATE_PURPOSE: &str = "OIC/AT_REST/frost-ed25519-user-state/v1";
/// Format tag inside the sealed per-user state plaintext.
pub const USER_STATE_FORMAT: &str = "oic-frost-ed25519-user-state/v2";

/// 32-byte little-endian encoding, as `frost-ed25519` serializes scalars.
pub fn scalar_bytes(s: &Scalar) -> [u8; 32] {
    s.to_bytes()
}

/// Decode a canonical 32-byte scalar.
pub fn scalar_from_bytes(bytes: &[u8]) -> OicResult<Scalar> {
    let arr: [u8; 32] = bytes.try_into().map_err(|_| OicError::invalid_request("scalar must be 32 bytes"))?;
    Option::<Scalar>::from(Scalar::from_canonical_bytes(arr)).ok_or_else(|| OicError::invalid_request("scalar is not canonical"))
}

/// Reduce a 64-byte hash output mod the group order.
pub fn scalar_from_wide(wide: &[u8; 64]) -> Scalar {
    Scalar::from_bytes_mod_order_wide(wide)
}

/// Inverse of a non-zero scalar (callers check for zero first).
pub fn invert(s: &Scalar) -> Scalar {
    s.invert()
}

/// Decode a public point: canonical encoding, not the identity, prime order.
pub fn point_from_bytes(bytes: &[u8]) -> OicResult<Point> {
    let c = CompressedEdwardsY::from_slice(bytes).map_err(|_| OicError::invalid_request("point must be 32 bytes"))?;
    let p = c.decompress().ok_or_else(|| OicError::invalid_request("point does not decode"))?;
    if p.compress() != c || p.is_identity() || !p.is_torsion_free() {
        return Err(OicError::invalid_request("point is non-canonical, the identity, or not in the prime-order subgroup"));
    }
    Ok(p)
}

/// Compressed encoding of a point.
pub fn point_bytes(p: &Point) -> PointBytes {
    p.compress().to_bytes()
}

/// `s*G`.
pub fn mul_base(s: &Scalar) -> Point {
    EdwardsPoint::mul_base(s)
}

/// Whether `p` is the identity.
pub fn is_identity(p: &Point) -> bool {
    p.is_identity()
}

/// `KeyDescriptor.public_key` bytes of a network key: the Ed25519 key itself.
pub fn network_chain_key(vk: &frost::VerifyingKey) -> OicResult<Vec<u8>> {
    vk.serialize().map_err(|e| OicError::invalid_request(format!("verifying key: {e}")))
}

/// The key the chain sees for a user with address key `X_u`: `X_u` itself.
pub fn chain_key_of_user(address_key: &[u8]) -> Vec<u8> {
    address_key.to_vec()
}

/// Ed25519 ad-hoc packages sign for `X_u` as they are.
pub fn adhoc_packages(key_package: frost::keys::KeyPackage, public: frost::keys::PublicKeyPackage) -> (frost::keys::KeyPackage, frost::keys::PublicKeyPackage) {
    (key_package, public)
}

/// Native check of a final signature: `ed25519-dalek` `verify_strict`.
pub fn verify_native(public_key: &[u8], message: &[u8], signature: &[u8]) -> OicResult<()> {
    let pk: [u8; 32] = public_key.try_into().map_err(|_| OicError::invalid_request("Ed25519 public key must be 32 bytes"))?;
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&pk).map_err(|_| OicError::invalid_request("invalid Ed25519 public key"))?;
    let sig = ed25519_dalek::Signature::from_slice(signature).map_err(|_| OicError::invalid_signature("Ed25519 signature must be 64 bytes"))?;
    vk.verify_strict(message, &sig).map_err(|_| OicError::invalid_signature("Ed25519 verification failed"))
}

/// Ed25519-only user-share helpers, re-exported from [`crate::user_share`].
pub mod user_helpers {
    use oic_crypto_provider::{RootId, ShareSecret};
    use oic_domain_types::*;

    /// This crate's user signer: `FrostUserSigner` over FROST(Ed25519).
    pub type FrostEd25519UserSigner = crate::user_share::FrostUserSigner;

    /// Root id of a Solana wallet: [`RootId::from_canonical_address`] of the
    /// base58 encoding of its 32-byte Ed25519 public key.
    pub fn solana_root_id(wallet_public_key: &[u8; 32]) -> OicResult<RootId> {
        RootId::from_canonical_address(&bs58::encode(wallet_public_key).into_string())
    }

    /// Wallet share source for an Ed25519 wallet `W` (Solana): verifies both
    /// signatures of `M(W)` with `ed25519-dalek` `verify_strict`, then calls
    /// [`ShareSecret::from_wallet_signatures`], which refuses two different
    /// signatures. A threshold Ed25519 wallet (RFC 9591) signs with fresh nonces
    /// each time and is refused. Test: `share_secret_sources_and_derivation`.
    pub fn share_secret_from_ed25519_wallet(wallet_public_key: &[u8; 32], message: &[u8], first: &[u8], second: &[u8]) -> OicResult<ShareSecret> {
        let vk = ed25519_dalek::VerifyingKey::from_bytes(wallet_public_key).map_err(|_| OicError::invalid_request("invalid wallet public key"))?;
        for sig in [first, second] {
            let sig = ed25519_dalek::Signature::from_slice(sig).map_err(|_| OicError::invalid_signature("wallet signature must be 64 bytes"))?;
            vk.verify_strict(message, &sig).map_err(|_| OicError::invalid_signature("wallet signature of M(W) does not verify"))?;
        }
        ShareSecret::from_wallet_signatures(first, second)
    }
}
