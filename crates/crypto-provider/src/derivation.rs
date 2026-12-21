//! Per-network, per-role child keys of one threshold key (decision D112).
//! Not audited; never use with real funds.
//!
//! D112: each validator holds one key share per curve (secp256k1 and
//! Ed25519) that serves every network and role. A signature for one network
//! or role must never verify for another, and the native bytes (an EVM
//! transaction, a Solana message, uvm's 120-byte PoP preimage) cannot carry
//! a prefix. So every network and role signs with its own public child key
//! of the one key:
//!
//! * `D = SHA-512("oic/key-derivation/v1\0" ‖ lp(curve) ‖ lp(root public key)
//!   ‖ lp(network) ‖ lp(purpose))`, `lp(x) = u32le(len x) ‖ x`
//!   ([`KeyDerivation::digest`]). `curve` is `secp256k1` or `ed25519`; the
//!   root public key is the curve's 33-byte compressed SEC1 or 32-byte
//!   Ed25519 encoding.
//! * `t = D mod n`, reading `D` in the curve's own scalar byte order:
//!   **big-endian for secp256k1** and **little-endian for Ed25519** (as
//!   `Scalar::from_bytes_mod_order_wide` does) ([`KeyDerivation::tweak`]).
//! * child public key `X + t·G` ([`KeyDerivation::child_public_key`]); each
//!   validator signs with its share plus `t`. Lagrange coefficients over any
//!   signing set sum to one, so the shares combine to the child secret
//!   `x + t`.
//!
//! `network` is the [`NetworkId`] of the chain profile the key signs for:
//! `evm-<decimal chain id>` (such as `evm-1`, `evm-8453`), `solana-<cluster>`
//! (`solana-mainnet`, `solana-devnet`) and, for uvm's own invocation leaf,
//! uvm's release-0 network id `uvm-r0-isolated` (ruled D137: opaque, never
//! displayed). `purpose` is one of
//! [`PURPOSE_EVM_EXECUTOR`], [`PURPOSE_SOLANA_EXECUTOR`] and
//! [`PURPOSE_INVOCATION_LEAF`]. Both strings follow the [`NetworkId`] rule:
//! 1 to 128 bytes of printable ASCII with no space.
//! `crates/crypto-provider/tests/vectors/key_derivation_v1.json` holds
//! vectors for both curves and every role.
//!
//! The tweak is public: it separates keys, it does not hide that two child
//! keys share a root. Under ECDSA a signature on digest `z` under `Q` also
//! verifies under `Q + δ·G` for the digest `z − r·δ` (the related-key
//! property of additive tweaks); turning that into a transaction on another
//! network needs a preimage of that digest under the chain's hash.
//! Schnorr and Ed25519 hash the public key into the challenge, so they have
//! no such relation.

use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::traits::IsIdentity;
use k256::elliptic_curve::bigint::U512;
use k256::elliptic_curve::group::Group;
use k256::elliptic_curve::ops::Reduce;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use oic_domain_types::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};

/// Domain of [`KeyDerivation::digest`].
pub const KEY_DERIVATION_DOMAIN: &[u8] = b"oic/key-derivation/v1\0";
/// Purpose of an EVM executor key (secp256k1).
pub const PURPOSE_EVM_EXECUTOR: &str = "evm-executor";
/// Purpose of a Solana executor key (Ed25519).
pub const PURPOSE_SOLANA_EXECUTOR: &str = "solana-executor";
/// Purpose of uvm's invocation leaf key (Ed25519).
pub const PURPOSE_INVOCATION_LEAF: &str = "invocation-leaf";

/// Which child key of a root key a session signs with: one network and one
/// purpose (such as an executor role).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct KeyDerivation {
    pub network: NetworkId,
    pub purpose: String,
}

/// The curve a scheme's key lives on, as [`KeyDerivation::digest`] names it.
/// `None` for schemes that sign with no derived child key.
pub fn derivation_curve(scheme: SchemeId) -> Option<&'static str> {
    match scheme {
        SchemeId::EcdsaSecp256k1Keccak256Prehashed => Some("secp256k1"),
        SchemeId::Ed25519Pure => Some("ed25519"),
        _ => None,
    }
}

impl KeyDerivation {
    pub fn new(network: NetworkId, purpose: impl Into<String>) -> Self {
        KeyDerivation { network, purpose: purpose.into() }
    }

    /// `D`: the 64-byte input the backend reduces modulo its group order to
    /// the public tweak `t`. Refuses a scheme without derived keys and a
    /// network or purpose outside the [`NetworkId`] rule, and a secp256k1
    /// root that is not a 33-byte compressed SEC1 point (prefix `02` or
    /// `03`): the 65-byte encoding of the same point would hash to another
    /// child key.
    pub fn digest(&self, root: &PublicKey) -> OicResult<[u8; 64]> {
        let curve = derivation_curve(root.scheme).ok_or_else(|| OicError::unsupported(format!("{:?} keys have no derived child keys", root.scheme)))?;
        let r = root.bytes.as_slice();
        if curve == "secp256k1" && (r.len() != 33 || !matches!(r[0], 2 | 3) || k256::PublicKey::from_sec1_bytes(r).is_err()) {
            return Err(OicError::invalid_request("a secp256k1 root key is a 33-byte compressed SEC1 point"));
        }
        for (what, s) in [("network", self.network.as_str()), ("purpose", self.purpose.as_str())] {
            if NetworkId::new(s).is_none() {
                return Err(OicError::invalid_request(format!("a key derivation {what} is 1 to 128 bytes of printable ASCII with no space")));
            }
        }
        let mut h = Sha512::new();
        h.update(KEY_DERIVATION_DOMAIN);
        for part in [curve.as_bytes(), root.bytes.as_slice(), self.network.as_str().as_bytes(), self.purpose.as_bytes()] {
            h.update((part.len() as u32).to_le_bytes());
            h.update(part);
        }
        Ok(h.finalize().into())
    }

    /// `t = D mod n` as the curve encodes a scalar: 32 bytes big-endian for
    /// secp256k1, 32 bytes little-endian for Ed25519.
    pub fn tweak(&self, root: &PublicKey) -> OicResult<[u8; 32]> {
        let d = self.digest(root)?;
        Ok(match root.scheme {
            SchemeId::Ed25519Pure => curve25519_dalek::Scalar::from_bytes_mod_order_wide(&d).to_bytes(),
            _ => secp_tweak(&d).to_bytes().into(),
        })
    }

    /// The child public key `X + t·G`, encoded like the root. Refuses a root
    /// that is not a valid point and a child that is the identity.
    pub fn child_public_key(&self, root: &PublicKey) -> OicResult<PublicKey> {
        let d = self.digest(root)?;
        let bad_root = || OicError::invalid_request("the root key is not a valid point of its curve");
        let identity = || OicError::invalid_request("the child key is the identity");
        let bytes = match root.scheme {
            SchemeId::Ed25519Pure => {
                let x = CompressedEdwardsY::from_slice(root.bytes.as_slice()).ok().and_then(|c| c.decompress()).filter(|p| !p.is_identity()).ok_or_else(bad_root)?;
                let child = x + EdwardsPoint::mul_base(&curve25519_dalek::Scalar::from_bytes_mod_order_wide(&d));
                if child.is_identity() {
                    return Err(identity());
                }
                child.compress().to_bytes().to_vec()
            }
            _ => {
                let x = k256::PublicKey::from_sec1_bytes(root.bytes.as_slice()).map_err(|_| bad_root())?;
                let child = x.to_projective() + k256::ProjectivePoint::GENERATOR * secp_tweak(&d);
                if bool::from(child.is_identity()) {
                    return Err(identity());
                }
                child.to_affine().to_encoded_point(true).as_bytes().to_vec()
            }
        };
        Ok(PublicKey { scheme: root.scheme, bytes: Bytes(bytes) })
    }
}

/// `D` read big-endian, reduced modulo the secp256k1 group order.
fn secp_tweak(d: &[u8; 64]) -> k256::Scalar {
    <k256::Scalar as Reduce<U512>>::reduce(U512::from_be_slice(d))
}
