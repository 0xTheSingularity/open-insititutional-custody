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
//! * `t = H(D) mod n`, where `D = SHA-512("oic/key-derivation/v1\0" ‖ lp(curve)
//!   ‖ lp(root public key) ‖ lp(network) ‖ lp(purpose))`, `lp(x) = u32le(len x) ‖ x`
//!   and `n` the group order ([`KeyDerivation::digest`]);
//! * child public key `X + t·G`; each validator signs with its share plus
//!   `t`. Lagrange coefficients over any signing set sum to one, so the
//!   shares combine to the child secret `x + t`.
//!
//! The tweak is public: it separates keys, it does not hide that two child
//! keys share a root. Under ECDSA a signature on digest `z` under `Q` also
//! verifies under `Q + δ·G` for the digest `z − r·δ` (the related-key
//! property of additive tweaks); turning that into a transaction on another
//! network needs a preimage of that digest under the chain's hash.
//! Schnorr and Ed25519 hash the public key into the challenge, so they have
//! no such relation.

use oic_domain_types::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};

/// Domain of [`KeyDerivation::digest`].
pub const KEY_DERIVATION_DOMAIN: &[u8] = b"oic/key-derivation/v1\0";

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
    /// the public tweak `t`. Refuses a scheme without derived keys and an
    /// empty purpose.
    pub fn digest(&self, root: &PublicKey) -> OicResult<[u8; 64]> {
        let curve = derivation_curve(root.scheme).ok_or_else(|| OicError::unsupported(format!("{:?} keys have no derived child keys", root.scheme)))?;
        if self.purpose.is_empty() {
            return Err(OicError::invalid_request("a key derivation names a purpose"));
        }
        let mut h = Sha512::new();
        h.update(KEY_DERIVATION_DOMAIN);
        for part in [curve.as_bytes(), root.bytes.as_slice(), self.network.as_str().as_bytes(), self.purpose.as_bytes()] {
            h.update((part.len() as u32).to_le_bytes());
            h.update(part);
        }
        Ok(h.finalize().into())
    }
}
