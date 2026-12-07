//! # Per-family exit keys
//!
//! **Not audited; never use with real funds.** A specialist review of the
//! multi-party key design comes before any funded use.
//!
//! A super wallet's user can leave the network alone, through an exit that
//! only the user's key signs. On the chain family where the wallet `W` has
//! an address of its own (an EVM wallet on EVM chains, a Solana wallet on
//! Solana), that key is `W`'s. On every other family it is an exit key that
//! [`derive_exit_key`] derives from the user's share secret `s`
//! ([`ShareSecret`]):
//!
//! `okm = HKDF-SHA256(IKM = s, salt = root_id, info = "singularity/exit/v1/" || family)`
//!
//! The family strings are [`FAMILY_EVM`], [`FAMILY_BITCOIN`] and
//! [`FAMILY_SOLANA`], and the info prefix is [`EXIT_INFO_PREFIX`]. A
//! verifier that records the exit addresses at enrollment derives them with
//! the same bytes.
//!
//! | Family | Key | Address |
//! |---|---|---|
//! | `evm` | secp256k1: `int(okm) mod n` over 64 bytes of `okm`, refused if zero | the last 20 bytes of Keccak-256 over the 64 coordinate bytes of the point |
//! | `bitcoin` | secp256k1, the same rule | the P2WPKH (segwit v0) witness program: RIPEMD-160(SHA-256(33-byte compressed point)) |
//! | `solana` | Ed25519 (RFC 8032) with the 32-byte seed `okm` | the 32-byte public key |
//!
//! The secret of a secp256k1 exit key is its 32-byte big-endian scalar, and
//! the secret of an Ed25519 exit key is its seed: the forms wallets import.
//! `tests/vectors/exit_keys.json` pins 9 keys (3 share secrets, 3 families)
//! with the HKDF output of each, and `reference.py` derives them again with
//! Python's standard library and hand-written curve arithmetic.
//!
//! ## Who can derive an exit key
//!
//! Only a holder of `s`. The user's device derives `s` at enrollment and
//! keeps it. Delegates and the network's key shares carry at most the user
//! share `a_u`, never `s`. `a_u` is a hash of `s`, so it does not give `s`
//! back, and no exit key can be derived from it. An exit key is therefore
//! out of reach of every delegate and of the network quorum.
//!
//! ## Rotation
//!
//! An exit key is a function of `(root_id, s, family)` only. A rotation to
//! a new share secret changes every exit key. The user derives the keys
//! again, the verifier records the new addresses, and every pre-signed exit
//! is signed again.
//!
//! ## Limit: a phished share secret gives every exit key
//!
//! For the wallet share source, `s` is `W`'s signature of the enrollment
//! message. A site that phishes that one signature gets `s`. With `s` it
//! derives every exit key as well as the user share `a_u`, and it can sign
//! exits alone. The mitigations are outside this crate:
//!
//! * the exit delays, during which the user can act;
//! * on Bitcoin, the window in which the account key `X_u` can claw back a
//!   sweep's staging output;
//! * wallet-side domain binding of the enrollment message, planned for a
//!   new version of that message.

use curve25519_dalek::EdwardsPoint;
use hkdf::Hkdf;
use k256::elliptic_curve::ops::Reduce;
use k256::elliptic_curve::sec1::ToSec1Point;
use k256::{ProjectivePoint, Scalar, WideBytes};
use oic_crypto_provider::{RootId, ShareSecret};
use oic_domain_types::{OicError, OicResult};
use ripemd::Ripemd160;
use sha2::{Digest, Sha256, Sha512};
use sha3::Keccak256;
use std::fmt;
use zeroize::{Zeroize, Zeroizing};

/// Prefix of every exit key's HKDF info. The family string follows it.
pub const EXIT_INFO_PREFIX: &str = "singularity/exit/v1/";
/// Family string of the EVM exit key.
pub const FAMILY_EVM: &str = "evm";
/// Family string of the Bitcoin exit key.
pub const FAMILY_BITCOIN: &str = "bitcoin";
/// Family string of the Solana exit key.
pub const FAMILY_SOLANA: &str = "solana";
/// Length of an EVM address and of a P2WPKH witness program.
pub const HASH_ADDRESS_LEN: usize = 20;

/// The chain family of an exit key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExitFamily {
    /// EVM chains: a secp256k1 key and its 20-byte address.
    Evm,
    /// Bitcoin, segwit v0: a secp256k1 key and its P2WPKH witness program.
    Bitcoin,
    /// Solana: an Ed25519 key, whose public key is the address.
    Solana,
}

impl ExitFamily {
    /// Every family, in the order of the vector file.
    pub const ALL: [ExitFamily; 3] = [ExitFamily::Evm, ExitFamily::Bitcoin, ExitFamily::Solana];

    /// The family string: [`FAMILY_EVM`], [`FAMILY_BITCOIN`] or
    /// [`FAMILY_SOLANA`].
    pub const fn as_str(self) -> &'static str {
        match self {
            ExitFamily::Evm => FAMILY_EVM,
            ExitFamily::Bitcoin => FAMILY_BITCOIN,
            ExitFamily::Solana => FAMILY_SOLANA,
        }
    }

    /// The family of a family string. Any other string, other case
    /// included, gives `None`.
    pub fn from_name(name: &str) -> Option<ExitFamily> {
        Self::ALL.into_iter().find(|family| family.as_str() == name)
    }

    /// The HKDF info: [`EXIT_INFO_PREFIX`], then the family string.
    pub fn info(self) -> Vec<u8> {
        [EXIT_INFO_PREFIX.as_bytes(), self.as_str().as_bytes()].concat()
    }
}

/// A derived exit key. The secret is zeroized on drop, and `Debug` shows
/// only the family and the address.
pub struct ExitKey {
    family: ExitFamily,
    secret: Zeroizing<[u8; 32]>,
    public_key: Vec<u8>,
    address: Vec<u8>,
}

impl ExitKey {
    /// The family the key is for.
    pub fn family(&self) -> ExitFamily {
        self.family
    }

    /// The secret key in the form wallets import: the 32-byte big-endian
    /// secp256k1 scalar (`evm`, `bitcoin`) or the 32-byte Ed25519 seed
    /// (`solana`). Give it only to the user's own wallet.
    pub fn expose_secret(&self) -> &[u8; 32] {
        &self.secret
    }

    /// The 33-byte compressed SEC1 point (`evm`, `bitcoin`) or the 32-byte
    /// Ed25519 public key (`solana`).
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// The address that enrollment records: the 20-byte EVM address, the
    /// 20-byte P2WPKH witness program, or the 32-byte Ed25519 public key.
    pub fn address(&self) -> &[u8] {
        &self.address
    }
}

impl fmt::Debug for ExitKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ExitKey {{ family: {:?}, address: ", self.family)?;
        for byte in &self.address {
            write!(f, "{byte:02x}")?;
        }
        f.write_str(", secret: [REDACTED] }")
    }
}

/// The user's exit key for `family`: `HKDF-SHA256(IKM = s, salt = root_id,
/// info = EXIT_INFO_PREFIX || family)`, then the family's key rule (see the
/// module documentation). The same `(root_id, s, family)` always gives the
/// same key.
///
/// Refuses (`Internal`) a secp256k1 output that reduces to zero, which
/// happens with probability below 2^-255.
pub fn derive_exit_key(
    root_id: &RootId,
    secret: &ShareSecret,
    family: ExitFamily,
) -> OicResult<ExitKey> {
    let hkdf = Hkdf::<Sha256>::new(Some(root_id.as_bytes()), secret.as_bytes());
    let info = family.info();
    match family {
        ExitFamily::Evm | ExitFamily::Bitcoin => {
            let mut okm = Zeroizing::new([0u8; 64]);
            hkdf.expand(&info, okm.as_mut_slice())
                .map_err(|_| OicError::internal("HKDF refused a 64-byte output"))?;
            let mut scalar = <Scalar as Reduce<WideBytes>>::reduce(&WideBytes::from(*okm));
            if scalar == Scalar::ZERO {
                return Err(OicError::internal("exit key derivation reduced to zero"));
            }
            let point = (ProjectivePoint::GENERATOR * scalar).to_affine();
            let secret = Zeroizing::new(<[u8; 32]>::from(scalar.to_bytes()));
            scalar.zeroize();
            let public_key = point.to_sec1_point(true).as_bytes().to_vec();
            let address = match family {
                ExitFamily::Evm => evm_address(point.to_sec1_point(false).as_bytes()),
                _ => p2wpkh_program(&public_key),
            };
            Ok(ExitKey {
                family,
                secret,
                public_key,
                address: address.to_vec(),
            })
        }
        ExitFamily::Solana => {
            let mut seed = Zeroizing::new([0u8; 32]);
            hkdf.expand(&info, seed.as_mut_slice())
                .map_err(|_| OicError::internal("HKDF refused a 32-byte output"))?;
            let public_key = ed25519_public_key(&seed).to_vec();
            Ok(ExitKey {
                family,
                secret: seed,
                address: public_key.clone(),
                public_key,
            })
        }
    }
}

/// The EVM address of a 65-byte uncompressed SEC1 point: the last 20 bytes
/// of Keccak-256 over its 64 coordinate bytes.
fn evm_address(uncompressed: &[u8]) -> [u8; HASH_ADDRESS_LEN] {
    let digest: [u8; 32] = Keccak256::digest(&uncompressed[1..]).into();
    let mut address = [0u8; HASH_ADDRESS_LEN];
    address.copy_from_slice(&digest[32 - HASH_ADDRESS_LEN..]);
    address
}

/// The P2WPKH witness program of a 33-byte compressed point:
/// RIPEMD-160(SHA-256(point)).
fn p2wpkh_program(compressed: &[u8]) -> [u8; HASH_ADDRESS_LEN] {
    Ripemd160::digest(Sha256::digest(compressed)).into()
}

/// The RFC 8032 public key of an Ed25519 seed: the low 32 bytes of
/// SHA-512(seed), clamped, times the base point.
fn ed25519_public_key(seed: &[u8; 32]) -> [u8; 32] {
    let digest = Zeroizing::new(<[u8; 64]>::from(Sha512::digest(seed)));
    let mut scalar = [0u8; 32];
    scalar.copy_from_slice(&digest[..32]);
    let point = EdwardsPoint::mul_base_clamped(scalar);
    scalar.zeroize();
    point.compress().to_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secp256k1::UserShareKey;
    use k256::elliptic_curve::PrimeField;

    /// Anvil account 0, an EVM wallet with a public private key.
    const EVM_WALLET: &str = "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266";
    /// A Solana wallet address.
    const SOLANA_WALLET: &str = "7EcDhSYGxXyscszYEp35KHN8vvw3svAuLKTzXwCFLtV";
    /// The vectors file that `reference.py` and verifiers outside OIC check.
    const VECTORS_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/exit_keys.json");

    fn evm_root() -> RootId {
        RootId::from_canonical_address(EVM_WALLET).unwrap()
    }

    fn solana_root() -> RootId {
        RootId::from_canonical_address(SOLANA_WALLET).unwrap()
    }

    fn passkey(byte: u8) -> ShareSecret {
        ShareSecret::from_prf_output([byte; 32])
    }

    fn wallet() -> ShareSecret {
        ShareSecret::from_wallet_signatures(&[0x5a; 65], &[0x5a; 65]).unwrap()
    }

    /// protects=the family strings and the HKDF info that verifiers outside OIC derive with;
    /// fails_when=a family string, the info prefix or the info layout changes.
    #[test]
    fn family_strings_are_pinned() {
        assert_eq!(EXIT_INFO_PREFIX, "singularity/exit/v1/");
        assert_eq!(
            ExitFamily::ALL.map(ExitFamily::as_str),
            ["evm", "bitcoin", "solana"]
        );
        assert_eq!(ExitFamily::Evm.info(), b"singularity/exit/v1/evm");
        assert_eq!(ExitFamily::Bitcoin.info(), b"singularity/exit/v1/bitcoin");
        assert_eq!(ExitFamily::Solana.info(), b"singularity/exit/v1/solana");
        for family in ExitFamily::ALL {
            assert_eq!(ExitFamily::from_name(family.as_str()), Some(family));
        }
        for other in ["", "EVM", "btc", "solana "] {
            assert_eq!(ExitFamily::from_name(other), None, "{other:?}");
        }
    }

    /// protects=the three address rules, against answers from outside OIC;
    /// fails_when=the EVM address, the P2WPKH program or the Ed25519 public key rule changes.
    #[test]
    fn address_rules_match_known_answers() {
        let g = ProjectivePoint::GENERATOR.to_affine();
        // The EVM address of private key 1.
        assert_eq!(
            hex::encode(evm_address(g.to_sec1_point(false).as_bytes())),
            "7e5f4552091a69125d5dfcb7b8c2659029395bdf"
        );
        // Anvil account 0: its published private key and address.
        let anvil: [u8; 32] =
            hex::decode("ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80")
                .unwrap()
                .try_into()
                .unwrap();
        let anvil = Option::<Scalar>::from(Scalar::from_repr(anvil.into())).unwrap();
        let anvil = (ProjectivePoint::GENERATOR * anvil).to_affine();
        assert_eq!(
            format!(
                "0x{}",
                hex::encode(evm_address(anvil.to_sec1_point(false).as_bytes()))
            ),
            EVM_WALLET
        );
        // The witness program of BIP173's P2WPKH example
        // bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4, whose key is the generator.
        assert_eq!(
            hex::encode(p2wpkh_program(g.to_sec1_point(true).as_bytes())),
            "751e76e8199196d454941c45d1b3a323f1433bd6"
        );
        // RFC 8032, section 7.1, tests 1 and 2.
        for (seed, public) in [
            (
                "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
                "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            ),
            (
                "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
                "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            ),
        ] {
            let seed: [u8; 32] = hex::decode(seed).unwrap().try_into().unwrap();
            assert_eq!(hex::encode(ed25519_public_key(&seed)), public);
        }
    }

    /// protects=an exit key depends on (root_id, s, family) and on nothing else, each input
    /// gives other keys, and no exit key is the user share;
    /// fails_when=the derivation is not repeatable, an input stops changing the key, or an
    /// exit key equals the user share A_u.
    #[test]
    fn each_input_gives_other_exit_keys() {
        let root = evm_root();
        let s = passkey(0x07);
        let keys = ExitFamily::ALL.map(|family| derive_exit_key(&root, &s, family).unwrap());
        for key in &keys {
            // Anyone with (root_id, s) derives the same key: a phished s
            // gives every exit key.
            let again = derive_exit_key(&root, &passkey(0x07), key.family()).unwrap();
            assert_eq!(again.expose_secret(), key.expose_secret());
            assert_eq!(again.public_key(), key.public_key());
            assert_eq!(again.address(), key.address());
            let rotated = derive_exit_key(&root, &passkey(0x17), key.family()).unwrap();
            assert_ne!(
                rotated.expose_secret(),
                key.expose_secret(),
                "{key:?} after a rotation"
            );
            assert_ne!(rotated.address(), key.address(), "{key:?} after a rotation");
            let elsewhere = derive_exit_key(&solana_root(), &s, key.family()).unwrap();
            assert_ne!(
                elsewhere.expose_secret(),
                key.expose_secret(),
                "{key:?} under another root id"
            );
        }
        // EVM and Bitcoin are both secp256k1 and still take different keys.
        assert_ne!(keys[0].expose_secret(), keys[1].expose_secret());
        assert_ne!(keys[0].public_key(), keys[1].public_key());
        // The user share a_u comes from the same s under another domain.
        let user_point = UserShareKey::derive(&root, &s).unwrap().user_point();
        assert_ne!(keys[0].public_key(), user_point.as_slice());
        assert_ne!(keys[1].public_key(), user_point.as_slice());
        let lengths = keys
            .each_ref()
            .map(|k| (k.family(), k.public_key().len(), k.address().len()));
        assert_eq!(
            lengths,
            [
                (ExitFamily::Evm, 33, 20),
                (ExitFamily::Bitcoin, 33, 20),
                (ExitFamily::Solana, 32, 32)
            ]
        );
        assert_eq!(keys[2].public_key(), keys[2].address());
    }

    /// protects=the secret never prints;
    /// fails_when=Debug shows the secret scalar or the seed.
    #[test]
    fn debug_shows_the_address_and_redacts_the_secret() {
        for family in ExitFamily::ALL {
            let key = derive_exit_key(&evm_root(), &passkey(0x07), family).unwrap();
            let shown = format!("{key:?}");
            assert!(shown.contains("[REDACTED]"), "{shown}");
            assert!(shown.contains(&hex::encode(key.address())), "{shown}");
            assert!(
                !shown.contains(&hex::encode(key.expose_secret())),
                "{shown}"
            );
        }
    }

    /// Every vector: 3 share secrets (one of them a rotation of another),
    /// each with the key of every family and the HKDF output it came from.
    fn exit_key_vectors() -> serde_json::Value {
        let cases = [
            ("evm root, passkey share", evm_root(), passkey(0x07)),
            (
                "evm root, passkey share after a rotation",
                evm_root(),
                passkey(0x17),
            ),
            (
                "solana root, wallet-signature share",
                solana_root(),
                wallet(),
            ),
        ];
        let mut keys = Vec::new();
        for (name, root_id, secret) in &cases {
            for family in ExitFamily::ALL {
                let mut okm = vec![0u8; if family == ExitFamily::Solana { 32 } else { 64 }];
                Hkdf::<Sha256>::new(Some(root_id.as_bytes()), secret.as_bytes())
                    .expand(&family.info(), &mut okm)
                    .unwrap();
                let key = derive_exit_key(root_id, secret, family).unwrap();
                keys.push(serde_json::json!({
                    "name": format!("{name}, {}", family.as_str()),
                    "root_id": root_id.to_hex(),
                    "share_secret": hex::encode(secret.as_bytes()),
                    "family": family.as_str(),
                    "info": String::from_utf8(family.info()).unwrap(),
                    "okm": hex::encode(&okm),
                    "secret": hex::encode(key.expose_secret()),
                    "public_key": hex::encode(key.public_key()),
                    "address": hex::encode(key.address()),
                }));
            }
        }
        serde_json::json!({
            "about": "Exit keys of oic-user-share: okm = HKDF-SHA256(IKM = share_secret, salt = root_id, info = info_prefix || family). evm and bitcoin: secret = int(okm, 64 bytes) mod n, public_key = 33-byte compressed point, address = EVM address or P2WPKH witness program. solana: secret = okm (32-byte Ed25519 seed), public_key = address = RFC 8032 public key. Regenerate with OIC_REGENERATE_VECTORS=1 cargo test -p oic-user-share exit_key_vectors; check independently with reference.py.",
            "info_prefix": EXIT_INFO_PREFIX,
            "families": ExitFamily::ALL.map(ExitFamily::as_str),
            "keys": keys,
        })
    }

    /// protects=the pinned vectors that verifiers outside OIC derive exit addresses against;
    /// fails_when=the KDF inputs, a family string or a key or address rule changes. Set
    /// `OIC_REGENERATE_VECTORS=1` to rewrite the file after a deliberate change.
    #[test]
    fn exit_key_vectors_match_the_pinned_file() {
        let text = serde_json::to_string_pretty(&exit_key_vectors()).unwrap() + "\n";
        if std::env::var("OIC_REGENERATE_VECTORS").as_deref() == Ok("1") {
            std::fs::write(VECTORS_PATH, &text).unwrap();
            return;
        }
        let pinned = std::fs::read_to_string(VECTORS_PATH).unwrap_or_default();
        assert!(pinned == text, "{VECTORS_PATH} is stale; run `OIC_REGENERATE_VECTORS=1 cargo test -p oic-user-share exit_key_vectors` and review the diff");
    }
}
