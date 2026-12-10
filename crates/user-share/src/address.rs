//! # Addresses of a secp256k1 key
//!
//! **Not audited; never use with real funds.**
//!
//! The two address rules that the exit keys ([`crate::exit`]) and the
//! account key `X_u` ([`crate::secp256k1::account_key`]) share. Both take the
//! key as a 33-byte compressed SEC1 point and refuse (`InvalidRequest`) any
//! other length, an uncompressed or hybrid encoding, and a point that is not
//! on the curve.
//!
//! | Rule | Address |
//! |---|---|
//! | [`evm_address`] | the last 20 bytes of Keccak-256 over the 64 coordinate bytes of the point |
//! | [`p2wpkh_program`] | the P2WPKH (segwit v0) witness program: RIPEMD-160(SHA-256(33-byte compressed point)) |

use k256::elliptic_curve::sec1::ToSec1Point;
use oic_domain_types::OicResult;
use ripemd::Ripemd160;
use sha2::{Digest, Sha256};
use sha3::Keccak256;

use crate::secp256k1::point_from_bytes;

/// Length of an EVM address and of a P2WPKH witness program.
pub const HASH_ADDRESS_LEN: usize = 20;

/// The EVM address of a secp256k1 key given as a 33-byte compressed SEC1
/// point: the last 20 bytes of Keccak-256 over the 64 bytes `x || y`.
pub fn evm_address(point: &[u8]) -> OicResult<[u8; HASH_ADDRESS_LEN]> {
    let uncompressed = point_from_bytes(point)?.to_affine().to_sec1_point(false);
    let digest: [u8; 32] = Keccak256::digest(&uncompressed.as_bytes()[1..]).into();
    let mut address = [0u8; HASH_ADDRESS_LEN];
    address.copy_from_slice(&digest[32 - HASH_ADDRESS_LEN..]);
    Ok(address)
}

/// The P2WPKH witness program of a secp256k1 key given as a 33-byte
/// compressed SEC1 point: RIPEMD-160(SHA-256(point)).
pub fn p2wpkh_program(point: &[u8]) -> OicResult<[u8; HASH_ADDRESS_LEN]> {
    point_from_bytes(point)?;
    Ok(Ripemd160::digest(Sha256::digest(point)).into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use k256::elliptic_curve::PrimeField;
    use k256::{ProjectivePoint, Scalar};
    use oic_domain_types::ErrorCode;

    fn compressed(scalar: Scalar) -> Vec<u8> {
        (ProjectivePoint::GENERATOR * scalar)
            .to_affine()
            .to_sec1_point(true)
            .as_bytes()
            .to_vec()
    }

    /// protects=the two address rules, against answers from outside OIC;
    /// fails_when=the EVM address or the P2WPKH program rule changes.
    #[test]
    fn address_rules_match_known_answers() {
        let g = compressed(Scalar::ONE);
        // The EVM address of private key 1.
        assert_eq!(
            hex::encode(evm_address(&g).unwrap()),
            "7e5f4552091a69125d5dfcb7b8c2659029395bdf"
        );
        // Anvil account 0: its published private key and address.
        let anvil: [u8; 32] =
            hex::decode("ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80")
                .unwrap()
                .try_into()
                .unwrap();
        let anvil = Option::<Scalar>::from(Scalar::from_repr(anvil.into())).unwrap();
        assert_eq!(
            hex::encode(evm_address(&compressed(anvil)).unwrap()),
            "f39fd6e51aad88f6f4ce6ab8827279cfffb92266"
        );
        // The witness program of BIP173's P2WPKH example
        // bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4, whose key is the generator.
        assert_eq!(
            hex::encode(p2wpkh_program(&g).unwrap()),
            "751e76e8199196d454941c45d1b3a323f1433bd6"
        );
    }

    /// protects=both rules read only a valid 33-byte compressed point;
    /// fails_when=a rule hashes bytes that are not a compressed point on the curve.
    #[test]
    fn address_rules_refuse_what_is_not_a_compressed_point() {
        let g = compressed(Scalar::ONE);
        let uncompressed = (ProjectivePoint::GENERATOR)
            .to_affine()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec();
        let mut off_curve = g.clone();
        off_curve[1..].copy_from_slice(&[0xff; 32]);
        for bad in [
            Vec::new(),
            g[..32].to_vec(),
            uncompressed,
            off_curve,
            vec![0x04; 33],
        ] {
            assert_eq!(
                evm_address(&bad).unwrap_err().code,
                ErrorCode::InvalidRequest
            );
            assert_eq!(
                p2wpkh_program(&bad).unwrap_err().code,
                ErrorCode::InvalidRequest
            );
        }
    }
}
