//! The wallet's output descriptor (BIP-380/381/382) and the change rule
//! that RFC 0001 §11.1 and acceptance case A25 depend on.
//!
//! A wallet enrolled with this adapter is exactly `wpkh(<compressed key>)`:
//! one SegWit v0 key-hash script derived from the key descriptor's public
//! key. Build it with [`WalletDescriptor::from_public_key`], print it with
//! [`WalletDescriptor::to_string_with_checksum`] (BIP-380 checksum), and ask
//! [`WalletDescriptor::script_pubkey`] for the only script that may receive
//! change. The verifier treats an output as change **only** when its script
//! equals that script; a PSBT label (BIP-32 derivation on an output) never
//! makes an output change, and a label on a foreign script is rejected.
//!
//! ```
//! use oic_adapter_bitcoin::descriptor::*;
//! let pk: [u8; 33] = hex::decode("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798").unwrap().try_into().unwrap();
//! let d = WalletDescriptor::from_public_key(&pk).unwrap();
//! assert_eq!(hex::encode(d.script_pubkey()), "0014751e76e8199196d454941c45d1b3a323f1433bd6");
//! assert!(d.to_string_with_checksum().starts_with("wpkh(0279be66"));
//! assert_eq!(descriptor_checksum("raw(deadbeef)").unwrap(), "89f8spxm"); // BIP-380 example
//! ```

use crate::script::p2wpkh_script;
use crate::wire::hash160;
use k256::PublicKey as K256PublicKey;
use oic_domain_types::{OicError, OicResult};

/// `wpkh(KEY)` over one compressed secp256k1 key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletDescriptor {
    /// The wallet's compressed SEC1 public key.
    pub public_key: [u8; 33],
}

impl WalletDescriptor {
    /// Descriptor for a compressed SEC1 key. Fails with `InvalidRequest`
    /// when the bytes are not a valid compressed point (uncompressed keys
    /// are not allowed in SegWit v0 per BIP-143).
    pub fn from_public_key(pk: &[u8]) -> OicResult<WalletDescriptor> {
        let public_key: [u8; 33] = pk
            .try_into()
            .map_err(|_| OicError::invalid_request("wpkh() requires a 33-byte compressed secp256k1 public key"))?;
        if public_key[0] != 0x02 && public_key[0] != 0x03 {
            return Err(OicError::invalid_request("wpkh() requires a compressed public key"));
        }
        K256PublicKey::from_sec1_bytes(&public_key).map_err(|_| OicError::invalid_request("public key is not on secp256k1"))?;
        Ok(WalletDescriptor { public_key })
    }

    /// HASH160 of the key.
    pub fn key_hash(&self) -> [u8; 20] {
        hash160(&self.public_key)
    }

    /// The single scriptPubKey this descriptor produces.
    pub fn script_pubkey(&self) -> Vec<u8> {
        p2wpkh_script(&self.key_hash())
    }

    /// `wpkh(<hex key>)#<checksum>`.
    pub fn to_string_with_checksum(&self) -> String {
        let body = format!("wpkh({})", hex::encode(self.public_key));
        let c = descriptor_checksum(&body).expect("hex and wpkh() are in the descriptor character set");
        format!("{body}#{c}")
    }
}

/// BIP-380 descriptor checksum of `desc` (without `#`). Fails with
/// `InvalidRequest` on a character outside the descriptor input set.
pub fn descriptor_checksum(desc: &str) -> OicResult<String> {
    const INPUT: &str = "0123456789()[],'/*abcdefgh@:$%{}IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~ijklmnopqrstuvwxyzABCDEFGH`#\"\\ ";
    const CHARS: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    fn poly(mut c: u64, v: u64) -> u64 {
        let c0 = c >> 35;
        c = ((c & 0x7_ffff_ffff) << 5) ^ v;
        for (i, g) in [0xf5dee51989u64, 0xa9fdca3312, 0x1bab10e32d, 0x3706b1677a, 0x644d626ffd].iter().enumerate() {
            if (c0 >> i) & 1 == 1 {
                c ^= g;
            }
        }
        c
    }
    let mut c: u64 = 1;
    let mut cls: u64 = 0;
    let mut clscount = 0;
    for ch in desc.chars() {
        let pos = INPUT.find(ch).ok_or_else(|| OicError::invalid_request("character outside the descriptor set"))? as u64;
        c = poly(c, pos & 31);
        cls = cls * 3 + (pos >> 5);
        clscount += 1;
        if clscount == 3 {
            c = poly(c, cls);
            cls = 0;
            clscount = 0;
        }
    }
    if clscount > 0 {
        c = poly(c, cls);
    }
    for _ in 0..8 {
        c = poly(c, 0);
    }
    c ^= 1;
    Ok((0..8).map(|j| CHARS[((c >> (5 * (7 - j))) & 31) as usize] as char).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_uncompressed_and_off_curve_keys() {
        assert!(WalletDescriptor::from_public_key(&[0x04; 65]).is_err());
        let mut off = [0u8; 33];
        off[0] = 0x02;
        off[1..].copy_from_slice(&[0xff; 32]);
        assert!(WalletDescriptor::from_public_key(&off).is_err());
    }
}
