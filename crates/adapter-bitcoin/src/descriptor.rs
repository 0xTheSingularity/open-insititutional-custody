//! The wallet's output descriptor (BIP-380/381/382) and the change rule
//! that RFC 0001 §11.1 and acceptance case A25 depend on.
//!
//! A wallet enrolled with this adapter is exactly `wpkh(<compressed key>)`
//! (one SegWit v0 key-hash script, [`WalletDescriptor`]) or exactly
//! `rawtr(<x-only output key>)` (one Taproot key-path script,
//! [`TaprootDescriptor`]), derived from the key descriptor's public key;
//! [`Descriptor`] holds either. Build it with [`WalletDescriptor::from_public_key`], print it with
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

use crate::script::{p2tr_script, p2wpkh_script};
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

/// `rawtr(KEY)` (BIP-386) over one 32-byte x-only Taproot **output** key.
///
/// How to use it: the key is the BIP-341 output key itself (a BIP-340
/// threshold provider's key descriptor already holds it, tweaked), so the
/// script is `OP_1 <key>` with no further tweak; that is why the descriptor
/// is `rawtr()`, not `tr()`. Build it with [`TaprootDescriptor::from_output_key`];
/// spends are key-path only, with BIP-341 `SIGHASH_DEFAULT`.
///
/// ```
/// use oic_adapter_bitcoin::descriptor::*;
/// let k = hex::decode("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798").unwrap();
/// let d = TaprootDescriptor::from_output_key(&k).unwrap();
/// assert_eq!(hex::encode(d.script_pubkey()), "512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
/// assert!(d.to_string_with_checksum().starts_with("rawtr(79be667e"));
/// ```
///
/// Verify: `cargo test --locked -p oic-adapter-bitcoin --doc descriptor`
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaprootDescriptor {
    /// The x-only output key (BIP-340 encoding).
    pub output_key: [u8; 32],
}

impl TaprootDescriptor {
    /// Descriptor for a 32-byte x-only key. Fails with `InvalidRequest`
    /// when the bytes are not the x coordinate of a secp256k1 point.
    pub fn from_output_key(key: &[u8]) -> OicResult<TaprootDescriptor> {
        let output_key: [u8; 32] = key.try_into().map_err(|_| OicError::invalid_request("rawtr() requires a 32-byte x-only public key"))?;
        k256::schnorr::VerifyingKey::from_bytes(&output_key).map_err(|_| OicError::invalid_request("x-only key is not on secp256k1"))?;
        Ok(TaprootDescriptor { output_key })
    }

    /// The single scriptPubKey this descriptor produces: `OP_1 <output key>`.
    pub fn script_pubkey(&self) -> Vec<u8> {
        p2tr_script(&self.output_key)
    }

    /// `rawtr(<hex key>)#<checksum>`.
    pub fn to_string_with_checksum(&self) -> String {
        let body = format!("rawtr({})", hex::encode(self.output_key));
        let c = descriptor_checksum(&body).expect("hex and rawtr() are in the descriptor character set");
        format!("{body}#{c}")
    }
}

/// The wallet's descriptor: P2WPKH (ECDSA key) or P2TR key path (BIP-340 key).
///
/// How to use it: [`Descriptor::for_key`] picks the kind from the key's
/// scheme; the adapter then asks it for the script, the descriptor string,
/// and which sighash and witness the inputs use.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Descriptor {
    /// `wpkh(KEY)`.
    Wpkh(WalletDescriptor),
    /// `rawtr(KEY)`.
    Tr(TaprootDescriptor),
}

impl Descriptor {
    /// The descriptor for a key of `scheme`: `wpkh()` for
    /// `EcdsaSecp256k1Sha256dPrehashed` (33-byte compressed key), `rawtr()`
    /// for `SchnorrBip340` (32-byte x-only key). Any other scheme fails with
    /// `UnsupportedCapability`; a bad key with `InvalidRequest`.
    pub fn for_key(scheme: oic_domain_types::SchemeId, key: &[u8]) -> OicResult<Descriptor> {
        match scheme {
            oic_domain_types::SchemeId::EcdsaSecp256k1Sha256dPrehashed => Ok(Descriptor::Wpkh(WalletDescriptor::from_public_key(key)?)),
            oic_domain_types::SchemeId::SchnorrBip340 => Ok(Descriptor::Tr(TaprootDescriptor::from_output_key(key)?)),
            other => Err(OicError::unsupported(format!("Bitcoin adapter does not support key scheme {other:?}"))),
        }
    }

    /// The wallet's only scriptPubKey (inputs and change).
    pub fn script_pubkey(&self) -> Vec<u8> {
        match self {
            Descriptor::Wpkh(d) => d.script_pubkey(),
            Descriptor::Tr(d) => d.script_pubkey(),
        }
    }

    /// The descriptor string with its BIP-380 checksum.
    pub fn to_string_with_checksum(&self) -> String {
        match self {
            Descriptor::Wpkh(d) => d.to_string_with_checksum(),
            Descriptor::Tr(d) => d.to_string_with_checksum(),
        }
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

    #[test]
    fn rawtr_refuses_wrong_lengths_and_non_x_coordinates() {
        assert!(TaprootDescriptor::from_output_key(&[0x02; 33]).is_err());
        // BIP-340 test vector 5: "public key not on the curve".
        let off = hex::decode("eefdea4cdb677750a420fee807eacf21eb9898ae79b9768766e4faa04a2d4a34").unwrap();
        assert!(TaprootDescriptor::from_output_key(&off).is_err());
        // x at or above the field size.
        assert!(TaprootDescriptor::from_output_key(&[0xff; 32]).is_err());
    }
}
