//! Cosmos account addresses: secp256k1 key hashing and strict bech32.
//!
//! An account address is `RIPEMD160(SHA256(compressed_pubkey))` (20 bytes),
//! shown as bech32 with the chain's human-readable prefix. Use
//! [`account_address`] to derive the bytes from a 33-byte key, [`encode`] to
//! render them and [`decode`] to parse a `to_address` / `from_address`.
//!
//! [`decode`] accepts only the lowercase BIP-173 bech32 form (not bech32m),
//! with the exact expected prefix, a 20- or 32-byte payload, and canonical
//! padding; any other string is rejected rather than normalised.
//!
//! ```
//! use oic_adapter_cosmos::address::{decode, encode};
//! let s = encode("cosmos", &[7u8; 20]);
//! assert_eq!(decode("cosmos", &s).unwrap(), vec![7u8; 20]);
//! assert!(decode("osmo", &s).is_err());
//! assert!(decode("cosmos", &s.to_uppercase()).is_err());
//! ```

use oic_domain_types::{OicError, OicResult};
use ripemd::Ripemd160;
use sha2::{Digest, Sha256};

const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const GEN: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];

/// `RIPEMD160(SHA256(key))` of a 33-byte compressed secp256k1 public key.
pub fn account_address(compressed_key: &[u8]) -> [u8; 20] {
    Ripemd160::digest(Sha256::digest(compressed_key)).into()
}

fn polymod(values: &[u8]) -> u32 {
    let mut chk: u32 = 1;
    for v in values {
        let b = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ (*v as u32);
        for (i, g) in GEN.iter().enumerate() {
            if (b >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

fn hrp_expand(hrp: &str) -> Vec<u8> {
    let mut v: Vec<u8> = hrp.bytes().map(|b| b >> 5).collect();
    v.push(0);
    v.extend(hrp.bytes().map(|b| b & 31));
    v
}

fn convert_bits(data: &[u8], from: u32, to: u32, pad: bool) -> Option<Vec<u8>> {
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let maxv = (1u32 << to) - 1;
    let mut out = Vec::new();
    for v in data {
        let v = *v as u32;
        if v >> from != 0 {
            return None;
        }
        acc = (acc << from) | v;
        bits += from;
        while bits >= to {
            bits -= to;
            out.push(((acc >> bits) & maxv) as u8);
        }
    }
    if pad {
        if bits > 0 {
            out.push(((acc << (to - bits)) & maxv) as u8);
        }
    } else if bits >= from || ((acc << (to - bits)) & maxv) != 0 {
        return None;
    }
    Some(out)
}

/// Render `data` as lowercase bech32 with prefix `hrp`.
pub fn encode(hrp: &str, data: &[u8]) -> String {
    let five = convert_bits(data, 8, 5, true).expect("8-bit input always converts");
    let mut values = hrp_expand(hrp);
    values.extend_from_slice(&five);
    values.extend_from_slice(&[0u8; 6]);
    let pm = polymod(&values) ^ 1;
    let mut s = String::with_capacity(hrp.len() + 1 + five.len() + 6);
    s.push_str(hrp);
    s.push('1');
    for v in &five {
        s.push(CHARSET[*v as usize] as char);
    }
    for i in 0..6 {
        s.push(CHARSET[((pm >> (5 * (5 - i))) & 31) as usize] as char);
    }
    s
}

/// Parse a bech32 account address that must carry prefix `hrp`.
///
/// Returns the 20- or 32-byte payload. Rejects mixed or upper case, a wrong
/// prefix, a bad checksum (including a bech32m checksum), non-canonical
/// padding, and strings longer than 90 characters.
pub fn decode(hrp: &str, s: &str) -> OicResult<Vec<u8>> {
    let bad = |why: &str| OicError::unverifiable(format!("address `{s}` is not a valid `{hrp}` bech32 address: {why}"));
    if s.len() > 90 {
        return Err(bad("longer than 90 characters"));
    }
    if s.bytes().any(|b| b.is_ascii_uppercase() || !(33..=126).contains(&b)) {
        return Err(bad("must be lowercase printable ASCII"));
    }
    let sep = s.rfind('1').ok_or_else(|| bad("no separator"))?;
    if &s[..sep] != hrp {
        return Err(bad("wrong human-readable prefix"));
    }
    let data_part = &s[sep + 1..];
    if data_part.len() < 6 {
        return Err(bad("too short"));
    }
    let mut values = Vec::with_capacity(data_part.len());
    for c in data_part.bytes() {
        let v = CHARSET.iter().position(|x| *x == c).ok_or_else(|| bad("invalid character"))?;
        values.push(v as u8);
    }
    let mut chk = hrp_expand(hrp);
    chk.extend_from_slice(&values);
    if polymod(&chk) != 1 {
        return Err(bad("checksum mismatch"));
    }
    let payload = convert_bits(&values[..values.len() - 6], 5, 8, false).ok_or_else(|| bad("non-canonical padding"))?;
    if payload.len() != 20 && payload.len() != 32 {
        return Err(bad("payload must be 20 or 32 bytes"));
    }
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bip173_and_cosmos_vectors() {
        // Cosmos Hub address of the all-zero 20-byte hash.
        assert_eq!(encode("cosmos", &[0u8; 20]), "cosmos1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqnrql8a");
        assert_eq!(decode("cosmos", "cosmos1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqnrql8a").unwrap(), vec![0u8; 20]);
        // One-character change breaks the checksum.
        assert!(decode("cosmos", "cosmos1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqnrql8b").is_err());
    }
}
