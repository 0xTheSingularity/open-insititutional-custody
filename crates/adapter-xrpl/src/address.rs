//! XRPL account ids, classic `r...` addresses, and the registered
//! destination form this adapter uses.
//!
//! * [`account_id`] turns a 33-byte `SigningPubKey` (`0xED || ed25519 key`)
//!   into the 20-byte AccountID: `RIPEMD160(SHA256(key))`.
//! * [`encode_classic`] / [`decode_classic`] convert between an AccountID
//!   and its classic address (version byte `0x00`, 4-byte double-SHA-256
//!   checksum, base58 with the Ripple alphabet). Decoding refuses a bad
//!   checksum, another version byte, or a wrong length.
//! * A `CounterpartyDestination.address` is [`destination_bytes`]: the
//!   20-byte AccountID, followed by the 4-byte big-endian destination tag
//!   when the counterparty assigned one. [`split_destination`] reverses it
//!   and refuses any other length.
//!
//! ```
//! use oic_adapter_xrpl::address::*;
//! // The genesis account of every XRPL network.
//! let id = decode_classic("rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh").unwrap();
//! assert_eq!(encode_classic(&id), "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh");
//! assert!(decode_classic("rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTi").is_err());
//! let d = destination_bytes(&id, Some(42));
//! assert_eq!(split_destination(&d).unwrap(), (id, Some(42)));
//! ```

use oic_domain_types::{OicError, OicResult};
use ripemd::Ripemd160;
use sha2::{Digest, Sha256};

/// `SigningPubKey` prefix marking an Ed25519 key.
pub const ED25519_PREFIX: u8 = 0xED;

/// `0xED || key`, the 33-byte `SigningPubKey` of an Ed25519 account key.
pub fn ed25519_signing_pub_key(key: &[u8; 32]) -> Vec<u8> {
    let mut v = Vec::with_capacity(33);
    v.push(ED25519_PREFIX);
    v.extend_from_slice(key);
    v
}

/// `RIPEMD160(SHA256(signing_pub_key))`.
pub fn account_id(signing_pub_key: &[u8]) -> [u8; 20] {
    Ripemd160::digest(Sha256::digest(signing_pub_key)).into()
}

fn checksum(payload: &[u8]) -> [u8; 4] {
    Sha256::digest(Sha256::digest(payload))[..4].try_into().expect("4 bytes")
}

/// Classic address of a 20-byte AccountID.
pub fn encode_classic(id: &[u8; 20]) -> String {
    let mut v = Vec::with_capacity(25);
    v.push(0x00);
    v.extend_from_slice(id);
    let c = checksum(&v);
    v.extend_from_slice(&c);
    bs58::encode(v).with_alphabet(bs58::Alphabet::RIPPLE).into_string()
}

/// AccountID of a classic address; refuses a bad checksum, version or length.
pub fn decode_classic(s: &str) -> OicResult<[u8; 20]> {
    let v = bs58::decode(s)
        .with_alphabet(bs58::Alphabet::RIPPLE)
        .into_vec()
        .map_err(|_| OicError::invalid_request("XRPL address is not Ripple-alphabet base58"))?;
    if v.len() != 25 || v[0] != 0x00 {
        return Err(OicError::invalid_request("XRPL classic address must be version 0x00 with a 20-byte AccountID"));
    }
    if checksum(&v[..21]) != v[21..] {
        return Err(OicError::invalid_request("XRPL address checksum mismatch"));
    }
    Ok(v[1..21].try_into().expect("20 bytes"))
}

/// Registered destination bytes: AccountID, plus the big-endian tag if any.
pub fn destination_bytes(id: &[u8; 20], tag: Option<u32>) -> Vec<u8> {
    let mut v = id.to_vec();
    if let Some(t) = tag {
        v.extend_from_slice(&t.to_be_bytes());
    }
    v
}

/// Inverse of [`destination_bytes`]; any length other than 20 or 24 fails
/// with `ScopeMismatch`.
pub fn split_destination(b: &[u8]) -> OicResult<([u8; 20], Option<u32>)> {
    match b.len() {
        20 => Ok((b.try_into().expect("20"), None)),
        24 => Ok((b[..20].try_into().expect("20"), Some(u32::from_be_bytes(b[20..].try_into().expect("4"))))),
        n => Err(OicError::scope(format!("XRPL destination must be a 20-byte AccountID or AccountID+tag (24 bytes), got {n}"))),
    }
}

/// `r...` or `r...?dt=<tag>`, for display next to the registered bytes.
pub fn destination_display(b: &[u8]) -> OicResult<String> {
    let (id, tag) = split_destination(b)?;
    Ok(match tag {
        Some(t) => format!("{}?dt={t}", encode_classic(&id)),
        None => encode_classic(&id),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn genesis_account_id_is_known() {
        // The genesis account's AccountID (from the XRPL documentation).
        assert_eq!(hex::encode_upper(decode_classic("rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh").unwrap()), "B5F762798A53D543A014CAF8B297CFF8F2F937E8");
        // ACCOUNT_ZERO.
        assert_eq!(encode_classic(&[0; 20]), "rrrrrrrrrrrrrrrrrrrrrhoLvTp");
    }

    #[test]
    fn destination_lengths_other_than_20_or_24_are_refused() {
        for n in [0, 19, 21, 23, 25] {
            assert!(split_destination(&vec![1; n]).is_err(), "len {n}");
        }
    }
}
