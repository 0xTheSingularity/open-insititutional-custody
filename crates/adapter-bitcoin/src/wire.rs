//! Bounded byte reader, Bitcoin `CompactSize` integers and the hash functions
//! Bitcoin uses (SHA-256d, HASH160).
//!
//! Use [`Reader`] to parse any untrusted Bitcoin structure: every read checks
//! the remaining length first and fails with `UnverifiableTransaction`
//! instead of panicking, [`Reader::compact_size`] refuses non-minimal
//! encodings, and [`Reader::finish`] refuses trailing bytes. Write with
//! [`write_compact_size`].
//!
//! ```
//! use oic_adapter_bitcoin::wire::{write_compact_size, Reader};
//! let mut out = Vec::new();
//! write_compact_size(&mut out, 300);
//! assert_eq!(out, [0xfd, 0x2c, 0x01]);
//! let mut r = Reader::new(&out);
//! assert_eq!(r.compact_size().unwrap(), 300);
//! r.finish().unwrap();
//! // 5 encoded with the 3-byte form is not minimal and is refused.
//! assert!(Reader::new(&[0xfd, 0x05, 0x00]).compact_size().is_err());
//! ```

use oic_domain_types::{OicError, OicResult};
use ripemd::Ripemd160;
use sha2::{Digest, Sha256};

/// Cursor over untrusted bytes. Construct with [`Reader::new`], read fields
/// in order, then call [`Reader::finish`] to refuse trailing data.
pub struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

fn short(what: &str) -> OicError {
    OicError::unverifiable(format!("truncated Bitcoin encoding while reading {what}"))
}

impl<'a> Reader<'a> {
    /// Start reading `bytes` at offset 0.
    pub fn new(bytes: &'a [u8]) -> Self {
        Reader { bytes, pos: 0 }
    }

    /// Bytes not yet consumed.
    pub fn remaining(&self) -> usize {
        self.bytes.len() - self.pos
    }

    /// Consume exactly `n` bytes or fail with `UnverifiableTransaction`.
    pub fn take(&mut self, n: usize, what: &str) -> OicResult<&'a [u8]> {
        if n > self.remaining() {
            return Err(short(what));
        }
        let s = &self.bytes[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    /// Consume a fixed-size array.
    pub fn array<const N: usize>(&mut self, what: &str) -> OicResult<[u8; N]> {
        Ok(self.take(N, what)?.try_into().expect("length checked"))
    }

    /// Look at the next byte without consuming it.
    pub fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    /// One byte.
    pub fn u8(&mut self, what: &str) -> OicResult<u8> {
        Ok(self.array::<1>(what)?[0])
    }

    /// Little-endian `u32`.
    pub fn u32_le(&mut self, what: &str) -> OicResult<u32> {
        Ok(u32::from_le_bytes(self.array(what)?))
    }

    /// Little-endian `u64`.
    pub fn u64_le(&mut self, what: &str) -> OicResult<u64> {
        Ok(u64::from_le_bytes(self.array(what)?))
    }

    /// Minimal `CompactSize`. Non-minimal forms fail; values that do not fit
    /// `usize` or exceed the remaining input when used as a length are the
    /// caller's to bound (see [`Reader::bounded_count`]).
    pub fn compact_size(&mut self) -> OicResult<u64> {
        let first = self.u8("CompactSize")?;
        let (v, min) = match first {
            0xfd => (u16::from_le_bytes(self.array("CompactSize")?) as u64, 0xfd),
            0xfe => (u32::from_le_bytes(self.array("CompactSize")?) as u64, 0x1_0000),
            0xff => (u64::from_le_bytes(self.array("CompactSize")?), 0x1_0000_0000),
            b => return Ok(b as u64),
        };
        if v < min {
            return Err(OicError::unverifiable("non-minimal CompactSize encoding"));
        }
        Ok(v)
    }

    /// A `CompactSize` count of items that each take at least `min_item_len`
    /// bytes; refuses counts the remaining input cannot hold, so a forged
    /// count cannot trigger a large allocation.
    pub fn bounded_count(&mut self, min_item_len: usize, what: &str) -> OicResult<usize> {
        let n = self.compact_size()?;
        let n = usize::try_from(n).map_err(|_| OicError::unverifiable(format!("{what} count does not fit in memory")))?;
        if n.saturating_mul(min_item_len.max(1)) > self.remaining() {
            return Err(OicError::unverifiable(format!("{what} count {n} exceeds the remaining input")));
        }
        Ok(n)
    }

    /// `CompactSize`-prefixed byte string.
    pub fn var_bytes(&mut self, what: &str) -> OicResult<&'a [u8]> {
        let n = self.bounded_count(1, what)?;
        self.take(n, what)
    }

    /// Refuse unread trailing bytes.
    pub fn finish(&self) -> OicResult<()> {
        if self.remaining() != 0 {
            return Err(OicError::unverifiable(format!("{} trailing bytes after Bitcoin encoding", self.remaining())));
        }
        Ok(())
    }
}

/// Append `n` as a minimal `CompactSize`.
pub fn write_compact_size(out: &mut Vec<u8>, n: u64) {
    match n {
        0..=0xfc => out.push(n as u8),
        0xfd..=0xffff => {
            out.push(0xfd);
            out.extend_from_slice(&(n as u16).to_le_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(0xfe);
            out.extend_from_slice(&(n as u32).to_le_bytes());
        }
        _ => {
            out.push(0xff);
            out.extend_from_slice(&n.to_le_bytes());
        }
    }
}

/// Encoded length of a minimal `CompactSize` for `n`.
pub fn compact_size_len(n: u64) -> u64 {
    match n {
        0..=0xfc => 1,
        0xfd..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

/// Append a `CompactSize`-prefixed byte string.
pub fn write_var_bytes(out: &mut Vec<u8>, b: &[u8]) {
    write_compact_size(out, b.len() as u64);
    out.extend_from_slice(b);
}

/// SHA-256.
pub fn sha256(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

/// BIP-340 tagged hash: `SHA256(SHA256(tag) || SHA256(tag) || msg)`.
pub fn tagged_hash(tag: &[u8], msg: &[u8]) -> [u8; 32] {
    let t = sha256(tag);
    let mut h = Sha256::new();
    h.update(t);
    h.update(t);
    h.update(msg);
    h.finalize().into()
}

/// Double SHA-256, Bitcoin's transaction and sighash hash.
pub fn sha256d(b: &[u8]) -> [u8; 32] {
    sha256(&sha256(b))
}

/// `RIPEMD160(SHA256(b))`, the key hash in P2WPKH/P2PKH scripts.
pub fn hash160(b: &[u8]) -> [u8; 20] {
    Ripemd160::digest(sha256(b)).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_size_boundaries_round_trip() {
        for n in [0u64, 0xfc, 0xfd, 0xffff, 0x1_0000, 0xffff_ffff, 0x1_0000_0000, u64::MAX] {
            let mut out = Vec::new();
            write_compact_size(&mut out, n);
            assert_eq!(out.len() as u64, compact_size_len(n));
            let mut r = Reader::new(&out);
            assert_eq!(r.compact_size().unwrap(), n);
            r.finish().unwrap();
        }
        assert!(Reader::new(&[0xfe, 0xff, 0xff, 0, 0]).compact_size().is_err());
        assert!(Reader::new(&[0xff, 0, 0, 0, 0, 1, 0, 0, 0]).compact_size().unwrap() == 0x1_0000_0000);
        assert!(Reader::new(&[0xff, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0]).compact_size().is_err());
    }

    #[test]
    fn forged_count_is_refused_before_allocation() {
        let mut r = Reader::new(&[0xfe, 0xff, 0xff, 0xff, 0x7f, 0x00]);
        assert!(r.bounded_count(41, "inputs").is_err());
    }

    #[test]
    fn hash160_of_known_key() {
        // BIP-143 native P2WPKH example: pubkey 025476c2...357 hashes to 1d0f172a...b1.
        let pk = hex::decode("025476c2e83188368da1ff3e292e7acafcdb3566bb0ad253f62fc70f07aeee6357").unwrap();
        assert_eq!(hex::encode(hash160(&pk)), "1d0f172a0ecb48aee1be1f2687d2963ae33f71a1");
    }
}
