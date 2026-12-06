//! Strict BCS (Binary Canonical Serialization) reader and writer.
//!
//! Each adapter carries its own copy of this codec so its pinned
//! verification code (`verifier_build_hash`) depends on nothing outside the
//! crate; the Sui adapter has the same module.
//!
//! Use [`Writer`] to encode fields in declaration order and [`Reader`] to
//! decode them; call [`Reader::finish`] at the end so trailing bytes fail.
//! Sequence lengths and enum tags are ULEB128 and must be minimally encoded
//! and below 2^31, as BCS requires; anything else is
//! `UnverifiableTransaction`.
//!
//! ```
//! use oic_adapter_aptos::bcs::{Reader, Writer};
//! let mut w = Writer::default();
//! w.u64(5);
//! w.bytes(b"ab");
//! let out = w.finish();
//! assert_eq!(out, [5, 0, 0, 0, 0, 0, 0, 0, 2, b'a', b'b']);
//! let mut r = Reader::new(&out);
//! assert_eq!(r.u64().unwrap(), 5);
//! assert_eq!(r.bytes().unwrap(), b"ab");
//! r.finish().unwrap();
//! ```

use oic_domain_types::{OicError, OicResult};

fn bad(what: &str) -> OicError {
    OicError::unverifiable(format!("BCS: {what}"))
}

/// Cursor over BCS bytes.
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    /// Start reading at the beginning of `buf`.
    pub fn new(buf: &'a [u8]) -> Self {
        Reader { buf, pos: 0 }
    }

    /// Bytes consumed so far.
    pub fn position(&self) -> usize {
        self.pos
    }

    /// Take exactly `n` bytes.
    pub fn take(&mut self, n: usize) -> OicResult<&'a [u8]> {
        let end = self.pos.checked_add(n).filter(|e| *e <= self.buf.len()).ok_or_else(|| bad("truncated input"))?;
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    /// One byte.
    pub fn u8(&mut self) -> OicResult<u8> {
        Ok(self.take(1)?[0])
    }

    /// Little-endian u16.
    pub fn u16(&mut self) -> OicResult<u16> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().expect("2 bytes")))
    }

    /// Little-endian u64.
    pub fn u64(&mut self) -> OicResult<u64> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().expect("8 bytes")))
    }

    /// A fixed 32-byte array (no length prefix), such as a Sui address.
    pub fn array32(&mut self) -> OicResult<[u8; 32]> {
        Ok(self.take(32)?.try_into().expect("32 bytes"))
    }

    /// Minimal ULEB128 below 2^31 (lengths and enum tags).
    pub fn uleb(&mut self) -> OicResult<u32> {
        let mut v: u64 = 0;
        for i in 0..5 {
            let b = self.u8()?;
            v |= ((b & 0x7f) as u64) << (7 * i);
            if b & 0x80 == 0 {
                if i > 0 && b == 0 {
                    return Err(bad("non-minimal ULEB128"));
                }
                if v > i32::MAX as u64 {
                    return Err(bad("ULEB128 value exceeds 2^31 - 1"));
                }
                return Ok(v as u32);
            }
        }
        Err(bad("ULEB128 longer than 5 bytes"))
    }

    /// Length-prefixed UTF-8 string.
    pub fn string(&mut self) -> OicResult<String> {
        String::from_utf8(self.bytes()?.to_vec()).map_err(|_| bad("string is not UTF-8"))
    }

    /// Length-prefixed byte vector.
    pub fn bytes(&mut self) -> OicResult<&'a [u8]> {
        let n = self.uleb()? as usize;
        self.take(n)
    }

    /// Fail unless every byte was consumed.
    pub fn finish(self) -> OicResult<()> {
        if self.pos != self.buf.len() {
            return Err(bad("trailing bytes"));
        }
        Ok(())
    }
}

/// BCS encoder; call methods in field order, then [`Writer::finish`].
#[derive(Clone, Debug, Default)]
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    /// One byte.
    pub fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }
    /// Little-endian u16.
    pub fn u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    /// Little-endian u64.
    pub fn u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    /// Raw bytes with no length prefix (fixed arrays).
    pub fn raw(&mut self, v: &[u8]) {
        self.buf.extend_from_slice(v);
    }
    /// ULEB128 length or enum tag.
    pub fn uleb(&mut self, mut v: u32) {
        while v >= 0x80 {
            self.buf.push((v as u8) | 0x80);
            v >>= 7;
        }
        self.buf.push(v as u8);
    }
    /// Length-prefixed bytes.
    pub fn bytes(&mut self, v: &[u8]) {
        self.uleb(v.len() as u32);
        self.raw(v);
    }
    /// Take the encoded bytes.
    pub fn finish(self) -> Vec<u8> {
        self.buf
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uleb_is_minimal_and_bounded() {
        for (v, enc) in [(0u32, vec![0u8]), (127, vec![0x7f]), (128, vec![0x80, 1]), (16384, vec![0x80, 0x80, 1])] {
            let mut w = Writer::default();
            w.uleb(v);
            assert_eq!(w.finish(), enc);
            assert_eq!(Reader::new(&enc).uleb().unwrap(), v);
        }
        assert!(Reader::new(&[0x80, 0x00]).uleb().is_err());
        assert!(Reader::new(&[0xff, 0xff, 0xff, 0xff, 0x0f]).uleb().is_err());
        assert!(Reader::new(&[0x80]).uleb().is_err());
        let r = Reader::new(&[1, 2]);
        assert!(r.finish().is_err());
    }
}
