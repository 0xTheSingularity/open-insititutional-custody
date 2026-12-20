//! Strict Solidity ABI reading and writing for the spot decoders.
//!
//! Every decoder in [`crate::spot`] reads arguments with [`Args`] and then
//! re-encodes what it read with [`Enc`]; the input must equal that canonical
//! encoding byte for byte. That one rule refuses trailing bytes (an appended
//! call), dirty padding, non-standard offsets and overlapping tails without
//! a separate check for each.

use crate::address::Address;
use oic_domain_types::{OicError, OicResult};

/// Largest calldata any spot decoder reads; bounds work on hostile input.
pub const MAX_CALLDATA: usize = 16 * 1024;
/// Most elements a dynamic array may hold.
pub const MAX_ARRAY: usize = 8;

/// First four bytes of `data` and the argument bytes after them.
pub fn split_selector(data: &[u8]) -> OicResult<([u8; 4], &[u8])> {
    if data.len() > MAX_CALLDATA {
        return Err(OicError::unverifiable(format!("calldata of {} bytes is above the {MAX_CALLDATA}-byte bound", data.len())));
    }
    if data.len() < 4 {
        return Err(OicError::unsupported(format!("calldata of {} bytes has no 4-byte selector", data.len())));
    }
    Ok((data[..4].try_into().expect("4 bytes"), &data[4..]))
}

/// A bounds-checked view of ABI-encoded arguments (no selector).
#[derive(Clone, Copy)]
pub struct Args<'a>(pub &'a [u8]);

impl<'a> Args<'a> {
    /// Word `i` of the head.
    pub fn word(&self, i: usize) -> OicResult<&'a [u8; 32]> {
        let start = i.checked_mul(32).ok_or_else(|| OicError::unverifiable("ABI offset overflows"))?;
        self.0.get(start..start + 32).map(|w| w.try_into().expect("32 bytes")).ok_or_else(|| OicError::unverifiable("ABI data is shorter than its head"))
    }

    /// Word `i` as an address; high bytes must be zero.
    pub fn address(&self, i: usize) -> OicResult<Address> {
        let w = self.word(i)?;
        if w[..12].iter().any(|b| *b != 0) {
            return Err(OicError::unverifiable("ABI address word has non-zero high bytes"));
        }
        Ok(w[12..].try_into().expect("20 bytes"))
    }

    /// Word `i` as an unsigned integer of at most 128 bits.
    pub fn uint(&self, i: usize) -> OicResult<u128> {
        let w = self.word(i)?;
        if w[..16].iter().any(|b| *b != 0) {
            return Err(OicError::unverifiable("ABI integer exceeds u128"));
        }
        Ok(u128::from_be_bytes(w[16..].try_into().expect("16 bytes")))
    }

    /// Word `i` as an unsigned integer of at most `bits` bits (`bits <= 64`).
    pub fn uint_bits(&self, i: usize, bits: u32) -> OicResult<u64> {
        let v = self.uint(i)?;
        if bits < 128 && v >> bits != 0 {
            return Err(OicError::unverifiable(format!("ABI integer exceeds uint{bits}")));
        }
        u64::try_from(v).map_err(|_| OicError::unverifiable("ABI integer exceeds u64"))
    }

    /// Word `i` as a boolean (0 or 1 only).
    pub fn boolean(&self, i: usize) -> OicResult<bool> {
        match self.uint(i)? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(OicError::unverifiable("ABI bool is not 0 or 1")),
        }
    }

    /// The tail a head offset word `i` points at, relative to this view.
    pub fn tail(&self, i: usize) -> OicResult<Args<'a>> {
        let off = usize::try_from(self.uint(i)?).map_err(|_| OicError::unverifiable("ABI offset too large"))?;
        self.0.get(off..).map(Args).ok_or_else(|| OicError::unverifiable("ABI offset points past the data"))
    }

    /// Dynamic `bytes` whose offset is head word `i`.
    pub fn bytes(&self, i: usize) -> OicResult<&'a [u8]> {
        let t = self.tail(i)?;
        let len = usize::try_from(t.uint(0)?).map_err(|_| OicError::unverifiable("ABI bytes length too large"))?;
        if len > MAX_CALLDATA {
            return Err(OicError::unverifiable("ABI bytes length above bound"));
        }
        t.0.get(32..32 + len).ok_or_else(|| OicError::unverifiable("ABI bytes run past the data"))
    }

    /// Element count and element view of a dynamic array at head word `i`.
    pub fn array(&self, i: usize) -> OicResult<(usize, Args<'a>)> {
        let t = self.tail(i)?;
        let n = usize::try_from(t.uint(0)?).map_err(|_| OicError::unverifiable("ABI array length too large"))?;
        if n > MAX_ARRAY {
            return Err(OicError::unverifiable(format!("ABI array of {n} elements is above the {MAX_ARRAY}-element bound")));
        }
        Ok((n, Args(&t.0[32..])))
    }
}

/// One ABI value for [`Enc`].
#[derive(Clone, Debug)]
pub enum Tok {
    /// A static 32-byte word.
    Word([u8; 32]),
    /// Dynamic `bytes`.
    Bytes(Vec<u8>),
    /// Dynamic array of static words.
    Words(Vec<[u8; 32]>),
    /// Dynamic array of dynamic tuples.
    Tuples(Vec<Vec<Tok>>),
    /// A tuple: inline in the head when every member is static, otherwise
    /// behind an offset.
    Tuple(Vec<Tok>),
    /// Dynamic array of any element type (`T[]`).
    Array(Vec<Tok>),
}

/// Canonical ABI encoder over [`Tok`]s.
pub struct Enc;

impl Enc {
    /// `selector || encode(tokens)`.
    pub fn call(selector: [u8; 4], tokens: &[Tok]) -> Vec<u8> {
        let mut out = selector.to_vec();
        out.extend(Self::tuple(tokens));
        out
    }

    fn is_dynamic(t: &Tok) -> bool {
        match t {
            Tok::Word(_) => false,
            Tok::Tuple(inner) => inner.iter().any(Self::is_dynamic),
            _ => true,
        }
    }

    fn head_size(t: &Tok) -> usize {
        match t {
            Tok::Tuple(inner) if !Self::is_dynamic(t) => inner.iter().map(Self::head_size).sum(),
            _ => 32,
        }
    }

    /// Head/tail encoding of a tuple.
    pub fn tuple(tokens: &[Tok]) -> Vec<u8> {
        let head_len: usize = tokens.iter().map(Self::head_size).sum();
        let mut head = Vec::with_capacity(head_len);
        let mut tail = Vec::new();
        for t in tokens {
            if Self::is_dynamic(t) {
                head.extend(word_u128((head_len + tail.len()) as u128));
                tail.extend(Self::dynamic(t));
            } else {
                match t {
                    Tok::Word(w) => head.extend(w),
                    Tok::Tuple(inner) => head.extend(Self::tuple(inner)),
                    _ => unreachable!("static tokens are words or static tuples"),
                }
            }
        }
        head.extend(tail);
        head
    }

    fn dynamic(t: &Tok) -> Vec<u8> {
        match t {
            Tok::Word(w) => w.to_vec(),
            Tok::Bytes(b) => {
                let mut out = word_u128(b.len() as u128).to_vec();
                out.extend(b);
                out.resize(32 + b.len().div_ceil(32) * 32, 0);
                out
            }
            Tok::Words(ws) => {
                let mut out = word_u128(ws.len() as u128).to_vec();
                ws.iter().for_each(|w| out.extend(w));
                out
            }
            Tok::Tuples(ts) => {
                let mut out = word_u128(ts.len() as u128).to_vec();
                let encoded: Vec<Vec<u8>> = ts.iter().map(|t| Self::tuple(t)).collect();
                let mut off = 32 * ts.len();
                for e in &encoded {
                    out.extend(word_u128(off as u128));
                    off += e.len();
                }
                encoded.iter().for_each(|e| out.extend(e));
                out
            }
            Tok::Tuple(inner) => Self::tuple(inner),
            Tok::Array(items) => {
                let mut out = word_u128(items.len() as u128).to_vec();
                out.extend(Self::tuple(items));
                out
            }
        }
    }
}

/// `v` as a big-endian 32-byte word.
pub fn word_u128(v: u128) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[16..].copy_from_slice(&v.to_be_bytes());
    w
}

/// `a` left-padded to a word.
pub fn word_addr(a: &Address) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(a);
    w
}

/// Refuse `data` unless it equals `canonical`, naming `what`.
pub fn require_canonical(data: &[u8], canonical: &[u8], what: &str) -> OicResult<()> {
    if data != canonical {
        return Err(OicError::unverifiable(format!(
            "{what} calldata is not the canonical ABI encoding of its decoded arguments (extra, reordered or padded bytes)"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_round_trip_and_bounds() {
        let enc = Enc::tuple(&[Tok::Word(word_u128(7)), Tok::Bytes(vec![1, 2, 3])]);
        let a = Args(&enc);
        assert_eq!(a.uint(0).unwrap(), 7);
        assert_eq!(a.bytes(1).unwrap(), &[1, 2, 3]);
        assert!(Args(&enc[..40]).bytes(1).is_err());
        let mut dirty = enc.clone();
        dirty[0] = 1;
        assert!(Args(&dirty).uint(0).is_err());
    }

    #[test]
    fn array_bound_is_enforced() {
        let enc = Enc::tuple(&[Tok::Words(vec![[0; 32]; MAX_ARRAY + 1])]);
        assert!(Args(&enc).array(0).is_err());
    }
}
