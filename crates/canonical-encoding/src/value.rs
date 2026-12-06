//! Restricted deterministic-CBOR value model and byte-level codec.
//!
//! Profile (a strict subset of RFC 8949 §4.2.1 deterministic encoding):
//!
//! * Major types 0/1 (integers), 2 (bytes), 3 (text), 4 (array), 5 (map) and
//!   the simple values `false`, `true`, `null` only.
//! * Integers use the shortest possible argument encoding. Negative integers
//!   are permitted down to `-2^63`.
//! * No floats, no tags, no indefinite-length items, no undefined, no other
//!   simple values.
//! * Map keys are sorted by the bytewise lexicographic order of their
//!   canonical encodings. Duplicate keys are rejected.
//! * Nesting depth, element count and total size are bounded. Array items
//!   and map pairs count toward [`MAX_ITEMS`]; byte and text payloads are
//!   bounded by the input itself, which is at most [`MAX_TOTAL_LEN`].
//!
//! Decoding rejects anything that does not round-trip to identical bytes.
//!
//! Use [`encode`] and [`decode`] when you need the generic value tree, for
//! example to inspect key order; typed callers use the crate-level
//! `canonical_bytes` and `from_canonical_bytes`. Every refusal is a
//! [`CodecError`].

use std::collections::BTreeMap;
use thiserror::Error;

/// Deepest nesting [`decode`] accepts; deeper input fails with
/// [`CodecError::Depth`].
pub const MAX_DEPTH: usize = 64;
/// Most array items or map pairs in one collection that [`decode`] accepts;
/// more fails with [`CodecError::TooManyItems`]. Byte and text payloads do not
/// count. See `collection_items_and_total_size_stay_bounded`.
pub const MAX_ITEMS: usize = 1 << 16;
/// Largest input [`decode`] accepts; longer input fails with
/// [`CodecError::TooLarge`].
pub const MAX_TOTAL_LEN: usize = 4 * 1024 * 1024;

/// Why [`decode`] refused its input. Offsets are byte positions in the
/// input. The crate-level `from_canonical_bytes` turns these into
/// `InvalidRequest` errors. See `rejects_non_canonical_ints_and_unsorted_maps`.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum CodecError {
    /// The input ended in the middle of an item, or a declared length runs
    /// past the end.
    #[error("unexpected end of input at offset {0}")]
    Eof(usize),
    /// A major type or simple value outside the profile (initial byte, offset).
    #[error("unsupported major type or simple value {0:#x} at offset {1}")]
    Unsupported(u8, usize),
    /// An integer or length not in its shortest encoding.
    #[error("non-canonical integer encoding at offset {0}")]
    NonCanonicalInt(usize),
    /// An indefinite-length item.
    #[error("indefinite-length item at offset {0}")]
    Indefinite(usize),
    /// A floating-point value.
    #[error("floating point value at offset {0}")]
    Float(usize),
    /// A CBOR tag.
    #[error("tag at offset {0}")]
    Tag(usize),
    /// Text that is not valid UTF-8.
    #[error("invalid utf-8 text at offset {0}")]
    Utf8(usize),
    /// Map keys not in bytewise order of their encodings.
    #[error("map keys not in canonical order at offset {0}")]
    KeyOrder(usize),
    /// The same map key twice.
    #[error("duplicate map key at offset {0}")]
    DuplicateKey(usize),
    /// Nesting deeper than [`MAX_DEPTH`].
    #[error("nesting depth exceeds {MAX_DEPTH}")]
    Depth,
    /// A collection with more than [`MAX_ITEMS`] entries.
    #[error("collection size exceeds {MAX_ITEMS}")]
    TooManyItems,
    /// Input longer than [`MAX_TOTAL_LEN`].
    #[error("input exceeds {MAX_TOTAL_LEN} bytes")]
    TooLarge,
    /// Bytes left over after one complete value.
    #[error("trailing bytes after value at offset {0}")]
    Trailing(usize),
    /// A negative integer below `-2^63`.
    #[error("integer out of supported range at offset {0}")]
    IntRange(usize),
}

/// Map keys are canonical encodings; ordering a `BTreeMap<Vec<u8>, Value>` by
/// key bytes therefore *is* the deterministic map order.
///
/// One decoded canonical item. Build maps with [`map_insert`] so the key
/// bytes stay consistent with the key value; [`encode`] writes a value and
/// [`decode`] reads one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    /// A non-negative integer (major type 0).
    Unsigned(u64),
    /// Stored as the non-negative magnitude minus one (CBOR major type 1 semantics): value = -1 - n.
    Negative(u64),
    /// A byte string (major type 2).
    Bytes(Vec<u8>),
    /// A UTF-8 text string (major type 3).
    Text(String),
    /// An array (major type 4).
    Array(Vec<Value>),
    /// A map (major type 5), keyed by each key's canonical encoding.
    Map(BTreeMap<Vec<u8>, (Value, Value)>),
    /// `true` or `false`.
    Bool(bool),
    /// `null`; also how `Option::None` serializes.
    Null,
}

impl Value {
    /// A [`Value::Text`] holding a copy of `s`.
    pub fn text(s: &str) -> Value {
        Value::Text(s.to_string())
    }

    /// The integer this value holds, for [`Value::Unsigned`] and
    /// [`Value::Negative`]; `None` for every other variant.
    pub fn as_i128(&self) -> Option<i128> {
        match self {
            Value::Unsigned(u) => Some(*u as i128),
            Value::Negative(n) => Some(-1 - (*n as i128)),
            _ => None,
        }
    }
}

fn write_head(out: &mut Vec<u8>, major: u8, arg: u64) {
    let mt = major << 5;
    if arg < 24 {
        out.push(mt | arg as u8);
    } else if arg <= 0xff {
        out.push(mt | 24);
        out.push(arg as u8);
    } else if arg <= 0xffff {
        out.push(mt | 25);
        out.extend_from_slice(&(arg as u16).to_be_bytes());
    } else if arg <= 0xffff_ffff {
        out.push(mt | 26);
        out.extend_from_slice(&(arg as u32).to_be_bytes());
    } else {
        out.push(mt | 27);
        out.extend_from_slice(&arg.to_be_bytes());
    }
}

/// Append the canonical encoding of `v` to `out`. Never fails; the caller
/// must build maps with [`map_insert`] so keys are consistent.
pub fn encode_into(v: &Value, out: &mut Vec<u8>) {
    match v {
        Value::Unsigned(u) => write_head(out, 0, *u),
        Value::Negative(n) => write_head(out, 1, *n),
        Value::Bytes(b) => {
            write_head(out, 2, b.len() as u64);
            out.extend_from_slice(b);
        }
        Value::Text(s) => {
            write_head(out, 3, s.len() as u64);
            out.extend_from_slice(s.as_bytes());
        }
        Value::Array(a) => {
            write_head(out, 4, a.len() as u64);
            for x in a {
                encode_into(x, out);
            }
        }
        Value::Map(m) => {
            write_head(out, 5, m.len() as u64);
            for (kbytes, (_k, val)) in m {
                out.extend_from_slice(kbytes);
                encode_into(val, out);
            }
        }
        Value::Bool(false) => out.push(0xf4),
        Value::Bool(true) => out.push(0xf5),
        Value::Null => out.push(0xf6),
    }
}

/// The canonical encoding of `v` as a new buffer. See [`encode_into`].
pub fn encode(v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    encode_into(v, &mut out);
    out
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
    items: usize,
}

impl<'a> Reader<'a> {
    fn byte(&mut self) -> Result<u8, CodecError> {
        let b = *self.buf.get(self.pos).ok_or(CodecError::Eof(self.pos))?;
        self.pos += 1;
        Ok(b)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], CodecError> {
        let end = self.pos.checked_add(n).ok_or(CodecError::Eof(self.pos))?;
        let s = self.buf.get(self.pos..end).ok_or(CodecError::Eof(self.pos))?;
        self.pos = end;
        Ok(s)
    }

    fn arg(&mut self, info: u8, at: usize) -> Result<u64, CodecError> {
        match info {
            0..=23 => Ok(info as u64),
            24 => {
                let v = self.byte()? as u64;
                if v < 24 {
                    return Err(CodecError::NonCanonicalInt(at));
                }
                Ok(v)
            }
            25 => {
                let v = u16::from_be_bytes(self.take(2)?.try_into().unwrap()) as u64;
                if v <= 0xff {
                    return Err(CodecError::NonCanonicalInt(at));
                }
                Ok(v)
            }
            26 => {
                let v = u32::from_be_bytes(self.take(4)?.try_into().unwrap()) as u64;
                if v <= 0xffff {
                    return Err(CodecError::NonCanonicalInt(at));
                }
                Ok(v)
            }
            27 => {
                let v = u64::from_be_bytes(self.take(8)?.try_into().unwrap());
                if v <= 0xffff_ffff {
                    return Err(CodecError::NonCanonicalInt(at));
                }
                Ok(v)
            }
            31 => Err(CodecError::Indefinite(at)),
            _ => Err(CodecError::Unsupported(info, at)),
        }
    }

    fn count(&mut self, n: u64) -> Result<usize, CodecError> {
        let n = usize::try_from(n).map_err(|_| CodecError::TooManyItems)?;
        self.items = self.items.checked_add(n).ok_or(CodecError::TooManyItems)?;
        if self.items > MAX_ITEMS {
            return Err(CodecError::TooManyItems);
        }
        Ok(n)
    }

    fn value(&mut self, depth: usize) -> Result<Value, CodecError> {
        if depth > MAX_DEPTH {
            return Err(CodecError::Depth);
        }
        let at = self.pos;
        let ib = self.byte()?;
        let major = ib >> 5;
        let info = ib & 0x1f;
        match major {
            0 => Ok(Value::Unsigned(self.arg(info, at)?)),
            1 => {
                let n = self.arg(info, at)?;
                if n > (i64::MAX as u64) {
                    return Err(CodecError::IntRange(at));
                }
                Ok(Value::Negative(n))
            }
            // A payload length is checked against the remaining input by `take`;
            // charging it to MAX_ITEMS would cap documents near 64 KiB.
            2 => {
                let n = self.arg(info, at)?;
                let n = usize::try_from(n).map_err(|_| CodecError::Eof(self.pos))?;
                Ok(Value::Bytes(self.take(n)?.to_vec()))
            }
            3 => {
                let n = self.arg(info, at)?;
                let n = usize::try_from(n).map_err(|_| CodecError::Eof(self.pos))?;
                let s = std::str::from_utf8(self.take(n)?).map_err(|_| CodecError::Utf8(at))?;
                Ok(Value::Text(s.to_string()))
            }
            4 => {
                let n = self.arg(info, at)?;
                let n = self.count(n)?;
                let mut items = Vec::with_capacity(n.min(1024));
                for _ in 0..n {
                    items.push(self.value(depth + 1)?);
                }
                Ok(Value::Array(items))
            }
            5 => {
                let n = self.arg(info, at)?;
                let n = self.count(n)?;
                let mut map = BTreeMap::new();
                // Compare each key against the previous one by its byte range in
                // the input buffer, not an owned copy. A nested map therefore
                // never holds a second set of key encodings while decoding, and
                // the owned key is materialized only once the order check passes.
                let mut last_key: Option<std::ops::Range<usize>> = None;
                for _ in 0..n {
                    let kstart = self.pos;
                    let key = self.value(depth + 1)?;
                    let krange = kstart..self.pos;
                    if let Some(prev) = &last_key {
                        match self.buf[prev.clone()].cmp(&self.buf[krange.clone()]) {
                            std::cmp::Ordering::Less => {}
                            std::cmp::Ordering::Equal => return Err(CodecError::DuplicateKey(kstart)),
                            std::cmp::Ordering::Greater => return Err(CodecError::KeyOrder(kstart)),
                        }
                    }
                    let val = self.value(depth + 1)?;
                    last_key = Some(krange.clone());
                    map.insert(self.buf[krange].to_vec(), (key, val));
                }
                Ok(Value::Map(map))
            }
            6 => Err(CodecError::Tag(at)),
            7 => match info {
                20 => Ok(Value::Bool(false)),
                21 => Ok(Value::Bool(true)),
                22 => Ok(Value::Null),
                25 | 26 | 27 => Err(CodecError::Float(at)),
                31 => Err(CodecError::Indefinite(at)),
                _ => Err(CodecError::Unsupported(ib, at)),
            },
            _ => unreachable!(),
        }
    }
}

/// Strictly decode one canonical value. Rejects every deviation from the
/// profile and any trailing bytes.
///
/// Returns the matching [`CodecError`]. It never panics on arbitrary input
/// (property test `arbitrary_bytes_never_panic`) and never allocates for a
/// declared length beyond the input.
pub fn decode(buf: &[u8]) -> Result<Value, CodecError> {
    if buf.len() > MAX_TOTAL_LEN {
        return Err(CodecError::TooLarge);
    }
    let mut r = Reader { buf, pos: 0, items: 0 };
    let v = r.value(0)?;
    if r.pos != buf.len() {
        return Err(CodecError::Trailing(r.pos));
    }
    debug_assert_eq!(encode(&v), buf, "strict decoder accepted non-canonical bytes");
    Ok(v)
}

/// Insert into a canonical map by encoding the key.
///
/// Returns `false` and leaves the map unchanged when the key is already
/// present, so a caller can report a duplicate instead of overwriting.
pub fn map_insert(map: &mut BTreeMap<Vec<u8>, (Value, Value)>, key: Value, val: Value) -> bool {
    let kb = encode(&key);
    if map.contains_key(&kb) {
        return false;
    }
    map.insert(kb, (key, val));
    true
}
