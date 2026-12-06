//! Minimal strict protobuf (proto3) wire codec for the Cosmos SDK messages
//! this adapter understands.
//!
//! Use [`Writer`] to encode a message field by field in ascending field order,
//! and [`fields`] to split encoded bytes into `(field_number, Field)` pairs.
//! Only wire types 0 (varint) and 2 (length-delimited) are accepted; groups,
//! fixed32 and fixed64 fail with `UnverifiableTransaction`.
//!
//! The codec is deliberately not a general protobuf library. Message decoders
//! in [`crate::tx`] decode, then re-encode with [`Writer`], and reject any
//! input whose bytes differ. That one check rejects unknown fields, fields
//! out of order, repeated singular fields, explicitly encoded default values
//! and non-minimal varints, so every accepted byte string has exactly one
//! meaning.
//!
//! ```
//! use oic_adapter_cosmos::proto::{fields, Field, Writer};
//! let mut w = Writer::default();
//! w.uint64(1, 300);
//! w.string(2, "uatom");
//! let bytes = w.finish();
//! let f = fields(&bytes).unwrap();
//! assert_eq!(f[0], (1, Field::Varint(300)));
//! assert_eq!(f[1], (2, Field::Bytes(b"uatom")));
//! ```

use oic_domain_types::{OicError, OicResult};

/// One decoded protobuf field value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Field<'a> {
    /// Wire type 0.
    Varint(u64),
    /// Wire type 2 (bytes, string, or embedded message).
    Bytes(&'a [u8]),
}

impl<'a> Field<'a> {
    /// The varint value, or an error naming `what` when the field has wire type 2.
    pub fn varint(self, what: &str) -> OicResult<u64> {
        match self {
            Field::Varint(v) => Ok(v),
            Field::Bytes(_) => Err(OicError::unverifiable(format!("{what} must be a varint field"))),
        }
    }

    /// The length-delimited payload, or an error naming `what` for a varint field.
    pub fn bytes(self, what: &str) -> OicResult<&'a [u8]> {
        match self {
            Field::Bytes(b) => Ok(b),
            Field::Varint(_) => Err(OicError::unverifiable(format!("{what} must be a length-delimited field"))),
        }
    }

    /// The payload as UTF-8 text, or an error for invalid UTF-8.
    pub fn string(self, what: &str) -> OicResult<String> {
        let b = self.bytes(what)?;
        String::from_utf8(b.to_vec()).map_err(|_| OicError::unverifiable(format!("{what} is not valid UTF-8")))
    }
}

/// Read one varint at `*pos`, advancing it. At most 10 bytes; the tenth byte
/// may only carry the top bit of a `u64`.
pub fn read_varint(buf: &[u8], pos: &mut usize) -> OicResult<u64> {
    let mut v: u64 = 0;
    for i in 0..10 {
        let b = *buf.get(*pos).ok_or_else(|| OicError::unverifiable("truncated protobuf varint"))?;
        *pos += 1;
        if i == 9 && b > 1 {
            return Err(OicError::unverifiable("protobuf varint overflows u64"));
        }
        v |= ((b & 0x7f) as u64) << (7 * i);
        if b & 0x80 == 0 {
            return Ok(v);
        }
    }
    Err(OicError::unverifiable("protobuf varint longer than 10 bytes"))
}

/// Append the minimal varint encoding of `v` to `out`.
pub fn write_varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

/// Split `buf` into its fields in wire order.
///
/// Fails closed on truncation, field number 0, field numbers above 2^29-1,
/// and wire types other than 0 and 2. It does not check order or
/// duplicates; the message decoders do that by re-encoding.
pub fn fields(buf: &[u8]) -> OicResult<Vec<(u32, Field<'_>)>> {
    let mut pos = 0;
    let mut out = Vec::new();
    while pos < buf.len() {
        let key = read_varint(buf, &mut pos)?;
        let number = key >> 3;
        if number == 0 || number > 0x1fff_ffff {
            return Err(OicError::unverifiable(format!("invalid protobuf field number {number}")));
        }
        let number = number as u32;
        match key & 7 {
            0 => out.push((number, Field::Varint(read_varint(buf, &mut pos)?))),
            2 => {
                let len = read_varint(buf, &mut pos)?;
                let len = usize::try_from(len).map_err(|_| OicError::unverifiable("protobuf length overflows usize"))?;
                let end = pos.checked_add(len).filter(|e| *e <= buf.len()).ok_or_else(|| OicError::unverifiable("truncated protobuf length-delimited field"))?;
                out.push((number, Field::Bytes(&buf[pos..end])));
                pos = end;
            }
            wt => return Err(OicError::unverifiable(format!("unsupported protobuf wire type {wt} in field {number}"))),
        }
    }
    Ok(out)
}

/// Canonical proto3 encoder: call the field methods in ascending field order.
///
/// Scalar methods (`uint64`, `bool`, `string`, `bytes`) omit default values
/// exactly as proto3 does; [`Writer::message`] always writes the field, so an
/// embedded message is present even when empty. Call [`Writer::finish`] to
/// take the bytes.
#[derive(Clone, Debug, Default)]
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    fn key(&mut self, number: u32, wire_type: u8) {
        write_varint(&mut self.buf, ((number as u64) << 3) | wire_type as u64);
    }

    /// Varint field; omitted when `v == 0`.
    pub fn uint64(&mut self, number: u32, v: u64) {
        if v != 0 {
            self.key(number, 0);
            write_varint(&mut self.buf, v);
        }
    }

    /// Bool field; omitted when false.
    pub fn bool(&mut self, number: u32, v: bool) {
        self.uint64(number, v as u64);
    }

    /// Bytes field; omitted when empty.
    pub fn bytes(&mut self, number: u32, v: &[u8]) {
        if !v.is_empty() {
            self.message(number, v);
        }
    }

    /// String field; omitted when empty.
    pub fn string(&mut self, number: u32, v: &str) {
        self.bytes(number, v.as_bytes());
    }

    /// Embedded message or repeated element; always written.
    pub fn message(&mut self, number: u32, encoded: &[u8]) {
        self.key(number, 2);
        write_varint(&mut self.buf, encoded.len() as u64);
        self.buf.extend_from_slice(encoded);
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
    fn varint_vectors_and_strictness() {
        for (v, enc) in [(0u64, vec![0u8]), (1, vec![1]), (127, vec![0x7f]), (128, vec![0x80, 1]), (300, vec![0xac, 2])] {
            let mut out = Vec::new();
            write_varint(&mut out, v);
            assert_eq!(out, enc);
            let mut p = 0;
            assert_eq!(read_varint(&enc, &mut p).unwrap(), v);
        }
        let mut max = Vec::new();
        write_varint(&mut max, u64::MAX);
        assert_eq!(max.len(), 10);
        let mut p = 0;
        assert_eq!(read_varint(&max, &mut p).unwrap(), u64::MAX);
        let mut over = max.clone();
        over[9] = 2;
        assert!(read_varint(&over, &mut 0).is_err());
        assert!(read_varint(&[0x80], &mut 0).is_err());
    }

    #[test]
    fn fields_rejects_other_wire_types_and_truncation() {
        assert!(fields(&[0x0d, 0, 0, 0, 0]).is_err()); // fixed32
        assert!(fields(&[0x09, 0, 0, 0, 0, 0, 0, 0, 0]).is_err()); // fixed64
        assert!(fields(&[0x0a, 5, 1]).is_err()); // truncated bytes
        assert!(fields(&[0x00, 1]).is_err()); // field number 0
    }

    #[test]
    fn writer_omits_defaults_but_keeps_messages() {
        let mut w = Writer::default();
        w.uint64(1, 0);
        w.string(2, "");
        w.bool(3, false);
        w.message(4, &[]);
        assert_eq!(w.finish(), vec![0x22, 0]);
    }
}
