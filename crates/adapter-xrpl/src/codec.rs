//! XRPL canonical binary serialization of the one transaction this adapter
//! supports: a native-XRP `Payment`.
//!
//! Use [`Payment::encode_unsigned`] for the candidate bytes,
//! [`Payment::signing_message`] for the Ed25519 message (`"STX\0"` prefix +
//! unsigned bytes), [`Payment::encode_signed`] once `txn_signature` is set,
//! and [`tx_hash`] for the transaction id rippled reports.
//! [`Payment::decode`] parses untrusted bytes strictly:
//!
//! * fields must appear in canonical order (type code, then field code), each once;
//! * any field outside [`Payment`]'s set (`SendMax`, `Paths`, `Memos`,
//!   `TicketSequence`, `SourceTag`, ...) fails with `UnsupportedCapability`;
//! * an issued-currency (IOU) `Amount` or `Fee` fails with `UnsupportedCapability`;
//! * `TransactionType` must be `Payment` (0), and `Flags`, `Sequence`,
//!   `LastLedgerSequence`, `Amount`, `Fee`, `SigningPubKey`, `Account`,
//!   `Destination` must be present;
//! * the input must re-encode to exactly the same bytes.
//!
//! ```
//! use oic_adapter_xrpl::codec::*;
//! let p = Payment {
//!     network_id: None, flags: 0, sequence: 7, destination_tag: Some(42), last_ledger_sequence: 120,
//!     amount_drops: 1_000_000, fee_drops: 12, signing_pub_key: [0xED; 33].to_vec(), txn_signature: None,
//!     account: [1; 20], destination: [2; 20],
//! };
//! let bytes = p.encode_unsigned();
//! assert_eq!(Payment::decode(&bytes).unwrap(), p);
//! assert_eq!(&p.signing_message()[..4], b"STX\0");
//! // Appending a field this adapter does not support is refused.
//! let mut extra = bytes.clone();
//! extra.extend_from_slice(&[0xF9, 0xE1]); // Memos (STArray 9), empty
//! assert!(Payment::decode(&extra).is_err());
//! ```

use oic_domain_types::{OicError, OicResult};
use sha2::{Digest, Sha512};

/// Prefix of the single-signing message (`HashPrefix::txSign`, `"STX\0"`).
pub const PREFIX_TX_SIGN: [u8; 4] = *b"STX\0";
/// Prefix of the transaction id preimage (`HashPrefix::transactionID`, `"TXN\0"`).
pub const PREFIX_TX_ID: [u8; 4] = *b"TXN\0";
/// Largest native amount, in drops (100 billion XRP).
pub const MAX_DROPS: u64 = 100_000_000_000 * 1_000_000;
/// `TransactionType` value of `Payment`.
pub const TT_PAYMENT: u16 = 0;
/// `tfPartialPayment`; never accepted (partial payments are a separate capability).
pub const TF_PARTIAL_PAYMENT: u32 = 0x0002_0000;

// type codes
const ST_UINT16: u8 = 1;
const ST_UINT32: u8 = 2;
const ST_AMOUNT: u8 = 6;
const ST_BLOB: u8 = 7;
const ST_ACCOUNT: u8 = 8;

/// The fields this codec knows, in canonical order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Field {
    TransactionType,
    NetworkId,
    Flags,
    Sequence,
    DestinationTag,
    LastLedgerSequence,
    Amount,
    Fee,
    SigningPubKey,
    TxnSignature,
    Account,
    Destination,
}

impl Field {
    const ALL: [Field; 12] = [
        Field::TransactionType,
        Field::NetworkId,
        Field::Flags,
        Field::Sequence,
        Field::DestinationTag,
        Field::LastLedgerSequence,
        Field::Amount,
        Field::Fee,
        Field::SigningPubKey,
        Field::TxnSignature,
        Field::Account,
        Field::Destination,
    ];

    fn id(self) -> (u8, u8) {
        match self {
            Field::TransactionType => (ST_UINT16, 2),
            Field::NetworkId => (ST_UINT32, 1),
            Field::Flags => (ST_UINT32, 2),
            Field::Sequence => (ST_UINT32, 4),
            Field::DestinationTag => (ST_UINT32, 14),
            Field::LastLedgerSequence => (ST_UINT32, 27),
            Field::Amount => (ST_AMOUNT, 1),
            Field::Fee => (ST_AMOUNT, 8),
            Field::SigningPubKey => (ST_BLOB, 3),
            Field::TxnSignature => (ST_BLOB, 4),
            Field::Account => (ST_ACCOUNT, 1),
            Field::Destination => (ST_ACCOUNT, 3),
        }
    }

    fn from_id(id: (u8, u8)) -> Option<Field> {
        Field::ALL.into_iter().find(|f| f.id() == id)
    }
}

/// A native-XRP `Payment`. `signing_pub_key` is the 33-byte
/// `0xED || ed25519 key` form; `txn_signature` is `None` in candidate bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Payment {
    /// Present only on networks whose id is above 1024 (rippled rule).
    pub network_id: Option<u32>,
    /// Transaction flags; the adapter requires 0.
    pub flags: u32,
    /// Sender sequence number.
    pub sequence: u32,
    /// Destination tag, if any.
    pub destination_tag: Option<u32>,
    /// Last ledger the payment can be included in; required.
    pub last_ledger_sequence: u32,
    /// Native XRP amount, in drops.
    pub amount_drops: u64,
    /// Transaction cost, in drops.
    pub fee_drops: u64,
    /// `0xED || 32-byte Ed25519 key`.
    pub signing_pub_key: Vec<u8>,
    /// 64-byte Ed25519 signature; `None` in candidate bytes.
    pub txn_signature: Option<Vec<u8>>,
    /// Sender AccountID.
    pub account: [u8; 20],
    /// Recipient AccountID.
    pub destination: [u8; 20],
}

fn write_field_id(out: &mut Vec<u8>, (t, n): (u8, u8)) {
    match (t < 16, n < 16) {
        (true, true) => out.push((t << 4) | n),
        (true, false) => out.extend_from_slice(&[t << 4, n]),
        (false, true) => out.extend_from_slice(&[n, t]),
        (false, false) => out.extend_from_slice(&[0, t, n]),
    }
}

/// Append an XRPL variable-length prefix for `len` bytes (lengths up to 918744).
pub fn write_vl(out: &mut Vec<u8>, len: usize) {
    if len <= 192 {
        out.push(len as u8);
    } else if len <= 12_480 {
        let l = len - 193;
        out.extend_from_slice(&[193 + (l >> 8) as u8, (l & 0xff) as u8]);
    } else {
        let l = len - 12_481;
        out.extend_from_slice(&[241 + (l >> 16) as u8, ((l >> 8) & 0xff) as u8, (l & 0xff) as u8]);
    }
}

/// Native amount encoding: bit 63 clear (XRP), bit 62 set (positive), 62-bit drops.
fn native_amount(drops: u64) -> [u8; 8] {
    (drops | 0x4000_0000_0000_0000).to_be_bytes()
}

impl Payment {
    fn encode(&self, with_signature: bool) -> Vec<u8> {
        let mut out = Vec::with_capacity(160);
        let u32f = |out: &mut Vec<u8>, f: Field, v: u32| {
            write_field_id(out, f.id());
            out.extend_from_slice(&v.to_be_bytes());
        };
        write_field_id(&mut out, Field::TransactionType.id());
        out.extend_from_slice(&TT_PAYMENT.to_be_bytes());
        if let Some(n) = self.network_id {
            u32f(&mut out, Field::NetworkId, n);
        }
        u32f(&mut out, Field::Flags, self.flags);
        u32f(&mut out, Field::Sequence, self.sequence);
        if let Some(t) = self.destination_tag {
            u32f(&mut out, Field::DestinationTag, t);
        }
        u32f(&mut out, Field::LastLedgerSequence, self.last_ledger_sequence);
        write_field_id(&mut out, Field::Amount.id());
        out.extend_from_slice(&native_amount(self.amount_drops));
        write_field_id(&mut out, Field::Fee.id());
        out.extend_from_slice(&native_amount(self.fee_drops));
        write_field_id(&mut out, Field::SigningPubKey.id());
        write_vl(&mut out, self.signing_pub_key.len());
        out.extend_from_slice(&self.signing_pub_key);
        if with_signature {
            if let Some(s) = &self.txn_signature {
                write_field_id(&mut out, Field::TxnSignature.id());
                write_vl(&mut out, s.len());
                out.extend_from_slice(s);
            }
        }
        for (f, a) in [(Field::Account, &self.account), (Field::Destination, &self.destination)] {
            write_field_id(&mut out, f.id());
            write_vl(&mut out, 20);
            out.extend_from_slice(a);
        }
        out
    }

    /// Canonical bytes without `TxnSignature`: the candidate's
    /// `native_unsigned_bytes`.
    pub fn encode_unsigned(&self) -> Vec<u8> {
        self.encode(false)
    }

    /// Canonical bytes including `TxnSignature` (the `tx_blob` to submit).
    pub fn encode_signed(&self) -> Vec<u8> {
        self.encode(true)
    }

    /// The exact message an Ed25519 key signs: `"STX\0" || encode_unsigned()`.
    pub fn signing_message(&self) -> Vec<u8> {
        let mut m = PREFIX_TX_SIGN.to_vec();
        m.extend_from_slice(&self.encode_unsigned());
        m
    }

    /// Strictly parse unsigned or signed `Payment` bytes (see the module docs).
    pub fn decode(bytes: &[u8]) -> OicResult<Payment> {
        let mut r = Cursor { b: bytes, pos: 0 };
        let mut last: Option<Field> = None;
        let mut tt = None;
        let mut p = Payment {
            network_id: None,
            flags: 0,
            sequence: 0,
            destination_tag: None,
            last_ledger_sequence: 0,
            amount_drops: 0,
            fee_drops: 0,
            signing_pub_key: vec![],
            txn_signature: None,
            account: [0; 20],
            destination: [0; 20],
        };
        let mut seen = [false; 12];
        while r.pos < bytes.len() {
            let id = r.field_id()?;
            let field = Field::from_id(id).ok_or_else(|| {
                OicError::unsupported(format!("XRPL field (type {}, field {}) is not supported in a native Payment", id.0, id.1))
            })?;
            if last.is_some_and(|l| l >= field) {
                return Err(OicError::unverifiable("XRPL fields are duplicated or not in canonical order"));
            }
            last = Some(field);
            seen[field as usize] = true;
            match field {
                Field::TransactionType => tt = Some(u16::from_be_bytes(r.array()?)),
                Field::NetworkId => p.network_id = Some(r.u32()?),
                Field::Flags => p.flags = r.u32()?,
                Field::Sequence => p.sequence = r.u32()?,
                Field::DestinationTag => p.destination_tag = Some(r.u32()?),
                Field::LastLedgerSequence => p.last_ledger_sequence = r.u32()?,
                Field::Amount => p.amount_drops = r.native_amount("Amount")?,
                Field::Fee => p.fee_drops = r.native_amount("Fee")?,
                Field::SigningPubKey => p.signing_pub_key = r.vl()?.to_vec(),
                Field::TxnSignature => p.txn_signature = Some(r.vl()?.to_vec()),
                Field::Account => p.account = r.account()?,
                Field::Destination => p.destination = r.account()?,
            }
        }
        if tt != Some(TT_PAYMENT) {
            return Err(OicError::unsupported(format!("XRPL TransactionType {tt:?} is not Payment (0)")));
        }
        for f in [
            Field::Flags,
            Field::Sequence,
            Field::LastLedgerSequence,
            Field::Amount,
            Field::Fee,
            Field::SigningPubKey,
            Field::Account,
            Field::Destination,
        ] {
            if !seen[f as usize] {
                return Err(OicError::unverifiable(format!("XRPL Payment is missing required field {f:?}")));
            }
        }
        let canonical = if p.txn_signature.is_some() { p.encode_signed() } else { p.encode_unsigned() };
        if canonical != bytes {
            return Err(OicError::unverifiable("XRPL Payment bytes are not canonical"));
        }
        Ok(p)
    }
}

/// Transaction id: `SHA-512Half("TXN\0" || signed bytes)`, the 32-byte hash
/// rippled reports (display it with [`tx_hash_display`]).
pub fn tx_hash(signed_bytes: &[u8]) -> [u8; 32] {
    sha512_half(&[&PREFIX_TX_ID, signed_bytes])
}

/// Upper-case hex, the form rippled and explorers print.
pub fn tx_hash_display(h: &[u8; 32]) -> String {
    hex::encode_upper(h)
}

/// Parse a 64-character hex transaction id (either case).
pub fn tx_hash_from_display(s: &str) -> OicResult<[u8; 32]> {
    let v = hex::decode(s).map_err(|_| OicError::invalid_request("XRPL transaction id must be hex"))?;
    v.try_into().map_err(|_| OicError::invalid_request("XRPL transaction id must be 32 bytes"))
}

/// First 32 bytes of SHA-512 over the concatenated parts.
pub fn sha512_half(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha512::new();
    for p in parts {
        h.update(p);
    }
    h.finalize()[..32].try_into().expect("64-byte digest")
}

struct Cursor<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> OicResult<&'a [u8]> {
        if n > self.b.len() - self.pos {
            return Err(OicError::unverifiable("truncated XRPL encoding"));
        }
        let s = &self.b[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }
    fn u8(&mut self) -> OicResult<u8> {
        Ok(self.take(1)?[0])
    }
    fn array<const N: usize>(&mut self) -> OicResult<[u8; N]> {
        Ok(self.take(N)?.try_into().expect("length checked"))
    }
    fn u32(&mut self) -> OicResult<u32> {
        Ok(u32::from_be_bytes(self.array()?))
    }
    fn field_id(&mut self) -> OicResult<(u8, u8)> {
        let b = self.u8()?;
        let (mut t, mut n) = (b >> 4, b & 0x0f);
        if t == 0 {
            t = self.u8()?;
            if t < 16 {
                return Err(OicError::unverifiable("non-canonical XRPL field id"));
            }
        }
        if n == 0 {
            n = self.u8()?;
            if n < 16 {
                return Err(OicError::unverifiable("non-canonical XRPL field id"));
            }
        }
        Ok((t, n))
    }
    fn vl(&mut self) -> OicResult<&'a [u8]> {
        let b1 = self.u8()? as usize;
        let len = match b1 {
            0..=192 => b1,
            193..=240 => 193 + (b1 - 193) * 256 + self.u8()? as usize,
            241..=254 => {
                let b2 = self.u8()? as usize;
                12_481 + (b1 - 241) * 65_536 + b2 * 256 + self.u8()? as usize
            }
            _ => return Err(OicError::unverifiable("invalid XRPL length prefix")),
        };
        self.take(len)
    }
    fn native_amount(&mut self, what: &str) -> OicResult<u64> {
        let first = *self.b.get(self.pos).ok_or_else(|| OicError::unverifiable("truncated XRPL encoding"))?;
        if first & 0x80 != 0 {
            return Err(OicError::unsupported(format!("{what} is an issued-currency amount; only native XRP is supported")));
        }
        let v = u64::from_be_bytes(self.array()?);
        if v & 0x4000_0000_0000_0000 == 0 {
            return Err(OicError::unverifiable(format!("{what} is a negative native amount")));
        }
        let drops = v & 0x3fff_ffff_ffff_ffff;
        if drops > MAX_DROPS {
            return Err(OicError::unverifiable(format!("{what} exceeds the maximum XRP supply")));
        }
        Ok(drops)
    }
    fn account(&mut self) -> OicResult<[u8; 20]> {
        self.vl()?.try_into().map_err(|_| OicError::unverifiable("XRPL AccountID must be 20 bytes"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Payment {
        Payment {
            network_id: Some(21_338),
            flags: 0,
            sequence: 1,
            destination_tag: Some(7),
            last_ledger_sequence: 99,
            amount_drops: 25,
            fee_drops: 10,
            signing_pub_key: vec![0xED; 33],
            txn_signature: Some(vec![9; 64]),
            account: [3; 20],
            destination: [4; 20],
        }
    }

    #[test]
    fn field_ids_and_vl_lengths_match_the_xrpl_rules() {
        let mut o = Vec::new();
        write_field_id(&mut o, (2, 27)); // LastLedgerSequence: high nibble type, next byte field
        write_field_id(&mut o, (8, 1)); // Account
        write_field_id(&mut o, (18, 1)); // type >= 16
        write_field_id(&mut o, (18, 20));
        assert_eq!(o, [0x20, 0x1B, 0x81, 0x01, 0x12, 0x00, 0x12, 0x14]);
        for (len, enc) in [(192usize, vec![0xC0]), (193, vec![0xC1, 0x00]), (12_480, vec![0xF0, 0xFF]), (12_481, vec![0xF1, 0x00, 0x00])] {
            let mut o = Vec::new();
            write_vl(&mut o, len);
            assert_eq!(o, enc, "len {len}");
            let mut buf = o.clone();
            buf.extend(std::iter::repeat_n(0u8, len));
            assert_eq!(Cursor { b: &buf, pos: 0 }.vl().unwrap().len(), len);
        }
    }

    #[test]
    fn signed_and_unsigned_round_trip_and_differ_only_by_signature() {
        let p = sample();
        assert_eq!(Payment::decode(&p.encode_signed()).unwrap(), p);
        let u = Payment { txn_signature: None, ..p.clone() };
        assert_eq!(Payment::decode(&p.encode_unsigned()).unwrap(), u);
        assert_eq!(p.encode_unsigned(), u.encode_signed());
    }

    #[test]
    fn iou_negative_and_oversized_amounts_are_refused() {
        let bytes = sample().encode_unsigned();
        let at = bytes.windows(1).position(|w| w == [0x61]).unwrap() + 1;
        let mut iou = bytes.clone();
        iou[at] |= 0x80;
        assert_eq!(Payment::decode(&iou).unwrap_err().code, oic_domain_types::ErrorCode::UnsupportedCapability);
        let mut neg = bytes.clone();
        neg[at] &= !0x40;
        assert_eq!(Payment::decode(&neg).unwrap_err().code, oic_domain_types::ErrorCode::UnverifiableTransaction);
        let big = Payment { amount_drops: MAX_DROPS + 1, ..sample() };
        assert!(Payment::decode(&big.encode_unsigned()).is_err());
    }

    #[test]
    fn out_of_order_duplicate_and_unknown_fields_are_refused() {
        let bytes = sample().encode_unsigned();
        let mut dup = bytes.clone();
        dup.extend_from_slice(&[0x83, 0x14]);
        dup.extend_from_slice(&[4; 20]);
        assert!(Payment::decode(&dup).is_err());
        // SendMax (Amount, field 9) is a path-payment field.
        let mut sendmax = bytes.clone();
        sendmax.push(0x69);
        sendmax.extend_from_slice(&native_amount(5));
        assert_eq!(Payment::decode(&sendmax).unwrap_err().code, oic_domain_types::ErrorCode::UnsupportedCapability);
        assert!(Payment::decode(&bytes[..bytes.len() - 1]).is_err());
    }
}
