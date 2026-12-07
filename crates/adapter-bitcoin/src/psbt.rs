//! Strict BIP-174 (PSBT version 0) codec: the candidate's
//! `native_unsigned_bytes`.
//!
//! A candidate PSBT may carry only these records; everything else (redeem
//! and witness scripts, Taproot fields, partial signatures, finalized
//! scripts, proprietary or unknown keys, PSBT v2 fields) fails with
//! `UnsupportedCapability`, and a duplicate key fails with
//! `UnverifiableTransaction`:
//!
//! | map | key type | field |
//! |---|---|---|
//! | global | `0x00` | unsigned transaction (empty scriptSigs and witnesses) |
//! | global | `0xfb` | version, must be 0 (optional) |
//! | input | `0x00` | non-witness UTXO (full previous transaction) |
//! | input | `0x01` | witness UTXO (value + script) |
//! | input | `0x03` | sighash type |
//! | input | `0x06` | BIP-32 derivation |
//! | output | `0x02` | BIP-32 derivation |
//!
//! Use [`Psbt::decode`] on untrusted bytes, then compare
//! [`Psbt::encode`] with the input to require the canonical form the builder
//! emits (records in the table's order, derivations sorted by public key).
//! The PSBT is interchange, not evidence: input values and scripts it claims
//! are checked against chain evidence by the verifier (RFC 0001 §11.1).
//!
//! ```
//! use oic_adapter_bitcoin::psbt::*;
//! use oic_adapter_bitcoin::tx::*;
//! let tx = Transaction {
//!     version: 2,
//!     inputs: vec![TxIn { prevout: OutPoint { txid: [9; 32], vout: 0 }, script_sig: vec![], sequence: SEQUENCE_RBF, witness: vec![] }],
//!     outputs: vec![TxOut { value: 500, script_pubkey: vec![0x51, 0x20, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1] }],
//!     lock_time: 0,
//! };
//! let psbt = Psbt::new(tx).unwrap();
//! let bytes = psbt.encode();
//! assert_eq!(&bytes[..5], b"psbt\xff");
//! assert_eq!(Psbt::decode(&bytes).unwrap(), psbt);
//! ```

use crate::tx::{Transaction, TxOut};
use crate::wire::*;
use oic_domain_types::{OicError, OicResult};
use std::collections::BTreeSet;

/// `psbt` followed by `0xff`.
pub const MAGIC: &[u8; 5] = b"psbt\xff";
/// Upper bound on a candidate PSBT's size.
pub const MAX_PSBT_LEN: usize = 400_000;

/// BIP-32 key origin: master fingerprint and derivation path.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct KeySource {
    /// Master key fingerprint.
    pub fingerprint: [u8; 4],
    /// Derivation path from the master key.
    pub path: Vec<u32>,
}

/// One per-input map.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PsbtInput {
    /// Full previous transaction, optional; when present it must match the
    /// outpoint and the `utxo:` evidence.
    pub non_witness_utxo: Option<Transaction>,
    /// Spent output (value and script); required, and must match the `utxo:`
    /// evidence (A26 "misleading input value").
    pub witness_utxo: Option<TxOut>,
    /// Requested sighash type; only absent or `SIGHASH_ALL` is accepted.
    pub sighash_type: Option<u32>,
    /// `(compressed public key, origin)`, sorted by key.
    pub bip32_derivation: Vec<([u8; 33], KeySource)>,
}

/// One per-output map.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PsbtOutput {
    /// `(compressed public key, origin)`, sorted by key. A wallet that sees
    /// its own key here would show the output as change; the adapter never
    /// trusts that label (see [`crate::descriptor`]).
    pub bip32_derivation: Vec<([u8; 33], KeySource)>,
}

/// A version-0 PSBT.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Psbt {
    /// The unsigned transaction (empty script sigs and witnesses).
    pub tx: Transaction,
    /// One map per transaction input, in order.
    pub inputs: Vec<PsbtInput>,
    /// One map per transaction output, in order.
    pub outputs: Vec<PsbtOutput>,
}

fn unsupported_key(map: &str, t: u8) -> OicError {
    OicError::unsupported(format!("PSBT {map} key type 0x{t:02x} is not supported by this profile"))
}

fn read_key_source(v: &[u8]) -> OicResult<KeySource> {
    if v.len() < 4 || !(v.len() - 4).is_multiple_of(4) || v.len() > 4 + 4 * 32 {
        return Err(OicError::unverifiable("BIP-32 derivation value has an invalid length"));
    }
    Ok(KeySource {
        fingerprint: v[..4].try_into().expect("4"),
        path: v[4..].chunks(4).map(|c| u32::from_le_bytes(c.try_into().expect("4"))).collect(),
    })
}

fn key_source_bytes(ks: &KeySource) -> Vec<u8> {
    let mut v = ks.fingerprint.to_vec();
    for p in &ks.path {
        v.extend_from_slice(&p.to_le_bytes());
    }
    v
}

fn write_record(out: &mut Vec<u8>, key_type: u8, key_data: &[u8], value: &[u8]) {
    write_compact_size(out, 1 + key_data.len() as u64);
    out.push(key_type);
    out.extend_from_slice(key_data);
    write_var_bytes(out, value);
}

/// One PSBT map record: `(key type, key data, value)`.
type Record<'a> = (u8, &'a [u8], &'a [u8]);

/// Read one map's records until the `0x00` separator.
fn read_map<'a>(r: &mut Reader<'a>, map: &str) -> OicResult<Vec<Record<'a>>> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    loop {
        let key = r.var_bytes("PSBT key")?;
        if key.is_empty() {
            return Ok(out);
        }
        if !seen.insert(key.to_vec()) {
            return Err(OicError::unverifiable(format!("duplicate key in PSBT {map} map")));
        }
        let value = r.var_bytes("PSBT value")?;
        out.push((key[0], &key[1..], value));
    }
}

fn read_derivation(kd: &[u8], v: &[u8]) -> OicResult<([u8; 33], KeySource)> {
    let pk: [u8; 33] = kd.try_into().map_err(|_| OicError::unverifiable("BIP-32 derivation key must be a 33-byte compressed public key"))?;
    Ok((pk, read_key_source(v)?))
}

fn sorted(v: &[([u8; 33], KeySource)]) -> bool {
    v.windows(2).all(|w| w[0].0 < w[1].0)
}

impl Psbt {
    /// A PSBT with empty maps for `tx`. Fails with `UnverifiableTransaction`
    /// if `tx` carries any scriptSig or witness.
    pub fn new(tx: Transaction) -> OicResult<Psbt> {
        if tx.inputs.iter().any(|i| !i.script_sig.is_empty() || !i.witness.is_empty()) {
            return Err(OicError::unverifiable("PSBT unsigned transaction must have empty scriptSigs and witnesses"));
        }
        let inputs = vec![PsbtInput::default(); tx.inputs.len()];
        let outputs = vec![PsbtOutput::default(); tx.outputs.len()];
        Ok(Psbt { tx, inputs, outputs })
    }

    /// Canonical serialization (records in the module table's order).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        write_record(&mut out, 0x00, &[], &self.tx.encode());
        out.push(0x00);
        for i in &self.inputs {
            if let Some(t) = &i.non_witness_utxo {
                write_record(&mut out, 0x00, &[], &t.encode());
            }
            if let Some(w) = &i.witness_utxo {
                write_record(&mut out, 0x01, &[], &w.encode());
            }
            if let Some(s) = i.sighash_type {
                write_record(&mut out, 0x03, &[], &s.to_le_bytes());
            }
            for (pk, ks) in &i.bip32_derivation {
                write_record(&mut out, 0x06, pk, &key_source_bytes(ks));
            }
            out.push(0x00);
        }
        for o in &self.outputs {
            for (pk, ks) in &o.bip32_derivation {
                write_record(&mut out, 0x02, pk, &key_source_bytes(ks));
            }
            out.push(0x00);
        }
        out
    }

    /// Strictly parse PSBT v0 bytes (see the module docs for what is refused).
    pub fn decode(bytes: &[u8]) -> OicResult<Psbt> {
        if bytes.len() > MAX_PSBT_LEN {
            return Err(OicError::unverifiable(format!("PSBT exceeds {MAX_PSBT_LEN} bytes")));
        }
        let mut r = Reader::new(bytes);
        if r.take(5, "PSBT magic")? != MAGIC {
            return Err(OicError::unverifiable("missing PSBT magic"));
        }
        let mut tx = None;
        for (t, kd, v) in read_map(&mut r, "global")? {
            match (t, kd.is_empty()) {
                (0x00, true) => {
                    let parsed = Transaction::decode(v)?;
                    if parsed.has_witness() || parsed.inputs.iter().any(|i| !i.script_sig.is_empty()) {
                        return Err(OicError::unverifiable("PSBT unsigned transaction carries scriptSig or witness data"));
                    }
                    tx = Some(parsed);
                }
                (0xfb, true) => {
                    if v != [0, 0, 0, 0] {
                        return Err(OicError::unsupported("only PSBT version 0 is supported"));
                    }
                }
                (0x00 | 0xfb, false) => return Err(OicError::unverifiable("PSBT global key carries unexpected key data")),
                _ => return Err(unsupported_key("global", t)),
            }
        }
        let tx = tx.ok_or_else(|| OicError::unverifiable("PSBT has no unsigned transaction"))?;
        let mut inputs = Vec::with_capacity(tx.inputs.len());
        for _ in 0..tx.inputs.len() {
            let mut i = PsbtInput::default();
            for (t, kd, v) in read_map(&mut r, "input")? {
                match t {
                    0x00 | 0x01 | 0x03 if !kd.is_empty() => return Err(OicError::unverifiable("PSBT input key carries unexpected key data")),
                    0x00 => i.non_witness_utxo = Some(Transaction::decode(v)?),
                    0x01 => {
                        let mut wr = Reader::new(v);
                        let o = TxOut::read(&mut wr)?;
                        wr.finish()?;
                        i.witness_utxo = Some(o);
                    }
                    0x03 => {
                        let b: [u8; 4] = v.try_into().map_err(|_| OicError::unverifiable("PSBT sighash type must be 4 bytes"))?;
                        i.sighash_type = Some(u32::from_le_bytes(b));
                    }
                    0x06 => i.bip32_derivation.push(read_derivation(kd, v)?),
                    _ => return Err(unsupported_key("input", t)),
                }
            }
            inputs.push(i);
        }
        let mut outputs = Vec::with_capacity(tx.outputs.len());
        for _ in 0..tx.outputs.len() {
            let mut o = PsbtOutput::default();
            for (t, kd, v) in read_map(&mut r, "output")? {
                match t {
                    0x02 => o.bip32_derivation.push(read_derivation(kd, v)?),
                    _ => return Err(unsupported_key("output", t)),
                }
            }
            outputs.push(o);
        }
        r.finish()?;
        let psbt = Psbt { tx, inputs, outputs };
        if psbt.inputs.iter().any(|i| !sorted(&i.bip32_derivation)) || psbt.outputs.iter().any(|o| !sorted(&o.bip32_derivation)) {
            return Err(OicError::unverifiable("PSBT derivation records are not in canonical order"));
        }
        Ok(psbt)
    }

    /// [`Psbt::decode`], then require that the bytes are exactly the
    /// canonical encoding. This is what the signer-local verifier calls.
    pub fn decode_canonical(bytes: &[u8]) -> OicResult<Psbt> {
        let p = Psbt::decode(bytes)?;
        if p.encode() != bytes {
            return Err(OicError::unverifiable("PSBT bytes are not in canonical form"));
        }
        Ok(p)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tx::*;

    fn sample() -> Psbt {
        let tx = Transaction {
            version: 2,
            inputs: vec![TxIn { prevout: OutPoint { txid: [4; 32], vout: 2 }, script_sig: vec![], sequence: SEQUENCE_RBF, witness: vec![] }],
            outputs: vec![TxOut { value: 10_000, script_pubkey: crate::script::p2wpkh_script(&[5; 20]) }],
            lock_time: 0,
        };
        let mut p = Psbt::new(tx).unwrap();
        p.inputs[0].witness_utxo = Some(TxOut { value: 20_000, script_pubkey: crate::script::p2wpkh_script(&[6; 20]) });
        p.inputs[0].sighash_type = Some(1);
        p.outputs[0].bip32_derivation.push(([2; 33], KeySource { fingerprint: [1, 2, 3, 4], path: vec![0x8000_0054, 1] }));
        p
    }

    #[test]
    fn round_trip_and_rejections() {
        let p = sample();
        let b = p.encode();
        assert_eq!(Psbt::decode_canonical(&b).unwrap(), p);
        // Unknown input key type 0x05 (witness script) is unsupported.
        let mut q = b.clone();
        let sep = b.len() - 1 - (1 + 1 + 33 + 1 + 12) - 1; // index of the input map separator
        assert_eq!(q[sep], 0x00);
        q.splice(sep..sep, [0x01, 0x05, 0x01, 0x51]);
        assert_eq!(Psbt::decode(&q).unwrap_err().code, oic_domain_types::ErrorCode::UnsupportedCapability);
        // Duplicate witness UTXO.
        let mut d = Psbt::new(p.tx.clone()).unwrap().encode();
        let at = d.len() - 2;
        let rec = {
            let mut v = Vec::new();
            write_record(&mut v, 0x01, &[], &TxOut { value: 1, script_pubkey: vec![0x51] }.encode());
            v
        };
        d.splice(at..at, rec.iter().chain(rec.iter()).copied());
        assert_eq!(Psbt::decode(&d).unwrap_err().code, oic_domain_types::ErrorCode::UnverifiableTransaction);
        // Trailing data and truncation.
        let mut t = b.clone();
        t.push(0);
        assert!(Psbt::decode(&t).is_err());
        assert!(Psbt::decode(&b[..b.len() - 1]).is_err());
        assert!(Psbt::decode(b"psbt\xfe\x00").is_err());
    }
}
