//! Bitcoin transactions: strict parsing, legacy and BIP-144 (witness)
//! serialization, txid, and the BIP-143 SegWit v0 `SIGHASH_ALL` digest.
//!
//! Parse untrusted bytes with [`Transaction::decode`] (accepts both
//! serializations, refuses trailing bytes, non-minimal sizes, zero inputs or
//! outputs, values above [`MAX_MONEY`], and a witness flag with all-empty
//! witnesses). Re-encode with [`Transaction::encode`]; compare with the input
//! to require canonical bytes. Compute signing digests with
//! [`Transaction::p2wpkh_sighash_all`] (BIP-143, SegWit v0) and
//! [`Transaction::taproot_key_path_sighash_default`] (BIP-341 key path,
//! `SIGHASH_DEFAULT`); no other sighash type is implemented, so no code path
//! can produce an `ANYONECANPAY`, `NONE` or `SINGLE` digest.
//!
//! ```
//! use oic_adapter_bitcoin::tx::*;
//! let tx = Transaction {
//!     version: 2,
//!     inputs: vec![TxIn { prevout: OutPoint { txid: [1; 32], vout: 0 }, script_sig: vec![], sequence: SEQUENCE_RBF, witness: vec![] }],
//!     outputs: vec![TxOut { value: 1_000, script_pubkey: vec![0x00, 0x14, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22] }],
//!     lock_time: 0,
//! };
//! let bytes = tx.encode();
//! assert_eq!(Transaction::decode(&bytes).unwrap(), tx);
//! assert_eq!(txid_display(&tx.txid()).len(), 64);
//! ```

use crate::wire::*;
use oic_domain_types::{OicError, OicResult};

/// 21 million BTC in satoshis; larger output values are invalid.
pub const MAX_MONEY: u64 = 21_000_000 * 100_000_000;
/// Opt-in replace-by-fee sequence (BIP-125) with no relative lock-time.
pub const SEQUENCE_RBF: u32 = 0xffff_fffd;
/// `SIGHASH_ALL`: the only sighash type this adapter signs or accepts for
/// P2WPKH inputs.
pub const SIGHASH_ALL: u32 = 0x01;
/// BIP-341 `SIGHASH_DEFAULT` (`0x00`): commits to the same data as
/// `SIGHASH_ALL` and gives a 64-byte signature. The only type this adapter
/// signs or accepts for P2TR inputs.
pub const SIGHASH_DEFAULT: u32 = 0x00;
/// Upper bound on inputs or outputs a candidate or observed transaction may carry.
pub const MAX_IO: usize = 2_500;

/// Reference to a previous output. `txid` is in internal (hash) byte order;
/// see [`txid_display`] for the reversed hex users and RPCs show.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OutPoint {
    /// Previous transaction id in internal byte order.
    pub txid: [u8; 32],
    /// Output index within that transaction.
    pub vout: u32,
}

impl OutPoint {
    /// `<display txid>:<vout>`, the form used in evidence keys and resources.
    pub fn display(&self) -> String {
        format!("{}:{}", txid_display(&self.txid), self.vout)
    }

    /// True for the null outpoint of a coinbase input.
    pub fn is_null(&self) -> bool {
        self.txid == [0; 32] && self.vout == u32::MAX
    }
}

/// Transaction input; `witness` is empty for unsigned candidates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxIn {
    /// Output being spent.
    pub prevout: OutPoint,
    /// Script sig; empty for the SegWit inputs this adapter builds.
    pub script_sig: Vec<u8>,
    /// Sequence number; the adapter requires [`SEQUENCE_RBF`].
    pub sequence: u32,
    /// Witness stack; `[DER signature || 0x01, compressed public key]` once signed.
    pub witness: Vec<Vec<u8>>,
}

/// Transaction output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxOut {
    /// Value in satoshis, at most [`MAX_MONEY`].
    pub value: u64,
    /// Locking script.
    pub script_pubkey: Vec<u8>,
}

impl TxOut {
    fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.value.to_le_bytes());
        write_var_bytes(out, &self.script_pubkey);
    }

    /// Serialized form (value LE, script with `CompactSize` length).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(9 + self.script_pubkey.len());
        self.encode_into(&mut out);
        out
    }

    /// Parse one serialized output from `r`; refuses values above [`MAX_MONEY`].
    pub fn read(r: &mut Reader<'_>) -> OicResult<TxOut> {
        let value = r.u64_le("output value")?;
        if value > MAX_MONEY {
            return Err(OicError::unverifiable("output value exceeds MAX_MONEY"));
        }
        let script_pubkey = r.var_bytes("output script")?.to_vec();
        Ok(TxOut { value, script_pubkey })
    }
}

/// A Bitcoin transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transaction {
    /// Transaction version.
    pub version: i32,
    /// Inputs, at most [`MAX_IO`].
    pub inputs: Vec<TxIn>,
    /// Outputs, at most [`MAX_IO`].
    pub outputs: Vec<TxOut>,
    /// Lock time.
    pub lock_time: u32,
}

/// Reversed hex of a txid, the form shown by Bitcoin Core and block explorers.
pub fn txid_display(txid: &[u8; 32]) -> String {
    let mut r = *txid;
    r.reverse();
    hex::encode(r)
}

/// Parse a display-order txid (64 hex chars) into internal byte order.
pub fn txid_from_display(s: &str) -> OicResult<[u8; 32]> {
    let v = hex::decode(s).map_err(|_| OicError::invalid_request("Bitcoin txid must be hex"))?;
    let mut a: [u8; 32] = v.try_into().map_err(|_| OicError::invalid_request("Bitcoin txid must be 32 bytes"))?;
    a.reverse();
    Ok(a)
}

impl Transaction {
    /// True when any input carries witness data.
    pub fn has_witness(&self) -> bool {
        self.inputs.iter().any(|i| !i.witness.is_empty())
    }

    /// Strictly parse a transaction in legacy or BIP-144 witness form.
    pub fn decode(bytes: &[u8]) -> OicResult<Transaction> {
        let mut r = Reader::new(bytes);
        let tx = Self::read(&mut r)?;
        r.finish()?;
        Ok(tx)
    }

    /// Parse a transaction from `r` without requiring the input to end.
    pub fn read(r: &mut Reader<'_>) -> OicResult<Transaction> {
        let version = i32::from_le_bytes(r.array("version")?);
        let mut segwit = false;
        if r.peek() == Some(0x00) {
            r.u8("segwit marker")?;
            if r.u8("segwit flag")? != 0x01 {
                return Err(OicError::unverifiable("unknown transaction serialization flag"));
            }
            segwit = true;
        }
        let n_in = r.bounded_count(41, "input")?;
        if n_in == 0 {
            return Err(OicError::unverifiable("transaction has no inputs"));
        }
        if n_in > MAX_IO {
            return Err(OicError::unverifiable(format!("transaction has more than {MAX_IO} inputs")));
        }
        let mut inputs = Vec::with_capacity(n_in);
        for _ in 0..n_in {
            let txid = r.array::<32>("prevout txid")?;
            let vout = r.u32_le("prevout index")?;
            let script_sig = r.var_bytes("scriptSig")?.to_vec();
            let sequence = r.u32_le("sequence")?;
            inputs.push(TxIn { prevout: OutPoint { txid, vout }, script_sig, sequence, witness: vec![] });
        }
        let n_out = r.bounded_count(9, "output")?;
        if n_out == 0 {
            return Err(OicError::unverifiable("transaction has no outputs"));
        }
        if n_out > MAX_IO {
            return Err(OicError::unverifiable(format!("transaction has more than {MAX_IO} outputs")));
        }
        let mut outputs = Vec::with_capacity(n_out);
        for _ in 0..n_out {
            outputs.push(TxOut::read(r)?);
        }
        if segwit {
            for input in inputs.iter_mut() {
                let n = r.bounded_count(1, "witness item")?;
                let mut items = Vec::with_capacity(n);
                for _ in 0..n {
                    items.push(r.var_bytes("witness item")?.to_vec());
                }
                input.witness = items;
            }
            if inputs.iter().all(|i| i.witness.is_empty()) {
                return Err(OicError::unverifiable("witness serialization with no witness data is not canonical"));
            }
        }
        let lock_time = r.u32_le("lock_time")?;
        Ok(Transaction { version, inputs, outputs, lock_time })
    }

    fn encode_base(&self, out: &mut Vec<u8>, with_witness: bool) {
        out.extend_from_slice(&self.version.to_le_bytes());
        if with_witness {
            out.extend_from_slice(&[0x00, 0x01]);
        }
        write_compact_size(out, self.inputs.len() as u64);
        for i in &self.inputs {
            out.extend_from_slice(&i.prevout.txid);
            out.extend_from_slice(&i.prevout.vout.to_le_bytes());
            write_var_bytes(out, &i.script_sig);
            out.extend_from_slice(&i.sequence.to_le_bytes());
        }
        write_compact_size(out, self.outputs.len() as u64);
        for o in &self.outputs {
            o.encode_into(out);
        }
        if with_witness {
            for i in &self.inputs {
                write_compact_size(out, i.witness.len() as u64);
                for item in &i.witness {
                    write_var_bytes(out, item);
                }
            }
        }
        out.extend_from_slice(&self.lock_time.to_le_bytes());
    }

    /// Serialization without witness data (the txid preimage).
    pub fn encode_without_witness(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_base(&mut out, false);
        out
    }

    /// Network serialization: BIP-144 witness form when any witness is present.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_base(&mut out, self.has_witness());
        out
    }

    /// Transaction id in internal byte order.
    pub fn txid(&self) -> [u8; 32] {
        sha256d(&self.encode_without_witness())
    }

    /// The same transaction with every scriptSig and witness removed.
    pub fn stripped(&self) -> Transaction {
        let mut t = self.clone();
        for i in t.inputs.iter_mut() {
            i.script_sig.clear();
            i.witness.clear();
        }
        t
    }

    /// BIP-143 signature digest for input `index` spending a P2WPKH output
    /// with key hash `key_hash` and value `value`, under `SIGHASH_ALL`.
    /// Fails with `InvalidRequest` when `index` is out of range.
    pub fn p2wpkh_sighash_all(&self, index: usize, key_hash: &[u8; 20], value: u64) -> OicResult<[u8; 32]> {
        let input = self.inputs.get(index).ok_or_else(|| OicError::invalid_request("sighash input index out of range"))?;
        let mut prevouts = Vec::with_capacity(36 * self.inputs.len());
        let mut sequences = Vec::with_capacity(4 * self.inputs.len());
        for i in &self.inputs {
            prevouts.extend_from_slice(&i.prevout.txid);
            prevouts.extend_from_slice(&i.prevout.vout.to_le_bytes());
            sequences.extend_from_slice(&i.sequence.to_le_bytes());
        }
        let mut outputs = Vec::new();
        for o in &self.outputs {
            o.encode_into(&mut outputs);
        }
        let mut pre = Vec::with_capacity(4 + 32 + 32 + 36 + 26 + 8 + 4 + 32 + 4 + 4);
        pre.extend_from_slice(&self.version.to_le_bytes());
        pre.extend_from_slice(&sha256d(&prevouts));
        pre.extend_from_slice(&sha256d(&sequences));
        pre.extend_from_slice(&input.prevout.txid);
        pre.extend_from_slice(&input.prevout.vout.to_le_bytes());
        // scriptCode for P2WPKH: OP_DUP OP_HASH160 <20> OP_EQUALVERIFY OP_CHECKSIG.
        pre.extend_from_slice(&[0x19, 0x76, 0xa9, 0x14]);
        pre.extend_from_slice(key_hash);
        pre.extend_from_slice(&[0x88, 0xac]);
        pre.extend_from_slice(&value.to_le_bytes());
        pre.extend_from_slice(&input.sequence.to_le_bytes());
        pre.extend_from_slice(&sha256d(&outputs));
        pre.extend_from_slice(&self.lock_time.to_le_bytes());
        pre.extend_from_slice(&SIGHASH_ALL.to_le_bytes());
        Ok(sha256d(&pre))
    }
}

impl Transaction {
    /// BIP-341 signature message digest for a **key-path** spend of input
    /// `index` under `SIGHASH_DEFAULT`, with no annex:
    /// `hash_TapSighash(0x00 || 0x00 || nVersion || nLockTime || sha_prevouts ||
    /// sha_amounts || sha_scriptpubkeys || sha_sequences || sha_outputs ||
    /// spend_type=0x00 || input_index)`, every `sha_*` a single SHA-256.
    ///
    /// Use: `spent` is the output every input spends, in input order (value
    /// and scriptPubKey from evidence, never from the PSBT alone), because
    /// BIP-341 signs all of them. A BIP-340 signature of the result under the
    /// output key is the whole witness. Fails with `InvalidRequest` when
    /// `index` is out of range or `spent` has the wrong length.
    ///
    /// Verify: `cargo test --locked -p oic-adapter-bitcoin --test taproot p2tr_spend`
    pub fn taproot_key_path_sighash_default(&self, index: usize, spent: &[TxOut]) -> OicResult<[u8; 32]> {
        if index >= self.inputs.len() || spent.len() != self.inputs.len() {
            return Err(OicError::invalid_request("taproot sighash needs one spent output per input and an index in range"));
        }
        let (mut prevouts, mut amounts, mut scripts, mut sequences, mut outputs) = (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
        for (i, o) in self.inputs.iter().zip(spent) {
            prevouts.extend_from_slice(&i.prevout.txid);
            prevouts.extend_from_slice(&i.prevout.vout.to_le_bytes());
            amounts.extend_from_slice(&o.value.to_le_bytes());
            write_var_bytes(&mut scripts, &o.script_pubkey);
            sequences.extend_from_slice(&i.sequence.to_le_bytes());
        }
        for o in &self.outputs {
            o.encode_into(&mut outputs);
        }
        let mut msg = Vec::with_capacity(2 + 8 + 5 * 32 + 5);
        msg.push(0x00); // epoch
        msg.push(SIGHASH_DEFAULT as u8);
        msg.extend_from_slice(&self.version.to_le_bytes());
        msg.extend_from_slice(&self.lock_time.to_le_bytes());
        for part in [&prevouts, &amounts, &scripts, &sequences, &outputs] {
            msg.extend_from_slice(&sha256(part));
        }
        msg.push(0x00); // spend_type: key path, no annex
        msg.extend_from_slice(&(index as u32).to_le_bytes());
        Ok(tagged_hash(b"TapSighash", &msg))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// BIP-143 "Native P2WPKH" example: unsigned transaction, second input,
    /// amount 6 BTC, expected sighash.
    #[test]
    fn bip143_native_p2wpkh_vector() {
        let unsigned = hex::decode(concat!(
            "0100000002fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f0000000000eeffffff",
            "ef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff",
            "02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac",
            "9093510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac11000000"
        ))
        .unwrap();
        let tx = Transaction::decode(&unsigned).unwrap();
        assert_eq!(tx.encode(), unsigned);
        let key_hash: [u8; 20] = hex::decode("1d0f172a0ecb48aee1be1f2687d2963ae33f71a1").unwrap().try_into().unwrap();
        let digest = tx.p2wpkh_sighash_all(1, &key_hash, 600_000_000).unwrap();
        assert_eq!(hex::encode(digest), "c37af31116d1b27caf68aae9e3ac82f1477929014d5b917657d0eb49478cb670");
    }

    #[test]
    fn strict_parsing_refuses_malformed_input() {
        let tx = Transaction {
            version: 2,
            inputs: vec![TxIn { prevout: OutPoint { txid: [3; 32], vout: 1 }, script_sig: vec![], sequence: SEQUENCE_RBF, witness: vec![vec![1, 2]] }],
            outputs: vec![TxOut { value: 5, script_pubkey: vec![0x51] }],
            lock_time: 0,
        };
        let b = tx.encode();
        assert_eq!(Transaction::decode(&b).unwrap(), tx);
        // trailing byte
        let mut t = b.clone();
        t.push(0);
        assert!(Transaction::decode(&t).is_err());
        // truncated
        assert!(Transaction::decode(&b[..b.len() - 1]).is_err());
        // witness form with only empty witnesses
        let mut empty = tx.clone();
        empty.inputs[0].witness.clear();
        let mut forced = Vec::new();
        empty.encode_base(&mut forced, true);
        assert!(Transaction::decode(&forced).is_err());
        // value above MAX_MONEY
        let mut big = tx.clone();
        big.outputs[0].value = MAX_MONEY + 1;
        assert!(Transaction::decode(&big.encode()).is_err());
    }

    #[test]
    fn txid_display_round_trip() {
        let id = [7u8; 32];
        assert_eq!(txid_from_display(&txid_display(&id)).unwrap(), id);
        let mut asym = [0u8; 32];
        asym[0] = 1;
        assert!(txid_display(&asym).ends_with("01"));
    }
}
