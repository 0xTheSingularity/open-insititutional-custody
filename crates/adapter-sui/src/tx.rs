//! Sui `TransactionData` (V1, programmable) with a strict BCS codec.
//!
//! Use [`TransactionData::decode`] on a candidate's `native_unsigned_bytes`
//! and [`TransactionData::encode`] to build one. Decoding rejects every
//! variant this release does not support, naming it, with
//! `UnsupportedCapability`: transaction kinds other than programmable,
//! shared, receiving and funds-withdrawal inputs, `MoveCall`, `Publish`,
//! `Upgrade`, `MakeMoveVector`, and `ValidDuring`/`Validity` expirations.
//! It also requires `decode(x)?.encode() == x`.
//!
//! [`signing_digest`] is what the account key signs:
//! `BLAKE2b-256([0, 0, 0] || bcs(TransactionData))` (intent scope
//! TransactionData, version 0, app Sui). [`transaction_digest`] is the
//! transaction id: `BLAKE2b-256("TransactionData::" || bcs(TransactionData))`.
//!
//! ```
//! use oic_adapter_sui::tx::*;
//! let tx = TransactionData {
//!     inputs: vec![CallArg::Pure(5u64.to_le_bytes().to_vec()), CallArg::Pure(vec![2; 32])],
//!     commands: vec![
//!         Command::SplitCoins { coin: Argument::Gas, amounts: vec![Argument::Input(0)] },
//!         Command::TransferObjects { objects: vec![Argument::Result(0)], address: Argument::Input(1) },
//!     ],
//!     sender: [1; 32],
//!     gas: GasPayment { objects: vec![ObjectRef { object_id: [3; 32], version: 9, digest: [4; 32] }], owner: [1; 32], price: 1000, budget: 5_000_000 },
//!     expiration: Expiration::Epoch(10),
//! };
//! assert_eq!(TransactionData::decode(&tx.encode()).unwrap(), tx);
//! ```

use crate::bcs::{Reader, Writer};
use blake2::{digest::consts::U32, Blake2b, Digest};
use oic_domain_types::{OicError, OicResult};

type Blake2b256 = Blake2b<U32>;

/// Intent prefix for transaction data: scope 0, version 0, app id 0 (Sui).
pub const INTENT_TRANSACTION_DATA: [u8; 3] = [0, 0, 0];

/// `BLAKE2b-256` of the concatenation of `parts`.
pub fn blake2b256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Blake2b256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// A reference to an owned or immutable object at one version.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ObjectRef {
    /// Object id.
    pub object_id: [u8; 32],
    /// Object version the transaction spends.
    pub version: u64,
    /// Object digest at that version.
    pub digest: [u8; 32],
}

impl ObjectRef {
    fn encode(&self, w: &mut Writer) {
        w.raw(&self.object_id);
        w.u64(self.version);
        w.bytes(&self.digest);
    }
    fn decode(r: &mut Reader<'_>) -> OicResult<Self> {
        let object_id = r.array32()?;
        let version = r.u64()?;
        let digest: [u8; 32] = r.bytes()?.try_into().map_err(|_| OicError::unverifiable("object digest must be 32 bytes"))?;
        Ok(ObjectRef { object_id, version, digest })
    }
}

/// Programmable-transaction input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CallArg {
    /// BCS-encoded Move primitive value.
    Pure(Vec<u8>),
    /// An address-owned or immutable object.
    ImmOrOwned(ObjectRef),
}

/// Command argument.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Argument {
    /// The gas coin.
    Gas,
    /// Input number `n`.
    Input(u16),
    /// The result of command number `n`.
    Result(u16),
    /// Element `m` of the result of command `n`.
    NestedResult(u16, u16),
}

impl Argument {
    fn encode(&self, w: &mut Writer) {
        match self {
            Argument::Gas => w.uleb(0),
            Argument::Input(i) => {
                w.uleb(1);
                w.u16(*i)
            }
            Argument::Result(i) => {
                w.uleb(2);
                w.u16(*i)
            }
            Argument::NestedResult(i, j) => {
                w.uleb(3);
                w.u16(*i);
                w.u16(*j)
            }
        }
    }
    fn decode(r: &mut Reader<'_>) -> OicResult<Self> {
        Ok(match r.uleb()? {
            0 => Argument::Gas,
            1 => Argument::Input(r.u16()?),
            2 => Argument::Result(r.u16()?),
            3 => Argument::NestedResult(r.u16()?, r.u16()?),
            t => return Err(OicError::unverifiable(format!("unknown Argument tag {t}"))),
        })
    }
}

fn encode_args(w: &mut Writer, args: &[Argument]) {
    w.uleb(args.len() as u32);
    for a in args {
        a.encode(w);
    }
}

fn decode_args(r: &mut Reader<'_>) -> OicResult<Vec<Argument>> {
    let n = r.uleb()?;
    (0..n).map(|_| Argument::decode(r)).collect()
}

/// The programmable-transaction commands this release decodes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    /// Transfer `objects` to `address`.
    TransferObjects { objects: Vec<Argument>, address: Argument },
    /// Split `amounts` off `coin`, producing new coins.
    SplitCoins { coin: Argument, amounts: Vec<Argument> },
    /// Merge `sources` into `destination`; decoded but refused by the adapter.
    MergeCoins { destination: Argument, sources: Vec<Argument> },
}

/// Gas payment: coins, their owner, price per unit and total budget (MIST).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GasPayment {
    /// Gas coins, owned by the sender.
    pub objects: Vec<ObjectRef>,
    /// Gas owner; must equal the sender.
    pub owner: [u8; 32],
    /// Gas price, MIST per unit.
    pub price: u64,
    /// Gas budget, MIST.
    pub budget: u64,
}

/// Transaction expiration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Expiration {
    /// No expiration; refused, because the adapter needs a bound for invalidation.
    None,
    /// Valid while the current epoch is at most this one.
    Epoch(u64),
}

/// `TransactionData::V1` with a `ProgrammableTransaction` kind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransactionData {
    /// Programmable-transaction inputs.
    pub inputs: Vec<CallArg>,
    /// Commands; the adapter accepts exactly `SplitCoins` then
    /// `TransferObjects`.
    pub commands: Vec<Command>,
    /// Sender address.
    pub sender: [u8; 32],
    /// Gas payment.
    pub gas: GasPayment,
    /// Expiration; must be `Epoch`.
    pub expiration: Expiration,
}

impl TransactionData {
    /// BCS encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.uleb(0); // TransactionData::V1
        w.uleb(0); // TransactionKind::ProgrammableTransaction
        w.uleb(self.inputs.len() as u32);
        for i in &self.inputs {
            match i {
                CallArg::Pure(v) => {
                    w.uleb(0);
                    w.bytes(v)
                }
                CallArg::ImmOrOwned(o) => {
                    w.uleb(1); // CallArg::Object
                    w.uleb(0); // ObjectArg::ImmOrOwnedObject
                    o.encode(&mut w)
                }
            }
        }
        w.uleb(self.commands.len() as u32);
        for c in &self.commands {
            match c {
                Command::TransferObjects { objects, address } => {
                    w.uleb(1);
                    encode_args(&mut w, objects);
                    address.encode(&mut w)
                }
                Command::SplitCoins { coin, amounts } => {
                    w.uleb(2);
                    coin.encode(&mut w);
                    encode_args(&mut w, amounts)
                }
                Command::MergeCoins { destination, sources } => {
                    w.uleb(3);
                    destination.encode(&mut w);
                    encode_args(&mut w, sources)
                }
            }
        }
        w.raw(&self.sender);
        w.uleb(self.gas.objects.len() as u32);
        for o in &self.gas.objects {
            o.encode(&mut w);
        }
        w.raw(&self.gas.owner);
        w.u64(self.gas.price);
        w.u64(self.gas.budget);
        match self.expiration {
            Expiration::None => w.uleb(0),
            Expiration::Epoch(e) => {
                w.uleb(1);
                w.u64(e)
            }
        }
        w.finish()
    }

    /// Strict BCS decoding; unsupported variants are named in the error.
    pub fn decode(bytes: &[u8]) -> OicResult<Self> {
        let mut r = Reader::new(bytes);
        let tx = Self::read(&mut r)?;
        r.finish()?;
        tx.check_canonical(bytes)
    }

    fn check_canonical(self, bytes: &[u8]) -> OicResult<Self> {
        if self.encode() != bytes {
            return Err(OicError::unverifiable("TransactionData is not in canonical BCS form"));
        }
        Ok(self)
    }

    fn read(r: &mut Reader<'_>) -> OicResult<Self> {
        if r.uleb()? != 0 {
            return Err(OicError::unsupported("only TransactionData::V1 is supported"));
        }
        match r.uleb()? {
            0 => {}
            t => return Err(OicError::unsupported(format!("transaction kind {t} is not a programmable transaction"))),
        }
        let n = r.uleb()?;
        let mut inputs = Vec::new();
        for _ in 0..n {
            inputs.push(match r.uleb()? {
                0 => CallArg::Pure(r.bytes()?.to_vec()),
                1 => match r.uleb()? {
                    0 => CallArg::ImmOrOwned(ObjectRef::decode(r)?),
                    1 => return Err(OicError::unsupported("shared-object inputs are not supported")),
                    2 => return Err(OicError::unsupported("receiving-object inputs are not supported")),
                    t => return Err(OicError::unverifiable(format!("unknown ObjectArg tag {t}"))),
                },
                2 => return Err(OicError::unsupported("funds-withdrawal inputs are not supported")),
                t => return Err(OicError::unverifiable(format!("unknown CallArg tag {t}"))),
            });
        }
        let n = r.uleb()?;
        let mut commands = Vec::new();
        for _ in 0..n {
            commands.push(match r.uleb()? {
                0 => return Err(OicError::unsupported("MoveCall commands are not supported")),
                1 => {
                    let objects = decode_args(r)?;
                    Command::TransferObjects { objects, address: Argument::decode(r)? }
                }
                2 => {
                    let coin = Argument::decode(r)?;
                    Command::SplitCoins { coin, amounts: decode_args(r)? }
                }
                3 => {
                    let destination = Argument::decode(r)?;
                    Command::MergeCoins { destination, sources: decode_args(r)? }
                }
                4 => return Err(OicError::unsupported("Publish commands are not supported")),
                5 => return Err(OicError::unsupported("MakeMoveVector commands are not supported")),
                6 => return Err(OicError::unsupported("Upgrade commands are not supported")),
                t => return Err(OicError::unsupported(format!("unknown command tag {t}"))),
            });
        }
        let sender = r.array32()?;
        let n = r.uleb()?;
        let mut objects = Vec::new();
        for _ in 0..n {
            objects.push(ObjectRef::decode(r)?);
        }
        let owner = r.array32()?;
        let price = r.u64()?;
        let budget = r.u64()?;
        let expiration = match r.uleb()? {
            0 => Expiration::None,
            1 => Expiration::Epoch(r.u64()?),
            t => return Err(OicError::unsupported(format!("transaction expiration variant {t} (ValidDuring/Validity) is not supported"))),
        };
        Ok(TransactionData { inputs, commands, sender, gas: GasPayment { objects, owner, price, budget }, expiration })
    }
}

/// The 32-byte message the account key signs for `tx_bcs`.
pub fn signing_digest(tx_bcs: &[u8]) -> [u8; 32] {
    blake2b256(&[&INTENT_TRANSACTION_DATA, tx_bcs])
}

/// The transaction digest (id) of `tx_bcs`; shown in base58.
pub fn transaction_digest(tx_bcs: &[u8]) -> [u8; 32] {
    blake2b256(&[b"TransactionData::", tx_bcs])
}

/// Signature flag of an Ed25519 Sui signature.
pub const ED25519_FLAG: u8 = 0x00;

/// Sui address of an Ed25519 key: `BLAKE2b-256(0x00 || public_key)`.
pub fn ed25519_address(public_key: &[u8; 32]) -> [u8; 32] {
    blake2b256(&[&[ED25519_FLAG], public_key])
}

/// Ed25519 user signature `flag || signature || public_key` (97 bytes).
pub fn ed25519_user_signature(signature: &[u8; 64], public_key: &[u8; 32]) -> Vec<u8> {
    let mut v = Vec::with_capacity(97);
    v.push(ED25519_FLAG);
    v.extend_from_slice(signature);
    v.extend_from_slice(public_key);
    v
}

/// A signed transaction as BCS `(TransactionData, Vec<UserSignature>)`,
/// each user signature serialized as length-prefixed bytes.
///
/// This is the BCS of `sui_sdk_types::SignedTransaction` (checked in
/// `tests/differential.rs`), not the intent-wrapped `SenderSignedData`. To
/// broadcast, split it with [`SignedTransaction::decode`] and pass
/// `tx_bcs` and each signature, base64-encoded, to
/// `sui_executeTransactionBlock`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedTransaction {
    /// BCS of the signed [`TransactionData`].
    pub tx_bcs: Vec<u8>,
    /// User signatures, each `0x00 || 64-byte Ed25519 signature || 32-byte key`.
    pub signatures: Vec<Vec<u8>>,
}

impl SignedTransaction {
    /// BCS encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.raw(&self.tx_bcs);
        w.uleb(self.signatures.len() as u32);
        for s in &self.signatures {
            w.bytes(s);
        }
        w.finish()
    }

    /// Strict decoding; the embedded transaction must itself decode.
    pub fn decode(bytes: &[u8]) -> OicResult<(Self, TransactionData)> {
        let mut r = Reader::new(bytes);
        let tx = TransactionData::read(&mut r)?;
        let cut = r.position();
        let tx = tx.check_canonical(&bytes[..cut])?;
        let n = r.uleb()?;
        let mut signatures = Vec::new();
        for _ in 0..n {
            signatures.push(r.bytes()?.to_vec());
        }
        r.finish()?;
        Ok((SignedTransaction { tx_bcs: bytes[..cut].to_vec(), signatures }, tx))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsupported_variants_are_named() {
        // V1, programmable, 0 inputs, 1 command MoveCall.
        let e = TransactionData::decode(&[0, 0, 0, 1, 0]).unwrap_err();
        assert!(e.detail.contains("MoveCall"), "{e:?}");
        let e = TransactionData::decode(&[0, 0, 1, 1, 1]).unwrap_err();
        assert!(e.detail.contains("shared"), "{e:?}");
        let e = TransactionData::decode(&[0, 3]).unwrap_err();
        assert!(e.detail.contains("kind 3"), "{e:?}");
    }
}
