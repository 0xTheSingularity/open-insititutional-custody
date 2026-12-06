//! Aptos `RawTransaction` and `SignedTransaction` with a strict BCS codec.
//!
//! Use [`RawTransaction::decode`] on a candidate's `native_unsigned_bytes`
//! and [`RawTransaction::encode`] to build one. Decoding accepts only an
//! `EntryFunction` payload without type arguments and rejects every other
//! payload variant by name with `UnsupportedCapability` (`Script`,
//! `ModuleBundle`, `Multisig`, the versioned `Payload` used for orderless
//! transactions). It also requires `decode(x)?.encode() == x`.
//!
//! [`signing_message`] is what the account key signs (Ed25519 over the whole
//! message): `SHA3-256("APTOS::RawTransaction") || bcs(RawTransaction)`.
//! [`transaction_hash`] is the committed transaction hash:
//! `SHA3-256(SHA3-256("APTOS::Transaction") || 0x00 || bcs(SignedTransaction))`.
//!
//! ```
//! use oic_adapter_aptos::tx::*;
//! let raw = RawTransaction {
//!     sender: [1; 32],
//!     sequence_number: 3,
//!     payload: EntryFunction::apt_transfer(&[2; 32], 500),
//!     max_gas_amount: 2_000,
//!     gas_unit_price: 100,
//!     expiration_timestamp_secs: 1_700_000_600,
//!     chain_id: 2,
//! };
//! let bytes = raw.encode();
//! assert_eq!(RawTransaction::decode(&bytes).unwrap(), raw);
//! assert_eq!(raw.payload.apt_transfer_args().unwrap(), ([2; 32], 500));
//! ```

use crate::bcs::{Reader, Writer};
use oic_domain_types::{OicError, OicResult};
use sha3::{Digest, Sha3_256};

/// `SHA3-256` of the concatenation of `parts`.
pub fn sha3_256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// The framework address `0x1`.
pub const FRAMEWORK: [u8; 32] = {
    let mut a = [0u8; 32];
    a[31] = 1;
    a
};

/// An entry-function call with no type arguments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntryFunction {
    /// Address of the module, `0x1` for `aptos_account`.
    pub module_address: [u8; 32],
    /// Module name, such as `aptos_account`.
    pub module_name: String,
    /// Function name, such as `transfer`.
    pub function: String,
    /// Each argument is its own BCS encoding.
    pub args: Vec<Vec<u8>>,
}

impl EntryFunction {
    /// `0x1::aptos_account::transfer(to, amount)`: moves APT, creating the
    /// recipient account if needed.
    pub fn apt_transfer(to: &[u8; 32], amount_octas: u64) -> Self {
        EntryFunction {
            module_address: FRAMEWORK,
            module_name: "aptos_account".into(),
            function: "transfer".into(),
            args: vec![to.to_vec(), amount_octas.to_le_bytes().to_vec()],
        }
    }

    /// `(recipient, amount)` when this is exactly `0x1::aptos_account::transfer`
    /// with a 32-byte address and a u64; `UnsupportedCapability` otherwise,
    /// naming the function.
    pub fn apt_transfer_args(&self) -> OicResult<([u8; 32], u64)> {
        if self.module_address != FRAMEWORK || self.module_name != "aptos_account" || self.function != "transfer" {
            return Err(OicError::unsupported(format!(
                "entry function 0x{}::{}::{} is not 0x1::aptos_account::transfer",
                hex::encode(self.module_address),
                self.module_name,
                self.function
            )));
        }
        let [to, amount] = self.args.as_slice() else {
            return Err(OicError::unverifiable(format!("aptos_account::transfer takes 2 arguments, got {}", self.args.len())));
        };
        let to: [u8; 32] = to.as_slice().try_into().map_err(|_| OicError::unverifiable("transfer recipient must be a 32-byte address"))?;
        let amount: [u8; 8] = amount.as_slice().try_into().map_err(|_| OicError::unverifiable("transfer amount must be a BCS u64"))?;
        Ok((to, u64::from_le_bytes(amount)))
    }
}

/// `aptos_types::transaction::RawTransaction` with an `EntryFunction` payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawTransaction {
    /// Sender address.
    pub sender: [u8; 32],
    /// Sender sequence number.
    pub sequence_number: u64,
    /// The entry-function payload.
    pub payload: EntryFunction,
    /// Maximum gas units.
    pub max_gas_amount: u64,
    /// Octas per gas unit.
    pub gas_unit_price: u64,
    /// Unix expiration time, in seconds.
    pub expiration_timestamp_secs: u64,
    /// Chain id the signature commits to.
    pub chain_id: u8,
}

/// `TransactionPayload::EntryFunction` variant index.
const PAYLOAD_ENTRY_FUNCTION: u32 = 2;

impl RawTransaction {
    /// BCS encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.raw(&self.sender);
        w.u64(self.sequence_number);
        w.uleb(PAYLOAD_ENTRY_FUNCTION);
        w.raw(&self.payload.module_address);
        w.bytes(self.payload.module_name.as_bytes());
        w.bytes(self.payload.function.as_bytes());
        w.uleb(0); // type arguments
        w.uleb(self.payload.args.len() as u32);
        for a in &self.payload.args {
            w.bytes(a);
        }
        w.u64(self.max_gas_amount);
        w.u64(self.gas_unit_price);
        w.u64(self.expiration_timestamp_secs);
        w.u8(self.chain_id);
        w.finish()
    }

    /// Strict BCS decoding; unsupported variants are named in the error.
    pub fn decode(bytes: &[u8]) -> OicResult<Self> {
        let mut r = Reader::new(bytes);
        let raw = Self::read(&mut r)?;
        r.finish()?;
        if raw.encode() != bytes {
            return Err(OicError::unverifiable("RawTransaction is not in canonical BCS form"));
        }
        Ok(raw)
    }

    fn read(r: &mut Reader<'_>) -> OicResult<Self> {
        let sender = r.array32()?;
        let sequence_number = r.u64()?;
        match r.uleb()? {
            PAYLOAD_ENTRY_FUNCTION => {}
            0 => return Err(OicError::unsupported("Script payloads are not supported")),
            1 => return Err(OicError::unsupported("ModuleBundle payloads are not supported")),
            3 => return Err(OicError::unsupported("Multisig payloads are not supported")),
            4 => return Err(OicError::unsupported("versioned Payload (orderless / extra config) payloads are not supported")),
            t => return Err(OicError::unsupported(format!("unknown transaction payload variant {t}"))),
        }
        let module_address = r.array32()?;
        let module_name = r.string()?;
        let function = r.string()?;
        let ty_args = r.uleb()?;
        if ty_args != 0 {
            return Err(OicError::unsupported(format!("entry function has {ty_args} type arguments; none are supported")));
        }
        let n = r.uleb()?;
        let mut args = Vec::new();
        for _ in 0..n {
            args.push(r.bytes()?.to_vec());
        }
        Ok(RawTransaction {
            sender,
            sequence_number,
            payload: EntryFunction { module_address, module_name, function, args },
            max_gas_amount: r.u64()?,
            gas_unit_price: r.u64()?,
            expiration_timestamp_secs: r.u64()?,
            chain_id: r.u8()?,
        })
    }
}

/// The message an Ed25519 account key signs for `raw_bcs`.
pub fn signing_message(raw_bcs: &[u8]) -> Vec<u8> {
    let mut m = sha3_256(&[b"APTOS::RawTransaction"]).to_vec();
    m.extend_from_slice(raw_bcs);
    m
}

/// Hash of a committed user transaction (`Transaction::UserTransaction`, variant 0).
pub fn transaction_hash(signed_bcs: &[u8]) -> [u8; 32] {
    sha3_256(&[&sha3_256(&[b"APTOS::Transaction"]), &[0], signed_bcs])
}

/// Authentication key and address of a single Ed25519 key: `SHA3-256(key || 0x00)`.
pub fn ed25519_authentication_key(public_key: &[u8; 32]) -> [u8; 32] {
    sha3_256(&[public_key, &[0x00]])
}

/// `TransactionAuthenticator::Ed25519` variant index.
const AUTH_ED25519: u32 = 0;

/// A signed transaction: `bcs(RawTransaction) || TransactionAuthenticator::Ed25519 { key, signature }`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedTransaction {
    /// BCS of the signed `RawTransaction`.
    pub raw_bcs: Vec<u8>,
    /// Ed25519 public key of the sender.
    pub public_key: [u8; 32],
    /// Ed25519 signature over [`signing_message`] of `raw_bcs`.
    pub signature: [u8; 64],
}

impl SignedTransaction {
    /// BCS encoding, as `POST /v1/transactions` takes it (`application/x.aptos.signed_transaction+bcs`).
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.raw(&self.raw_bcs);
        w.uleb(AUTH_ED25519);
        w.bytes(&self.public_key);
        w.bytes(&self.signature);
        w.finish()
    }

    /// Strict decoding. Authenticators other than single Ed25519 are
    /// rejected by name: `MultiEd25519`, `MultiAgent`, `FeePayer`,
    /// `SingleSender`.
    pub fn decode(bytes: &[u8]) -> OicResult<(Self, RawTransaction)> {
        let mut r = Reader::new(bytes);
        let raw = RawTransaction::read(&mut r)?;
        let cut = r.position();
        match r.uleb()? {
            AUTH_ED25519 => {}
            1 => return Err(OicError::unsupported("MultiEd25519 authenticators are not supported")),
            2 => return Err(OicError::unsupported("MultiAgent authenticators (secondary signers) are not supported")),
            3 => return Err(OicError::unsupported("FeePayer authenticators (a fee payer other than the sender) are not supported")),
            4 => return Err(OicError::unsupported("SingleSender authenticators are not supported")),
            t => return Err(OicError::unsupported(format!("unknown transaction authenticator variant {t}"))),
        }
        let public_key: [u8; 32] = r.bytes()?.try_into().map_err(|_| OicError::unverifiable("Ed25519 public key must be 32 bytes"))?;
        let signature: [u8; 64] = r.bytes()?.try_into().map_err(|_| OicError::unverifiable("Ed25519 signature must be 64 bytes"))?;
        r.finish()?;
        let st = SignedTransaction { raw_bcs: bytes[..cut].to_vec(), public_key, signature };
        if st.encode() != bytes || raw.encode() != st.raw_bcs {
            return Err(OicError::unverifiable("SignedTransaction is not in canonical BCS form"));
        }
        Ok((st, raw))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsupported_payloads_and_authenticators_are_named() {
        let mut b = vec![0u8; 32];
        b.extend_from_slice(&0u64.to_le_bytes());
        for (tag, name) in [(0u8, "Script"), (3, "Multisig"), (4, "orderless")] {
            let mut x = b.clone();
            x.push(tag);
            let e = RawTransaction::decode(&x).unwrap_err();
            assert!(e.detail.contains(name), "{e:?}");
        }
        let raw = RawTransaction {
            sender: [1; 32],
            sequence_number: 0,
            payload: EntryFunction::apt_transfer(&[2; 32], 1),
            max_gas_amount: 1,
            gas_unit_price: 1,
            expiration_timestamp_secs: 1,
            chain_id: 1,
        }
        .encode();
        let mut fee_payer = raw.clone();
        fee_payer.push(3);
        let e = SignedTransaction::decode(&fee_payer).unwrap_err();
        assert!(e.detail.contains("FeePayer"), "{e:?}");
    }
}
