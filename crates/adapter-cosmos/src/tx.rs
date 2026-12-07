//! Cosmos SDK transaction types (`cosmos.tx.v1beta1`) with strict codecs.
//!
//! Use [`SignDoc::decode`] on a candidate's `native_unsigned_bytes`, then
//! [`TxBody::decode`] and [`AuthInfo::decode`] on its `body_bytes` and
//! `auth_info_bytes`. Build a transaction by filling the structs and calling
//! `encode()`; every `decode` re-encodes and rejects bytes that differ, so
//! `decode(x)?.encode() == x` always holds for accepted input.
//!
//! Fields this release does not support are rejected by name instead of being
//! ignored: TxBody `unordered` (4), `timeout_timestamp` (5),
//! `extension_options` (1023) and `non_critical_extension_options` (2047);
//! AuthInfo `tip` (3); multisig `ModeInfo.multi`. Message contents (`Any`
//! values) are decoded by [`crate`]'s verifier, which accepts only
//! [`MsgSend`].
//!
//! ```
//! use oic_adapter_cosmos::tx::{Any, Coin, MsgSend, TxBody, MSG_SEND_TYPE_URL};
//! let send = MsgSend { from_address: "cosmos1a".into(), to_address: "cosmos1b".into(), amount: vec![Coin { denom: "uatom".into(), amount: "5".into() }] };
//! let body = TxBody { messages: vec![Any { type_url: MSG_SEND_TYPE_URL.into(), value: send.encode() }], memo: String::new(), timeout_height: 10 };
//! let bytes = body.encode();
//! assert_eq!(TxBody::decode(&bytes).unwrap(), body);
//! ```

use crate::proto::{fields, Field, Writer};
use oic_domain_types::{OicError, OicResult};

/// `type_url` of the only message this adapter accepts.
pub const MSG_SEND_TYPE_URL: &str = "/cosmos.bank.v1beta1.MsgSend";
/// `type_url` of a secp256k1 account public key.
pub const SECP256K1_PUBKEY_TYPE_URL: &str = "/cosmos.crypto.secp256k1.PubKey";
/// `SignMode::SIGN_MODE_DIRECT`.
pub const SIGN_MODE_DIRECT: u64 = 1;

fn canonical<T>(bytes: &[u8], value: T, encode: impl Fn(&T) -> Vec<u8>, what: &str) -> OicResult<T> {
    if encode(&value) != bytes {
        return Err(OicError::unverifiable(format!(
            "{what} is not in canonical protobuf form (unknown, duplicate, out-of-order or default-valued field, or non-minimal varint)"
        )));
    }
    Ok(value)
}

fn unknown(what: &str, n: u32) -> OicError {
    OicError::unverifiable(format!("{what} has unknown field {n}"))
}

/// `google.protobuf.Any`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Any {
    /// Protobuf type URL, such as [`MSG_SEND_TYPE_URL`].
    pub type_url: String,
    /// Encoded message bytes.
    pub value: Vec<u8>,
}

impl Any {
    /// Encode as protobuf.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.string(1, &self.type_url);
        w.bytes(2, &self.value);
        w.finish()
    }

    /// Strictly decode; fails on unknown fields or non-canonical form.
    pub fn decode(bytes: &[u8]) -> OicResult<Any> {
        let mut a = Any { type_url: String::new(), value: Vec::new() };
        for (n, f) in fields(bytes)? {
            match n {
                1 => a.type_url = f.string("Any.type_url")?,
                2 => a.value = f.bytes("Any.value")?.to_vec(),
                n => return Err(unknown("Any", n)),
            }
        }
        canonical(bytes, a, Any::encode, "Any")
    }
}

/// `cosmos.base.v1beta1.Coin`. `amount` is the decimal string the chain uses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Coin {
    /// Denom, such as `uatom`.
    pub denom: String,
    /// Amount as a decimal string without leading zeros.
    pub amount: String,
}

impl Coin {
    /// Encode as protobuf.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.string(1, &self.denom);
        w.string(2, &self.amount);
        w.finish()
    }

    /// Strictly decode.
    pub fn decode(bytes: &[u8]) -> OicResult<Coin> {
        let mut c = Coin { denom: String::new(), amount: String::new() };
        for (n, f) in fields(bytes)? {
            match n {
                1 => c.denom = f.string("Coin.denom")?,
                2 => c.amount = f.string("Coin.amount")?,
                n => return Err(unknown("Coin", n)),
            }
        }
        canonical(bytes, c, Coin::encode, "Coin")
    }

    /// The amount as `u128`. Accepts only canonical non-negative decimal
    /// (`0` or digits without a leading zero); anything else is rejected.
    pub fn amount_u128(&self) -> OicResult<u128> {
        let a = &self.amount;
        let ok = !a.is_empty() && a.bytes().all(|b| b.is_ascii_digit()) && (a == "0" || !a.starts_with('0'));
        if !ok {
            return Err(OicError::unverifiable(format!("coin amount `{a}` is not a canonical decimal integer")));
        }
        a.parse::<u128>().map_err(|_| OicError::unverifiable(format!("coin amount `{a}` overflows u128")))
    }
}

/// `cosmos.bank.v1beta1.MsgSend`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MsgSend {
    /// Sender bech32 address.
    pub from_address: String,
    /// Recipient bech32 address.
    pub to_address: String,
    /// Coins sent; the adapter accepts exactly one coin of the native denom.
    pub amount: Vec<Coin>,
}

impl MsgSend {
    /// Encode as protobuf.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.string(1, &self.from_address);
        w.string(2, &self.to_address);
        for c in &self.amount {
            w.message(3, &c.encode());
        }
        w.finish()
    }

    /// Strictly decode.
    pub fn decode(bytes: &[u8]) -> OicResult<MsgSend> {
        let mut m = MsgSend { from_address: String::new(), to_address: String::new(), amount: Vec::new() };
        for (n, f) in fields(bytes)? {
            match n {
                1 => m.from_address = f.string("MsgSend.from_address")?,
                2 => m.to_address = f.string("MsgSend.to_address")?,
                3 => m.amount.push(Coin::decode(f.bytes("MsgSend.amount")?)?),
                n => return Err(unknown("MsgSend", n)),
            }
        }
        canonical(bytes, m, MsgSend::encode, "MsgSend")
    }
}

/// `cosmos.tx.v1beta1.TxBody` restricted to the fields this release supports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxBody {
    /// Body messages; one `MsgSend` or the candidate is refused.
    pub messages: Vec<Any>,
    /// Memo; must be empty.
    pub memo: String,
    /// Height after which the transaction is invalid; required.
    pub timeout_height: u64,
}

impl TxBody {
    /// Encode as protobuf.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        for m in &self.messages {
            w.message(1, &m.encode());
        }
        w.string(2, &self.memo);
        w.uint64(3, self.timeout_height);
        w.finish()
    }

    /// Strictly decode. Unordered transactions, timestamp timeouts and
    /// extension options are rejected with `UnsupportedCapability`.
    pub fn decode(bytes: &[u8]) -> OicResult<TxBody> {
        let mut b = TxBody { messages: Vec::new(), memo: String::new(), timeout_height: 0 };
        for (n, f) in fields(bytes)? {
            match n {
                1 => b.messages.push(Any::decode(f.bytes("TxBody.messages")?)?),
                2 => b.memo = f.string("TxBody.memo")?,
                3 => b.timeout_height = f.varint("TxBody.timeout_height")?,
                4 => return Err(OicError::unsupported("unordered Cosmos transactions (TxBody.unordered) are not supported")),
                5 => return Err(OicError::unsupported("TxBody.timeout_timestamp is not supported; this profile uses timeout_height")),
                1023 => return Err(OicError::unsupported("TxBody.extension_options are not supported")),
                2047 => return Err(OicError::unsupported("TxBody.non_critical_extension_options are not supported")),
                n => return Err(unknown("TxBody", n)),
            }
        }
        canonical(bytes, b, TxBody::encode, "TxBody")
    }
}

/// `cosmos.tx.v1beta1.SignerInfo` with single-signer mode info.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignerInfo {
    /// Signer's `cosmos.crypto.secp256k1.PubKey`.
    pub public_key: Any,
    /// `ModeInfo.single.mode`.
    pub mode: u64,
    /// Signer's account sequence.
    pub sequence: u64,
}

impl SignerInfo {
    /// Encode as protobuf.
    pub fn encode(&self) -> Vec<u8> {
        let mut single = Writer::default();
        single.uint64(1, self.mode);
        let mut mode_info = Writer::default();
        mode_info.message(1, &single.finish());
        let mut w = Writer::default();
        w.message(1, &self.public_key.encode());
        w.message(2, &mode_info.finish());
        w.uint64(3, self.sequence);
        w.finish()
    }

    /// Strictly decode. A multisig `ModeInfo.multi` is `UnsupportedCapability`;
    /// a missing public key or mode info is rejected.
    pub fn decode(bytes: &[u8]) -> OicResult<SignerInfo> {
        let mut pk = None;
        let mut mode = None;
        let mut sequence = 0;
        for (n, f) in fields(bytes)? {
            match n {
                1 => pk = Some(Any::decode(f.bytes("SignerInfo.public_key")?)?),
                2 => mode = Some(decode_mode_info(f.bytes("SignerInfo.mode_info")?)?),
                3 => sequence = f.varint("SignerInfo.sequence")?,
                n => return Err(unknown("SignerInfo", n)),
            }
        }
        let public_key = pk.ok_or_else(|| OicError::unverifiable("SignerInfo has no public_key"))?;
        let mode = mode.ok_or_else(|| OicError::unverifiable("SignerInfo has no mode_info"))?;
        canonical(bytes, SignerInfo { public_key, mode, sequence }, SignerInfo::encode, "SignerInfo")
    }
}

fn decode_mode_info(bytes: &[u8]) -> OicResult<u64> {
    let mut mode = None;
    for (n, f) in fields(bytes)? {
        match n {
            1 => {
                let mut m = 0;
                for (n2, f2) in fields(f.bytes("ModeInfo.single")?)? {
                    match n2 {
                        1 => m = f2.varint("ModeInfo.Single.mode")?,
                        n2 => return Err(unknown("ModeInfo.Single", n2)),
                    }
                }
                mode = Some(m);
            }
            2 => return Err(OicError::unsupported("multisig ModeInfo.multi signers are not supported")),
            n => return Err(unknown("ModeInfo", n)),
        }
    }
    mode.ok_or_else(|| OicError::unverifiable("ModeInfo carries no sign mode"))
}

/// `cosmos.tx.v1beta1.Fee`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fee {
    /// Fee coins, in the native denom.
    pub amount: Vec<Coin>,
    /// Gas limit.
    pub gas_limit: u64,
    /// Fee payer; empty or the sender.
    pub payer: String,
    /// Fee granter; must be empty (fee grants are refused).
    pub granter: String,
}

impl Fee {
    /// Encode as protobuf.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        for c in &self.amount {
            w.message(1, &c.encode());
        }
        w.uint64(2, self.gas_limit);
        w.string(3, &self.payer);
        w.string(4, &self.granter);
        w.finish()
    }

    /// Strictly decode.
    pub fn decode(bytes: &[u8]) -> OicResult<Fee> {
        let mut fee = Fee { amount: Vec::new(), gas_limit: 0, payer: String::new(), granter: String::new() };
        for (n, f) in fields(bytes)? {
            match n {
                1 => fee.amount.push(Coin::decode(f.bytes("Fee.amount")?)?),
                2 => fee.gas_limit = f.varint("Fee.gas_limit")?,
                3 => fee.payer = f.string("Fee.payer")?,
                4 => fee.granter = f.string("Fee.granter")?,
                n => return Err(unknown("Fee", n)),
            }
        }
        canonical(bytes, fee, Fee::encode, "Fee")
    }
}

/// `cosmos.tx.v1beta1.AuthInfo` without the deprecated `tip`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthInfo {
    /// Exactly one signer, the wallet key.
    pub signer_infos: Vec<SignerInfo>,
    /// Fee and gas limit.
    pub fee: Fee,
}

impl AuthInfo {
    /// Encode as protobuf.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        for s in &self.signer_infos {
            w.message(1, &s.encode());
        }
        w.message(2, &self.fee.encode());
        w.finish()
    }

    /// Strictly decode. `AuthInfo.tip` is `UnsupportedCapability`; a missing
    /// fee is rejected.
    pub fn decode(bytes: &[u8]) -> OicResult<AuthInfo> {
        let mut signer_infos = Vec::new();
        let mut fee = None;
        for (n, f) in fields(bytes)? {
            match n {
                1 => signer_infos.push(SignerInfo::decode(f.bytes("AuthInfo.signer_infos")?)?),
                2 => fee = Some(Fee::decode(f.bytes("AuthInfo.fee")?)?),
                3 => return Err(OicError::unsupported("AuthInfo.tip is not supported")),
                n => return Err(unknown("AuthInfo", n)),
            }
        }
        let fee = fee.ok_or_else(|| OicError::unverifiable("AuthInfo has no fee"))?;
        canonical(bytes, AuthInfo { signer_infos, fee }, AuthInfo::encode, "AuthInfo")
    }
}

/// `cosmos.tx.v1beta1.SignDoc` (SIGN_MODE_DIRECT). The signature is ECDSA
/// secp256k1 over `SHA256(encode())`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignDoc {
    /// Encoded [`TxBody`].
    pub body_bytes: Vec<u8>,
    /// Encoded [`AuthInfo`].
    pub auth_info_bytes: Vec<u8>,
    /// Chain id the signature commits to.
    pub chain_id: String,
    /// Sender's account number.
    pub account_number: u64,
}

impl SignDoc {
    /// Encode as protobuf.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.bytes(1, &self.body_bytes);
        w.bytes(2, &self.auth_info_bytes);
        w.string(3, &self.chain_id);
        w.uint64(4, self.account_number);
        w.finish()
    }

    /// Strictly decode.
    pub fn decode(bytes: &[u8]) -> OicResult<SignDoc> {
        let mut d = SignDoc { body_bytes: Vec::new(), auth_info_bytes: Vec::new(), chain_id: String::new(), account_number: 0 };
        for (n, f) in fields(bytes)? {
            match n {
                1 => d.body_bytes = f.bytes("SignDoc.body_bytes")?.to_vec(),
                2 => d.auth_info_bytes = f.bytes("SignDoc.auth_info_bytes")?.to_vec(),
                3 => d.chain_id = f.string("SignDoc.chain_id")?,
                4 => d.account_number = f.varint("SignDoc.account_number")?,
                n => return Err(unknown("SignDoc", n)),
            }
        }
        canonical(bytes, d, SignDoc::encode, "SignDoc")
    }
}

/// `cosmos.tx.v1beta1.TxRaw`: the bytes broadcast to the chain. The
/// transaction hash is `SHA256(encode())`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxRaw {
    /// The same encoded [`TxBody`] that was signed.
    pub body_bytes: Vec<u8>,
    /// The same encoded [`AuthInfo`] that was signed.
    pub auth_info_bytes: Vec<u8>,
    /// One 64-byte compact `r || s` signature.
    pub signatures: Vec<Vec<u8>>,
}

impl TxRaw {
    /// Encode as protobuf. Each signature is written even if empty, as the
    /// chain's own encoder does for repeated bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.bytes(1, &self.body_bytes);
        w.bytes(2, &self.auth_info_bytes);
        for s in &self.signatures {
            w.message(3, s);
        }
        w.finish()
    }

    /// Strictly decode.
    pub fn decode(bytes: &[u8]) -> OicResult<TxRaw> {
        let mut t = TxRaw { body_bytes: Vec::new(), auth_info_bytes: Vec::new(), signatures: Vec::new() };
        for (n, f) in fields(bytes)? {
            match n {
                1 => t.body_bytes = f.bytes("TxRaw.body_bytes")?.to_vec(),
                2 => t.auth_info_bytes = f.bytes("TxRaw.auth_info_bytes")?.to_vec(),
                3 => t.signatures.push(f.bytes("TxRaw.signatures")?.to_vec()),
                n => return Err(unknown("TxRaw", n)),
            }
        }
        canonical(bytes, t, TxRaw::encode, "TxRaw")
    }
}

/// Encode a `cosmos.crypto.secp256k1.PubKey` (`key` = 33-byte compressed point).
pub fn encode_secp256k1_pubkey(key: &[u8]) -> Any {
    let mut w = Writer::default();
    w.bytes(1, key);
    Any { type_url: SECP256K1_PUBKEY_TYPE_URL.to_string(), value: w.finish() }
}

/// Decode the key bytes of a `cosmos.crypto.secp256k1.PubKey` `Any`. Any
/// other key type is `UnsupportedCapability`.
pub fn decode_secp256k1_pubkey(any: &Any) -> OicResult<Vec<u8>> {
    if any.type_url != SECP256K1_PUBKEY_TYPE_URL {
        return Err(OicError::unsupported(format!("signer public key type `{}` is not supported", any.type_url)));
    }
    let mut key = Vec::new();
    for (n, f) in fields(&any.value)? {
        match (n, f) {
            (1, Field::Bytes(b)) => key = b.to_vec(),
            (n, _) => return Err(unknown("secp256k1.PubKey", n)),
        }
    }
    if encode_secp256k1_pubkey(&key) != *any {
        return Err(OicError::unverifiable("secp256k1.PubKey is not in canonical protobuf form"));
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coin_amount_is_canonical_decimal() {
        let c = |a: &str| Coin { denom: "u".into(), amount: a.into() };
        assert_eq!(c("0").amount_u128().unwrap(), 0);
        assert_eq!(c("1234").amount_u128().unwrap(), 1234);
        for bad in ["", "01", "-1", "1.0", "+1", " 1", "340282366920938463463374607431768211456"] {
            assert!(c(bad).amount_u128().is_err(), "{bad}");
        }
    }

    #[test]
    fn non_canonical_encodings_are_rejected() {
        let body = TxBody { messages: vec![], memo: "m".into(), timeout_height: 7 };
        let good = body.encode();
        // field order swapped
        let mut swapped = vec![0x18, 7];
        swapped.extend_from_slice(&[0x12, 1, b'm']);
        assert!(TxBody::decode(&swapped).is_err());
        // explicit default
        let mut with_zero = good.clone();
        with_zero.extend_from_slice(&[0x18, 0]);
        assert!(TxBody::decode(&with_zero).is_err());
        // non-minimal varint for timeout_height
        let nm = vec![0x12, 1, b'm', 0x18, 0x87, 0x00];
        assert!(TxBody::decode(&nm).is_err());
        assert_eq!(TxBody::decode(&good).unwrap(), body);
    }

    #[test]
    fn unsupported_fields_are_named() {
        for (bytes, needle) in [
            (vec![0x20, 1], "unordered"),
            (vec![0x2a, 0], "timeout_timestamp"),
            (vec![0xfa, 0x3f, 0], "extension_options"),
            (vec![0xfa, 0x7f, 0], "non_critical"),
        ] {
            let e = TxBody::decode(&bytes).unwrap_err();
            assert!(e.detail.contains(needle), "{e:?}");
        }
        assert!(AuthInfo::decode(&[0x12, 0, 0x1a, 0]).unwrap_err().detail.contains("tip"));
    }
}
