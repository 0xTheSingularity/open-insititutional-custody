//! Pre-signed exit: the Cosmos SDK user exit for super wallet keys.
//!
//! **Not audited; never use with real funds.**
//!
//! A Cosmos transaction has no "not before" field, and an authz grant has
//! only an expiration. So the exit delay comes from outside the chain: the
//! wallet key signs an exit grant at the wallet's current sequence, and a
//! drand time lock (not in this crate) hides the signed bytes until the
//! exit delay ends. Any later transaction of the wallet uses that sequence,
//! and then the exit grant can never land. That is how the signers cancel
//! it. This is the ruling "no cosmos exit via drand" of the uvm spec (R31,
//! branch `feat/universal-compute`, `docs/sdlc/universal-compute/spec.md`).
//!
//! ## The two transactions
//!
//! | Transaction | Signer | Messages | `timeout_height` |
//! |---|---|---|---|
//! | [`ExitGrant`] | the wallet key (the composed account key) | authz `MsgGrant` of a `GenericAuthorization` for `MsgSend`, granter the wallet, grantee the exit address; then a bank `MsgSend` of a fee float from the wallet to the exit address | none |
//! | [`ExitSweep`] | the user's exit key | authz `MsgExec` of one `MsgSend` from the wallet to an address the user picks | the user's choice |
//!
//! ## How to use it
//!
//! 1. Build [`ExitGrant::build`] with the wallet's current `account_number`
//!    and `sequence`. Each signer runs [`ExitGrant::check_sign_doc`] on the
//!    bytes before it signs.
//! 2. Sign [`ExitGrant::digest`] (64-byte low-s `r || s`, scheme
//!    `EcdsaSecp256k1Sha256Prehashed`). [`ExitGrant::assemble`] checks the
//!    signature and returns the `TxRaw` bytes.
//! 3. The caller time-locks the bytes and gives the ciphertext to the user.
//! 4. After the delay, the user opens the bytes and runs
//!    [`read_exit_grant`]. It checks the shape and the signature and returns
//!    the parameters, so the user can compare the grantee with the user's own
//!    exit address before broadcasting.
//! 5. After the grant lands, the user builds [`ExitSweep::build`] with the
//!    exit key's account number and sequence and the wallet's balances, signs
//!    [`ExitSweep::digest`] with the exit key, and broadcasts
//!    [`ExitSweep::assemble`].
//!
//! ## Rules this module enforces
//!
//! - The exit grant has no `timeout_height`. A timeout would end the exit
//!   before the user can land it. [`read_exit_grant`] refuses a transaction
//!   with one.
//! - `GenericAuthorization` for `MsgSend`, not `SendAuthorization`: a spend
//!   limit set at signing time cannot cover the balance at exit time, and the
//!   generic grant covers every denom.
//! - The fee float creates and funds the exit key's account. Before the
//!   grant lands, the exit address can be empty, and an account that does not
//!   exist cannot sign the sweep or pay its fee.
//! - `Grant.expiration`: leave it unset (never expires) on Cosmos SDK 0.46
//!   and later, where the field is nullable. On SDK 0.45 the field is not
//!   nullable, and an unset value reads as already expired
//!   (`GetCleanAuthorization`: `grant.Expiration.Before(blockTime)`), so set
//!   one far ahead there. SDK 0.46 and later refuse an expiration at or
//!   before the block time when the grant lands.
//! - The granter and the grantee differ (x/authz refuses a self-grant).
//! - The `ChainAdapter` path of this crate still refuses every authz message
//!   (A27). The exit is a separate API on purpose: it never goes through a
//!   transfer intent.
//!
//! ## When the exit grant lands first
//!
//! A later wallet transaction at the same sequence cancels the exit grant
//! only while the grant has not landed. If the grant lands first, it uses
//! that sequence, and the exit address keeps its `MsgSend` authority. A
//! later wallet transaction does not remove that authority, and a sweep
//! does not remove it either. So the caller must find out which
//! transaction landed at that sequence. If the grant landed and the wallet
//! is to continue without the exit authority, the caller must send an authz
//! `MsgRevoke` from the wallet and confirm that it landed.
//!
//! ## What this module does not do
//!
//! It does not time-lock, order the re-signing at each new sequence, send
//! keep-alive transactions, derive the exit key, or build the `MsgRevoke`
//! above. The caller does those.

use crate::address;
use crate::proto::{fields, Writer};
use crate::tx::*;
use crate::verify_signature;
use k256::ecdsa::VerifyingKey;
use oic_domain_types::{OicError, OicResult};
use sha2::{Digest, Sha256};

/// `type_url` of `cosmos.authz.v1beta1.MsgGrant`.
pub const MSG_GRANT_TYPE_URL: &str = "/cosmos.authz.v1beta1.MsgGrant";
/// `type_url` of `cosmos.authz.v1beta1.MsgExec`.
pub const MSG_EXEC_TYPE_URL: &str = "/cosmos.authz.v1beta1.MsgExec";
/// `type_url` of `cosmos.authz.v1beta1.GenericAuthorization`.
pub const GENERIC_AUTHORIZATION_TYPE_URL: &str = "/cosmos.authz.v1beta1.GenericAuthorization";
/// Largest `google.protobuf.Timestamp.seconds`: 9999-12-31T23:59:59Z.
pub const MAX_TIMESTAMP_SECONDS: i64 = 253_402_300_799;

fn unknown(what: &str, n: u32) -> OicError {
    OicError::unverifiable(format!("{what} has unknown field {n}"))
}

fn canonical<T>(bytes: &[u8], value: T, encode: impl Fn(&T) -> Vec<u8>, what: &str) -> OicResult<T> {
    if encode(&value) != bytes {
        return Err(OicError::unverifiable(format!("{what} is not in canonical protobuf form")));
    }
    Ok(value)
}

/// `google.protobuf.Timestamp`, limited to 0001-01-01 .. 9999-12-31 as the
/// protobuf docs require, and to times at or after the Unix epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timestamp {
    /// Seconds since the Unix epoch; 0 ..= [`MAX_TIMESTAMP_SECONDS`].
    pub seconds: i64,
    /// Nanoseconds; 0 ..= 999,999,999.
    pub nanos: i32,
}

impl Timestamp {
    fn check(&self) -> OicResult<()> {
        if !(0..=MAX_TIMESTAMP_SECONDS).contains(&self.seconds) || !(0..=999_999_999).contains(&self.nanos) {
            return Err(OicError::invalid_request(format!("timestamp {}s {}ns is out of range", self.seconds, self.nanos)));
        }
        Ok(())
    }

    /// Encode as protobuf. Only valid for a checked value.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.uint64(1, self.seconds as u64);
        w.uint64(2, self.nanos as u64);
        w.finish()
    }

    /// Strictly decode, refusing values out of range.
    pub fn decode(bytes: &[u8]) -> OicResult<Timestamp> {
        let mut t = Timestamp { seconds: 0, nanos: 0 };
        for (n, f) in fields(bytes)? {
            match n {
                1 => {
                    let v = f.varint("Timestamp.seconds")?;
                    t.seconds = i64::try_from(v).map_err(|_| OicError::unverifiable("Timestamp.seconds is negative"))?;
                }
                2 => {
                    let v = f.varint("Timestamp.nanos")?;
                    t.nanos = i32::try_from(v).map_err(|_| OicError::unverifiable("Timestamp.nanos is out of range"))?;
                }
                n => return Err(unknown("Timestamp", n)),
            }
        }
        t.check().map_err(|e| OicError::unverifiable(e.detail))?;
        canonical(bytes, t, Timestamp::encode, "Timestamp")
    }
}

/// `cosmos.authz.v1beta1.GenericAuthorization`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenericAuthorization {
    /// `type_url` of the message the grantee may execute.
    pub msg: String,
}

impl GenericAuthorization {
    /// Encode as protobuf.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.string(1, &self.msg);
        w.finish()
    }

    /// Strictly decode.
    pub fn decode(bytes: &[u8]) -> OicResult<GenericAuthorization> {
        let mut g = GenericAuthorization { msg: String::new() };
        for (n, f) in fields(bytes)? {
            match n {
                1 => g.msg = f.string("GenericAuthorization.msg")?,
                n => return Err(unknown("GenericAuthorization", n)),
            }
        }
        canonical(bytes, g, GenericAuthorization::encode, "GenericAuthorization")
    }
}

/// `cosmos.authz.v1beta1.Grant`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    /// The authorization, as an `Any`.
    pub authorization: Any,
    /// `None` encodes no expiration field (SDK 0.46 and later: never expires).
    pub expiration: Option<Timestamp>,
}

impl Grant {
    /// Encode as protobuf.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.message(1, &self.authorization.encode());
        if let Some(t) = &self.expiration {
            w.message(2, &t.encode());
        }
        w.finish()
    }

    /// Strictly decode.
    pub fn decode(bytes: &[u8]) -> OicResult<Grant> {
        let mut authorization = None;
        let mut expiration = None;
        for (n, f) in fields(bytes)? {
            match n {
                1 => authorization = Some(Any::decode(f.bytes("Grant.authorization")?)?),
                2 => expiration = Some(Timestamp::decode(f.bytes("Grant.expiration")?)?),
                n => return Err(unknown("Grant", n)),
            }
        }
        let authorization = authorization.ok_or_else(|| OicError::unverifiable("Grant has no authorization"))?;
        canonical(bytes, Grant { authorization, expiration }, Grant::encode, "Grant")
    }
}

/// `cosmos.authz.v1beta1.MsgGrant`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MsgGrant {
    /// Granter bech32 address (the signer).
    pub granter: String,
    /// Grantee bech32 address.
    pub grantee: String,
    /// The grant.
    pub grant: Grant,
}

impl MsgGrant {
    /// Encode as protobuf.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.string(1, &self.granter);
        w.string(2, &self.grantee);
        w.message(3, &self.grant.encode());
        w.finish()
    }

    /// Strictly decode.
    pub fn decode(bytes: &[u8]) -> OicResult<MsgGrant> {
        let mut granter = String::new();
        let mut grantee = String::new();
        let mut grant = None;
        for (n, f) in fields(bytes)? {
            match n {
                1 => granter = f.string("MsgGrant.granter")?,
                2 => grantee = f.string("MsgGrant.grantee")?,
                3 => grant = Some(Grant::decode(f.bytes("MsgGrant.grant")?)?),
                n => return Err(unknown("MsgGrant", n)),
            }
        }
        let grant = grant.ok_or_else(|| OicError::unverifiable("MsgGrant has no grant"))?;
        canonical(bytes, MsgGrant { granter, grantee, grant }, MsgGrant::encode, "MsgGrant")
    }
}

/// `cosmos.authz.v1beta1.MsgExec`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MsgExec {
    /// Grantee bech32 address (the signer).
    pub grantee: String,
    /// The messages executed on behalf of their granters.
    pub msgs: Vec<Any>,
}

impl MsgExec {
    /// Encode as protobuf.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.string(1, &self.grantee);
        for m in &self.msgs {
            w.message(2, &m.encode());
        }
        w.finish()
    }

    /// Strictly decode.
    pub fn decode(bytes: &[u8]) -> OicResult<MsgExec> {
        let mut e = MsgExec { grantee: String::new(), msgs: Vec::new() };
        for (n, f) in fields(bytes)? {
            match n {
                1 => e.grantee = f.string("MsgExec.grantee")?,
                2 => e.msgs.push(Any::decode(f.bytes("MsgExec.msgs")?)?),
                n => return Err(unknown("MsgExec", n)),
            }
        }
        canonical(bytes, e, MsgExec::encode, "MsgExec")
    }
}

// ---------------------------------------------------------------------------
// shared checks
// ---------------------------------------------------------------------------

/// The Cosmos SDK denom rule: `[a-zA-Z][a-zA-Z0-9/:._-]{2,127}`.
fn valid_denom(d: &str) -> bool {
    let b = d.as_bytes();
    (3..=128).contains(&b.len()) && b[0].is_ascii_alphabetic() && b[1..].iter().all(|c| c.is_ascii_alphanumeric() || b"/:._-".contains(c))
}

/// Largest Cosmos SDK `Int` (`MaxBitLen` 256): 2^256 - 1.
const MAX_SDK_INT: &str = "115792089237316195423570985008687907853269984665640564039457584007913129639935";

/// A coin the bank module accepts in a send or a fee: a valid denom and a
/// positive canonical amount that fits the SDK's 256-bit `Int`. A sweep
/// moves the whole balance, so this check does not narrow the amount to a
/// `u128`.
fn check_coin(c: &Coin, what: &str) -> OicResult<()> {
    if !valid_denom(&c.denom) {
        return Err(OicError::invalid_request(format!("{what} denom `{}` is not a valid Cosmos denom", c.denom)));
    }
    let a = c.amount.as_str();
    if a.is_empty() || !a.bytes().all(|b| b.is_ascii_digit()) || (a.len() > 1 && a.starts_with('0')) {
        return Err(OicError::invalid_request(format!("{what} amount `{a}` is not a canonical decimal integer")));
    }
    if a == "0" {
        return Err(OicError::invalid_request(format!("{what} amount must be positive")));
    }
    // Canonical decimals of equal length compare as numbers.
    if a.len() > MAX_SDK_INT.len() || (a.len() == MAX_SDK_INT.len() && a > MAX_SDK_INT) {
        return Err(OicError::invalid_request(format!("{what} amount `{a}` overflows the 256-bit Cosmos SDK Int")));
    }
    Ok(())
}

/// `sdk.Coins.Validate`: not empty, each coin valid and positive, denoms
/// strictly ascending (sorted, no duplicates).
fn check_coins(cs: &[Coin], what: &str) -> OicResult<()> {
    if cs.is_empty() {
        return Err(OicError::invalid_request(format!("{what} has no coins")));
    }
    for c in cs {
        check_coin(c, what)?;
    }
    if cs.windows(2).any(|w| w[0].denom >= w[1].denom) {
        return Err(OicError::invalid_request(format!("{what} coins must be sorted by denom with no duplicates")));
    }
    Ok(())
}

/// Longest bech32 prefix for a 20-byte account address. Bech32 strings end
/// at 90 characters, and the address takes 39 after the prefix: the `1`
/// separator, 32 data characters and 6 checksum characters. A longer prefix
/// gives a granter or grantee that [`address::decode`] and the chain refuse.
const MAX_ACCOUNT_PREFIX_LEN: usize = 90 - 39;

fn check_text(chain_id: &str, prefix: &str) -> OicResult<()> {
    if chain_id.is_empty() {
        return Err(OicError::invalid_request("chain_id is empty"));
    }
    if prefix.is_empty() || !prefix.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()) {
        return Err(OicError::invalid_request(format!("bech32 prefix `{prefix}` is not a lowercase prefix")));
    }
    if prefix.len() > MAX_ACCOUNT_PREFIX_LEN {
        return Err(OicError::invalid_request(format!(
            "bech32 prefix `{prefix}` is longer than {MAX_ACCOUNT_PREFIX_LEN} characters, so its account addresses exceed 90"
        )));
    }
    Ok(())
}

fn check_point(key: &[u8; 33], what: &str) -> OicResult<()> {
    if !matches!(key[0], 2 | 3) || VerifyingKey::from_sec1_bytes(key).is_err() {
        return Err(OicError::invalid_request(format!("{what} is not a compressed secp256k1 point")));
    }
    Ok(())
}

fn sign_doc(body: &TxBody, key: &[u8; 33], sequence: u64, fee: &Coin, gas_limit: u64, chain_id: &str, account_number: u64) -> SignDoc {
    let auth = AuthInfo {
        signer_infos: vec![SignerInfo { public_key: encode_secp256k1_pubkey(key), mode: SIGN_MODE_DIRECT, sequence }],
        fee: Fee { amount: vec![fee.clone()], gas_limit, payer: String::new(), granter: String::new() },
    };
    SignDoc { body_bytes: body.encode(), auth_info_bytes: auth.encode(), chain_id: chain_id.to_string(), account_number }
}

fn assemble(doc: &SignDoc, doc_bytes: &[u8], key: &[u8; 33], signature: &[u8]) -> OicResult<Vec<u8>> {
    verify_signature(key, doc_bytes, signature)?;
    Ok(TxRaw { body_bytes: doc.body_bytes.clone(), auth_info_bytes: doc.auth_info_bytes.clone(), signatures: vec![signature.to_vec()] }.encode())
}

// ---------------------------------------------------------------------------
// exit grant
// ---------------------------------------------------------------------------

/// Everything an exit grant commits to. Two equal values build equal bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExitGrantParams {
    /// `SignDoc.chain_id`.
    pub chain_id: String,
    /// Account address prefix, such as `cosmos`.
    pub bech32_prefix: String,
    /// The wallet's 33-byte compressed key (the granter's key).
    pub wallet_key: [u8; 33],
    /// The user's exit address on this chain (the grantee).
    pub exit_address: [u8; 20],
    /// The wallet's account number.
    pub account_number: u64,
    /// The wallet's sequence that this exit uses up when it lands.
    pub sequence: u64,
    /// The fee of the exit grant transaction, fixed at signing.
    pub fee: Coin,
    /// The gas limit of the exit grant transaction.
    pub gas_limit: u64,
    /// The amount sent to the exit address in the same transaction.
    pub fee_float: Coin,
    /// The grant expiration: `None` on SDK 0.46 and later.
    pub expiration: Option<Timestamp>,
}

/// An unsigned exit grant; see the module docs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExitGrant {
    params: ExitGrantParams,
    doc: SignDoc,
    doc_bytes: Vec<u8>,
}

impl ExitGrant {
    /// Build the exit grant. Refuses (`InvalidRequest`): an empty chain id,
    /// a bad prefix, a wallet key that is not a compressed secp256k1 point,
    /// an exit address equal to the wallet's address, a zero gas limit, an
    /// invalid or zero fee or fee float, and an expiration out of range.
    pub fn build(p: &ExitGrantParams) -> OicResult<ExitGrant> {
        check_text(&p.chain_id, &p.bech32_prefix)?;
        check_point(&p.wallet_key, "wallet key")?;
        let wallet = address::account_address(&p.wallet_key);
        if wallet == p.exit_address {
            return Err(OicError::invalid_request("the exit address is the wallet's own address; x/authz refuses a self-grant"));
        }
        if p.gas_limit == 0 {
            return Err(OicError::invalid_request("gas limit is zero"));
        }
        check_coin(&p.fee, "fee")?;
        check_coin(&p.fee_float, "fee float")?;
        if let Some(t) = &p.expiration {
            t.check()?;
        }
        let granter = address::encode(&p.bech32_prefix, &wallet);
        let grantee = address::encode(&p.bech32_prefix, &p.exit_address);
        let authorization = Any { type_url: GENERIC_AUTHORIZATION_TYPE_URL.to_string(), value: GenericAuthorization { msg: MSG_SEND_TYPE_URL.to_string() }.encode() };
        let grant = MsgGrant { granter: granter.clone(), grantee: grantee.clone(), grant: Grant { authorization, expiration: p.expiration } };
        let float = MsgSend { from_address: granter, to_address: grantee, amount: vec![p.fee_float.clone()] };
        let body = TxBody {
            messages: vec![
                Any { type_url: MSG_GRANT_TYPE_URL.to_string(), value: grant.encode() },
                Any { type_url: MSG_SEND_TYPE_URL.to_string(), value: float.encode() },
            ],
            memo: String::new(),
            timeout_height: 0,
        };
        let doc = sign_doc(&body, &p.wallet_key, p.sequence, &p.fee, p.gas_limit, &p.chain_id, p.account_number);
        let doc_bytes = doc.encode();
        Ok(ExitGrant { params: p.clone(), doc, doc_bytes })
    }

    /// The parameters this grant was built from.
    pub fn params(&self) -> &ExitGrantParams {
        &self.params
    }

    /// The protobuf `SignDoc` bytes the wallet key signs.
    pub fn sign_doc_bytes(&self) -> Vec<u8> {
        self.doc_bytes.clone()
    }

    /// `SHA256(SignDoc)`: the prehash the wallet key signs.
    pub fn digest(&self) -> [u8; 32] {
        Sha256::digest(&self.doc_bytes).into()
    }

    /// Check a 64-byte low-s `r || s` signature of the wallet key over the
    /// `SignDoc` and return the `TxRaw` bytes.
    pub fn assemble(&self, signature: &[u8]) -> OicResult<Vec<u8>> {
        assemble(&self.doc, &self.doc_bytes, &self.params.wallet_key, signature)
    }

    /// The check a signer runs before it signs: `sign_doc` must be exactly
    /// the exit grant of `params`, byte for byte.
    pub fn check_sign_doc(params: &ExitGrantParams, sign_doc: &[u8]) -> OicResult<()> {
        if ExitGrant::build(params)?.doc_bytes != sign_doc {
            return Err(OicError::unverifiable("the SignDoc is not the exit grant of these parameters"));
        }
        Ok(())
    }
}

/// A signed exit grant that [`read_exit_grant`] accepted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedExitGrant {
    /// The parameters the transaction commits to.
    pub params: ExitGrantParams,
    /// `SHA256(TxRaw)`: the chain transaction hash.
    pub tx_hash: [u8; 32],
}

impl SignedExitGrant {
    /// The granter (the wallet) as a bech32 address.
    pub fn granter(&self) -> String {
        address::encode(&self.params.bech32_prefix, &address::account_address(&self.params.wallet_key))
    }

    /// The grantee (the exit address) as a bech32 address.
    pub fn grantee(&self) -> String {
        address::encode(&self.params.bech32_prefix, &self.params.exit_address)
    }
}

/// Read and check signed exit grant bytes (`TxRaw`), as the user does after
/// opening the time lock. The chain id and the account number are not in
/// the transaction, so the caller supplies them. Refuses anything that
/// [`ExitGrant::build`] would not build from the same values, a
/// `timeout_height`, and a signature that does not verify.
pub fn read_exit_grant(tx_raw: &[u8], bech32_prefix: &str, chain_id: &str, account_number: u64) -> OicResult<SignedExitGrant> {
    let raw = TxRaw::decode(tx_raw)?;
    let body = TxBody::decode(&raw.body_bytes)?;
    let auth = AuthInfo::decode(&raw.auth_info_bytes)?;
    if body.timeout_height != 0 {
        return Err(OicError::unverifiable(format!("an exit grant must have no timeout_height, got {}", body.timeout_height)));
    }
    let [grant_any, float_any] = body.messages.as_slice() else {
        return Err(OicError::unverifiable(format!("an exit grant has exactly 2 messages, got {}", body.messages.len())));
    };
    if grant_any.type_url != MSG_GRANT_TYPE_URL || float_any.type_url != MSG_SEND_TYPE_URL {
        return Err(OicError::unverifiable("an exit grant is a MsgGrant followed by a MsgSend"));
    }
    let grant = MsgGrant::decode(&grant_any.value)?;
    if grant.grant.authorization.type_url != GENERIC_AUTHORIZATION_TYPE_URL || GenericAuthorization::decode(&grant.grant.authorization.value)?.msg != MSG_SEND_TYPE_URL {
        return Err(OicError::unverifiable("an exit grant authorizes MsgSend through a GenericAuthorization"));
    }
    let float = MsgSend::decode(&float_any.value)?;
    let [signer] = auth.signer_infos.as_slice() else {
        return Err(OicError::unverifiable("an exit grant has exactly one signer"));
    };
    let wallet_key: [u8; 33] = decode_secp256k1_pubkey(&signer.public_key)?.try_into().map_err(|_| OicError::unverifiable("signer key must be 33 bytes"))?;
    let exit_address: [u8; 20] = address::decode(bech32_prefix, &grant.grantee)?.try_into().map_err(|_| OicError::unverifiable("the grantee is not a 20-byte account address"))?;
    let [fee_float] = float.amount.as_slice() else {
        return Err(OicError::unverifiable("the fee float is exactly one coin"));
    };
    let [fee] = auth.fee.amount.as_slice() else {
        return Err(OicError::unverifiable("the fee is exactly one coin"));
    };
    let params = ExitGrantParams {
        chain_id: chain_id.to_string(),
        bech32_prefix: bech32_prefix.to_string(),
        wallet_key,
        exit_address,
        account_number,
        sequence: signer.sequence,
        fee: fee.clone(),
        gas_limit: auth.fee.gas_limit,
        fee_float: fee_float.clone(),
        expiration: grant.grant.expiration,
    };
    let rebuilt = ExitGrant::build(&params).map_err(|e| OicError::unverifiable(e.detail))?;
    if rebuilt.doc.body_bytes != raw.body_bytes || rebuilt.doc.auth_info_bytes != raw.auth_info_bytes {
        return Err(OicError::unverifiable("the transaction is not the exit grant its own fields describe"));
    }
    let [sig] = raw.signatures.as_slice() else {
        return Err(OicError::unverifiable("an exit grant carries exactly one signature"));
    };
    verify_signature(&wallet_key, &rebuilt.doc_bytes, sig)?;
    Ok(SignedExitGrant { params, tx_hash: crate::tx_hash(tx_raw) })
}

// ---------------------------------------------------------------------------
// exit sweep
// ---------------------------------------------------------------------------

/// Everything an exit sweep commits to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExitSweepParams {
    /// `SignDoc.chain_id`.
    pub chain_id: String,
    /// Account address prefix, such as `cosmos`.
    pub bech32_prefix: String,
    /// The user's 33-byte compressed exit key (the grantee's key).
    pub exit_key: [u8; 33],
    /// The exit key's account number (the account exists after the grant
    /// lands, because the fee float funds it).
    pub exit_account_number: u64,
    /// The exit key's sequence.
    pub exit_sequence: u64,
    /// The wallet's 20-byte address (the granter).
    pub wallet_address: [u8; 20],
    /// Where the swept coins go: a bech32 address with this chain's prefix.
    pub destination: String,
    /// The wallet's coins to sweep, sorted by denom.
    pub amounts: Vec<Coin>,
    /// The fee, paid by the exit key.
    pub fee: Coin,
    /// The gas limit.
    pub gas_limit: u64,
    /// `0` for no timeout.
    pub timeout_height: u64,
}

/// An unsigned exit sweep; see the module docs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExitSweep {
    params: ExitSweepParams,
    doc: SignDoc,
    doc_bytes: Vec<u8>,
}

impl ExitSweep {
    /// Build the sweep. Refuses (`InvalidRequest`): an empty chain id, a bad
    /// prefix, an exit key that is not a compressed secp256k1 point, a wallet
    /// address equal to the exit key's address, a destination that is not a
    /// bech32 address with this prefix, coins the bank module refuses, and a
    /// zero gas limit.
    pub fn build(p: &ExitSweepParams) -> OicResult<ExitSweep> {
        check_text(&p.chain_id, &p.bech32_prefix)?;
        check_point(&p.exit_key, "exit key")?;
        let exit = address::account_address(&p.exit_key);
        if exit == p.wallet_address {
            return Err(OicError::invalid_request("the wallet address is the exit key's own address"));
        }
        let dest = address::decode(&p.bech32_prefix, &p.destination).map_err(|e| OicError::invalid_request(format!("destination: {}", e.detail)))?;
        if !matches!(dest.len(), 20 | 32) {
            return Err(OicError::invalid_request("destination is not a 20- or 32-byte address"));
        }
        if p.gas_limit == 0 {
            return Err(OicError::invalid_request("gas limit is zero"));
        }
        check_coins(&p.amounts, "sweep")?;
        check_coin(&p.fee, "fee")?;
        let send = MsgSend { from_address: address::encode(&p.bech32_prefix, &p.wallet_address), to_address: p.destination.clone(), amount: p.amounts.clone() };
        let exec = MsgExec { grantee: address::encode(&p.bech32_prefix, &exit), msgs: vec![Any { type_url: MSG_SEND_TYPE_URL.to_string(), value: send.encode() }] };
        let body = TxBody { messages: vec![Any { type_url: MSG_EXEC_TYPE_URL.to_string(), value: exec.encode() }], memo: String::new(), timeout_height: p.timeout_height };
        let doc = sign_doc(&body, &p.exit_key, p.exit_sequence, &p.fee, p.gas_limit, &p.chain_id, p.exit_account_number);
        let doc_bytes = doc.encode();
        Ok(ExitSweep { params: p.clone(), doc, doc_bytes })
    }

    /// The parameters this sweep was built from.
    pub fn params(&self) -> &ExitSweepParams {
        &self.params
    }

    /// The protobuf `SignDoc` bytes the exit key signs.
    pub fn sign_doc_bytes(&self) -> Vec<u8> {
        self.doc_bytes.clone()
    }

    /// `SHA256(SignDoc)`: the prehash the exit key signs.
    pub fn digest(&self) -> [u8; 32] {
        Sha256::digest(&self.doc_bytes).into()
    }

    /// Check a 64-byte low-s `r || s` signature of the exit key over the
    /// `SignDoc` and return the `TxRaw` bytes.
    pub fn assemble(&self, signature: &[u8]) -> OicResult<Vec<u8>> {
        assemble(&self.doc, &self.doc_bytes, &self.params.exit_key, signature)
    }
}
