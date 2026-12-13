//! # oic-adapter-cosmos
//!
//! Cosmos SDK chain adapter for Open Institutional Custody (RFC 0001 §8, §11.2).
//! It implements [`oic_adapter_api::ChainAdapter`] for one narrow capability:
//! a single `x/bank` `MsgSend` of the chain's native staking denom, signed
//! with `SIGN_MODE_DIRECT` by one secp256k1 account key.
//!
//! ## How to use it
//!
//! 1. Enrol a [`ChainProfile`] with `adapter_id = "cosmos"`,
//!    `accepted_versions = ["sign_mode_direct"]`, `finality_commitment =
//!    "finalized"`, and `network_binding` = canonical CBOR of a
//!    [`CosmosNetworkBinding`] (see [`CosmosNetworkBinding::to_profile_bytes`]).
//! 2. Register the wallet: the key descriptor scheme is
//!    `EcdsaSecp256k1Sha256Prehashed` with a 33-byte compressed key; the
//!    wallet address is the 20 raw bytes from [`CosmosAdapter::derive_address`].
//!    A threshold key comes from `oic-crypto-provider-cggmp24-secp256k1`
//!    (`Cggmp24Secp256k1Provider::for_scheme` with this scheme), whose
//!    aggregate is the 64-byte low-s `r || s` this adapter assembles; not
//!    audited, never use with real funds.
//! 3. Build with [`ChainAdapter::build_candidate`] from evidence carrying the
//!    items in [`evidence`]. The candidate's `native_unsigned_bytes` is the
//!    protobuf `SignDoc`; its one signing payload is `SHA256(SignDoc)`.
//! 4. The signer runs [`ChainAdapter::verify_candidate`] on the same bytes,
//!    signs the payload (64-byte low-s `r || s`), and
//!    [`ChainAdapter::assemble_signed_transaction`] returns the `TxRaw`
//!    bytes, whose uppercase hex SHA-256 is the chain transaction hash.
//! 5. Track the transaction with [`ChainAdapter::observe`]; release exposure
//!    of an unlanded family only on [`ChainAdapter::prove_invalidation`]
//!    returning `Definitive`.
//!
//! ## What it refuses (A27)
//!
//! Every message in the body is checked before anything else: any
//! `type_url` other than `/cosmos.bank.v1beta1.MsgSend` (authz `MsgExec` or
//! `MsgGrant`, feegrant, staking, governance, IBC, CosmWasm, anything
//! unknown) rejects the **whole** candidate with `UnsupportedCapability`,
//! and so does a second `MsgSend`. A fee granter, a fee payer other than the
//! sender, a memo, a multisig signer, extension options, unordered
//! transactions and timestamp timeouts are rejected too. The test
//! `a27_unknown_message_or_authz_hidden_in_batch_rejects_whole_candidate` in
//! `tests/adapter.rs` exercises each case.
//!
//! The adapter is pure: no I/O, no clock. The protobuf, bech32 and SignDoc
//! code is hand-written; `tests/differential.rs` checks it against
//! `cosmos-sdk-proto`, `prost` and `bech32` (dev-dependencies only).
//!
//! ## The exit (outside the adapter)
//!
//! The [`exit`] module builds the pre-signed user exit of a super wallet: an
//! authz `MsgGrant` with no `timeout_height`, and the `MsgExec` sweep that
//! the user's exit key signs after it lands. It is a separate API, not a
//! [`ChainAdapter`] operation, so the adapter's own refusal of authz (A27)
//! does not change. **Not audited; never use with real funds.**

pub mod address;
pub mod evidence;
pub mod exit;
pub mod proto;
pub mod tx;

use evidence::*;
use k256::ecdsa::{signature::hazmat::PrehashVerifier, Signature, VerifyingKey};
use oic_adapter_api::*;
use oic_domain_types::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tx::*;

/// `adapter_id` of this adapter.
pub const ADAPTER_ID: &str = "cosmos";
/// Crate version; candidates record it and the verifier refuses any other.
pub const ADAPTER_VERSION: &str = env!("CARGO_PKG_VERSION");
/// Identity of the pinned verification code; its SHA-256 is `verifier_build_hash`.
pub const VERIFIER_BUILD_ID: &str = concat!("oic-adapter-cosmos/", env!("CARGO_PKG_VERSION"), "/verifier/sign-mode-direct-single-msgsend-native-denom-v1");
/// The only `ChainProfile.accepted_versions` string this adapter understands.
pub const VERSION_SIGN_MODE_DIRECT: &str = "sign_mode_direct";
/// `NativeSigningPayload.native_signing_context` of every payload.
pub const SIGNING_CONTEXT: &str = "cosmos-sign-mode-direct";
/// Replacement and expiry rule committed into every envelope.
pub const REPLACEMENT_RULE: &str = "A Cosmos transaction is bound to (account_number, sequence) and a timeout_height. A rebuild with the same \
     sequence conflicts with the original; exposure is retained until finalized evidence shows the sequence consumed without a \
     successful family transaction, or the timeout height passed with no family transaction committed";

/// `SHA256(VERIFIER_BUILD_ID)`.
pub fn verifier_build_hash() -> Hash32 {
    oic_canonical_encoding::sha256(VERIFIER_BUILD_ID.as_bytes())
}

/// What `ChainProfile.network_binding` holds for a Cosmos profile.
///
/// Encode it with [`CosmosNetworkBinding::to_profile_bytes`] when enrolling a
/// profile; the adapter decodes it with [`CosmosNetworkBinding::from_profile`]
/// and refuses a profile whose binding is not canonical or is incomplete.
///
/// ```
/// use oic_adapter_cosmos::CosmosNetworkBinding;
/// let b = CosmosNetworkBinding { chain_id: "cosmoshub-4".into(), bech32_prefix: "cosmos".into(), native_denom: "uatom".into(), max_timeout_blocks: 100 };
/// let bytes = b.to_profile_bytes().unwrap();
/// assert_eq!(oic_canonical_encoding::from_canonical_bytes::<CosmosNetworkBinding>(bytes.as_slice()).unwrap(), b);
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CosmosNetworkBinding {
    /// `SignDoc.chain_id`; the signature commits to it.
    pub chain_id: String,
    /// Account address prefix, such as `cosmos` or `osmo`.
    pub bech32_prefix: String,
    /// The one denom this profile sends and pays fees in, such as `uatom`.
    pub native_denom: String,
    /// Upper bound on `timeout_height - evidence height`; the builder uses it as the window.
    pub max_timeout_blocks: u64,
}

impl CosmosNetworkBinding {
    /// Canonical bytes for `ChainProfile.network_binding`.
    pub fn to_profile_bytes(&self) -> OicResult<Bytes> {
        Ok(Bytes(oic_canonical_encoding::canonical_bytes(self)?))
    }

    /// Decode and validate a profile's binding; `ScopeMismatch` when it is not a Cosmos binding.
    pub fn from_profile(profile: &ChainProfile) -> OicResult<Self> {
        let b: CosmosNetworkBinding = oic_canonical_encoding::from_canonical_bytes(profile.network_binding.as_slice())
            .map_err(|_| OicError::scope("Cosmos profile network_binding must be a canonical CosmosNetworkBinding"))?;
        if b.chain_id.is_empty() || b.bech32_prefix.is_empty() || b.native_denom.is_empty() || b.max_timeout_blocks == 0 {
            return Err(OicError::scope("Cosmos network binding has an empty chain_id, prefix, denom, or timeout window"));
        }
        Ok(b)
    }
}

/// Canonically encoded `native_detail` of a decoded Cosmos operation, bound
/// into the envelope through the decoded-operation hash.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CosmosNativeDetail {
    /// SHA-256 of the `SignDoc` bytes: the digest the key signs.
    pub sign_doc_sha256: Hash32,
    /// `SignDoc.chain_id`; equals the profile binding's `chain_id`.
    pub chain_id: String,
    /// Sender's account number from `account:` evidence.
    pub account_number: u64,
    /// Sender's sequence; must be the account's next sequence in evidence.
    pub sequence: u64,
    /// Sender bech32 address; must be the wallet's.
    pub from_address: String,
    /// Recipient bech32 address; must be the registered destination.
    pub to_address: String,
    /// Sent denom; always the profile's native denom.
    pub denom: String,
    /// Fee offered, in the native denom.
    pub fee_amount: Amount,
    /// Gas limit written into `Fee`; non-zero.
    pub gas_limit: u64,
    /// Height after which the transaction can no longer be included; above the
    /// evidence height and at most `max_timeout_blocks` past it.
    pub timeout_height: u64,
    /// `type_url` of every body message; only one `MsgSend` is accepted.
    pub message_type_urls: Vec<String>,
}

/// The Cosmos adapter. Stateless; construct with `CosmosAdapter` or [`CosmosAdapter::new`].
#[derive(Clone, Copy, Debug, Default)]
pub struct CosmosAdapter;

impl CosmosAdapter {
    /// A new (stateless) adapter.
    pub fn new() -> Self {
        CosmosAdapter
    }
}

// ---------------------------------------------------------------------------
// scope helpers
// ---------------------------------------------------------------------------

fn check_profile(profile: &ChainProfile) -> OicResult<CosmosNetworkBinding> {
    if profile.adapter_id.as_str() != ADAPTER_ID {
        return Err(OicError::scope(format!("profile adapter_id `{}` is not `{ADAPTER_ID}`", profile.adapter_id)));
    }
    if profile.accepted_versions.is_empty() || profile.accepted_versions.iter().any(|v| v != VERSION_SIGN_MODE_DIRECT) {
        return Err(OicError::unsupported(format!("Cosmos profiles must accept exactly `{VERSION_SIGN_MODE_DIRECT}`")));
    }
    if profile.finality_commitment != COMMITMENT_FINALIZED {
        return Err(OicError::unsupported(format!("Cosmos finality commitment must be `{COMMITMENT_FINALIZED}`")));
    }
    CosmosNetworkBinding::from_profile(profile)
}

fn check_chain_id_evidence(binding: &CosmosNetworkBinding, ev: &EvidenceBundle) -> OicResult<()> {
    if get_item(ev, KEY_CHAIN_ID)? != binding.chain_id.as_bytes() {
        return Err(OicError::scope("evidence chain_id does not match the profile network binding"));
    }
    Ok(())
}

/// The 33-byte compressed secp256k1 key of a public key, validated as a curve point.
fn secp_key(pk: &PublicKey) -> OicResult<[u8; 33]> {
    if pk.scheme != SchemeId::EcdsaSecp256k1Sha256Prehashed {
        return Err(OicError::unsupported(format!("Cosmos adapter does not support key scheme {:?}", pk.scheme)));
    }
    let k: [u8; 33] = pk.bytes.as_slice().try_into().map_err(|_| OicError::invalid_request("Cosmos public key must be 33-byte compressed secp256k1"))?;
    VerifyingKey::from_sec1_bytes(&k).map_err(|_| OicError::invalid_request("Cosmos public key is not a valid secp256k1 point"))?;
    Ok(k)
}

fn check_key(key: &KeyDescriptor) -> OicResult<[u8; 33]> {
    if key.scheme != SchemeId::EcdsaSecp256k1Sha256Prehashed {
        return Err(OicError::unsupported(format!("Cosmos adapter does not support key scheme {:?}", key.scheme)));
    }
    secp_key(&key.public_key)
}

fn check_wallet_scope(profile: &ChainProfile, wallet: &ChainWallet, key: &KeyDescriptor) -> OicResult<[u8; 33]> {
    let pk = check_key(key)?;
    if wallet.address.as_slice() != address::account_address(&pk) {
        return Err(OicError::scope("wallet address is not RIPEMD160(SHA256(key)) of the key descriptor"));
    }
    if wallet.chain_profile_id != profile.chain_profile_id || wallet.network_id != profile.network_id {
        return Err(OicError::scope("wallet chain profile / network does not match profile"));
    }
    if wallet.key_id != key.key_id || wallet.key_epoch != key.key_epoch {
        return Err(OicError::scope("wallet key_id/key_epoch does not match key descriptor"));
    }
    if !key.networks.contains(&profile.network_id) {
        return Err(OicError::scope("key descriptor is not enrolled for this network"));
    }
    Ok(pk)
}

fn check_candidate_scope(candidate: &Candidate, profile: &ChainProfile) -> OicResult<()> {
    if candidate.chain_profile_id != profile.chain_profile_id {
        return Err(OicError::scope("candidate chain_profile_id does not match profile"));
    }
    if candidate.adapter_id.as_str() != ADAPTER_ID {
        return Err(OicError::scope("candidate was not built for the Cosmos adapter"));
    }
    if candidate.adapter_version != ADAPTER_VERSION {
        return Err(OicError::scope(format!("candidate adapter_version `{}` does not match pinned verifier `{ADAPTER_VERSION}`", candidate.adapter_version)));
    }
    Ok(())
}

fn payloads_for(sign_doc: &[u8], key: &KeyDescriptor) -> Vec<NativeSigningPayload> {
    vec![NativeSigningPayload {
        payload_index: 0,
        scheme_id: SchemeId::EcdsaSecp256k1Sha256Prehashed,
        message_or_digest: Bytes(Sha256::digest(sign_doc).to_vec()),
        required_key_id: key.key_id.clone(),
        native_signing_context: SIGNING_CONTEXT.to_string(),
    }]
}

/// Verify a 64-byte `r || s` secp256k1 signature over `SHA256(message)`.
/// High-s signatures are rejected, as the Cosmos SDK ante handler does.
pub fn verify_signature(pubkey: &[u8; 33], message: &[u8], sig: &[u8]) -> OicResult<()> {
    let sig = Signature::from_slice(sig).map_err(|_| OicError::invalid_signature("Cosmos signature must be 64-byte r||s"))?;
    if sig.normalize_s().is_some() {
        return Err(OicError::invalid_signature("Cosmos signature has a high s value"));
    }
    let vk = VerifyingKey::from_sec1_bytes(pubkey).map_err(|_| OicError::invalid_signature("signer key is not a valid secp256k1 point"))?;
    vk.verify_prehash(&Sha256::digest(message), &sig).map_err(|_| OicError::invalid_signature("secp256k1 signature does not verify over SHA256(SignDoc)"))
}

/// SHA-256 of `TxRaw` bytes: the chain transaction hash.
pub fn tx_hash(tx_raw: &[u8]) -> [u8; 32] {
    Sha256::digest(tx_raw).into()
}

/// The `SignDoc` that `TxRaw` bytes were signed over, given the account number.
pub fn sign_doc_of(tx: &TxRaw, chain_id: &str, account_number: u64) -> SignDoc {
    SignDoc { body_bytes: tx.body_bytes.clone(), auth_info_bytes: tx.auth_info_bytes.clone(), chain_id: chain_id.to_string(), account_number }
}

// ---------------------------------------------------------------------------
// decode
// ---------------------------------------------------------------------------

/// Structural parse of a `SignDoc`, independent of evidence.
struct Parsed {
    doc: SignDoc,
    send: MsgSend,
    type_urls: Vec<String>,
    body: TxBody,
    signer_key: Vec<u8>,
    sequence: u64,
    fee: Fee,
}

/// Every message is checked before the count, so an unknown or authz message
/// anywhere in the batch rejects the whole candidate by name (A27).
fn parse_sign_doc(bytes: &[u8]) -> OicResult<Parsed> {
    let doc = SignDoc::decode(bytes)?;
    let body = TxBody::decode(&doc.body_bytes)?;
    let auth = AuthInfo::decode(&doc.auth_info_bytes)?;
    let type_urls: Vec<String> = body.messages.iter().map(|m| m.type_url.clone()).collect();
    for (i, m) in body.messages.iter().enumerate() {
        if m.type_url != MSG_SEND_TYPE_URL {
            return Err(OicError::unsupported(format!("message {i} has type `{}`; only `{MSG_SEND_TYPE_URL}` is supported and the whole transaction is rejected", m.type_url)));
        }
    }
    let [msg] = body.messages.as_slice() else {
        return Err(OicError::unsupported(format!("transaction carries {} messages; exactly one MsgSend is supported", body.messages.len())));
    };
    let send = MsgSend::decode(&msg.value)?;
    if !body.memo.is_empty() {
        return Err(OicError::unsupported("memos are not supported by this profile"));
    }
    let [signer] = auth.signer_infos.as_slice() else {
        return Err(OicError::unsupported(format!("transaction has {} signers; exactly one is supported", auth.signer_infos.len())));
    };
    if signer.mode != SIGN_MODE_DIRECT {
        return Err(OicError::unsupported(format!("sign mode {} is not SIGN_MODE_DIRECT", signer.mode)));
    }
    let signer_key = decode_secp256k1_pubkey(&signer.public_key)?;
    if !auth.fee.granter.is_empty() {
        return Err(OicError::unsupported("fee grants (Fee.granter) are not supported"));
    }
    Ok(Parsed { doc, send, type_urls, body, signer_key, sequence: signer.sequence, fee: auth.fee.clone() })
}

fn single_native_coin(coins: &[Coin], denom: &str, what: &str) -> OicResult<u128> {
    let [c] = coins else {
        return Err(OicError::unsupported(format!("{what} must be exactly one coin, got {}", coins.len())));
    };
    if c.denom != denom {
        return Err(OicError::scope(format!("{what} denom `{}` is not the profile native denom `{denom}`", c.denom)));
    }
    c.amount_u128()
}

struct Decoded {
    op: DecodedOperation,
    sequence: u64,
}

fn decode_sign_doc(bytes: &[u8], binding: &CosmosNetworkBinding, ctx: &VerifyContext<'_>, wallet_key: &[u8; 33]) -> OicResult<Decoded> {
    let p = parse_sign_doc(bytes)?;
    let ev = ctx.evidence;
    if p.doc.chain_id != binding.chain_id {
        return Err(OicError::scope(format!("SignDoc chain_id `{}` is not the profile chain `{}`", p.doc.chain_id, binding.chain_id)));
    }
    if p.signer_key.as_slice() != wallet_key {
        return Err(OicError::scope("SignerInfo public key is not the registered wallet key"));
    }
    let wallet_addr = address::account_address(wallet_key);
    let wallet_bech32 = address::encode(&binding.bech32_prefix, &wallet_addr);
    if p.send.from_address != wallet_bech32 {
        return Err(OicError::scope("MsgSend.from_address is not the wallet"));
    }
    if !p.fee.payer.is_empty() && p.fee.payer != wallet_bech32 {
        return Err(OicError::unsupported("a fee payer other than the sender is not supported"));
    }
    let account: AccountEvidence = get_canonical(ev, &account_key(&wallet_bech32))?;
    if p.doc.account_number != account.account_number {
        return Err(OicError::scope(format!("SignDoc account_number {} differs from evidence {}", p.doc.account_number, account.account_number)));
    }
    if p.sequence != account.sequence {
        return Err(OicError::stale_evidence(format!("signer sequence {} is not the account's next sequence {}", p.sequence, account.sequence)));
    }
    let timeout = p.body.timeout_height;
    if timeout == 0 {
        return Err(OicError::unverifiable("timeout_height is required"));
    }
    if timeout <= ev.state.height {
        return Err(OicError::stale_evidence(format!("timeout_height {timeout} is not above evidence height {}", ev.state.height)));
    }
    if timeout - ev.state.height > binding.max_timeout_blocks {
        return Err(OicError::unverifiable(format!("timeout_height {timeout} is more than {} blocks past evidence height", binding.max_timeout_blocks)));
    }
    if p.fee.gas_limit == 0 {
        return Err(OicError::unverifiable("fee gas_limit is zero"));
    }
    let fee_amount = single_native_coin(&p.fee.amount, &binding.native_denom, "fee")?;
    if ctx.asset.network_id != ctx.profile.network_id || ctx.asset.asset != AssetKind::Native {
        return Err(OicError::scope("registered asset is not this network's native denom"));
    }
    if ctx.asset.behavior != AssetBehaviorProfile::Standard {
        return Err(OicError::unsupported("asset behavior profile is non-standard; not automatically sendable"));
    }
    let amount = single_native_coin(&p.send.amount, &binding.native_denom, "MsgSend.amount")?;
    if amount == 0 {
        return Err(OicError::unverifiable("MsgSend amount is zero"));
    }
    let recipient = address::decode(&binding.bech32_prefix, &p.send.to_address)?;
    let detail = CosmosNativeDetail {
        sign_doc_sha256: oic_canonical_encoding::sha256(bytes),
        chain_id: p.doc.chain_id.clone(),
        account_number: p.doc.account_number,
        sequence: p.sequence,
        from_address: p.send.from_address.clone(),
        to_address: p.send.to_address.clone(),
        denom: binding.native_denom.clone(),
        fee_amount: Amount(fee_amount),
        gas_limit: p.fee.gas_limit,
        timeout_height: timeout,
        message_type_urls: p.type_urls.clone(),
    };
    let op = DecodedOperation::DirectTransfer {
        network_id: ctx.profile.network_id.clone(),
        asset: AssetKind::Native,
        sender: Bytes(wallet_addr.to_vec()),
        recipient: Bytes(recipient),
        amount_base_units: Amount(amount),
        native_value_base_units: Amount(amount),
        max_native_fee_base_units: Amount(fee_amount),
        native_detail: Bytes(oic_canonical_encoding::canonical_bytes(&detail)?),
    };
    Ok(Decoded { op, sequence: p.sequence })
}

fn parse_tx_hash(tx_id: &ChainTxId) -> OicResult<[u8; 32]> {
    let s = tx_id.as_str();
    if s.len() != 64 || s.bytes().any(|b| b.is_ascii_lowercase()) {
        return Err(OicError::invalid_request("Cosmos tx id must be 64 uppercase hex characters"));
    }
    let v = hex::decode(s).map_err(|_| OicError::invalid_request("Cosmos tx id must be hex"))?;
    Ok(v.try_into().expect("64 hex chars"))
}

impl ChainAdapter for CosmosAdapter {
    fn manifest(&self) -> AdapterManifest {
        AdapterManifest {
            adapter_id: AdapterId::unchecked(ADAPTER_ID),
            adapter_version: ADAPTER_VERSION.to_string(),
            verifier_build_hash: verifier_build_hash(),
            signing_schemes: vec![SchemeId::EcdsaSecp256k1Sha256Prehashed],
            accepted_transaction_versions: vec![VERSION_SIGN_MODE_DIRECT.to_string()],
            supported_operations: vec!["cosmos.bank.v1beta1.MsgSend (exactly one message, one coin of the profile native denom)".to_string()],
            supported_asset_standards: vec!["profile native denom (CosmosNetworkBinding.native_denom)".to_string()],
            replay_protection: "SIGN_MODE_DIRECT signature over SHA256(SignDoc), which commits to body, auth info (sequence), chain_id \
                and account_number"
                .to_string(),
            expiry_behavior: "TxBody.timeout_height is required, above the evidence height and at most max_timeout_blocks past it; \
                committed as expires_at_height"
                .to_string(),
            resource_lock_rules: "reserve CosmosSequence{network_id, account, sequence}".to_string(),
            fee_accounting: "max fee = the single Fee.amount coin in the native denom (charged in full); fee payer must be the sender; \
                fee granter unsupported"
                .to_string(),
            replacement_rules: REPLACEMENT_RULE.to_string(),
            known_external_authorities: vec!["x/authz grants held by other accounts (not issued here)".to_string(), "x/feegrant (unsupported)".to_string()],
            conformance_vector_set: format!("oic-adapter-cosmos/{ADAPTER_VERSION}: cosmos-sdk-proto/prost SignDoc+TxRaw differential, bech32 differential"),
        }
    }

    fn identify_network(&self, profile: &ChainProfile, evidence: &EvidenceBundle) -> OicResult<VerifiedNetworkContext> {
        let binding = check_profile(profile)?;
        check_evidence_scope(profile, evidence, None)?;
        check_chain_id_evidence(&binding, evidence)?;
        Ok(VerifiedNetworkContext {
            chain_profile_id: profile.chain_profile_id.clone(),
            chain_profile_hash: profile.hash()?,
            network_id: profile.network_id.clone(),
            state: evidence.state.clone(),
        })
    }

    fn build_candidate(&self, ctx: &BuildContext) -> OicResult<Candidate> {
        let profile = &ctx.profile;
        let binding = check_profile(profile)?;
        check_evidence_scope(profile, &ctx.evidence, Some(ctx.built_at))?;
        check_chain_id_evidence(&binding, &ctx.evidence)?;
        let pk = check_wallet_scope(profile, &ctx.wallet, &ctx.key)?;
        let intent = &ctx.intent;
        if intent.chain_profile_id != profile.chain_profile_id || intent.chain_wallet_id != ctx.wallet.chain_wallet_id || intent.vault_id != ctx.wallet.vault_id {
            return Err(OicError::scope("intent wallet/profile/vault does not match build context"));
        }
        let IntentOperation::AssetTransfer { asset_id, amount_base_units, destination_id, destination_version } = &intent.operation;
        if *asset_id != ctx.asset.asset_id || *destination_id != ctx.destination.destination_id || *destination_version != ctx.destination.version {
            return Err(OicError::scope("intent asset/destination does not match the build context"));
        }
        if ctx.asset.asset != AssetKind::Native {
            return Err(OicError::unsupported("only the profile native denom is supported"));
        }
        let from = address::encode(&binding.bech32_prefix, &address::account_address(&pk));
        let to = address::encode(&binding.bech32_prefix, ctx.destination.address.as_slice());
        let account: AccountEvidence = get_canonical(&ctx.evidence, &account_key(&from))?;
        let gas_limit = get_u64(&ctx.evidence, KEY_GAS_LIMIT)?;
        let fee_amount = get_u128(&ctx.evidence, KEY_FEE_AMOUNT)?;
        if Amount(fee_amount) > intent.constraints.max_network_fee_base_units {
            return Err(OicError::budget(format!("fee {fee_amount} exceeds intent max network fee {}", intent.constraints.max_network_fee_base_units)));
        }
        let coin = |a: u128| Coin { denom: binding.native_denom.clone(), amount: a.to_string() };
        let send = MsgSend { from_address: from, to_address: to, amount: vec![coin(amount_base_units.0)] };
        let body = TxBody {
            messages: vec![Any { type_url: MSG_SEND_TYPE_URL.to_string(), value: send.encode() }],
            memo: String::new(),
            timeout_height: ctx.evidence.state.height.checked_add(binding.max_timeout_blocks).ok_or_else(|| OicError::invalid_request("timeout height overflows"))?,
        };
        let auth = AuthInfo {
            signer_infos: vec![SignerInfo { public_key: encode_secp256k1_pubkey(&pk), mode: SIGN_MODE_DIRECT, sequence: account.sequence }],
            fee: Fee { amount: vec![coin(fee_amount)], gas_limit, payer: String::new(), granter: String::new() },
        };
        let doc = SignDoc { body_bytes: body.encode(), auth_info_bytes: auth.encode(), chain_id: binding.chain_id.clone(), account_number: account.account_number };
        let bytes = doc.encode();
        let candidate = Candidate {
            candidate_id: ctx.candidate_id.clone(),
            candidate_revision: ctx.candidate_revision,
            intent_id: intent.intent_id.clone(),
            operation_family_id: ctx.operation_family_id.clone(),
            chain_profile_id: profile.chain_profile_id.clone(),
            adapter_id: AdapterId::unchecked(ADAPTER_ID),
            adapter_version: ADAPTER_VERSION.to_string(),
            signing_payloads: payloads_for(&bytes, &ctx.key),
            native_unsigned_bytes: Bytes(bytes),
            evidence_bundle_hash: evidence_hash(&ctx.evidence)?,
            built_at: ctx.built_at,
        };
        let vctx = VerifyContext { profile, wallet: &ctx.wallet, key: &ctx.key, asset: &ctx.asset, destination: &ctx.destination, evidence: &ctx.evidence };
        self.verify_candidate(&candidate, &AuthorizationTarget::Intent(intent), &vctx)?;
        Ok(candidate)
    }

    fn decode_candidate(&self, candidate: &Candidate, ctx: &VerifyContext<'_>) -> OicResult<DecodedOperation> {
        let binding = check_profile(ctx.profile)?;
        check_candidate_scope(candidate, ctx.profile)?;
        let pk = check_key(ctx.key)?;
        Ok(decode_sign_doc(candidate.native_unsigned_bytes.as_slice(), &binding, ctx, &pk)?.op)
    }

    fn verify_candidate(&self, candidate: &Candidate, target: &AuthorizationTarget<'_>, ctx: &VerifyContext<'_>) -> OicResult<VerifiedOperation> {
        let profile = ctx.profile;
        let binding = check_profile(profile)?;
        check_evidence_scope(profile, ctx.evidence, None)?;
        check_candidate_scope(candidate, profile)?;
        check_chain_id_evidence(&binding, ctx.evidence)?;
        let pk = check_wallet_scope(profile, ctx.wallet, ctx.key)?;
        let bytes = candidate.native_unsigned_bytes.as_slice();
        let d = decode_sign_doc(bytes, &binding, ctx, &pk)?;
        let decoded = d.op;
        let payloads = payloads_for(bytes, ctx.key);
        if candidate.signing_payloads != payloads {
            return Err(OicError::unverifiable("candidate signing payloads differ from payloads derived from native bytes"));
        }
        let dest = ctx.destination;
        if dest.network_id != profile.network_id {
            return Err(OicError::scope("destination network does not match profile"));
        }
        if dest.address.as_slice() != decoded.recipient().as_slice() {
            return Err(OicError::scope("decoded recipient does not match the registered destination address"));
        }
        if !dest.allowed_assets.is_empty() && !dest.allowed_assets.contains(&ctx.asset.asset_id) {
            return Err(OicError::scope("destination does not allow this asset"));
        }
        let AuthorizationTarget::Intent(intent) = target else {
            return Err(OicError::unsupported("bounded templates are not defined for the Cosmos adapter"));
        };
        if intent.chain_profile_id != profile.chain_profile_id || candidate.intent_id != intent.intent_id || intent.chain_wallet_id != ctx.wallet.chain_wallet_id {
            return Err(OicError::scope("intent does not match candidate/profile/wallet"));
        }
        let IntentOperation::AssetTransfer { asset_id, amount_base_units, destination_id, destination_version } = &intent.operation;
        if *asset_id != ctx.asset.asset_id {
            return Err(OicError::scope("intent asset_id does not match the registered asset"));
        }
        if *destination_id != dest.destination_id || *destination_version != dest.version {
            return Err(OicError::scope("intent destination/version does not match the registered destination"));
        }
        if decoded.amount() != *amount_base_units {
            return Err(OicError::unverifiable(format!("decoded amount {} differs from authorized amount {amount_base_units}", decoded.amount())));
        }
        if decoded.max_native_fee() > intent.constraints.max_network_fee_base_units {
            return Err(OicError::budget(format!("fee {} exceeds authorized maximum {}", decoded.max_native_fee(), intent.constraints.max_network_fee_base_units)));
        }
        let claims = ResourceClaims {
            resources: vec![NativeResource::CosmosSequence { network_id: profile.network_id.clone(), account: decoded.sender().clone(), sequence: d.sequence }],
            asset_outflows: vec![AssetOutflow { asset_id: ctx.asset.asset_id.clone(), amount_base_units: decoded.amount() }],
            native_fees: vec![NativeFee { network_id: profile.network_id.clone(), amount_base_units: decoded.max_native_fee() }],
        };
        Ok(VerifiedOperation {
            decoded_operation_hash: decoded_operation_hash(&decoded)?,
            decoded,
            signing_payloads: payloads,
            claims,
            adapter_id: AdapterId::unchecked(ADAPTER_ID),
            adapter_version: ADAPTER_VERSION.to_string(),
            verifier_build_hash: verifier_build_hash(),
        })
    }

    fn signing_payloads(&self, native_unsigned_bytes: &Bytes, key: &KeyDescriptor) -> OicResult<Vec<NativeSigningPayload>> {
        check_key(key)?;
        SignDoc::decode(native_unsigned_bytes.as_slice())?;
        Ok(payloads_for(native_unsigned_bytes.as_slice(), key))
    }

    fn assemble_signed_transaction(&self, candidate: &Candidate, key: &KeyDescriptor, signatures: &[SignatureBytes]) -> OicResult<SignedTransaction> {
        let [sig] = signatures else {
            return Err(OicError::invalid_signature(format!("Cosmos transfers need exactly one signature, got {}", signatures.len())));
        };
        if sig.scheme != SchemeId::EcdsaSecp256k1Sha256Prehashed {
            return Err(OicError::invalid_signature(format!("signature scheme {:?} is not secp256k1/SHA-256", sig.scheme)));
        }
        let pk = check_key(key)?;
        let bytes = candidate.native_unsigned_bytes.as_slice();
        let p = parse_sign_doc(bytes)?;
        if p.signer_key.as_slice() != pk {
            return Err(OicError::scope("candidate signer is not the signing key"));
        }
        verify_signature(&pk, bytes, sig.bytes.as_slice())?;
        let raw = TxRaw { body_bytes: p.doc.body_bytes, auth_info_bytes: p.doc.auth_info_bytes, signatures: vec![sig.bytes.0.clone()] }.encode();
        let signed = SignedTransaction {
            candidate_id: candidate.candidate_id.clone(),
            candidate_revision: candidate.candidate_revision,
            chain_tx_id: ChainTxId::unchecked(hex::encode_upper(tx_hash(&raw))),
            signed_bytes: Bytes(raw),
        };
        self.verify_signed_transaction(&signed, candidate, key)?;
        Ok(signed)
    }

    fn verify_signed_transaction(&self, signed: &SignedTransaction, candidate: &Candidate, key: &KeyDescriptor) -> OicResult<VerifiedSignedTransaction> {
        if signed.candidate_id != candidate.candidate_id || signed.candidate_revision != candidate.candidate_revision {
            return Err(OicError::scope("signed transaction is for a different candidate/revision"));
        }
        let pk = check_key(key)?;
        let doc = SignDoc::decode(candidate.native_unsigned_bytes.as_slice())?;
        let raw = TxRaw::decode(signed.signed_bytes.as_slice())?;
        if raw.body_bytes != doc.body_bytes || raw.auth_info_bytes != doc.auth_info_bytes {
            return Err(OicError::unverifiable("signed transaction body/auth info differ from the approved SignDoc"));
        }
        let [sig] = raw.signatures.as_slice() else {
            return Err(OicError::unverifiable("signed transaction must carry exactly one signature"));
        };
        if parse_tx_hash(&signed.chain_tx_id)? != tx_hash(signed.signed_bytes.as_slice()) {
            return Err(OicError::unverifiable("chain_tx_id is not SHA256(TxRaw)"));
        }
        verify_signature(&pk, candidate.native_unsigned_bytes.as_slice(), sig)?;
        Ok(VerifiedSignedTransaction { signed: signed.clone(), verified_signers: vec![Bytes(pk.to_vec())] })
    }

    /// Report a committed transaction as `Included`, or `Finalized` once the
    /// evidence is at the finality commitment and `finality_depth` blocks
    /// deep. A `NotFound` lookup or a missing item is `StaleEvidence`.
    fn observe(&self, tx_id: &ChainTxId, profile: &ChainProfile, evidence: &EvidenceBundle) -> OicResult<ChainObservation> {
        check_profile(profile)?;
        check_evidence_scope(profile, evidence, None)?;
        let hash = parse_tx_hash(tx_id)?;
        let key = tx_key(&hash);
        let TxLookup::Committed(obs) = get_canonical::<TxLookup>(evidence, &key)? else {
            return Err(OicError::stale_evidence("transaction is not committed at the evidence height"));
        };
        let state = StateReference { height: obs.height, hash: obs.block_hash.clone(), commitment: evidence.state.commitment.clone() };
        let success = obs.code == 0;
        if evidence.state.commitment == profile.finality_commitment && evidence.state.height >= obs.height.saturating_add(profile.finality_depth) {
            Ok(ChainObservation::Finalized { l2_settlement: None,
                tx_id: tx_id.clone(),
                state,
                execution_success: success,
                fee_paid: obs.fee_paid,
                effects_hash: oic_canonical_encoding::sha256(get_item(evidence, &key)?),
            })
        } else {
            Ok(ChainObservation::Included { l2_settlement: None, tx_id: tx_id.clone(), state, execution_success: success, fee_paid: obs.fee_paid })
        }
    }

    /// `Definitive` only when the evidence is finalized, every family
    /// candidate's signed bytes are present and verify, no family transaction
    /// committed successfully, and each candidate is dead: either its
    /// sequence was consumed (account sequence advanced past it) or the
    /// evidence height passed its `timeout_height`. Everything else is `Unknown`.
    fn prove_invalidation(&self, family: &OperationFamilyId, candidates: &[Candidate], profile: &ChainProfile, evidence: &EvidenceBundle) -> OicResult<InvalidationEvidence> {
        let binding = check_profile(profile)?;
        check_evidence_scope(profile, evidence, None)?;
        check_chain_id_evidence(&binding, evidence)?;
        if candidates.is_empty() || evidence.state.commitment != profile.finality_commitment {
            return Ok(InvalidationEvidence::Unknown);
        }
        let mut reasons = Vec::new();
        for c in candidates {
            if &c.operation_family_id != family {
                return Err(OicError::invalid_request("candidate does not belong to the operation family"));
            }
            check_candidate_scope(c, profile)?;
            let p = parse_sign_doc(c.native_unsigned_bytes.as_slice())?;
            let Some(signed) = evidence.items.get(&signed_tx_key(c.candidate_id.as_str(), c.candidate_revision)) else {
                return Ok(InvalidationEvidence::Unknown);
            };
            let raw = TxRaw::decode(signed.as_slice())?;
            if raw.body_bytes != p.doc.body_bytes || raw.auth_info_bytes != p.doc.auth_info_bytes {
                return Err(OicError::unverifiable("signed_tx evidence does not match the candidate SignDoc"));
            }
            let key: [u8; 33] = p.signer_key.as_slice().try_into().map_err(|_| OicError::unverifiable("signer key must be 33 bytes"))?;
            for s in &raw.signatures {
                verify_signature(&key, c.native_unsigned_bytes.as_slice(), s)?;
            }
            let hash = tx_hash(signed.as_slice());
            let Ok(lookup) = get_canonical::<TxLookup>(evidence, &tx_key(&hash)) else {
                return Ok(InvalidationEvidence::Unknown);
            };
            match lookup {
                TxLookup::Committed(o) if o.code == 0 => return Ok(InvalidationEvidence::Unknown),
                TxLookup::Committed(o) => reasons.push(format!("{} committed with code {} at {}", hex::encode_upper(hash), o.code, o.height)),
                TxLookup::NotFound => {
                    let account: AccountEvidence = match get_canonical(evidence, &account_key(&p.send.from_address)) {
                        Ok(a) => a,
                        Err(_) => return Ok(InvalidationEvidence::Unknown),
                    };
                    if account.sequence > p.sequence {
                        reasons.push(format!("{} absent; sequence {} consumed (account at {})", hex::encode_upper(hash), p.sequence, account.sequence));
                    } else if evidence.state.height > p.body.timeout_height {
                        reasons.push(format!("{} absent; timeout_height {} passed", hex::encode_upper(hash), p.body.timeout_height));
                    } else {
                        return Ok(InvalidationEvidence::Unknown);
                    }
                }
            }
        }
        Ok(InvalidationEvidence::Definitive {
            reason: format!("no family transaction succeeded at finalized height {}: [{}]", evidence.state.height, reasons.join("; ")),
            state: evidence.state.clone(),
        })
    }

    fn validity_constraints(&self, candidate: &Candidate, _evidence: &EvidenceBundle) -> OicResult<ChainValidityConstraints> {
        let p = parse_sign_doc(candidate.native_unsigned_bytes.as_slice())?;
        Ok(ChainValidityConstraints { expires_at_height: Some(p.body.timeout_height), replacement_rule: REPLACEMENT_RULE.to_string() })
    }

    /// Returns the 20-byte account hash and, as display form, the bare hex of
    /// it: the bech32 prefix lives in the profile, which this call does not
    /// see. Use [`address::encode`] with the profile prefix for display.
    fn derive_address(&self, key: &PublicKey) -> OicResult<(Bytes, String)> {
        let pk = secp_key(key)?;
        let a = address::account_address(&pk);
        Ok((Bytes(a.to_vec()), hex::encode(a)))
    }
}
