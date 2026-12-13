//! # oic-adapter-aptos
//!
//! Aptos chain adapter for Open Institutional Custody (RFC 0001 §8, §11.2).
//! It implements [`oic_adapter_api::ChainAdapter`] for one narrow
//! capability: a `RawTransaction` whose payload is
//! `0x1::aptos_account::transfer(recipient, amount)` (native APT), sent and
//! paid for by one account and signed with that account's single Ed25519
//! key.
//!
//! ## How to use it
//!
//! 1. Enrol a [`ChainProfile`] with `adapter_id = "aptos"`,
//!    `accepted_versions = ["raw_transaction"]`, `finality_commitment =
//!    "finalized"`, and `network_binding` = canonical CBOR of an
//!    [`AptosNetworkBinding`] (see [`AptosNetworkBinding::to_profile_bytes`]).
//! 2. Register the wallet: the key descriptor scheme is `Ed25519Pure` with a
//!    32-byte key; the wallet address is the 32 bytes from
//!    [`AptosAdapter::derive_address`], `SHA3-256(key || 0x00)`.
//! 3. Build with [`ChainAdapter::build_candidate`] from evidence carrying the
//!    items in [`evidence`]. `native_unsigned_bytes` is the BCS
//!    `RawTransaction`; its one signing payload is the full
//!    [`tx::signing_message`], which the key signs as an Ed25519 message.
//! 4. The signer runs [`ChainAdapter::verify_candidate`] and signs;
//!    [`ChainAdapter::assemble_signed_transaction`] returns the BCS
//!    `SignedTransaction` (submit it as `application/x.aptos.signed_transaction+bcs`)
//!    and the `0x` hex transaction hash as `chain_tx_id`.
//! 5. Track it with [`ChainAdapter::observe`]; release exposure of an
//!    unlanded family only when [`ChainAdapter::prove_invalidation`] returns
//!    `Definitive`.
//!
//! ## What it refuses (A29)
//!
//! * **Fee payer**: the candidate must decode strictly as a plain
//!   `RawTransaction`; a `RawTransactionWithData` fee-payer or multi-agent
//!   message fails, and a signed transaction with a `FeePayer`,
//!   `MultiAgent`, `MultiEd25519` or `SingleSender` authenticator is
//!   `UnsupportedCapability`.
//! * **Signer set**: the sender must be the wallet, the account's
//!   on-chain authentication key must still be `SHA3-256(key || 0x00)` (a
//!   rotated key is `ScopeMismatch`), and the authenticator key must be the
//!   wallet key.
//! * **Expiration**: `expiration_timestamp_secs` must be after the ledger
//!   timestamp (`StaleEvidence`) and at most `max_expiration_secs` past it
//!   (`UnverifiableTransaction`).
//! * **Chain id**: the transaction's `chain_id` must equal the profile
//!   binding and the evidence (`ScopeMismatch`).
//!
//! `tests/adapter.rs` test `a29_changed_fee_payer_signer_set_expiration_or_chain_id_rejects`
//! exercises each case. The adapter is pure: no I/O, no clock. The BCS codec
//! is hand-written. `tests/differential.rs` checks it against bytes pinned
//! from `aptos-sdk =0.8.1`; the standalone crate `crates/adapter-aptos/reference`
//! (outside the workspace, so aptos-sdk's forced `serde_json/preserve_order`
//! never reaches other crates) re-derives those bytes and runs a
//! random-transaction differential.

pub mod bcs;
pub mod evidence;
pub mod tx;

use ed25519_dalek::{Signature, VerifyingKey};
use evidence::*;
use oic_adapter_api::*;
use oic_adapter_api::SignedTransaction;
use oic_domain_types::*;
use serde::{Deserialize, Serialize};
use tx::*;

/// `adapter_id` of this adapter.
pub const ADAPTER_ID: &str = "aptos";
/// Crate version; candidates record it and the verifier refuses any other.
pub const ADAPTER_VERSION: &str = env!("CARGO_PKG_VERSION");
/// Identity of the pinned verification code; its SHA-256 is `verifier_build_hash`.
pub const VERIFIER_BUILD_ID: &str = concat!("oic-adapter-aptos/", env!("CARGO_PKG_VERSION"), "/verifier/aptos-account-transfer-ed25519-v1");
/// The only `ChainProfile.accepted_versions` string this adapter understands.
pub const VERSION_RAW_TRANSACTION: &str = "raw_transaction";
/// `NativeSigningPayload.native_signing_context` of every payload.
pub const SIGNING_CONTEXT: &str = "aptos-raw-transaction";
/// Replacement and expiry rule committed into every envelope.
pub const REPLACEMENT_RULE: &str = "An Aptos transaction is bound to (sender, sequence_number) and an expiration timestamp. A rebuild with the \
     same sequence number conflicts with the original; exposure is retained until finalized evidence shows the sequence number consumed \
     without a successful family transaction, or the ledger timestamp passed the expiration with no family transaction committed";

/// `SHA256(VERIFIER_BUILD_ID)`.
pub fn verifier_build_hash() -> Hash32 {
    oic_canonical_encoding::sha256(VERIFIER_BUILD_ID.as_bytes())
}

/// What `ChainProfile.network_binding` holds for an Aptos profile.
///
/// Encode it with [`AptosNetworkBinding::to_profile_bytes`] when enrolling a
/// profile; the adapter decodes it with [`AptosNetworkBinding::from_profile`]
/// and refuses a binding that is not canonical or is incomplete.
///
/// ```
/// use oic_adapter_aptos::AptosNetworkBinding;
/// let b = AptosNetworkBinding { chain_id: 2, max_expiration_secs: 600 };
/// let bytes = b.to_profile_bytes().unwrap();
/// assert_eq!(oic_canonical_encoding::from_canonical_bytes::<AptosNetworkBinding>(bytes.as_slice()).unwrap(), b);
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AptosNetworkBinding {
    /// `RawTransaction.chain_id` (1 = mainnet, 2 = testnet, 4 = local).
    pub chain_id: u8,
    /// Upper bound on `expiration - ledger timestamp`; the builder uses it as the window.
    pub max_expiration_secs: u64,
}

impl AptosNetworkBinding {
    /// Canonical bytes for `ChainProfile.network_binding`.
    pub fn to_profile_bytes(&self) -> OicResult<Bytes> {
        Ok(Bytes(oic_canonical_encoding::canonical_bytes(self)?))
    }

    /// Decode and validate a profile's binding; `ScopeMismatch` when it is not an Aptos binding.
    pub fn from_profile(profile: &ChainProfile) -> OicResult<Self> {
        let b: AptosNetworkBinding = oic_canonical_encoding::from_canonical_bytes(profile.network_binding.as_slice())
            .map_err(|_| OicError::scope("Aptos profile network_binding must be a canonical AptosNetworkBinding"))?;
        if b.chain_id == 0 || b.max_expiration_secs == 0 {
            return Err(OicError::scope("Aptos network binding needs a non-zero chain id and expiration window"));
        }
        Ok(b)
    }
}

/// Canonically encoded `native_detail` of a decoded Aptos operation, bound
/// into the envelope through the decoded-operation hash.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AptosNativeDetail {
    /// SHA3-256 of the BCS `RawTransaction`.
    pub raw_transaction_sha3: Hash32,
    /// Chain id in the transaction; equals the profile binding and the evidence.
    pub chain_id: u8,
    /// Sender address (32 bytes); must be the wallet's.
    pub sender: Bytes,
    /// Sender sequence number; must be the account's next one in evidence.
    pub sequence_number: u64,
    /// Recipient address (32 bytes); must be the registered destination.
    pub recipient: Bytes,
    /// Amount transferred, in octas.
    pub amount_octas: u64,
    /// Gas units the sender allows; non-zero.
    pub max_gas_amount: u64,
    /// Octas per gas unit; non-zero. The worst-case fee is
    /// `max_gas_amount * gas_unit_price`.
    pub gas_unit_price: u64,
    /// Unix time after which the transaction can no longer be committed.
    pub expiration_timestamp_secs: u64,
    /// The called entry function, `0x1::aptos_account::transfer`.
    pub entry_function: String,
}

/// The Aptos adapter. Stateless; construct with `AptosAdapter` or [`AptosAdapter::new`].
#[derive(Clone, Copy, Debug, Default)]
pub struct AptosAdapter;

impl AptosAdapter {
    /// A new (stateless) adapter.
    pub fn new() -> Self {
        AptosAdapter
    }
}

// ---------------------------------------------------------------------------
// scope helpers
// ---------------------------------------------------------------------------

fn check_profile(profile: &ChainProfile) -> OicResult<AptosNetworkBinding> {
    if profile.adapter_id.as_str() != ADAPTER_ID {
        return Err(OicError::scope(format!("profile adapter_id `{}` is not `{ADAPTER_ID}`", profile.adapter_id)));
    }
    if profile.accepted_versions.is_empty() || profile.accepted_versions.iter().any(|v| v != VERSION_RAW_TRANSACTION) {
        return Err(OicError::unsupported(format!("Aptos profiles must accept exactly `{VERSION_RAW_TRANSACTION}`")));
    }
    if profile.finality_commitment != COMMITMENT_FINALIZED {
        return Err(OicError::unsupported(format!("Aptos finality commitment must be `{COMMITMENT_FINALIZED}`")));
    }
    AptosNetworkBinding::from_profile(profile)
}

fn check_chain_evidence(binding: &AptosNetworkBinding, ev: &EvidenceBundle) -> OicResult<()> {
    if get_item(ev, KEY_CHAIN_ID)? != [binding.chain_id] {
        return Err(OicError::scope("evidence chain_id does not match the profile network binding"));
    }
    Ok(())
}

fn ed_key(pk: &PublicKey) -> OicResult<[u8; 32]> {
    if pk.scheme != SchemeId::Ed25519Pure {
        return Err(OicError::unsupported(format!("Aptos adapter does not support key scheme {:?}", pk.scheme)));
    }
    let k: [u8; 32] = pk.bytes.as_slice().try_into().map_err(|_| OicError::invalid_request("Aptos Ed25519 public key must be 32 bytes"))?;
    VerifyingKey::from_bytes(&k).map_err(|_| OicError::invalid_request("Aptos public key is not a valid Ed25519 point"))?;
    Ok(k)
}

fn check_key(key: &KeyDescriptor) -> OicResult<[u8; 32]> {
    if key.scheme != SchemeId::Ed25519Pure {
        return Err(OicError::unsupported(format!("Aptos adapter does not support key scheme {:?}", key.scheme)));
    }
    ed_key(&key.public_key)
}

fn check_wallet_scope(profile: &ChainProfile, wallet: &ChainWallet, key: &KeyDescriptor) -> OicResult<[u8; 32]> {
    let pk = check_key(key)?;
    if wallet.address.as_slice() != ed25519_authentication_key(&pk) {
        return Err(OicError::scope("wallet address is not SHA3-256(key || 0x00) of the key descriptor"));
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
        return Err(OicError::scope("candidate was not built for the Aptos adapter"));
    }
    if candidate.adapter_version != ADAPTER_VERSION {
        return Err(OicError::scope(format!("candidate adapter_version `{}` does not match pinned verifier `{ADAPTER_VERSION}`", candidate.adapter_version)));
    }
    Ok(())
}

fn payloads_for(raw_bcs: &[u8], key: &KeyDescriptor) -> Vec<NativeSigningPayload> {
    vec![NativeSigningPayload {
        payload_index: 0,
        scheme_id: SchemeId::Ed25519Pure,
        message_or_digest: Bytes(signing_message(raw_bcs)),
        required_key_id: key.key_id.clone(),
        native_signing_context: SIGNING_CONTEXT.to_string(),
    }]
}

/// Verify a 64-byte Ed25519 signature (strict: canonical `s`, no small-order
/// key) over the signing message of `raw_bcs`.
pub fn verify_signature(pubkey: &[u8; 32], raw_bcs: &[u8], sig: &[u8]) -> OicResult<()> {
    let sig: [u8; 64] = sig.try_into().map_err(|_| OicError::invalid_signature("Aptos Ed25519 signature must be 64 bytes"))?;
    let vk = VerifyingKey::from_bytes(pubkey).map_err(|_| OicError::invalid_signature("signer key is not a valid Ed25519 point"))?;
    vk.verify_strict(&signing_message(raw_bcs), &Signature::from_bytes(&sig))
        .map_err(|_| OicError::invalid_signature("Ed25519 signature does not verify over the Aptos RawTransaction signing message"))
}

// ---------------------------------------------------------------------------
// decode
// ---------------------------------------------------------------------------

struct Decoded {
    op: DecodedOperation,
    sequence: u64,
}

fn decode_raw(bytes: &[u8], binding: &AptosNetworkBinding, ctx: &VerifyContext<'_>, wallet_key: &[u8; 32]) -> OicResult<Decoded> {
    let raw = RawTransaction::decode(bytes)?;
    let (recipient, amount) = raw.payload.apt_transfer_args()?;
    let ev = ctx.evidence;
    if raw.chain_id != binding.chain_id {
        return Err(OicError::scope(format!("transaction chain_id {} is not the profile chain {}", raw.chain_id, binding.chain_id)));
    }
    let wallet = ed25519_authentication_key(wallet_key);
    if raw.sender != wallet {
        return Err(OicError::scope("transaction sender is not the wallet"));
    }
    let account: AccountEvidence = get_canonical(ev, &account_key(&wallet))?;
    if account.authentication_key.as_slice() != wallet {
        return Err(OicError::scope("the account's authentication key was rotated; the registered key no longer controls it"));
    }
    if raw.sequence_number < account.sequence_number {
        return Err(OicError::resource_conflict(format!("sequence number {} already consumed (account at {})", raw.sequence_number, account.sequence_number)));
    }
    if raw.sequence_number > account.sequence_number {
        return Err(OicError::unverifiable(format!("sequence number {} is ahead of the account's next {}", raw.sequence_number, account.sequence_number)));
    }
    let now = get_u64(ev, KEY_LEDGER_TIMESTAMP)?;
    if raw.expiration_timestamp_secs <= now {
        return Err(OicError::stale_evidence(format!("expiration {} is not after the ledger timestamp {now}", raw.expiration_timestamp_secs)));
    }
    if raw.expiration_timestamp_secs - now > binding.max_expiration_secs {
        return Err(OicError::unverifiable(format!("expiration {} is more than {}s past the ledger timestamp {now}", raw.expiration_timestamp_secs, binding.max_expiration_secs)));
    }
    if raw.max_gas_amount == 0 || raw.gas_unit_price == 0 {
        return Err(OicError::unverifiable("max_gas_amount and gas_unit_price must be non-zero"));
    }
    let max_fee = raw.max_gas_amount as u128 * raw.gas_unit_price as u128;
    if ctx.asset.network_id != ctx.profile.network_id || ctx.asset.asset != AssetKind::Native {
        return Err(OicError::scope("registered asset is not this network's native APT"));
    }
    if ctx.asset.behavior != AssetBehaviorProfile::Standard {
        return Err(OicError::unsupported("asset behavior profile is non-standard; not automatically sendable"));
    }
    if amount == 0 {
        return Err(OicError::unverifiable("transfer amount is zero"));
    }
    let detail = AptosNativeDetail {
        raw_transaction_sha3: Hash32(sha3_256(&[bytes])),
        chain_id: raw.chain_id,
        sender: Bytes(wallet.to_vec()),
        sequence_number: raw.sequence_number,
        recipient: Bytes(recipient.to_vec()),
        amount_octas: amount,
        max_gas_amount: raw.max_gas_amount,
        gas_unit_price: raw.gas_unit_price,
        expiration_timestamp_secs: raw.expiration_timestamp_secs,
        entry_function: "0x1::aptos_account::transfer".to_string(),
    };
    let op = DecodedOperation::DirectTransfer {
        network_id: ctx.profile.network_id.clone(),
        asset: AssetKind::Native,
        sender: Bytes(wallet.to_vec()),
        recipient: Bytes(recipient.to_vec()),
        amount_base_units: Amount(amount as u128),
        native_value_base_units: Amount(amount as u128),
        max_native_fee_base_units: Amount(max_fee),
        native_detail: Bytes(oic_canonical_encoding::canonical_bytes(&detail)?),
    };
    Ok(Decoded { op, sequence: raw.sequence_number })
}

fn parse_hash(tx_id: &ChainTxId) -> OicResult<[u8; 32]> {
    let s = tx_id.as_str().strip_prefix("0x").ok_or_else(|| OicError::invalid_request("Aptos tx id must start with 0x"))?;
    if s.len() != 64 || s.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(OicError::invalid_request("Aptos tx id must be 0x + 64 lowercase hex characters"));
    }
    let v = hex::decode(s).map_err(|_| OicError::invalid_request("Aptos tx id must be hex"))?;
    Ok(v.try_into().expect("64 hex chars"))
}

fn hash_id(h: &[u8; 32]) -> String {
    format!("0x{}", hex::encode(h))
}

impl ChainAdapter for AptosAdapter {
    fn manifest(&self) -> AdapterManifest {
        AdapterManifest {
            adapter_id: AdapterId::unchecked(ADAPTER_ID),
            adapter_version: ADAPTER_VERSION.to_string(),
            verifier_build_hash: verifier_build_hash(),
            signing_schemes: vec![SchemeId::Ed25519Pure],
            accepted_transaction_versions: vec![VERSION_RAW_TRANSACTION.to_string()],
            supported_operations: vec!["0x1::aptos_account::transfer(recipient, amount) entry function, no type arguments".to_string()],
            supported_asset_standards: vec!["native APT (0x1::aptos_coin::AptosCoin)".to_string()],
            replay_protection: "Ed25519 signature over SHA3-256(\"APTOS::RawTransaction\") || BCS RawTransaction, which commits to sender, \
                sequence_number, chain_id and expiration"
                .to_string(),
            expiry_behavior: "expiration_timestamp_secs is required, after the evidence ledger timestamp and at most max_expiration_secs \
                past it; stated in the replacement rule (Aptos has no expiry height)"
                .to_string(),
            resource_lock_rules: "reserve AptosSequence{network_id, sender, sequence}".to_string(),
            fee_accounting: "max fee = max_gas_amount * gas_unit_price in octas; the sender pays (fee payer transactions unsupported)".to_string(),
            replacement_rules: REPLACEMENT_RULE.to_string(),
            known_external_authorities: vec!["account key rotation (0x1::account::rotate_authentication_key)".to_string(), "fee payers and secondary signers (unsupported)".to_string()],
            conformance_vector_set: format!("oic-adapter-aptos/{ADAPTER_VERSION}: aptos-sdk BCS/signing-message/hash differential"),
        }
    }

    fn identify_network(&self, profile: &ChainProfile, evidence: &EvidenceBundle) -> OicResult<VerifiedNetworkContext> {
        let binding = check_profile(profile)?;
        check_evidence_scope(profile, evidence, None)?;
        check_chain_evidence(&binding, evidence)?;
        Ok(VerifiedNetworkContext {
            chain_profile_id: profile.chain_profile_id.clone(),
            chain_profile_hash: profile.hash()?,
            network_id: profile.network_id.clone(),
            state: evidence.state.clone(),
        })
    }

    /// Builds `0x1::aptos_account::transfer` at the account's next sequence
    /// number with the evidence's `max_gas_amount` and `gas_unit_price`,
    /// expiring `max_expiration_secs` after the ledger timestamp.
    fn build_candidate(&self, ctx: &BuildContext) -> OicResult<Candidate> {
        let profile = &ctx.profile;
        let binding = check_profile(profile)?;
        check_evidence_scope(profile, &ctx.evidence, Some(ctx.built_at))?;
        check_chain_evidence(&binding, &ctx.evidence)?;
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
            return Err(OicError::unsupported("only native APT is supported"));
        }
        let amount = u64::try_from(amount_base_units.0).map_err(|_| OicError::invalid_request("APT amount exceeds u64"))?;
        let recipient: [u8; 32] = ctx.destination.address.as_slice().try_into().map_err(|_| OicError::scope("destination must be a 32-byte Aptos address"))?;
        let sender = ed25519_authentication_key(&pk);
        let account: AccountEvidence = get_canonical(&ctx.evidence, &account_key(&sender))?;
        let max_gas_amount = get_u64(&ctx.evidence, KEY_MAX_GAS_AMOUNT)?;
        let gas_unit_price = get_u64(&ctx.evidence, KEY_GAS_UNIT_PRICE)?;
        let fee = max_gas_amount as u128 * gas_unit_price as u128;
        if Amount(fee) > intent.constraints.max_network_fee_base_units {
            return Err(OicError::budget(format!("max fee {fee} exceeds intent max network fee {}", intent.constraints.max_network_fee_base_units)));
        }
        let now = get_u64(&ctx.evidence, KEY_LEDGER_TIMESTAMP)?;
        let raw = RawTransaction {
            sender,
            sequence_number: account.sequence_number,
            payload: EntryFunction::apt_transfer(&recipient, amount),
            max_gas_amount,
            gas_unit_price,
            expiration_timestamp_secs: now.checked_add(binding.max_expiration_secs).ok_or_else(|| OicError::invalid_request("expiration overflows"))?,
            chain_id: binding.chain_id,
        };
        let bytes = raw.encode();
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
        Ok(decode_raw(candidate.native_unsigned_bytes.as_slice(), &binding, ctx, &pk)?.op)
    }

    fn verify_candidate(&self, candidate: &Candidate, target: &AuthorizationTarget<'_>, ctx: &VerifyContext<'_>) -> OicResult<VerifiedOperation> {
        let profile = ctx.profile;
        let binding = check_profile(profile)?;
        check_evidence_scope(profile, ctx.evidence, None)?;
        check_candidate_scope(candidate, profile)?;
        check_chain_evidence(&binding, ctx.evidence)?;
        let pk = check_wallet_scope(profile, ctx.wallet, ctx.key)?;
        let bytes = candidate.native_unsigned_bytes.as_slice();
        let d = decode_raw(bytes, &binding, ctx, &pk)?;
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
            return Err(OicError::unsupported("bounded templates are not defined for the Aptos adapter"));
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
            return Err(OicError::budget(format!("max fee {} exceeds authorized maximum {}", decoded.max_native_fee(), intent.constraints.max_network_fee_base_units)));
        }
        let claims = ResourceClaims {
            resources: vec![NativeResource::AptosSequence { network_id: profile.network_id.clone(), sender: decoded.sender().clone(), sequence: d.sequence }],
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
        RawTransaction::decode(native_unsigned_bytes.as_slice())?;
        Ok(payloads_for(native_unsigned_bytes.as_slice(), key))
    }

    fn assemble_signed_transaction(&self, candidate: &Candidate, key: &KeyDescriptor, signatures: &[SignatureBytes]) -> OicResult<SignedTransaction> {
        let [sig] = signatures else {
            return Err(OicError::invalid_signature(format!("Aptos transfers need exactly one signature, got {}", signatures.len())));
        };
        if sig.scheme != SchemeId::Ed25519Pure {
            return Err(OicError::invalid_signature(format!("signature scheme {:?} is not Ed25519", sig.scheme)));
        }
        let pk = check_key(key)?;
        let bytes = candidate.native_unsigned_bytes.as_slice();
        let raw = RawTransaction::decode(bytes)?;
        if raw.sender != ed25519_authentication_key(&pk) {
            return Err(OicError::scope("candidate sender is not the signing key's address"));
        }
        verify_signature(&pk, bytes, sig.bytes.as_slice())?;
        let signature: [u8; 64] = sig.bytes.as_slice().try_into().expect("verified 64 bytes");
        let signed_bytes = tx::SignedTransaction { raw_bcs: bytes.to_vec(), public_key: pk, signature }.encode();
        let signed = SignedTransaction {
            candidate_id: candidate.candidate_id.clone(),
            candidate_revision: candidate.candidate_revision,
            chain_tx_id: ChainTxId::unchecked(hash_id(&transaction_hash(&signed_bytes))),
            signed_bytes: Bytes(signed_bytes),
        };
        self.verify_signed_transaction(&signed, candidate, key)?;
        Ok(signed)
    }

    fn verify_signed_transaction(&self, signed: &SignedTransaction, candidate: &Candidate, key: &KeyDescriptor) -> OicResult<VerifiedSignedTransaction> {
        if signed.candidate_id != candidate.candidate_id || signed.candidate_revision != candidate.candidate_revision {
            return Err(OicError::scope("signed transaction is for a different candidate/revision"));
        }
        let pk = check_key(key)?;
        let (st, _) = tx::SignedTransaction::decode(signed.signed_bytes.as_slice())?;
        if st.raw_bcs != candidate.native_unsigned_bytes.as_slice() {
            return Err(OicError::unverifiable("signed RawTransaction differs from the approved candidate"));
        }
        if st.public_key != pk {
            return Err(OicError::invalid_signature("authenticator key is not the wallet key"));
        }
        if parse_hash(&signed.chain_tx_id)? != transaction_hash(signed.signed_bytes.as_slice()) {
            return Err(OicError::unverifiable("chain_tx_id is not the transaction hash"));
        }
        verify_signature(&pk, &st.raw_bcs, &st.signature)?;
        Ok(VerifiedSignedTransaction { signed: signed.clone(), verified_signers: vec![Bytes(pk.to_vec())] })
    }

    /// Report a committed transaction as `Included`, or `Finalized` once the
    /// evidence is at the finality commitment and `finality_depth` versions
    /// past it. A `NotFound` lookup or a missing item is `StaleEvidence`.
    fn observe(&self, tx_id: &ChainTxId, profile: &ChainProfile, evidence: &EvidenceBundle) -> OicResult<ChainObservation> {
        check_profile(profile)?;
        check_evidence_scope(profile, evidence, None)?;
        let hash = parse_hash(tx_id)?;
        let key = tx_key(&hash);
        let TxLookup::Committed(obs) = get_canonical::<TxLookup>(evidence, &key)? else {
            return Err(OicError::stale_evidence("transaction is not committed at the evidence ledger version"));
        };
        let state = StateReference { height: obs.version, hash: obs.block_hash.clone(), commitment: evidence.state.commitment.clone() };
        // Aptos refunds freed storage after charging gas: the fee paid is the
        // net charge, never below zero.
        let fee = Amount((obs.gas_used as u128 * obs.gas_unit_price as u128).saturating_sub(obs.storage_refund as u128));
        if evidence.state.commitment == profile.finality_commitment && evidence.state.height >= obs.version.saturating_add(profile.finality_depth) {
            Ok(ChainObservation::Finalized { l2_settlement: None,
                tx_id: tx_id.clone(),
                state,
                execution_success: obs.success,
                fee_paid: fee,
                effects_hash: oic_canonical_encoding::sha256(get_item(evidence, &key)?),
            })
        } else {
            Ok(ChainObservation::Included { l2_settlement: None, tx_id: tx_id.clone(), state, execution_success: obs.success, fee_paid: fee })
        }
    }

    /// `Definitive` only when the evidence is finalized, every family
    /// candidate's signed bytes are present and verify, no family transaction
    /// committed successfully, and each candidate is dead: it committed and
    /// failed, its sequence number was consumed (account sequence advanced
    /// past it), or the ledger timestamp passed its expiration. Everything
    /// else is `Unknown`.
    fn prove_invalidation(&self, family: &OperationFamilyId, candidates: &[Candidate], profile: &ChainProfile, evidence: &EvidenceBundle) -> OicResult<InvalidationEvidence> {
        let binding = check_profile(profile)?;
        check_evidence_scope(profile, evidence, None)?;
        check_chain_evidence(&binding, evidence)?;
        if candidates.is_empty() || evidence.state.commitment != profile.finality_commitment {
            return Ok(InvalidationEvidence::Unknown);
        }
        let mut reasons = Vec::new();
        for c in candidates {
            if &c.operation_family_id != family {
                return Err(OicError::invalid_request("candidate does not belong to the operation family"));
            }
            check_candidate_scope(c, profile)?;
            let raw = RawTransaction::decode(c.native_unsigned_bytes.as_slice())?;
            let Some(signed) = evidence.items.get(&signed_tx_key(c.candidate_id.as_str(), c.candidate_revision)) else {
                return Ok(InvalidationEvidence::Unknown);
            };
            let (st, _) = tx::SignedTransaction::decode(signed.as_slice())?;
            if st.raw_bcs != c.native_unsigned_bytes.as_slice() {
                return Err(OicError::unverifiable("signed_tx evidence does not match the candidate transaction"));
            }
            if ed25519_authentication_key(&st.public_key) != raw.sender {
                return Err(OicError::invalid_signature("signed_tx evidence is signed by a key other than the sender"));
            }
            verify_signature(&st.public_key, &st.raw_bcs, &st.signature)?;
            let hash = transaction_hash(signed.as_slice());
            let Ok(lookup) = get_canonical::<TxLookup>(evidence, &tx_key(&hash)) else {
                return Ok(InvalidationEvidence::Unknown);
            };
            match lookup {
                TxLookup::Committed(o) if o.success => return Ok(InvalidationEvidence::Unknown),
                TxLookup::Committed(o) => reasons.push(format!("{} committed and failed at version {}", hash_id(&hash), o.version)),
                TxLookup::NotFound => {
                    let (Ok(account), Ok(now)) = (get_canonical::<AccountEvidence>(evidence, &account_key(&raw.sender)), get_u64(evidence, KEY_LEDGER_TIMESTAMP)) else {
                        return Ok(InvalidationEvidence::Unknown);
                    };
                    if account.sequence_number > raw.sequence_number {
                        reasons.push(format!("{} absent; sequence {} consumed (account at {})", hash_id(&hash), raw.sequence_number, account.sequence_number));
                    } else if now > raw.expiration_timestamp_secs {
                        reasons.push(format!("{} absent; ledger time {now} is past expiration {}", hash_id(&hash), raw.expiration_timestamp_secs));
                    } else {
                        return Ok(InvalidationEvidence::Unknown);
                    }
                }
            }
        }
        Ok(InvalidationEvidence::Definitive {
            reason: format!("no family transaction succeeded at finalized ledger version {}: [{}]", evidence.state.height, reasons.join("; ")),
            state: evidence.state.clone(),
        })
    }

    /// Aptos has no expiry height, so `expires_at_height` is `None`; the
    /// replacement rule names the expiration timestamp.
    fn validity_constraints(&self, candidate: &Candidate, _evidence: &EvidenceBundle) -> OicResult<ChainValidityConstraints> {
        let raw = RawTransaction::decode(candidate.native_unsigned_bytes.as_slice())?;
        Ok(ChainValidityConstraints {
            expires_at_height: None,
            replacement_rule: format!("{REPLACEMENT_RULE}. This candidate expires at ledger timestamp {}.", raw.expiration_timestamp_secs),
        })
    }

    /// Returns the 32-byte address `SHA3-256(key || 0x00)` and its `0x` hex display form.
    fn derive_address(&self, key: &PublicKey) -> OicResult<(Bytes, String)> {
        let pk = ed_key(key)?;
        let a = ed25519_authentication_key(&pk);
        Ok((Bytes(a.to_vec()), format!("0x{}", hex::encode(a))))
    }
}
