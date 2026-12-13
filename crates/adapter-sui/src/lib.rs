//! # oic-adapter-sui
//!
//! Sui chain adapter for Open Institutional Custody (RFC 0001 §8, §11.2).
//! It implements [`oic_adapter_api::ChainAdapter`] for one narrow
//! capability: a programmable transaction that splits an amount of SUI off
//! the gas coin and transfers it to one address, paid from address-owned SUI
//! gas coins of the sender, signed with one Ed25519 key.
//!
//! ## How to use it
//!
//! 1. Enrol a [`ChainProfile`] with `adapter_id = "sui"`,
//!    `accepted_versions = ["transaction_data_v1"]`, `finality_commitment =
//!    "finalized"` (a certified checkpoint), and `network_binding` = canonical
//!    CBOR of a [`SuiNetworkBinding`] (see [`SuiNetworkBinding::to_profile_bytes`]).
//! 2. Register the wallet: the key descriptor scheme is `Ed25519Pure` with a
//!    32-byte key; the wallet address is the 32 bytes from
//!    [`SuiAdapter::derive_address`], `BLAKE2b-256(0x00 || key)`.
//! 3. Build with [`ChainAdapter::build_candidate`] from evidence carrying the
//!    items in [`evidence`]. `native_unsigned_bytes` is the BCS
//!    `TransactionData`; its one signing payload is the 32-byte intent
//!    digest [`tx::signing_digest`], which the key signs as an Ed25519 message.
//! 4. The signer runs [`ChainAdapter::verify_candidate`] on the same bytes and
//!    signs; [`ChainAdapter::assemble_signed_transaction`] returns the BCS of
//!    `(TransactionData, [flag || signature || key])` and the base58
//!    transaction digest as `chain_tx_id`.
//! 5. Track it with [`ChainAdapter::observe`]; release exposure of an
//!    unlanded family only when [`ChainAdapter::prove_invalidation`] returns
//!    `Definitive`.
//!
//! ## What it refuses (A28)
//!
//! * **Stale object**: every gas coin must equal its `object:<id>` evidence
//!   (version, digest, owner = sender, type = SUI coin); otherwise
//!   `ResourceConflict` (version or digest moved) or `StaleEvidence`
//!   (missing).
//! * **Conflicting object**: a gas coin listed twice, or any object input
//!   at all, is `ResourceConflict`/`UnsupportedCapability`. Each gas coin
//!   version is claimed as `NativeResource::SuiObject`, so the authority
//!   refuses a second family that spends the same coin version.
//! * **Altered gas owner**: `GasData.owner` other than the sender (sponsored
//!   gas) is `ScopeMismatch`.
//!
//! `tests/adapter.rs` test `a28_stale_or_conflicting_object_or_altered_gas_owner_rejects`
//! exercises each case. The adapter is pure: no I/O, no clock. The BCS codec
//! is hand-written; `tests/differential.rs` checks it against
//! `sui-sdk-types` (dev-dependency only).

pub mod bcs;
pub mod evidence;
pub mod tx;

use ed25519_dalek::{Signature, VerifyingKey};
use evidence::*;
use oic_adapter_api::*;
use oic_domain_types::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use tx::*;
use oic_adapter_api::SignedTransaction;

/// `adapter_id` of this adapter.
pub const ADAPTER_ID: &str = "sui";
/// Crate version; candidates record it and the verifier refuses any other.
pub const ADAPTER_VERSION: &str = env!("CARGO_PKG_VERSION");
/// Identity of the pinned verification code; its SHA-256 is `verifier_build_hash`.
pub const VERIFIER_BUILD_ID: &str = concat!("oic-adapter-sui/", env!("CARGO_PKG_VERSION"), "/verifier/programmable-split-transfer-sui-gas-v1");
/// The only `ChainProfile.accepted_versions` string this adapter understands.
pub const VERSION_TRANSACTION_DATA_V1: &str = "transaction_data_v1";
/// `NativeSigningPayload.native_signing_context` of every payload.
pub const SIGNING_CONTEXT: &str = "sui-intent-transaction-data-v0";
/// Replacement and expiry rule committed into every envelope.
pub const REPLACEMENT_RULE: &str = "A Sui transaction is bound to the exact versions of its gas coins and to an expiration epoch. A rebuild \
     that spends the same coin versions conflicts with the original; exposure is retained until finalized evidence shows a gas coin \
     version advanced without a successful family transaction, or the epoch passed the expiration with no family transaction executed";

/// `SHA256(VERIFIER_BUILD_ID)`.
pub fn verifier_build_hash() -> Hash32 {
    oic_canonical_encoding::sha256(VERIFIER_BUILD_ID.as_bytes())
}

/// What `ChainProfile.network_binding` holds for a Sui profile.
///
/// Encode it with [`SuiNetworkBinding::to_profile_bytes`] when enrolling a
/// profile; the adapter decodes it with [`SuiNetworkBinding::from_profile`]
/// and refuses a binding that is not canonical or is incomplete.
///
/// ```
/// use oic_adapter_sui::SuiNetworkBinding;
/// use oic_domain_types::Bytes;
/// let b = SuiNetworkBinding { chain_identifier: Bytes(vec![7; 32]), max_expiration_epochs: 2 };
/// let bytes = b.to_profile_bytes().unwrap();
/// assert_eq!(oic_canonical_encoding::from_canonical_bytes::<SuiNetworkBinding>(bytes.as_slice()).unwrap(), b);
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuiNetworkBinding {
    /// Digest of the genesis checkpoint (32 bytes); the `chain_identifier` evidence item must equal it.
    pub chain_identifier: Bytes,
    /// Upper bound on `expiration epoch - evidence epoch`; the builder uses it as the window.
    pub max_expiration_epochs: u64,
}

impl SuiNetworkBinding {
    /// Canonical bytes for `ChainProfile.network_binding`.
    pub fn to_profile_bytes(&self) -> OicResult<Bytes> {
        Ok(Bytes(oic_canonical_encoding::canonical_bytes(self)?))
    }

    /// Decode and validate a profile's binding; `ScopeMismatch` when it is not a Sui binding.
    pub fn from_profile(profile: &ChainProfile) -> OicResult<Self> {
        let b: SuiNetworkBinding = oic_canonical_encoding::from_canonical_bytes(profile.network_binding.as_slice())
            .map_err(|_| OicError::scope("Sui profile network_binding must be a canonical SuiNetworkBinding"))?;
        if b.chain_identifier.len() != 32 || b.max_expiration_epochs == 0 {
            return Err(OicError::scope("Sui network binding needs a 32-byte chain identifier and a non-zero expiration window"));
        }
        Ok(b)
    }
}

/// Canonically encoded `native_detail` of a decoded Sui operation, bound
/// into the envelope through the decoded-operation hash.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuiNativeDetail {
    /// Sui transaction digest of the candidate; it becomes the chain transaction
    /// id.
    pub transaction_digest: Hash32,
    /// Sender address (32 bytes); must be the wallet's.
    pub sender: Bytes,
    /// Recipient address (32 bytes); must be the registered destination.
    pub recipient: Bytes,
    /// Amount split off the gas coin and transferred, in MIST.
    pub amount_mist: u64,
    /// `(object_id, version)` of every gas coin, in transaction order.
    pub gas_coins: Vec<(Bytes, u64)>,
    /// Gas owner; must equal the sender (sponsored gas is refused).
    pub gas_owner: Bytes,
    /// Gas price in MIST per unit; at least the evidence reference gas price.
    pub gas_price: u64,
    /// Gas budget in MIST; non-zero, and the gas coins must cover amount plus
    /// budget.
    pub gas_budget: u64,
    /// Last epoch the transaction is valid in; at least the evidence epoch and at
    /// most `max_expiration_epochs` past it.
    pub expiration_epoch: u64,
}

/// The Sui adapter. Stateless; construct with `SuiAdapter` or [`SuiAdapter::new`].
#[derive(Clone, Copy, Debug, Default)]
pub struct SuiAdapter;

impl SuiAdapter {
    /// A new (stateless) adapter.
    pub fn new() -> Self {
        SuiAdapter
    }
}

// ---------------------------------------------------------------------------
// scope helpers
// ---------------------------------------------------------------------------

fn check_profile(profile: &ChainProfile) -> OicResult<SuiNetworkBinding> {
    if profile.adapter_id.as_str() != ADAPTER_ID {
        return Err(OicError::scope(format!("profile adapter_id `{}` is not `{ADAPTER_ID}`", profile.adapter_id)));
    }
    if profile.accepted_versions.is_empty() || profile.accepted_versions.iter().any(|v| v != VERSION_TRANSACTION_DATA_V1) {
        return Err(OicError::unsupported(format!("Sui profiles must accept exactly `{VERSION_TRANSACTION_DATA_V1}`")));
    }
    if profile.finality_commitment != COMMITMENT_FINALIZED {
        return Err(OicError::unsupported(format!("Sui finality commitment must be `{COMMITMENT_FINALIZED}`")));
    }
    SuiNetworkBinding::from_profile(profile)
}

fn check_chain_evidence(binding: &SuiNetworkBinding, ev: &EvidenceBundle) -> OicResult<()> {
    if get_item(ev, KEY_CHAIN_IDENTIFIER)? != binding.chain_identifier.as_slice() {
        return Err(OicError::scope("evidence chain_identifier does not match the profile network binding"));
    }
    Ok(())
}

fn ed_key(pk: &PublicKey) -> OicResult<[u8; 32]> {
    if pk.scheme != SchemeId::Ed25519Pure {
        return Err(OicError::unsupported(format!("Sui adapter does not support key scheme {:?}", pk.scheme)));
    }
    let k: [u8; 32] = pk.bytes.as_slice().try_into().map_err(|_| OicError::invalid_request("Sui Ed25519 public key must be 32 bytes"))?;
    VerifyingKey::from_bytes(&k).map_err(|_| OicError::invalid_request("Sui public key is not a valid Ed25519 point"))?;
    Ok(k)
}

fn check_key(key: &KeyDescriptor) -> OicResult<[u8; 32]> {
    if key.scheme != SchemeId::Ed25519Pure {
        return Err(OicError::unsupported(format!("Sui adapter does not support key scheme {:?}", key.scheme)));
    }
    ed_key(&key.public_key)
}

fn check_wallet_scope(profile: &ChainProfile, wallet: &ChainWallet, key: &KeyDescriptor) -> OicResult<[u8; 32]> {
    let pk = check_key(key)?;
    if wallet.address.as_slice() != ed25519_address(&pk) {
        return Err(OicError::scope("wallet address is not BLAKE2b-256(0x00 || key) of the key descriptor"));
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
        return Err(OicError::scope("candidate was not built for the Sui adapter"));
    }
    if candidate.adapter_version != ADAPTER_VERSION {
        return Err(OicError::scope(format!("candidate adapter_version `{}` does not match pinned verifier `{ADAPTER_VERSION}`", candidate.adapter_version)));
    }
    Ok(())
}

fn payloads_for(tx_bcs: &[u8], key: &KeyDescriptor) -> Vec<NativeSigningPayload> {
    vec![NativeSigningPayload {
        payload_index: 0,
        scheme_id: SchemeId::Ed25519Pure,
        message_or_digest: Bytes(signing_digest(tx_bcs).to_vec()),
        required_key_id: key.key_id.clone(),
        native_signing_context: SIGNING_CONTEXT.to_string(),
    }]
}

/// Verify a 64-byte Ed25519 signature (strict: canonical `s`, no small-order
/// key) over the intent digest of `tx_bcs`, as Sui validators do.
pub fn verify_signature(pubkey: &[u8; 32], tx_bcs: &[u8], sig: &[u8]) -> OicResult<()> {
    let sig: [u8; 64] = sig.try_into().map_err(|_| OicError::invalid_signature("Sui Ed25519 signature must be 64 bytes"))?;
    let vk = VerifyingKey::from_bytes(pubkey).map_err(|_| OicError::invalid_signature("signer key is not a valid Ed25519 point"))?;
    vk.verify_strict(&signing_digest(tx_bcs), &Signature::from_bytes(&sig))
        .map_err(|_| OicError::invalid_signature("Ed25519 signature does not verify over the Sui intent digest"))
}

// ---------------------------------------------------------------------------
// decode
// ---------------------------------------------------------------------------

/// The one transfer shape: `SplitCoins(Gas, [Input(0)])` then
/// `TransferObjects([Result(0) | NestedResult(0, 0)], Input(1))`, with
/// `Input(0)` a pure u64 amount and `Input(1)` a pure 32-byte address.
fn transfer_shape(tx: &TransactionData) -> OicResult<(u64, [u8; 32])> {
    for (i, input) in tx.inputs.iter().enumerate() {
        if let CallArg::ImmOrOwned(o) = input {
            return Err(OicError::unsupported(format!("input {i} is object 0x{}; object inputs are not supported", hex::encode(o.object_id))));
        }
    }
    let [CallArg::Pure(amount), CallArg::Pure(recipient)] = tx.inputs.as_slice() else {
        return Err(OicError::unsupported(format!("transaction has {} inputs; exactly a pure amount and a pure recipient are supported", tx.inputs.len())));
    };
    let [Command::SplitCoins { coin: Argument::Gas, amounts }, Command::TransferObjects { objects, address: Argument::Input(1) }] = tx.commands.as_slice() else {
        return Err(OicError::unsupported("only SplitCoins(Gas, [amount]) followed by TransferObjects([coin], recipient) is supported"));
    };
    if amounts.as_slice() != [Argument::Input(0)] || !matches!(objects.as_slice(), [Argument::Result(0)] | [Argument::NestedResult(0, 0)]) {
        return Err(OicError::unsupported("split/transfer arguments are not the supported single-coin shape"));
    }
    let amount: [u8; 8] = amount.as_slice().try_into().map_err(|_| OicError::unverifiable("amount input must be a BCS u64"))?;
    let recipient: [u8; 32] = recipient.as_slice().try_into().map_err(|_| OicError::unverifiable("recipient input must be a 32-byte address"))?;
    Ok((u64::from_le_bytes(amount), recipient))
}

struct Decoded {
    op: DecodedOperation,
    claims: Vec<NativeResource>,
}

fn decode_tx(bytes: &[u8], binding: &SuiNetworkBinding, ctx: &VerifyContext<'_>, wallet_key: &[u8; 32]) -> OicResult<Decoded> {
    let tx = TransactionData::decode(bytes)?;
    let (amount, recipient) = transfer_shape(&tx)?;
    let ev = ctx.evidence;
    let wallet = ed25519_address(wallet_key);
    if tx.sender != wallet {
        return Err(OicError::scope("transaction sender is not the wallet"));
    }
    if tx.gas.owner != tx.sender {
        return Err(OicError::scope("gas owner is not the sender; sponsored gas is not supported"));
    }
    if tx.gas.objects.is_empty() {
        return Err(OicError::unverifiable("transaction names no gas coins"));
    }
    let mut seen = BTreeSet::new();
    let mut balance: u128 = 0;
    let mut claims = Vec::new();
    for o in &tx.gas.objects {
        if !seen.insert(o.object_id) {
            return Err(OicError::resource_conflict(format!("gas coin 0x{} is listed twice", hex::encode(o.object_id))));
        }
        let live: ObjectEvidence = get_canonical(ev, &object_key(&o.object_id))?;
        if live.version != o.version || live.digest.as_slice() != o.digest {
            return Err(OicError::resource_conflict(format!(
                "gas coin 0x{} is at version {} in evidence, candidate spends version {}",
                hex::encode(o.object_id),
                live.version,
                o.version
            )));
        }
        if live.owner != ObjectOwner::Address(Bytes(wallet.to_vec())) {
            return Err(OicError::scope(format!("gas coin 0x{} is not owned by the wallet", hex::encode(o.object_id))));
        }
        if live.object_type != SUI_COIN_TYPE {
            return Err(OicError::unsupported(format!("gas object 0x{} has type `{}`, not a SUI coin", hex::encode(o.object_id), live.object_type)));
        }
        balance += live.balance as u128;
        claims.push(NativeResource::SuiObject { network_id: ctx.profile.network_id.clone(), object_id: Bytes(o.object_id.to_vec()), version: o.version });
    }
    let rgp = get_u64(ev, KEY_REFERENCE_GAS_PRICE)?;
    if tx.gas.price < rgp {
        return Err(OicError::unverifiable(format!("gas price {} is below the reference gas price {rgp}", tx.gas.price)));
    }
    if tx.gas.budget == 0 {
        return Err(OicError::unverifiable("gas budget is zero"));
    }
    if balance < amount as u128 + tx.gas.budget as u128 {
        return Err(OicError::budget(format!("gas coins hold {balance} MIST, less than amount {amount} plus budget {}", tx.gas.budget)));
    }
    let epoch = get_u64(ev, KEY_EPOCH)?;
    let Expiration::Epoch(exp) = tx.expiration else {
        return Err(OicError::unverifiable("an Epoch expiration is required"));
    };
    if exp < epoch {
        return Err(OicError::stale_evidence(format!("expiration epoch {exp} is before the current epoch {epoch}")));
    }
    if exp - epoch > binding.max_expiration_epochs {
        return Err(OicError::unverifiable(format!("expiration epoch {exp} is more than {} epochs past {epoch}", binding.max_expiration_epochs)));
    }
    if ctx.asset.network_id != ctx.profile.network_id || ctx.asset.asset != AssetKind::Native {
        return Err(OicError::scope("registered asset is not this network's native SUI"));
    }
    if ctx.asset.behavior != AssetBehaviorProfile::Standard {
        return Err(OicError::unsupported("asset behavior profile is non-standard; not automatically sendable"));
    }
    if amount == 0 {
        return Err(OicError::unverifiable("transfer amount is zero"));
    }
    let detail = SuiNativeDetail {
        transaction_digest: Hash32(transaction_digest(bytes)),
        sender: Bytes(wallet.to_vec()),
        recipient: Bytes(recipient.to_vec()),
        amount_mist: amount,
        gas_coins: tx.gas.objects.iter().map(|o| (Bytes(o.object_id.to_vec()), o.version)).collect(),
        gas_owner: Bytes(tx.gas.owner.to_vec()),
        gas_price: tx.gas.price,
        gas_budget: tx.gas.budget,
        expiration_epoch: exp,
    };
    let op = DecodedOperation::DirectTransfer {
        network_id: ctx.profile.network_id.clone(),
        asset: AssetKind::Native,
        sender: Bytes(wallet.to_vec()),
        recipient: Bytes(recipient.to_vec()),
        amount_base_units: Amount(amount as u128),
        native_value_base_units: Amount(amount as u128),
        max_native_fee_base_units: Amount(tx.gas.budget as u128),
        native_detail: Bytes(oic_canonical_encoding::canonical_bytes(&detail)?),
    };
    Ok(Decoded { op, claims })
}

fn parse_digest(tx_id: &ChainTxId) -> OicResult<[u8; 32]> {
    let v = bs58::decode(tx_id.as_str()).into_vec().map_err(|_| OicError::invalid_request("Sui tx id must be base58"))?;
    let d: [u8; 32] = v.try_into().map_err(|_| OicError::invalid_request("Sui tx id must decode to 32 bytes"))?;
    if bs58::encode(d).into_string() != tx_id.as_str() {
        return Err(OicError::invalid_request("Sui tx id is not canonical base58"));
    }
    Ok(d)
}

impl ChainAdapter for SuiAdapter {
    fn manifest(&self) -> AdapterManifest {
        AdapterManifest {
            adapter_id: AdapterId::unchecked(ADAPTER_ID),
            adapter_version: ADAPTER_VERSION.to_string(),
            verifier_build_hash: verifier_build_hash(),
            signing_schemes: vec![SchemeId::Ed25519Pure],
            accepted_transaction_versions: vec![VERSION_TRANSACTION_DATA_V1.to_string()],
            supported_operations: vec!["programmable transaction: SplitCoins(Gas, [amount]) then TransferObjects([coin], recipient)".to_string()],
            supported_asset_standards: vec!["native SUI (0x2::sui::SUI)".to_string()],
            replay_protection: "Ed25519 signature over BLAKE2b-256(intent [0,0,0] || BCS TransactionData); owned gas coin versions are \
                consumed on execution"
                .to_string(),
            expiry_behavior: "TransactionExpiration::Epoch is required, at or after the evidence epoch and at most max_expiration_epochs \
                past it; stated in the replacement rule (Sui has no expiry height)"
                .to_string(),
            resource_lock_rules: "reserve SuiObject{network_id, object_id, version} for every gas coin".to_string(),
            fee_accounting: "max fee = gas budget in MIST; gas owner must be the sender (no sponsorship); gas price at least the reference \
                gas price"
                .to_string(),
            replacement_rules: REPLACEMENT_RULE.to_string(),
            known_external_authorities: vec!["gas sponsors (unsupported)".to_string(), "shared objects and Move packages (unsupported)".to_string()],
            conformance_vector_set: format!("oic-adapter-sui/{ADAPTER_VERSION}: sui-sdk-types BCS/digest differential"),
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

    /// Builds the transfer, spending as gas every `object:` evidence item
    /// that is a SUI coin owned by the wallet, in key order. Gas price is the
    /// reference price; budget is the `gas_budget` item; expiration is the
    /// evidence epoch plus `max_expiration_epochs`.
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
            return Err(OicError::unsupported("only native SUI is supported"));
        }
        let amount = u64::try_from(amount_base_units.0).map_err(|_| OicError::invalid_request("SUI amount exceeds u64"))?;
        let recipient: [u8; 32] = ctx.destination.address.as_slice().try_into().map_err(|_| OicError::scope("destination must be a 32-byte Sui address"))?;
        let sender = ed25519_address(&pk);
        let owner = ObjectOwner::Address(Bytes(sender.to_vec()));
        let mut gas = Vec::new();
        for k in ctx.evidence.items.range("object:".to_string()..).map(|(k, _)| k) {
            if !k.starts_with("object:") {
                break;
            }
            let o: ObjectEvidence = get_canonical(&ctx.evidence, k)?;
            if o.owner == owner && o.object_type == SUI_COIN_TYPE {
                let id = parse_object_key(k)?;
                let digest: [u8; 32] = o.digest.as_slice().try_into().map_err(|_| OicError::stale_evidence(format!("{k} digest must be 32 bytes")))?;
                gas.push(ObjectRef { object_id: id, version: o.version, digest });
            }
        }
        if gas.is_empty() {
            return Err(OicError::stale_evidence("evidence holds no SUI coin owned by the wallet"));
        }
        let budget = get_u64(&ctx.evidence, KEY_GAS_BUDGET)?;
        if Amount(budget as u128) > intent.constraints.max_network_fee_base_units {
            return Err(OicError::budget(format!("gas budget {budget} exceeds intent max network fee {}", intent.constraints.max_network_fee_base_units)));
        }
        let epoch = get_u64(&ctx.evidence, KEY_EPOCH)?;
        let tx = TransactionData {
            inputs: vec![CallArg::Pure(amount.to_le_bytes().to_vec()), CallArg::Pure(recipient.to_vec())],
            commands: vec![
                Command::SplitCoins { coin: Argument::Gas, amounts: vec![Argument::Input(0)] },
                Command::TransferObjects { objects: vec![Argument::NestedResult(0, 0)], address: Argument::Input(1) },
            ],
            sender,
            gas: GasPayment { objects: gas, owner: sender, price: get_u64(&ctx.evidence, KEY_REFERENCE_GAS_PRICE)?, budget },
            expiration: Expiration::Epoch(epoch.checked_add(binding.max_expiration_epochs).ok_or_else(|| OicError::invalid_request("expiration epoch overflows"))?),
        };
        let bytes = tx.encode();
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
        Ok(decode_tx(candidate.native_unsigned_bytes.as_slice(), &binding, ctx, &pk)?.op)
    }

    fn verify_candidate(&self, candidate: &Candidate, target: &AuthorizationTarget<'_>, ctx: &VerifyContext<'_>) -> OicResult<VerifiedOperation> {
        let profile = ctx.profile;
        let binding = check_profile(profile)?;
        check_evidence_scope(profile, ctx.evidence, None)?;
        check_candidate_scope(candidate, profile)?;
        check_chain_evidence(&binding, ctx.evidence)?;
        let pk = check_wallet_scope(profile, ctx.wallet, ctx.key)?;
        let bytes = candidate.native_unsigned_bytes.as_slice();
        let d = decode_tx(bytes, &binding, ctx, &pk)?;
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
            return Err(OicError::unsupported("bounded templates are not defined for the Sui adapter"));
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
            return Err(OicError::budget(format!("gas budget {} exceeds authorized maximum {}", decoded.max_native_fee(), intent.constraints.max_network_fee_base_units)));
        }
        let claims = ResourceClaims {
            resources: d.claims,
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
        TransactionData::decode(native_unsigned_bytes.as_slice())?;
        Ok(payloads_for(native_unsigned_bytes.as_slice(), key))
    }

    fn assemble_signed_transaction(&self, candidate: &Candidate, key: &KeyDescriptor, signatures: &[SignatureBytes]) -> OicResult<SignedTransaction> {
        let [sig] = signatures else {
            return Err(OicError::invalid_signature(format!("Sui transfers need exactly one signature, got {}", signatures.len())));
        };
        if sig.scheme != SchemeId::Ed25519Pure {
            return Err(OicError::invalid_signature(format!("signature scheme {:?} is not Ed25519", sig.scheme)));
        }
        let pk = check_key(key)?;
        let bytes = candidate.native_unsigned_bytes.as_slice();
        let tx = TransactionData::decode(bytes)?;
        if tx.sender != ed25519_address(&pk) {
            return Err(OicError::scope("candidate sender is not the signing key's address"));
        }
        verify_signature(&pk, bytes, sig.bytes.as_slice())?;
        let sig64: [u8; 64] = sig.bytes.as_slice().try_into().expect("verified 64 bytes");
        let signed_bytes = tx::SignedTransaction { tx_bcs: bytes.to_vec(), signatures: vec![ed25519_user_signature(&sig64, &pk)] }.encode();
        let signed = SignedTransaction {
            candidate_id: candidate.candidate_id.clone(),
            candidate_revision: candidate.candidate_revision,
            chain_tx_id: ChainTxId::unchecked(bs58::encode(transaction_digest(bytes)).into_string()),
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
        if st.tx_bcs != candidate.native_unsigned_bytes.as_slice() {
            return Err(OicError::unverifiable("signed transaction data differs from the approved candidate"));
        }
        let [user_sig] = st.signatures.as_slice() else {
            return Err(OicError::unverifiable("signed transaction must carry exactly one signature"));
        };
        if user_sig.len() != 97 || user_sig[0] != ED25519_FLAG || user_sig[65..] != pk {
            return Err(OicError::invalid_signature("user signature must be flag 0x00 || 64-byte signature || the wallet key"));
        }
        if parse_digest(&signed.chain_tx_id)? != transaction_digest(&st.tx_bcs) {
            return Err(OicError::unverifiable("chain_tx_id is not the transaction digest"));
        }
        verify_signature(&pk, &st.tx_bcs, &user_sig[1..65])?;
        Ok(VerifiedSignedTransaction { signed: signed.clone(), verified_signers: vec![Bytes(pk.to_vec())] })
    }

    /// Report an executed transaction as `Included`, or `Finalized` once the
    /// evidence is at the finality commitment (a certified checkpoint) and
    /// `finality_depth` checkpoints deep. A `NotFound` lookup or a missing
    /// item is `StaleEvidence`.
    fn observe(&self, tx_id: &ChainTxId, profile: &ChainProfile, evidence: &EvidenceBundle) -> OicResult<ChainObservation> {
        check_profile(profile)?;
        check_evidence_scope(profile, evidence, None)?;
        let digest = parse_digest(tx_id)?;
        let key = tx_key(&digest);
        let TxLookup::Executed(obs) = get_canonical::<TxLookup>(evidence, &key)? else {
            return Err(OicError::stale_evidence("transaction is not executed at the evidence checkpoint"));
        };
        let state = StateReference { height: obs.checkpoint, hash: obs.checkpoint_digest.clone(), commitment: evidence.state.commitment.clone() };
        let fee = Amount(obs.gas_charged as u128);
        if evidence.state.commitment == profile.finality_commitment && evidence.state.height >= obs.checkpoint.saturating_add(profile.finality_depth) {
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
    /// executed successfully, and each candidate is dead: it executed and
    /// failed, a gas coin it spends is now at a later version (or owned by
    /// someone else), or the evidence epoch passed its expiration. Anything
    /// else, including a missing object item, is `Unknown`.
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
            let tx = TransactionData::decode(c.native_unsigned_bytes.as_slice())?;
            let Some(signed) = evidence.items.get(&signed_tx_key(c.candidate_id.as_str(), c.candidate_revision)) else {
                return Ok(InvalidationEvidence::Unknown);
            };
            let (st, _) = tx::SignedTransaction::decode(signed.as_slice())?;
            if st.tx_bcs != c.native_unsigned_bytes.as_slice() {
                return Err(OicError::unverifiable("signed_tx evidence does not match the candidate transaction"));
            }
            for s in &st.signatures {
                if s.len() != 97 || s[0] != ED25519_FLAG {
                    return Err(OicError::invalid_signature("signed_tx evidence carries a non-Ed25519 signature"));
                }
                let pk: [u8; 32] = s[65..].try_into().expect("97-byte signature");
                if ed25519_address(&pk) != tx.sender {
                    return Err(OicError::invalid_signature("signed_tx evidence is signed by a key other than the sender"));
                }
                verify_signature(&pk, &st.tx_bcs, &s[1..65])?;
            }
            let digest = transaction_digest(&st.tx_bcs);
            let name = bs58::encode(digest).into_string();
            let Ok(lookup) = get_canonical::<TxLookup>(evidence, &tx_key(&digest)) else {
                return Ok(InvalidationEvidence::Unknown);
            };
            match lookup {
                TxLookup::Executed(o) if o.success => return Ok(InvalidationEvidence::Unknown),
                TxLookup::Executed(o) => reasons.push(format!("{name} executed and failed at checkpoint {}", o.checkpoint)),
                TxLookup::NotFound => {
                    let mut consumed = None;
                    for g in &tx.gas.objects {
                        let Ok(live) = get_canonical::<ObjectEvidence>(evidence, &object_key(&g.object_id)) else {
                            return Ok(InvalidationEvidence::Unknown);
                        };
                        if live.version > g.version || live.owner != ObjectOwner::Address(Bytes(tx.sender.to_vec())) {
                            consumed = Some(format!("gas coin 0x{} moved past version {} (now {})", hex::encode(g.object_id), g.version, live.version));
                            break;
                        }
                    }
                    let epoch = match get_u64(evidence, KEY_EPOCH) {
                        Ok(e) => e,
                        Err(_) => return Ok(InvalidationEvidence::Unknown),
                    };
                    match (consumed, tx.expiration) {
                        (Some(why), _) => reasons.push(format!("{name} not executed; {why}")),
                        (None, Expiration::Epoch(exp)) if epoch > exp => reasons.push(format!("{name} not executed; epoch {epoch} is past expiration {exp}")),
                        _ => return Ok(InvalidationEvidence::Unknown),
                    }
                }
            }
        }
        Ok(InvalidationEvidence::Definitive {
            reason: format!("no family transaction succeeded at finalized checkpoint {}: [{}]", evidence.state.height, reasons.join("; ")),
            state: evidence.state.clone(),
        })
    }

    /// Sui has no expiry height, so `expires_at_height` is `None`; the
    /// replacement rule names the expiration epoch.
    fn validity_constraints(&self, candidate: &Candidate, _evidence: &EvidenceBundle) -> OicResult<ChainValidityConstraints> {
        let tx = TransactionData::decode(candidate.native_unsigned_bytes.as_slice())?;
        let Expiration::Epoch(exp) = tx.expiration else {
            return Err(OicError::unverifiable("an Epoch expiration is required"));
        };
        Ok(ChainValidityConstraints { expires_at_height: None, replacement_rule: format!("{REPLACEMENT_RULE}. This candidate expires after epoch {exp}.") })
    }

    /// Returns the 32-byte address `BLAKE2b-256(0x00 || key)` and its `0x` hex display form.
    fn derive_address(&self, key: &PublicKey) -> OicResult<(Bytes, String)> {
        let pk = ed_key(key)?;
        let a = ed25519_address(&pk);
        Ok((Bytes(a.to_vec()), format!("0x{}", hex::encode(a))))
    }
}

fn parse_object_key(k: &str) -> OicResult<[u8; 32]> {
    let h = k.strip_prefix("object:0x").ok_or_else(|| OicError::stale_evidence(format!("evidence key `{k}` is not object:0x<id>")))?;
    let v = hex::decode(h).map_err(|_| OicError::stale_evidence(format!("evidence key `{k}` has a non-hex object id")))?;
    let id: [u8; 32] = v.try_into().map_err(|_| OicError::stale_evidence(format!("evidence key `{k}` object id is not 32 bytes")))?;
    if object_key(&id) != k {
        return Err(OicError::stale_evidence(format!("evidence key `{k}` is not lowercase hex")));
    }
    Ok(id)
}
