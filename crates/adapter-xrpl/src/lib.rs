//! # oic-adapter-xrpl
//!
//! XRP Ledger chain adapter for Open Institutional Custody (RFC 0001 §8,
//! §11.5). It turns an approved native-XRP transfer intent into a canonical
//! `Payment`, verifies it inside the signer against validated-ledger
//! evidence, hands the signer the exact Ed25519 message
//! (`"STX\0" || unsigned bytes`), and assembles and checks the signed blob.
//!
//! ## Scope (deliberately narrow, RFC 0001 §11.5)
//!
//! * Account: signed by its Ed25519 master key
//!   ([`SchemeId::Ed25519Pure`], `SigningPubKey = 0xED || key`), so the
//!   FROST Ed25519 backend signs it unchanged. An account whose master key
//!   is disabled, or that has a `RegularKey` or `SignerList`, is refused:
//!   those are external authorities over the funds (separate capabilities).
//! * Transaction: `Payment` of native XRP with `Flags = 0` (no partial
//!   payments), sequence-based (no tickets), no `SendMax`, `Paths`, `Memos`
//!   or any other field ([`codec`]).
//! * Expiry: `LastLedgerSequence` is required and must lie within
//!   [`LEDGER_WINDOW`] ledgers after the evidence's validated ledger; it is
//!   committed into the envelope as `expires_at_height`.
//! * Destination tags: a registered destination is `AccountID` (20 bytes)
//!   or `AccountID || tag` (24 bytes, see [`address::destination_bytes`]);
//!   the transaction's `DestinationTag` must match it exactly, and a
//!   destination account with `lsfRequireDestTag` refuses an untagged
//!   destination. Accounts with `lsfDepositAuth` are refused.
//! * Network: `ChainProfile.network_binding` is the 4-byte big-endian
//!   NetworkID. `NetworkID` appears in the transaction exactly when that id
//!   is above 1024, as rippled requires.
//! * Approval: exact-candidate only, as `fillable_fields_for` requires.
//!
//! ## How to use it
//!
//! 1. Enrol a [`ChainProfile`] with `adapter_id = "xrpl"`,
//!    `accepted_versions = ["xrpl-payment-native-ed25519"]`,
//!    `network_binding = `[`network_binding_for`]`(network_id)` and
//!    `finality_commitment = "validated"`.
//! 2. Create the wallet with [`ChainAdapter::derive_address`] (AccountID
//!    bytes and classic address). Register destinations with
//!    [`address::destination_bytes`].
//! 3. Fetch the items in [`evidence`] and call [`ChainAdapter::build_candidate`];
//!    the builder re-verifies its own output with [`ChainAdapter::verify_candidate`].
//! 4. Signers verify, sign the single payload's message with Ed25519, and
//!    return the 64-byte signature; [`ChainAdapter::assemble_signed_transaction`]
//!    inserts it as `TxnSignature`. The `chain_tx_id` is the rippled hash.
//! 5. Track it with [`ChainAdapter::observe`]: only a validated ledger is
//!    final; `tec*` results are final failures that still consumed the fee.
//!    [`ChainAdapter::prove_invalidation`] is definitive once the validated
//!    ledger passed every candidate's `LastLedgerSequence` while the
//!    account's sequence still shows the candidates' sequence unused.
//!
//! `tests/adapter.rs` shows the whole sequence and every refusal;
//! `tests/differential.rs` checks bytes, signing messages, signatures,
//! hashes and addresses against vectors produced by xrpl.js.
//!
//! The adapter is pure: no I/O and no clock.

pub mod address;
pub mod codec;
pub mod evidence;

use address::*;
use codec::{Payment, TF_PARTIAL_PAYMENT};
use ed25519_dalek::{Signature, VerifyingKey};
use evidence::*;
use oic_adapter_api::*;
use oic_domain_types::*;
use serde::{Deserialize, Serialize};

/// `ChainProfile.adapter_id` and `Candidate.adapter_id` of this adapter.
pub const ADAPTER_ID: &str = "xrpl";
/// Version a candidate must carry to be verified by this build.
pub const ADAPTER_VERSION: &str = env!("CARGO_PKG_VERSION");
/// Identity of the pinned verification code; its SHA-256 is `verifier_build_hash`.
pub const VERIFIER_BUILD_ID: &str = concat!("oic-adapter-xrpl/", env!("CARGO_PKG_VERSION"), "/verifier/payment-native-ed25519-v1");
/// The only `ChainProfile.accepted_versions` entry this adapter understands.
pub const VERSION_PAYMENT: &str = "xrpl-payment-native-ed25519";
/// `NativeSigningPayload.native_signing_context` of the payload.
pub const SIGNING_CONTEXT: &str = "xrpl-stx-single-sign-ed25519";
/// The signing scheme of every key, payload and signature.
pub const SCHEME: SchemeId = SchemeId::Ed25519Pure;
/// Maximum ledgers between the evidence's validated ledger and
/// `LastLedgerSequence` (about 80 seconds at 4 s per ledger). The builder
/// uses exactly this window.
pub const LEDGER_WINDOW: u32 = 20;
/// Networks with an id above this must carry `NetworkID`; others must not.
pub const NETWORK_ID_FIELD_THRESHOLD: u32 = 1024;
/// Replacement and expiry rule committed into the envelope.
pub const REPLACEMENT_RULE: &str = "XRPL payments expire after LastLedgerSequence; a replacement is a new candidate in the same operation family with \
     the same account Sequence; exposure is retained until a family transaction is validated, or the validated ledger passes every \
     candidate's LastLedgerSequence while the account Sequence is still unused";

/// `SHA256(VERIFIER_BUILD_ID)`.
pub fn verifier_build_hash() -> Hash32 {
    oic_canonical_encoding::sha256(VERIFIER_BUILD_ID.as_bytes())
}

/// `ChainProfile.network_binding` for an XRPL NetworkID (mainnet 0,
/// testnet 1, devnet 2): 4 bytes, big-endian.
pub fn network_binding_for(network_id: u32) -> Bytes {
    Bytes(network_id.to_be_bytes().to_vec())
}

/// Canonically encoded `native_detail` of a decoded XRPL payment: what an
/// approver's independent client displays besides recipient and amount.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct XrplNativeDetail {
    /// Always `"Payment"`.
    pub transaction_type: String,
    /// Sender classic address; must be the wallet's.
    pub account: String,
    /// Recipient classic address; must be the registered destination.
    pub destination: String,
    /// Destination tag; must equal the tag in the registered destination bytes.
    pub destination_tag: Option<u32>,
    /// Sender sequence; must be the account's next sequence in evidence.
    pub sequence: u32,
    /// Last ledger the payment can be included in; within [`LEDGER_WINDOW`]
    /// ledgers after the evidence's validated ledger.
    pub last_ledger_sequence: u32,
    /// Transaction cost, in drops.
    pub fee_drops: u64,
    /// Transaction flags; always 0 (partial payments and other flags are
    /// refused).
    pub flags: u32,
    /// `NetworkID`, present exactly when the profile's network id is above 1024.
    pub network_id: Option<u32>,
    /// Upper-case hex of the 33-byte `SigningPubKey`.
    pub signing_pub_key: String,
    /// True when the destination account did not exist at the evidence
    /// ledger (the payment creates it and must cover the base reserve).
    pub creates_destination_account: bool,
}

/// The XRPL adapter. Stateless; use it through [`ChainAdapter`].
#[derive(Clone, Copy, Debug, Default)]
pub struct XrplAdapter;

impl XrplAdapter {
    /// The adapter value (it holds no state).
    pub fn new() -> Self {
        XrplAdapter
    }
}

// ---------------------------------------------------------------------------
// profile, key, wallet and candidate scope
// ---------------------------------------------------------------------------

fn check_profile(profile: &ChainProfile) -> OicResult<u32> {
    if profile.adapter_id.as_str() != ADAPTER_ID {
        return Err(OicError::scope(format!("profile adapter_id `{}` is not `{ADAPTER_ID}`", profile.adapter_id)));
    }
    if profile.accepted_versions.is_empty() {
        return Err(OicError::unsupported("profile enables no XRPL transaction versions"));
    }
    if let Some(v) = profile.accepted_versions.iter().find(|v| *v != VERSION_PAYMENT) {
        return Err(OicError::unsupported(format!("profile accepted version `{v}` is not supported by this adapter")));
    }
    let b: [u8; 4] = profile
        .network_binding
        .as_slice()
        .try_into()
        .map_err(|_| OicError::scope("XRPL profile network_binding must be the 4-byte big-endian NetworkID"))?;
    Ok(u32::from_be_bytes(b))
}

fn ed25519_key(pk: &PublicKey) -> OicResult<[u8; 32]> {
    if pk.scheme != SCHEME {
        return Err(OicError::unsupported(format!("XRPL adapter does not support key scheme {:?}", pk.scheme)));
    }
    let k: [u8; 32] = pk.bytes.as_slice().try_into().map_err(|_| OicError::scope("Ed25519 public key must be 32 bytes"))?;
    VerifyingKey::from_bytes(&k).map_err(|_| OicError::scope("public key is not a valid Ed25519 point"))?;
    Ok(k)
}

/// Returns `(raw key, SigningPubKey, AccountID)`.
fn check_key(key: &KeyDescriptor) -> OicResult<([u8; 32], Vec<u8>, [u8; 20])> {
    if key.scheme != SCHEME {
        return Err(OicError::unsupported(format!("XRPL adapter does not support key scheme {:?}", key.scheme)));
    }
    let k = ed25519_key(&key.public_key)?;
    let spk = ed25519_signing_pub_key(&k);
    let id = account_id(&spk);
    Ok((k, spk, id))
}

fn check_wallet_scope(profile: &ChainProfile, wallet: &ChainWallet, key: &KeyDescriptor) -> OicResult<([u8; 32], Vec<u8>, [u8; 20])> {
    let k = check_key(key)?;
    if wallet.address.as_slice() != k.2 {
        return Err(OicError::scope("wallet address is not the AccountID of the key's Ed25519 master key"));
    }
    if wallet.chain_profile_id != profile.chain_profile_id || wallet.network_id != profile.network_id {
        return Err(OicError::scope("wallet chain profile/network does not match profile"));
    }
    if wallet.key_id != key.key_id || wallet.key_epoch != key.key_epoch {
        return Err(OicError::scope("wallet key_id/key_epoch does not match key descriptor"));
    }
    if !key.networks.contains(&profile.network_id) {
        return Err(OicError::scope("key descriptor is not enrolled for this network"));
    }
    Ok(k)
}

fn check_candidate_scope(candidate: &Candidate, profile: &ChainProfile) -> OicResult<()> {
    if candidate.chain_profile_id != profile.chain_profile_id {
        return Err(OicError::scope("candidate chain_profile_id does not match profile"));
    }
    if candidate.adapter_id.as_str() != ADAPTER_ID {
        return Err(OicError::scope("candidate was not built for the XRPL adapter"));
    }
    if candidate.adapter_version != ADAPTER_VERSION {
        return Err(OicError::scope(format!(
            "candidate adapter_version `{}` does not match pinned verifier `{ADAPTER_VERSION}`",
            candidate.adapter_version
        )));
    }
    Ok(())
}

fn check_native_asset(asset: &Asset, profile: &ChainProfile) -> OicResult<()> {
    if asset.network_id != profile.network_id {
        return Err(OicError::scope("registered asset belongs to a different network"));
    }
    if asset.asset != AssetKind::Native {
        return Err(OicError::unsupported(format!("asset kind {:?} is not native XRP (issued currencies are a separate capability)", asset.asset)));
    }
    Ok(())
}

fn expected_network_field(network: u32) -> Option<u32> {
    (network > NETWORK_ID_FIELD_THRESHOLD).then_some(network)
}

fn candidate_payment(candidate: &Candidate) -> OicResult<Payment> {
    let p = Payment::decode(candidate.native_unsigned_bytes.as_slice())?;
    if p.txn_signature.is_some() {
        return Err(OicError::unverifiable("candidate bytes must not carry a TxnSignature"));
    }
    Ok(p)
}

/// The spendable balance: balance minus the account reserve.
fn spendable(acct: &AccountEvidence, ledger: &LedgerEvidence) -> u64 {
    let reserve = ledger.reserve_base_drops.saturating_add((acct.owner_count as u64).saturating_mul(ledger.reserve_increment_drops));
    acct.balance_drops.saturating_sub(reserve)
}

// ---------------------------------------------------------------------------
// candidate analysis (the signer-local verifier)
// ---------------------------------------------------------------------------

/// Every semantic check on a payment; returns the decoded detail.
fn analyze(p: &Payment, network: u32, spk: &[u8], sender: &[u8; 20], dest: &[u8], evidence: &EvidenceBundle) -> OicResult<XrplNativeDetail> {
    if p.signing_pub_key != spk {
        return Err(OicError::scope("SigningPubKey is not the registered key's Ed25519 master key"));
    }
    if &p.account != sender {
        return Err(OicError::scope("Account is not the wallet's AccountID"));
    }
    if p.network_id != expected_network_field(network) {
        return Err(OicError::scope(format!(
            "NetworkID field {:?} is wrong for network {network} (required exactly when the id is above {NETWORK_ID_FIELD_THRESHOLD})",
            p.network_id
        )));
    }
    if p.flags & TF_PARTIAL_PAYMENT != 0 {
        return Err(OicError::unsupported("partial payments (tfPartialPayment) are a separate capability"));
    }
    if p.flags != 0 {
        return Err(OicError::unsupported(format!("Payment Flags 0x{:08x} are not supported; only 0 is", p.flags)));
    }
    let (dest_id, dest_tag) = split_destination(dest)?;
    if p.destination != dest_id {
        return Err(OicError::unverifiable("Destination is not the registered destination account"));
    }
    if p.destination_tag != dest_tag {
        return Err(OicError::unverifiable(format!(
            "DestinationTag {:?} does not match the registered destination tag {dest_tag:?}",
            p.destination_tag
        )));
    }
    if &dest_id == sender {
        return Err(OicError::unsupported("a payment to the sending account itself is not a supported operation"));
    }
    if p.amount_drops == 0 {
        return Err(OicError::unverifiable("Payment Amount is zero"));
    }

    let ledger = get_ledger(evidence)?;
    if p.last_ledger_sequence <= ledger.validated_ledger_index {
        return Err(OicError::stale_evidence(format!(
            "LastLedgerSequence {} is not after validated ledger {}; the candidate has expired and must be rebuilt",
            p.last_ledger_sequence, ledger.validated_ledger_index
        )));
    }
    if p.last_ledger_sequence - ledger.validated_ledger_index > LEDGER_WINDOW {
        return Err(OicError::unverifiable(format!(
            "LastLedgerSequence {} is more than {LEDGER_WINDOW} ledgers after validated ledger {}",
            p.last_ledger_sequence, ledger.validated_ledger_index
        )));
    }

    let acct = get_account(evidence, sender)?;
    if !acct.exists {
        return Err(OicError::budget("the sending account does not exist on the validated ledger"));
    }
    if acct.flags & LSF_DISABLE_MASTER != 0 {
        return Err(OicError::scope("the sending account has disabled its master key; regular-key signing is a separate capability"));
    }
    if acct.regular_key.is_some() || acct.signer_list {
        return Err(OicError::scope("the sending account has a RegularKey or SignerList, an external authority over its funds"));
    }
    if p.sequence != acct.sequence {
        return Err(OicError::resource_conflict(format!("Sequence {} is not the account's next sequence {}", p.sequence, acct.sequence)));
    }
    let cost = p.amount_drops.checked_add(p.fee_drops).ok_or_else(|| OicError::unverifiable("amount plus fee overflows"))?;
    if cost > spendable(&acct, &ledger) {
        return Err(OicError::budget(format!("amount plus fee ({cost} drops) exceeds the balance above reserve ({} drops)", spendable(&acct, &ledger))));
    }

    let d = get_account(evidence, &dest_id)?;
    if d.exists {
        if d.flags & LSF_REQUIRE_DEST_TAG != 0 && p.destination_tag.is_none() {
            return Err(OicError::scope("the destination account requires a destination tag and the registered destination has none"));
        }
        if d.flags & LSF_DEPOSIT_AUTH != 0 {
            return Err(OicError::unsupported("the destination account requires deposit preauthorization (lsfDepositAuth)"));
        }
    } else if p.amount_drops < ledger.reserve_base_drops {
        return Err(OicError::invalid_request(format!(
            "the destination account does not exist and {} drops is below the {} drop base reserve needed to create it",
            p.amount_drops, ledger.reserve_base_drops
        )));
    }

    Ok(XrplNativeDetail {
        transaction_type: "Payment".into(),
        account: encode_classic(sender),
        destination: encode_classic(&dest_id),
        destination_tag: p.destination_tag,
        sequence: p.sequence,
        last_ledger_sequence: p.last_ledger_sequence,
        fee_drops: p.fee_drops,
        flags: p.flags,
        network_id: p.network_id,
        signing_pub_key: hex::encode_upper(&p.signing_pub_key),
        creates_destination_account: !d.exists,
    })
}

fn payload_for(p: &Payment, key: &KeyDescriptor) -> NativeSigningPayload {
    NativeSigningPayload {
        payload_index: 0,
        scheme_id: SCHEME,
        message_or_digest: Bytes(p.signing_message()),
        required_key_id: key.key_id.clone(),
        native_signing_context: SIGNING_CONTEXT.to_string(),
    }
}

fn decoded_from(p: &Payment, detail: &XrplNativeDetail, profile: &ChainProfile, sender: &[u8; 20], dest: &[u8]) -> OicResult<DecodedOperation> {
    Ok(DecodedOperation::DirectTransfer {
        network_id: profile.network_id.clone(),
        asset: AssetKind::Native,
        sender: Bytes(sender.to_vec()),
        recipient: Bytes(dest.to_vec()),
        amount_base_units: Amount(p.amount_drops as u128),
        native_value_base_units: Amount(p.amount_drops as u128),
        max_native_fee_base_units: Amount(p.fee_drops as u128),
        native_detail: Bytes(oic_canonical_encoding::canonical_bytes(detail)?),
    })
}

fn signature_bytes(sig: &SignatureBytes) -> OicResult<[u8; 64]> {
    if sig.scheme != SCHEME {
        return Err(OicError::invalid_signature(format!("signature scheme {:?} is not Ed25519", sig.scheme)));
    }
    sig.bytes.as_slice().try_into().map_err(|_| OicError::invalid_signature("Ed25519 signature must be 64 bytes"))
}

// ---------------------------------------------------------------------------
// ChainAdapter
// ---------------------------------------------------------------------------

impl ChainAdapter for XrplAdapter {
    fn manifest(&self) -> AdapterManifest {
        AdapterManifest {
            adapter_id: AdapterId::unchecked(ADAPTER_ID),
            adapter_version: ADAPTER_VERSION.to_string(),
            verifier_build_hash: verifier_build_hash(),
            signing_schemes: vec![SCHEME],
            accepted_transaction_versions: vec![VERSION_PAYMENT.to_string()],
            supported_operations: vec!["native XRP Payment (Flags 0, sequence-based, optional destination tag)".to_string()],
            supported_asset_standards: vec!["native".to_string()],
            replay_protection: "each signature covers Account, Sequence, LastLedgerSequence and (above id 1024) NetworkID; a sequence executes \
                once; networks with id <= 1024 share one signing domain, so the same account/sequence on another such network is not protected"
                .to_string(),
            expiry_behavior: format!("LastLedgerSequence within {LEDGER_WINDOW} ledgers of the evidence's validated ledger, committed as expires_at_height"),
            resource_lock_rules: "reserve (network_id, AccountID, Sequence); Sequence must equal the account's next sequence in evidence".to_string(),
            fee_accounting: "Fee field in drops, exact; builder pays the evidence base fee; tec results still consume the fee".to_string(),
            replacement_rules: REPLACEMENT_RULE.to_string(),
            known_external_authorities: vec!["accounts with a RegularKey or SignerList are refused".to_string()],
            conformance_vector_set: format!("oic-adapter-xrpl/{ADAPTER_VERSION}: xrpl.js differential vectors (ripple-binary-codec 2.11.1, ripple-keypairs 2.1.0)"),
        }
    }

    fn identify_network(&self, profile: &ChainProfile, evidence: &EvidenceBundle) -> OicResult<VerifiedNetworkContext> {
        let network = check_profile(profile)?;
        check_evidence_scope(profile, evidence, None)?;
        if get_network_id(evidence)? != network {
            return Err(OicError::scope("evidence NetworkID does not match profile network_binding"));
        }
        Ok(VerifiedNetworkContext {
            chain_profile_id: profile.chain_profile_id.clone(),
            chain_profile_hash: profile.hash()?,
            network_id: profile.network_id.clone(),
            state: evidence.state.clone(),
        })
    }

    fn build_candidate(&self, ctx: &BuildContext) -> OicResult<Candidate> {
        let profile = &ctx.profile;
        let network = check_profile(profile)?;
        check_evidence_scope(profile, &ctx.evidence, Some(ctx.built_at))?;
        let (_, spk, sender) = check_wallet_scope(profile, &ctx.wallet, &ctx.key)?;
        let intent = &ctx.intent;
        if intent.chain_profile_id != profile.chain_profile_id || intent.chain_wallet_id != ctx.wallet.chain_wallet_id || intent.vault_id != ctx.wallet.vault_id {
            return Err(OicError::scope("intent wallet/profile/vault does not match build context"));
        }
        if intent.constraints.approval_mode != ApprovalMode::ExactCandidate {
            return Err(OicError::unsupported("XRPL candidates are approved exactly; bounded templates are not defined for this adapter"));
        }
        let IntentOperation::AssetTransfer { asset_id, amount_base_units, destination_id, destination_version } = &intent.operation;
        if *asset_id != ctx.asset.asset_id {
            return Err(OicError::scope("intent asset does not match the registered asset"));
        }
        check_native_asset(&ctx.asset, profile)?;
        if *destination_id != ctx.destination.destination_id || *destination_version != ctx.destination.version || ctx.destination.network_id != profile.network_id {
            return Err(OicError::scope("intent destination/version/network does not match the registered destination"));
        }
        let (dest_id, dest_tag) = split_destination(ctx.destination.address.as_slice())?;
        let amount = u64::try_from(amount_base_units.0)
            .ok()
            .filter(|a| *a <= codec::MAX_DROPS)
            .ok_or_else(|| OicError::invalid_request("amount exceeds the maximum XRP supply in drops"))?;
        let ledger = get_ledger(&ctx.evidence)?;
        let acct = get_account(&ctx.evidence, &sender)?;
        if ledger.base_fee_drops as u128 > intent.constraints.max_network_fee_base_units.0 {
            return Err(OicError::budget(format!("fee {} exceeds intent max network fee {}", ledger.base_fee_drops, intent.constraints.max_network_fee_base_units)));
        }
        let payment = Payment {
            network_id: expected_network_field(network),
            flags: 0,
            sequence: acct.sequence,
            destination_tag: dest_tag,
            last_ledger_sequence: ledger
                .validated_ledger_index
                .checked_add(LEDGER_WINDOW)
                .ok_or_else(|| OicError::stale_evidence("validated ledger index overflows"))?,
            amount_drops: amount,
            fee_drops: ledger.base_fee_drops,
            signing_pub_key: spk,
            txn_signature: None,
            account: sender,
            destination: dest_id,
        };
        let candidate = Candidate {
            candidate_id: ctx.candidate_id.clone(),
            candidate_revision: ctx.candidate_revision,
            intent_id: intent.intent_id.clone(),
            operation_family_id: ctx.operation_family_id.clone(),
            chain_profile_id: profile.chain_profile_id.clone(),
            adapter_id: AdapterId::unchecked(ADAPTER_ID),
            adapter_version: ADAPTER_VERSION.to_string(),
            native_unsigned_bytes: Bytes(payment.encode_unsigned()),
            signing_payloads: vec![payload_for(&payment, &ctx.key)],
            evidence_bundle_hash: evidence_hash(&ctx.evidence)?,
            built_at: ctx.built_at,
        };
        let vctx = VerifyContext { profile, wallet: &ctx.wallet, key: &ctx.key, asset: &ctx.asset, destination: &ctx.destination, evidence: &ctx.evidence };
        self.verify_candidate(&candidate, &AuthorizationTarget::Intent(intent), &vctx)?;
        Ok(candidate)
    }

    fn decode_candidate(&self, candidate: &Candidate, ctx: &VerifyContext<'_>) -> OicResult<DecodedOperation> {
        let network = check_profile(ctx.profile)?;
        check_candidate_scope(candidate, ctx.profile)?;
        let (_, spk, sender) = check_key(ctx.key)?;
        let p = candidate_payment(candidate)?;
        let detail = analyze(&p, network, &spk, &sender, ctx.destination.address.as_slice(), ctx.evidence)?;
        decoded_from(&p, &detail, ctx.profile, &sender, ctx.destination.address.as_slice())
    }

    fn verify_candidate(&self, candidate: &Candidate, target: &AuthorizationTarget<'_>, ctx: &VerifyContext<'_>) -> OicResult<VerifiedOperation> {
        let profile = ctx.profile;
        let network = check_profile(profile)?;
        check_evidence_scope(profile, ctx.evidence, None)?;
        check_candidate_scope(candidate, profile)?;
        let (_, spk, sender) = check_wallet_scope(profile, ctx.wallet, ctx.key)?;
        check_native_asset(ctx.asset, profile)?;
        let dest = ctx.destination;
        if dest.network_id != profile.network_id {
            return Err(OicError::scope("destination network does not match profile"));
        }
        if !dest.allowed_assets.is_empty() && !dest.allowed_assets.contains(&ctx.asset.asset_id) {
            return Err(OicError::scope("destination does not allow this asset"));
        }
        let p = candidate_payment(candidate)?;
        let detail = analyze(&p, network, &spk, &sender, dest.address.as_slice(), ctx.evidence)?;
        let decoded = decoded_from(&p, &detail, profile, &sender, dest.address.as_slice())?;
        let payloads = vec![payload_for(&p, ctx.key)];
        if candidate.signing_payloads != payloads {
            return Err(OicError::unverifiable("candidate signing payloads differ from the payload derived from the transaction bytes"));
        }

        let intent = match target {
            AuthorizationTarget::Intent(intent) => intent,
            AuthorizationTarget::Template(_) => {
                return Err(OicError::unsupported("bounded templates are not defined for XRPL; approve the exact candidate"))
            }
            AuthorizationTarget::Cancellation(_) => {
                return Err(OicError::unsupported("XRPL has no on-chain cancellation candidate"))
            }
        };
        if intent.chain_profile_id != profile.chain_profile_id || candidate.intent_id != intent.intent_id {
            return Err(OicError::scope("candidate/intent/profile binding mismatch"));
        }
        if intent.chain_wallet_id != ctx.wallet.chain_wallet_id {
            return Err(OicError::scope("authorization target is for a different chain wallet"));
        }
        let IntentOperation::AssetTransfer { asset_id, amount_base_units, destination_id, destination_version } = &intent.operation;
        if *asset_id != ctx.asset.asset_id {
            return Err(OicError::scope("authorization target asset_id does not match the registered asset"));
        }
        if *destination_id != dest.destination_id || *destination_version != dest.version {
            return Err(OicError::scope("authorization target destination/version does not match the registered destination"));
        }
        if decoded.amount() != *amount_base_units {
            return Err(OicError::unverifiable(format!("decoded amount {} differs from authorized amount {amount_base_units}", decoded.amount())));
        }
        if decoded.max_native_fee() > intent.constraints.max_network_fee_base_units {
            return Err(OicError::budget(format!(
                "fee {} exceeds authorized maximum {}",
                decoded.max_native_fee(),
                intent.constraints.max_network_fee_base_units
            )));
        }
        let claims = ResourceClaims {
            resources: vec![NativeResource::XrplSequence { network_id: profile.network_id.clone(), account: Bytes(sender.to_vec()), sequence: p.sequence }],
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

    /// The single Ed25519 message `"STX\0" || bytes`, after strict decoding
    /// and a check that `SigningPubKey` is the key's.
    fn signing_payloads(&self, native_unsigned_bytes: &Bytes, key: &KeyDescriptor) -> OicResult<Vec<NativeSigningPayload>> {
        let (_, spk, sender) = check_key(key)?;
        let p = Payment::decode(native_unsigned_bytes.as_slice())?;
        if p.txn_signature.is_some() || p.signing_pub_key != spk || p.account != sender {
            return Err(OicError::scope("transaction is signed already, or is not for this key's account"));
        }
        Ok(vec![payload_for(&p, key)])
    }

    fn assemble_signed_transaction(&self, candidate: &Candidate, key: &KeyDescriptor, signatures: &[SignatureBytes]) -> OicResult<SignedTransaction> {
        let [sig] = signatures else {
            return Err(OicError::invalid_signature(format!("need exactly 1 signature, got {}", signatures.len())));
        };
        let mut p = candidate_payment(candidate)?;
        p.txn_signature = Some(signature_bytes(sig)?.to_vec());
        let signed_bytes = p.encode_signed();
        let signed = SignedTransaction {
            candidate_id: candidate.candidate_id.clone(),
            candidate_revision: candidate.candidate_revision,
            chain_tx_id: ChainTxId::unchecked(codec::tx_hash_display(&codec::tx_hash(&signed_bytes))),
            signed_bytes: Bytes(signed_bytes),
        };
        self.verify_signed_transaction(&signed, candidate, key)?;
        Ok(signed)
    }

    fn verify_signed_transaction(&self, signed: &SignedTransaction, candidate: &Candidate, key: &KeyDescriptor) -> OicResult<VerifiedSignedTransaction> {
        if signed.candidate_id != candidate.candidate_id || signed.candidate_revision != candidate.candidate_revision {
            return Err(OicError::scope("signed transaction is for a different candidate/revision"));
        }
        let (k, spk, _) = check_key(key)?;
        let p = Payment::decode(signed.signed_bytes.as_slice())?;
        let sig = p.txn_signature.clone().ok_or_else(|| OicError::invalid_signature("signed transaction has no TxnSignature"))?;
        if p.encode_unsigned() != candidate.native_unsigned_bytes.as_slice() {
            return Err(OicError::unverifiable("signed transaction does not match the approved candidate bytes"));
        }
        if p.signing_pub_key != spk {
            return Err(OicError::invalid_signature("SigningPubKey is not the registered key"));
        }
        let sig: [u8; 64] = sig.try_into().map_err(|_| OicError::invalid_signature("TxnSignature must be a 64-byte Ed25519 signature"))?;
        let vk = VerifyingKey::from_bytes(&k).map_err(|_| OicError::invalid_signature("registered key is not a valid Ed25519 point"))?;
        vk.verify_strict(&p.signing_message(), &Signature::from_bytes(&sig))
            .map_err(|_| OicError::invalid_signature("TxnSignature does not verify over the STX signing message"))?;
        if signed.chain_tx_id.as_str() != codec::tx_hash_display(&codec::tx_hash(signed.signed_bytes.as_slice())) {
            return Err(OicError::unverifiable("chain_tx_id is not the hash of the signed bytes"));
        }
        Ok(VerifiedSignedTransaction { signed: signed.clone(), verified_signers: vec![Bytes(k.to_vec())] })
    }

    /// `Submitted` while the id is not found, `Included` (provisional) while
    /// found in an unvalidated ledger, `Finalized` once validated;
    /// `execution_success` is true only for `tesSUCCESS`, and a successful
    /// result must report a non-zero delivered amount.
    fn observe(&self, tx_id: &ChainTxId, profile: &ChainProfile, evidence: &EvidenceBundle) -> OicResult<ChainObservation> {
        check_profile(profile)?;
        check_evidence_scope(profile, evidence, None)?;
        let hash = codec::tx_hash_from_display(tx_id.as_str())?;
        let obs = get_tx_observation(evidence, &hash)?;
        if !obs.found {
            let source = evidence.sources.first().cloned().ok_or_else(|| OicError::stale_evidence("evidence names no source"))?;
            return Ok(ChainObservation::Submitted { tx_id: tx_id.clone(), source, at: evidence.observed_at });
        }
        let success = obs.result == "tesSUCCESS";
        if success && obs.delivered_drops == 0 {
            return Err(OicError::stale_evidence("tesSUCCESS payment reports no delivered amount"));
        }
        if !success && !obs.result.starts_with("tec") {
            return Err(OicError::stale_evidence(format!("result `{}` cannot appear in a ledger", obs.result)));
        }
        let fee_paid = Amount(obs.fee_drops as u128);
        if obs.validated {
            Ok(ChainObservation::Finalized { l2_settlement: None,
                tx_id: tx_id.clone(),
                state: StateReference { height: obs.ledger_index as u64, hash: obs.ledger_hash, commitment: profile.finality_commitment.clone() },
                execution_success: success,
                fee_paid,
                effects_hash: oic_canonical_encoding::sha256(get_item(evidence, &tx_key(&hash))?),
            })
        } else {
            Ok(ChainObservation::Included { l2_settlement: None,
                tx_id: tx_id.clone(),
                state: StateReference { height: obs.ledger_index as u64, hash: obs.ledger_hash, commitment: "current".to_string() },
                execution_success: success,
                fee_paid,
            })
        }
    }

    /// Definitive only when every candidate is for one account and
    /// sequence that evidence still shows unused (`account.sequence <=
    /// Sequence`) and the validated ledger is past every candidate's
    /// `LastLedgerSequence`: no candidate executed, and none can.
    fn prove_invalidation(
        &self,
        family: &OperationFamilyId,
        candidates: &[Candidate],
        profile: &ChainProfile,
        evidence: &EvidenceBundle,
    ) -> OicResult<InvalidationEvidence> {
        check_profile(profile)?;
        check_evidence_scope(profile, evidence, None)?;
        if candidates.is_empty() {
            return Ok(InvalidationEvidence::Unknown);
        }
        let ledger = get_ledger(evidence)?;
        let mut max_lls = 0;
        for c in candidates {
            if &c.operation_family_id != family {
                return Err(OicError::invalid_request("candidate does not belong to the operation family"));
            }
            check_candidate_scope(c, profile)?;
            let p = candidate_payment(c)?;
            let acct = get_account(evidence, &p.account)?;
            if ledger.validated_ledger_index <= p.last_ledger_sequence || acct.sequence > p.sequence {
                return Ok(InvalidationEvidence::Unknown);
            }
            max_lls = max_lls.max(p.last_ledger_sequence);
        }
        Ok(InvalidationEvidence::Definitive {
            reason: format!(
                "validated ledger {} is past every candidate's LastLedgerSequence (max {max_lls}) and the account sequence is unused",
                ledger.validated_ledger_index
            ),
            state: evidence.state.clone(),
        })
    }

    fn validity_constraints(&self, candidate: &Candidate, _evidence: &EvidenceBundle) -> OicResult<ChainValidityConstraints> {
        let p = candidate_payment(candidate)?;
        Ok(ChainValidityConstraints { expires_at_height: Some(p.last_ledger_sequence as u64), replacement_rule: REPLACEMENT_RULE.to_string() })
    }

    /// Returns `(20-byte AccountID, classic r-address)` of an Ed25519 key.
    fn derive_address(&self, key: &PublicKey) -> OicResult<(Bytes, String)> {
        let k = ed25519_key(key)?;
        let id = account_id(&ed25519_signing_pub_key(&k));
        Ok((Bytes(id.to_vec()), encode_classic(&id)))
    }
}
