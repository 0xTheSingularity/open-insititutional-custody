//! # oic-adapter-bitcoin
//!
//! Bitcoin chain adapter for Open Institutional Custody (RFC 0001 §8, §11.1).
//! It turns an approved native-BTC transfer intent into a BIP-174 PSBT,
//! verifies that PSBT inside the signer against chain evidence, derives one
//! BIP-143 `SIGHASH_ALL` digest per input, and assembles and checks the
//! signed SegWit transaction.
//!
//! ## Scope (deliberately narrow, RFC 0001 §11.1)
//!
//! * Wallet: exactly `wpkh(<compressed key>)` ([`descriptor::WalletDescriptor`]);
//!   key scheme [`SchemeId::EcdsaSecp256k1Sha256dPrehashed`]. Taproot, multisig,
//!   P2SH-wrapped and legacy wallets are not supported.
//! * Transaction: version 2, lock time 0, every input opted into RBF
//!   (`0xfffffffd`), inputs only from the wallet's own script, exactly one
//!   output to the registered destination script and at most one change
//!   output to the wallet's own script. Nothing else.
//! * Sighash: `SIGHASH_ALL` only. A PSBT asking for any other type
//!   (`NONE`, `SINGLE`, `ANYONECANPAY`) fails with `UnsupportedCapability`
//!   (A26), and the assembled witness always carries `0x01`.
//! * Input values and scripts come from evidence (`utxo:<txid>:<vout>`); a
//!   PSBT that claims another value fails (A26 "misleading input value").
//! * Change is recognised only by script equality with the wallet
//!   descriptor; a BIP-32 label on any other output fails (A25).
//! * Approval: exact-candidate only. Bounded templates are refused because
//!   coin selection after approval would change the inputs being signed.
//!
//! ## How to use it
//!
//! 1. Enrol a [`ChainProfile`] with `adapter_id = "bitcoin"`,
//!    `accepted_versions = ["psbt-v0-p2wpkh"]` and
//!    `network_binding = `[`network_binding_for_genesis`]`(genesis)`.
//! 2. Create the wallet with [`ChainAdapter::derive_address`]: the address
//!    bytes are the P2WPKH scriptPubKey, the display is the descriptor.
//!    Destinations also store a scriptPubKey (see [`address::address_to_script`]).
//! 3. Fetch evidence with the items in [`evidence`], then call
//!    [`ChainAdapter::build_candidate`]; the builder re-verifies its own
//!    output with [`ChainAdapter::verify_candidate`].
//! 4. Signers verify, sign each payload's 32-byte digest, and return 64-byte
//!    compact `r||s` low-s signatures in payload order;
//!    [`ChainAdapter::assemble_signed_transaction`] builds the witnesses.
//! 5. Track the transaction with [`ChainAdapter::observe`]: finality is
//!    `profile.finality_depth` confirmations.
//! 6. If it is stuck, bump its fee with [`ChainAdapter::build_fee_replacement`]
//!    (BIP-125): fresh evidence that still lists the replaced inputs, a new
//!    candidate id and a higher revision in the same operation family. The
//!    replacement spends exactly the same inputs and pays more out of change;
//!    the authority releases it beside the original because both spend the
//!    same input set, and refuses the same operation over any other set.
//!    Child-pays-for-parent is not built: it would spend an unconfirmed
//!    change output to the wallet itself, and this adapter refuses both.
//!
//! `tests/adapter.rs` shows the whole sequence and the A25/A26 rejections;
//! `tests/differential.rs` checks the bytes against the `bitcoin` crate.
//!
//! The adapter is pure: no I/O and no clock.

pub mod address;
pub mod descriptor;
pub mod evidence;
pub mod exit;
pub mod psbt;
pub mod script;
pub mod tx;
pub mod wire;

use descriptor::WalletDescriptor;
use evidence::*;
use k256::ecdsa::{signature::hazmat::PrehashVerifier, Signature, VerifyingKey};
use oic_adapter_api::*;
use oic_domain_types::*;
use psbt::{KeySource, Psbt};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use tx::{OutPoint, Transaction, TxIn, TxOut, SEQUENCE_RBF, SIGHASH_ALL};

/// `ChainProfile.adapter_id` and `Candidate.adapter_id` of this adapter.
pub const ADAPTER_ID: &str = "bitcoin";
/// Version a candidate must carry to be verified by this build.
pub const ADAPTER_VERSION: &str = env!("CARGO_PKG_VERSION");
/// Identity of the pinned verification code; its SHA-256 is `verifier_build_hash`.
pub const VERIFIER_BUILD_ID: &str = concat!("oic-adapter-bitcoin/", env!("CARGO_PKG_VERSION"), "/verifier/psbt-v0-wpkh-bip143-sighash-all-v1");
/// The only `ChainProfile.accepted_versions` entry this adapter understands.
pub const VERSION_PSBT_P2WPKH: &str = "psbt-v0-p2wpkh";
/// `NativeSigningPayload.native_signing_context` of every payload.
pub const SIGNING_CONTEXT: &str = "bitcoin-p2wpkh-bip143-sighash-all";
/// Transaction version the builder emits and the verifier requires.
pub const TX_VERSION: i32 = 2;
/// Replacement and expiry rule committed into the envelope.
pub const REPLACEMENT_RULE: &str = "Bitcoin transactions do not expire and lock time is not expiry; an RBF (BIP-125) replacement is a new candidate in the \
     same operation family spending exactly the same set of UTXOs; the same operation over a different input set is refused while a sibling \
     may be issued; exposure is retained until a family transaction confirms or every candidate's \
     input is spent by a non-family transaction at profile finality depth";

/// Fee rate (sat/vB) a BIP-125 replacement adds on top of the replaced
/// transaction's absolute fee (rule 4), Bitcoin Core's default
/// `incrementalrelayfee`.
pub const INCREMENTAL_RELAY_FEE_RATE: u64 = 1;

/// The signing scheme of every payload and key.
pub const SCHEME: SchemeId = SchemeId::EcdsaSecp256k1Sha256dPrehashed;

/// Height a source anchors its finality view at: `finality_depth - 1`
/// blocks behind `head`, so a transaction in that block has exactly
/// `finality_depth` confirmations at the head. Bundles anchored there carry
/// `state.commitment = profile.finality_commitment`.
///
/// ```
/// assert_eq!(oic_adapter_bitcoin::finality_view_anchor(100, 6), 95);
/// assert_eq!(oic_adapter_bitcoin::finality_view_anchor(3, 6), 0);
/// ```
pub fn finality_view_anchor(head: u64, finality_depth: u64) -> u64 {
    head.saturating_sub(finality_depth.max(1) - 1)
}

/// Confirmations that make a transaction final in `evidence`: one in the
/// profile's finality view, `finality_depth` in any other view.
fn final_confirmations(profile: &ChainProfile, evidence: &EvidenceBundle) -> u64 {
    if evidence.state.commitment == profile.finality_commitment {
        1
    } else {
        profile.finality_depth.max(1)
    }
}

/// `SHA256(VERIFIER_BUILD_ID)`.
pub fn verifier_build_hash() -> Hash32 {
    oic_canonical_encoding::sha256(VERIFIER_BUILD_ID.as_bytes())
}

/// `ChainProfile.network_binding` for a network: its 32-byte genesis block
/// hash in internal byte order (as in the block header, not reversed).
pub fn network_binding_for_genesis(genesis: &[u8; 32]) -> Bytes {
    Bytes(genesis.to_vec())
}

/// One spent input as the verifier established it from evidence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitcoinInputDetail {
    /// `<display txid>:<vout>`.
    pub outpoint: String,
    /// Value of the spent output, taken from `utxo:` evidence, not from the PSBT.
    pub value_sats: u64,
    /// Input sequence; always the RBF value `0xfffffffd`.
    pub sequence: u32,
}

/// One output and the role the verifier assigned it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitcoinOutputDetail {
    /// Output index in the transaction.
    pub index: u32,
    /// `"destination"` or `"change"`.
    pub role: String,
    /// Output script: the destination's registered script or the wallet's own.
    pub script_pubkey: Bytes,
    /// Output value in satoshis.
    pub value_sats: u64,
}

/// Canonically encoded `native_detail` of a decoded Bitcoin transfer: what
/// an approver's independent client displays besides recipient and amount.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitcoinNativeDetail {
    /// Display-order txid; identical before and after signing (SegWit).
    pub txid: String,
    /// Transaction version; always [`TX_VERSION`].
    pub version: i32,
    /// Lock time; always 0.
    pub lock_time: u32,
    /// `wpkh(<key>)#<checksum>` of the spending wallet.
    pub descriptor: String,
    /// Spent inputs in transaction order.
    pub inputs: Vec<BitcoinInputDetail>,
    /// Outputs in transaction order, each with its role.
    pub outputs: Vec<BitcoinOutputDetail>,
    /// `sum(inputs) - sum(outputs)` from evidence values: the fee this
    /// transaction pays.
    pub fee_sats: u64,
    /// Upper bound on the signed transaction's virtual size.
    pub max_vsize: u64,
    /// Always `"SIGHASH_ALL"`.
    pub sighash_type: String,
}

/// The Bitcoin adapter. Stateless; construct with `BitcoinAdapter` or
/// [`BitcoinAdapter::new`] and use it through [`ChainAdapter`].
#[derive(Clone, Copy, Debug, Default)]
pub struct BitcoinAdapter;

impl BitcoinAdapter {
    /// The adapter value (it holds no state).
    pub fn new() -> Self {
        BitcoinAdapter
    }

    /// The PSBT candidate spending `inputs` (outpoint and evidence value, in
    /// order) into `outputs` (destination first, then optional change),
    /// self-verified against `ctx` like every built candidate.
    fn candidate_from(&self, ctx: &BuildContext, desc: &WalletDescriptor, inputs: &[(OutPoint, u64)], outputs: Vec<TxOut>) -> OicResult<Candidate> {
        let with_change = outputs.len() == 2;
        let tx = Transaction {
            version: TX_VERSION,
            inputs: inputs.iter().map(|(o, _)| TxIn { prevout: *o, script_sig: vec![], sequence: SEQUENCE_RBF, witness: vec![] }).collect(),
            outputs,
            lock_time: 0,
        };
        let mut psbt = Psbt::new(tx)?;
        for (pin, (_, value)) in psbt.inputs.iter_mut().zip(inputs) {
            pin.witness_utxo = Some(TxOut { value: *value, script_pubkey: desc.script_pubkey() });
            pin.sighash_type = Some(SIGHASH_ALL);
            pin.bip32_derivation = vec![(desc.public_key, wallet_key_origin(desc))];
        }
        if with_change {
            psbt.outputs[1].bip32_derivation = vec![(desc.public_key, wallet_key_origin(desc))];
        }
        let values: Vec<u64> = inputs.iter().map(|(_, v)| *v).collect();
        let candidate = Candidate {
            candidate_id: ctx.candidate_id.clone(),
            candidate_revision: ctx.candidate_revision,
            intent_id: ctx.intent.intent_id.clone(),
            operation_family_id: ctx.operation_family_id.clone(),
            chain_profile_id: ctx.profile.chain_profile_id.clone(),
            adapter_id: AdapterId::unchecked(ADAPTER_ID),
            adapter_version: ADAPTER_VERSION.to_string(),
            native_unsigned_bytes: Bytes(psbt.encode()),
            signing_payloads: payloads_for(&psbt.tx, desc, &values, &ctx.key)?,
            evidence_bundle_hash: evidence_hash(&ctx.evidence)?,
            built_at: ctx.built_at,
        };
        let vctx = VerifyContext { profile: &ctx.profile, wallet: &ctx.wallet, key: &ctx.key, asset: &ctx.asset, destination: &ctx.destination, evidence: &ctx.evidence };
        self.verify_candidate(&candidate, &AuthorizationTarget::Intent(&ctx.intent), &vctx)?;
        Ok(candidate)
    }
}

/// Checks every build shares (profile, evidence age, wallet, intent, asset,
/// destination, amount) and returns the wallet descriptor and the amount.
fn check_build(ctx: &BuildContext) -> OicResult<(WalletDescriptor, u64)> {
    let profile = &ctx.profile;
    check_profile(profile)?;
    check_evidence_scope(profile, &ctx.evidence, Some(ctx.built_at))?;
    let desc = check_wallet_scope(profile, &ctx.wallet, &ctx.key)?;
    let intent = &ctx.intent;
    if intent.chain_profile_id != profile.chain_profile_id || intent.chain_wallet_id != ctx.wallet.chain_wallet_id || intent.vault_id != ctx.wallet.vault_id {
        return Err(OicError::scope("intent wallet/profile/vault does not match build context"));
    }
    if intent.constraints.approval_mode != ApprovalMode::ExactCandidate {
        return Err(OicError::unsupported("Bitcoin candidates are approved exactly; bounded templates are not defined for UTXO selection"));
    }
    let IntentOperation::AssetTransfer { asset_id, amount_base_units, destination_id, destination_version } = &intent.operation;
    if *asset_id != ctx.asset.asset_id {
        return Err(OicError::scope("intent asset does not match the registered asset"));
    }
    check_native_asset(&ctx.asset, profile)?;
    if *destination_id != ctx.destination.destination_id || *destination_version != ctx.destination.version || ctx.destination.network_id != profile.network_id {
        return Err(OicError::scope("intent destination/version/network does not match the registered destination"));
    }
    let dest = ctx.destination.address.as_slice();
    script::classify(dest).map_err(|_| OicError::scope("registered destination is not a standard Bitcoin output script"))?;
    let amount = u64::try_from(amount_base_units.0).map_err(|_| OicError::invalid_request("amount exceeds u64 satoshis"))?;
    if amount < script::dust_threshold(dest) {
        return Err(OicError::invalid_request(format!("amount {amount} is below the destination's dust threshold")));
    }
    Ok((desc, amount))
}

// ---------------------------------------------------------------------------
// profile, key, wallet and candidate scope
// ---------------------------------------------------------------------------

fn check_profile(profile: &ChainProfile) -> OicResult<[u8; 32]> {
    if profile.adapter_id.as_str() != ADAPTER_ID {
        return Err(OicError::scope(format!("profile adapter_id `{}` is not `{ADAPTER_ID}`", profile.adapter_id)));
    }
    if profile.accepted_versions.is_empty() {
        return Err(OicError::unsupported("profile enables no Bitcoin transaction versions"));
    }
    if let Some(v) = profile.accepted_versions.iter().find(|v| *v != VERSION_PSBT_P2WPKH) {
        return Err(OicError::unsupported(format!("profile accepted version `{v}` is not supported by this adapter")));
    }
    profile
        .network_binding
        .as_slice()
        .try_into()
        .map_err(|_| OicError::scope("Bitcoin profile network_binding must be the 32-byte genesis block hash"))
}

fn check_key(key: &KeyDescriptor) -> OicResult<WalletDescriptor> {
    if key.scheme != SCHEME || key.public_key.scheme != SCHEME {
        return Err(OicError::unsupported(format!("Bitcoin adapter does not support key scheme {:?}", key.scheme)));
    }
    WalletDescriptor::from_public_key(key.public_key.bytes.as_slice()).map_err(|e| OicError::scope(e.detail))
}

fn check_wallet_scope(profile: &ChainProfile, wallet: &ChainWallet, key: &KeyDescriptor) -> OicResult<WalletDescriptor> {
    let desc = check_key(key)?;
    if wallet.address.as_slice() != desc.script_pubkey() {
        return Err(OicError::scope("wallet address is not the wpkh() scriptPubKey of the key's public key"));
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
    Ok(desc)
}

fn check_candidate_scope(candidate: &Candidate, profile: &ChainProfile) -> OicResult<()> {
    if candidate.chain_profile_id != profile.chain_profile_id {
        return Err(OicError::scope("candidate chain_profile_id does not match profile"));
    }
    if candidate.adapter_id.as_str() != ADAPTER_ID {
        return Err(OicError::scope("candidate was not built for the Bitcoin adapter"));
    }
    if candidate.adapter_version != ADAPTER_VERSION {
        return Err(OicError::scope(format!(
            "candidate adapter_version `{}` does not match pinned verifier `{ADAPTER_VERSION}`",
            candidate.adapter_version
        )));
    }
    Ok(())
}

/// The canonical BIP-32 origin the builder writes for the wallet key: the
/// key's own HASH160 prefix as fingerprint and an empty path (the key is
/// not derived from a master key the adapter knows).
pub fn wallet_key_origin(desc: &WalletDescriptor) -> KeySource {
    KeySource { fingerprint: desc.key_hash()[..4].try_into().expect("4"), path: vec![] }
}

fn is_wallet_label(labels: &[([u8; 33], KeySource)], desc: &WalletDescriptor) -> bool {
    labels.is_empty() || (labels.len() == 1 && labels[0].0 == desc.public_key && labels[0].1 == wallet_key_origin(desc))
}

// ---------------------------------------------------------------------------
// size and fee
// ---------------------------------------------------------------------------

/// Upper bound on the virtual size of `tx` once every input carries a
/// P2WPKH witness (72-byte low-s DER signature with sighash byte, 33-byte key).
pub fn max_vsize(n_inputs: usize, output_scripts: &[&[u8]]) -> u64 {
    let n = n_inputs as u64;
    let outs: u64 = output_scripts.iter().map(|s| 8 + wire::compact_size_len(s.len() as u64) + s.len() as u64).sum();
    let base = 4 + wire::compact_size_len(n) + 41 * n + wire::compact_size_len(output_scripts.len() as u64) + outs + 4;
    let witness = 2 + 108 * n;
    (4 * base + witness).div_ceil(4)
}

/// Lower bound on the virtual size of `tx` once every input carries a
/// P2WPKH witness: the shortest strict-DER signature (8 bytes, 1-byte `r`
/// and `s`) with its sighash byte, and a 33-byte key. A signed transaction
/// is never smaller, so a fee rate computed over this size is never below
/// the transaction's real one.
pub fn min_vsize(n_inputs: usize, output_scripts: &[&[u8]]) -> u64 {
    let n = n_inputs as u64;
    let outs: u64 = output_scripts.iter().map(|s| 8 + wire::compact_size_len(s.len() as u64) + s.len() as u64).sum();
    let base = 4 + wire::compact_size_len(n) + 41 * n + wire::compact_size_len(output_scripts.len() as u64) + outs + 4;
    let witness = 2 + 45 * n;
    (4 * base + witness).div_ceil(4)
}

// ---------------------------------------------------------------------------
// candidate analysis (the signer-local verifier)
// ---------------------------------------------------------------------------

struct Analysis {
    tx: Transaction,
    /// Evidence values of the inputs, in input order.
    input_values: Vec<u64>,
    destination_value: u64,
    fee: u64,
    detail: BitcoinNativeDetail,
}

fn analyze(psbt: &Psbt, desc: &WalletDescriptor, dest_script: &[u8], evidence: &EvidenceBundle) -> OicResult<Analysis> {
    let tx = &psbt.tx;
    let wallet_script = desc.script_pubkey();
    if dest_script == wallet_script.as_slice() {
        return Err(OicError::unsupported("a transfer to the wallet's own script is not a supported operation"));
    }
    script::classify(dest_script).map_err(|_| OicError::scope("registered destination is not a standard Bitcoin output script"))?;
    if tx.version != TX_VERSION {
        return Err(OicError::unsupported(format!("transaction version {} is not {TX_VERSION}", tx.version)));
    }
    if tx.lock_time != 0 {
        return Err(OicError::unsupported("non-zero lock time is not supported by this profile"));
    }

    let mut seen = BTreeSet::new();
    let mut input_values = Vec::with_capacity(tx.inputs.len());
    let mut inputs = Vec::with_capacity(tx.inputs.len());
    for (i, (txin, pin)) in tx.inputs.iter().zip(&psbt.inputs).enumerate() {
        if txin.prevout.is_null() || !seen.insert(txin.prevout) {
            return Err(OicError::unverifiable(format!("input {i} is a null or duplicate outpoint")));
        }
        if txin.sequence != SEQUENCE_RBF {
            return Err(OicError::unsupported(format!("input {i} sequence 0x{:08x} is not the RBF sequence 0xfffffffd", txin.sequence)));
        }
        match pin.sighash_type {
            None | Some(SIGHASH_ALL) => {}
            Some(t) => return Err(OicError::unsupported(format!("input {i} requests sighash type 0x{t:02x}; only SIGHASH_ALL is authorized"))),
        }
        if !is_wallet_label(&pin.bip32_derivation, desc) {
            return Err(OicError::scope(format!("input {i} carries a BIP-32 derivation for a key other than the wallet key")));
        }
        let ev = get_utxo(evidence, &txin.prevout)?;
        if ev.script_pubkey.as_slice() != wallet_script.as_slice() {
            return Err(OicError::scope(format!("input {i} spends an output that is not the wallet's wpkh() script")));
        }
        if ev.confirmations == 0 {
            return Err(OicError::resource_conflict(format!("input {i} spends an unconfirmed output")));
        }
        let claimed = pin.witness_utxo.as_ref().ok_or_else(|| OicError::unverifiable(format!("input {i} has no witness UTXO")))?;
        if claimed.value != ev.value || claimed.script_pubkey.as_slice() != ev.script_pubkey.as_slice() {
            return Err(OicError::unverifiable(format!(
                "input {i} PSBT claims {} sats but evidence shows {} sats (or a different script)",
                claimed.value, ev.value
            )));
        }
        if let Some(prev) = &pin.non_witness_utxo {
            let out = prev.outputs.get(txin.prevout.vout as usize);
            if prev.txid() != txin.prevout.txid || out.map(|o| (o.value, o.script_pubkey.as_slice())) != Some((ev.value, ev.script_pubkey.as_slice())) {
                return Err(OicError::unverifiable(format!("input {i} non-witness UTXO does not match the outpoint and evidence")));
            }
        }
        input_values.push(ev.value);
        inputs.push(BitcoinInputDetail { outpoint: txin.prevout.display(), value_sats: ev.value, sequence: txin.sequence });
    }

    let mut destination_value = None;
    let mut change_count = 0;
    let mut outputs = Vec::with_capacity(tx.outputs.len());
    for (i, (o, po)) in tx.outputs.iter().zip(&psbt.outputs).enumerate() {
        script::classify(&o.script_pubkey)?;
        let is_change = o.script_pubkey == wallet_script;
        // A25: a change label is a claim, never evidence. Only the descriptor's
        // own script is change, and a label anywhere else is an attack.
        if !po.bip32_derivation.is_empty() && !(is_change && is_wallet_label(&po.bip32_derivation, desc)) {
            return Err(OicError::scope(format!(
                "output {i} is labelled as change but its script is not the wallet descriptor's scriptPubKey"
            )));
        }
        if o.value < script::dust_threshold(&o.script_pubkey) {
            return Err(OicError::unverifiable(format!("output {i} value {} is below the dust threshold", o.value)));
        }
        let role = if is_change {
            change_count += 1;
            "change"
        } else if o.script_pubkey.as_slice() == dest_script {
            if destination_value.replace(o.value).is_some() {
                return Err(OicError::unverifiable("more than one output pays the destination"));
            }
            "destination"
        } else {
            return Err(OicError::unverifiable(format!("output {i} pays a script that is neither the destination nor wallet change")));
        };
        outputs.push(BitcoinOutputDetail { index: i as u32, role: role.into(), script_pubkey: Bytes(o.script_pubkey.clone()), value_sats: o.value });
    }
    let destination_value = destination_value.ok_or_else(|| OicError::unverifiable("no output pays the registered destination"))?;
    if change_count > 1 {
        return Err(OicError::unverifiable("more than one change output"));
    }
    let total_in = input_values.iter().try_fold(0u64, |a, v| a.checked_add(*v)).ok_or_else(|| OicError::unverifiable("input total overflows"))?;
    let total_out = tx.outputs.iter().try_fold(0u64, |a, o| a.checked_add(o.value)).ok_or_else(|| OicError::unverifiable("output total overflows"))?;
    let fee = total_in.checked_sub(total_out).ok_or_else(|| OicError::unverifiable("outputs exceed inputs"))?;
    let scripts: Vec<&[u8]> = tx.outputs.iter().map(|o| o.script_pubkey.as_slice()).collect();
    let detail = BitcoinNativeDetail {
        txid: tx::txid_display(&tx.txid()),
        version: tx.version,
        lock_time: tx.lock_time,
        descriptor: desc.to_string_with_checksum(),
        inputs,
        outputs,
        fee_sats: fee,
        max_vsize: max_vsize(tx.inputs.len(), &scripts),
        sighash_type: "SIGHASH_ALL".into(),
    };
    Ok(Analysis { tx: tx.clone(), input_values, destination_value, fee, detail })
}

fn payloads_for(tx: &Transaction, desc: &WalletDescriptor, values: &[u64], key: &KeyDescriptor) -> OicResult<Vec<NativeSigningPayload>> {
    let kh = desc.key_hash();
    (0..tx.inputs.len())
        .map(|i| {
            Ok(NativeSigningPayload {
                payload_index: u16::try_from(i).map_err(|_| OicError::unverifiable("too many inputs"))?,
                scheme_id: SCHEME,
                message_or_digest: Bytes(tx.p2wpkh_sighash_all(i, &kh, values[i])?.to_vec()),
                required_key_id: key.key_id.clone(),
                native_signing_context: SIGNING_CONTEXT.to_string(),
            })
        })
        .collect()
}

fn decoded_from(a: &Analysis, profile: &ChainProfile, desc: &WalletDescriptor, dest_script: &[u8]) -> OicResult<DecodedOperation> {
    Ok(DecodedOperation::DirectTransfer {
        network_id: profile.network_id.clone(),
        asset: AssetKind::Native,
        sender: Bytes(desc.script_pubkey()),
        recipient: Bytes(dest_script.to_vec()),
        amount_base_units: Amount(a.destination_value as u128),
        native_value_base_units: Amount(a.destination_value as u128),
        max_native_fee_base_units: Amount(a.fee as u128),
        native_detail: Bytes(oic_canonical_encoding::canonical_bytes(&a.detail)?),
    })
}

fn check_native_asset(asset: &Asset, profile: &ChainProfile) -> OicResult<()> {
    if asset.network_id != profile.network_id {
        return Err(OicError::scope("registered asset belongs to a different network"));
    }
    if asset.asset != AssetKind::Native {
        return Err(OicError::unsupported(format!("asset kind {:?} is not native BTC", asset.asset)));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// signatures
// ---------------------------------------------------------------------------

fn compact_signature(sig: &SignatureBytes) -> OicResult<Signature> {
    if sig.scheme != SCHEME {
        return Err(OicError::invalid_signature(format!("signature scheme {:?} is not secp256k1/sha256d", sig.scheme)));
    }
    let s = Signature::from_slice(sig.bytes.as_slice()).map_err(|_| OicError::invalid_signature("signature must be 64-byte r||s with r, s in range"))?;
    if s.normalize_s().is_some() {
        return Err(OicError::invalid_signature("signature s is above n/2 (high-s, non-standard)"));
    }
    Ok(s)
}

/// Parse a witness signature: strict DER (re-encoding must be identical),
/// low-s, followed by the `SIGHASH_ALL` byte. Anything else fails with
/// `InvalidSignature`; another sighash byte fails with `UnsupportedCapability`.
pub fn parse_witness_signature(b: &[u8]) -> OicResult<Signature> {
    let (&hash_type, der) = b.split_last().ok_or_else(|| OicError::invalid_signature("empty witness signature"))?;
    if hash_type as u32 != SIGHASH_ALL {
        return Err(OicError::unsupported(format!("witness signature uses sighash type 0x{hash_type:02x}; only SIGHASH_ALL is authorized")));
    }
    let sig = Signature::from_der(der).map_err(|_| OicError::invalid_signature("witness signature is not DER"))?;
    if sig.to_der().as_bytes() != der {
        return Err(OicError::invalid_signature("witness signature is not strict DER"));
    }
    if sig.normalize_s().is_some() {
        return Err(OicError::invalid_signature("witness signature is high-s"));
    }
    Ok(sig)
}

fn candidate_psbt(candidate: &Candidate) -> OicResult<Psbt> {
    Psbt::decode_canonical(candidate.native_unsigned_bytes.as_slice())
}

fn witness_values(psbt: &Psbt) -> OicResult<Vec<u64>> {
    psbt.inputs
        .iter()
        .enumerate()
        .map(|(i, p)| p.witness_utxo.as_ref().map(|o| o.value).ok_or_else(|| OicError::unverifiable(format!("input {i} has no witness UTXO"))))
        .collect()
}

// ---------------------------------------------------------------------------
// ChainAdapter
// ---------------------------------------------------------------------------

impl ChainAdapter for BitcoinAdapter {
    fn manifest(&self) -> AdapterManifest {
        AdapterManifest {
            adapter_id: AdapterId::unchecked(ADAPTER_ID),
            adapter_version: ADAPTER_VERSION.to_string(),
            verifier_build_hash: verifier_build_hash(),
            signing_schemes: vec![SCHEME],
            accepted_transaction_versions: vec![VERSION_PSBT_P2WPKH.to_string()],
            supported_operations: vec!["native_transfer (wpkh descriptor wallet, one destination output, optional descriptor change)".to_string()],
            supported_asset_standards: vec!["native".to_string()],
            replay_protection: "each signature commits (BIP-143 SIGHASH_ALL) to every input outpoint, the spent value, and all outputs; \
                a UTXO can be spent once; genesis hash bound through profile network_binding"
                .to_string(),
            expiry_behavior: "none: lock time is 0 and is not an expiry mechanism; signed transactions stay valid until an input is spent".to_string(),
            resource_lock_rules: "reserve every spent (network_id, txid, vout); inputs must be confirmed wallet UTXOs present in evidence".to_string(),
            fee_accounting: "fee = sum(evidence input values) - sum(outputs), exact; builder pays evidence fee_rate * max_vsize; \
                change below dust is added to the fee"
                .to_string(),
            replacement_rules: REPLACEMENT_RULE.to_string(),
            known_external_authorities: vec![],
            conformance_vector_set: format!(
                "oic-adapter-bitcoin/{ADAPTER_VERSION}: BIP-143 native P2WPKH vector, BIP-173/350/380 vectors, bitcoin crate 0.32 differential \
                 (PSBT, txid, sighash, signed transaction, addresses)"
            ),
        }
    }

    fn identify_network(&self, profile: &ChainProfile, evidence: &EvidenceBundle) -> OicResult<VerifiedNetworkContext> {
        let genesis = check_profile(profile)?;
        check_evidence_scope(profile, evidence, None)?;
        if get_item(evidence, KEY_GENESIS_HASH)? != genesis {
            return Err(OicError::scope("evidence genesis hash does not match profile network_binding"));
        }
        Ok(VerifiedNetworkContext {
            chain_profile_id: profile.chain_profile_id.clone(),
            chain_profile_hash: profile.hash()?,
            network_id: profile.network_id.clone(),
            state: evidence.state.clone(),
        })
    }

    fn build_candidate(&self, ctx: &BuildContext) -> OicResult<Candidate> {
        let (desc, amount) = check_build(ctx)?;
        let intent = &ctx.intent;
        let dest = ctx.destination.address.as_slice();
        let fee_rate = get_u64(&ctx.evidence, KEY_FEE_RATE)?;
        let wallet_script = desc.script_pubkey();
        let mut utxos: Vec<_> = all_utxos(&ctx.evidence)?
            .into_iter()
            .filter(|(_, u)| u.script_pubkey.as_slice() == wallet_script.as_slice() && u.confirmations >= 1)
            .collect();
        // Largest first, then outpoint order: deterministic for one evidence bundle.
        utxos.sort_by(|a, b| b.1.value.cmp(&a.1.value).then(a.0.cmp(&b.0)));
        let fee_for = |n: usize, change: bool| -> OicResult<u64> {
            let scripts: Vec<&[u8]> = if change { vec![dest, &wallet_script] } else { vec![dest] };
            max_vsize(n, &scripts).checked_mul(fee_rate).ok_or_else(|| OicError::budget("fee overflows"))
        };
        let mut selected: Vec<(OutPoint, evidence::UtxoEvidence)> = Vec::new();
        let mut total: u64 = 0;
        let mut funded = false;
        for (o, u) in utxos {
            total = total.checked_add(u.value).ok_or_else(|| OicError::unverifiable("UTXO total overflows"))?;
            selected.push((o, u));
            if total >= amount.saturating_add(fee_for(selected.len(), true)?) {
                funded = true;
                break;
            }
        }
        if !funded {
            return Err(OicError::budget(format!("confirmed wallet UTXOs ({total} sats) cannot fund {amount} sats plus fee")));
        }
        let fee_with_change = fee_for(selected.len(), true)?;
        let change = total - amount - fee_with_change;
        let mut outputs = vec![TxOut { value: amount, script_pubkey: dest.to_vec() }];
        let with_change = change >= script::dust_threshold(&wallet_script);
        if with_change {
            outputs.push(TxOut { value: change, script_pubkey: wallet_script.clone() });
        }
        let fee = if with_change { fee_with_change } else { total - amount };
        if fee as u128 > intent.constraints.max_network_fee_base_units.0 {
            return Err(OicError::budget(format!("fee {fee} exceeds intent max network fee {}", intent.constraints.max_network_fee_base_units)));
        }
        let inputs: Vec<(OutPoint, u64)> = selected.iter().map(|(o, u)| (*o, u.value)).collect();
        self.candidate_from(ctx, &desc, &inputs, outputs)
    }

    /// BIP-125 replacement over exactly the inputs of `replaced` (RFC 0001
    /// §9.4); see the trait docs for how to use it.
    ///
    /// The replacement keeps the replaced transaction's inputs, their order,
    /// and the destination output, and takes the higher fee out of the
    /// change. Its fee is the largest of the fresh evidence fee rate times
    /// [`max_vsize`], the replaced fee plus [`INCREMENTAL_RELAY_FEE_RATE`]
    /// per virtual byte, and one satoshi above the replaced fee rate taken
    /// over the replaced transaction's [`min_vsize`] (BIP-125 rules 3, 4
    /// and 6: higher absolute fee and a higher fee rate whatever length the
    /// signatures of either transaction turn out to be). Change that would fall
    /// below dust goes to the fee. Because the inputs are the same set,
    /// both transactions spend every one of them, the chain confirms at
    /// most one, and the authority treats them as mutually exclusive in one
    /// operation family (`ExposureClaimMode::MutuallyExclusiveInputSet`).
    ///
    /// Refuses:
    /// * `ScopeMismatch` / `InvalidRequest` as the EVM adapter does for
    ///   another intent or family, a reused candidate id, or a revision
    ///   that is not higher;
    /// * any [`ChainAdapter::verify_candidate`] error of `replaced` against
    ///   the fresh evidence, so an input that is no longer a confirmed
    ///   wallet output in `ctx.evidence` refuses the bump (fetch the
    ///   evidence with the replaced inputs listed, even when an explorer
    ///   already shows them spent in its mempool);
    /// * `BudgetExceeded` when the change cannot pay the higher fee or the
    ///   fee exceeds the intent's maximum. Adding an input would make it a
    ///   different input set, which the authority refuses for the same
    ///   operation; let the replaced transaction confirm or be invalidated,
    ///   then build a new one.
    ///
    /// Tests: `fee_bump_*` in `tests/adapter.rs`.
    fn build_fee_replacement(&self, ctx: &BuildContext, replaced: &Candidate) -> OicResult<Candidate> {
        let (desc, amount) = check_build(ctx)?;
        check_candidate_scope(replaced, &ctx.profile)?;
        if replaced.operation_family_id != ctx.operation_family_id || replaced.intent_id != ctx.intent.intent_id {
            return Err(OicError::scope("replaced candidate belongs to another intent or operation family"));
        }
        if ctx.candidate_revision <= replaced.candidate_revision || ctx.candidate_id == replaced.candidate_id {
            return Err(OicError::invalid_request("a replacement needs a new candidate id and a higher revision than the candidate it replaces"));
        }
        // The replaced candidate must still be this intent's transfer over
        // confirmed wallet outputs in the fresh evidence.
        let vctx = VerifyContext { profile: &ctx.profile, wallet: &ctx.wallet, key: &ctx.key, asset: &ctx.asset, destination: &ctx.destination, evidence: &ctx.evidence };
        self.verify_candidate(replaced, &AuthorizationTarget::Intent(&ctx.intent), &vctx)?;
        let old = candidate_psbt(replaced)?;
        let a = analyze(&old, &desc, ctx.destination.address.as_slice(), &ctx.evidence)?;

        let dest = ctx.destination.address.as_slice();
        let wallet_script = desc.script_pubkey();
        let inputs: Vec<(OutPoint, u64)> = old.tx.inputs.iter().map(|i| i.prevout).zip(a.input_values.iter().copied()).collect();
        let total: u64 = a.input_values.iter().sum();
        let fee_rate = get_u64(&ctx.evidence, KEY_FEE_RATE)?;
        // The signed sizes are not known here: compare the replacement at its
        // largest size with the original at its smallest, so the real fee
        // rate rises whatever the signatures' lengths (BIP-125 rule 6).
        let old_scripts: Vec<&[u8]> = old.tx.outputs.iter().map(|o| o.script_pubkey.as_slice()).collect();
        let old_min = u128::from(min_vsize(inputs.len(), &old_scripts));
        let required = |scripts: &[&[u8]]| -> OicResult<u64> {
            let vsize = max_vsize(inputs.len(), scripts);
            let overflow = || OicError::budget("fee overflows");
            let fresh = vsize.checked_mul(fee_rate).ok_or_else(overflow)?;
            let bumped = vsize.checked_mul(INCREMENTAL_RELAY_FEE_RATE).and_then(|f| f.checked_add(a.fee)).ok_or_else(overflow)?;
            let higher_rate = u64::try_from(u128::from(a.fee) * u128::from(vsize) / old_min + 1).map_err(|_| overflow())?;
            Ok(fresh.max(bumped).max(higher_rate))
        };
        let with_change = required(&[dest, &wallet_script])?;
        let change = total.checked_sub(amount).and_then(|r| r.checked_sub(with_change));
        let (outputs, fee) = match change {
            Some(change) if change >= script::dust_threshold(&wallet_script) => {
                (vec![TxOut { value: amount, script_pubkey: dest.to_vec() }, TxOut { value: change, script_pubkey: wallet_script.clone() }], with_change)
            }
            _ => {
                let fee = total - amount;
                if fee < required(&[dest])? {
                    return Err(OicError::budget(format!(
                        "the replaced inputs ({total} sats) cannot pay {amount} sats plus a BIP-125 replacement fee above {}; \
                         adding inputs would change the input set",
                        a.fee
                    )));
                }
                (vec![TxOut { value: amount, script_pubkey: dest.to_vec() }], fee)
            }
        };
        if fee as u128 > ctx.intent.constraints.max_network_fee_base_units.0 {
            return Err(OicError::budget(format!(
                "replacement fee {fee} exceeds intent max network fee {}",
                ctx.intent.constraints.max_network_fee_base_units
            )));
        }
        self.candidate_from(ctx, &desc, &inputs, outputs)
    }

    fn decode_candidate(&self, candidate: &Candidate, ctx: &VerifyContext<'_>) -> OicResult<DecodedOperation> {
        check_profile(ctx.profile)?;
        check_candidate_scope(candidate, ctx.profile)?;
        let desc = check_key(ctx.key)?;
        let psbt = candidate_psbt(candidate)?;
        let a = analyze(&psbt, &desc, ctx.destination.address.as_slice(), ctx.evidence)?;
        decoded_from(&a, ctx.profile, &desc, ctx.destination.address.as_slice())
    }

    fn verify_candidate(&self, candidate: &Candidate, target: &AuthorizationTarget<'_>, ctx: &VerifyContext<'_>) -> OicResult<VerifiedOperation> {
        let profile = ctx.profile;
        check_profile(profile)?;
        check_evidence_scope(profile, ctx.evidence, None)?;
        check_candidate_scope(candidate, profile)?;
        let desc = check_wallet_scope(profile, ctx.wallet, ctx.key)?;
        check_native_asset(ctx.asset, profile)?;
        let dest = ctx.destination;
        if dest.network_id != profile.network_id {
            return Err(OicError::scope("destination network does not match profile"));
        }
        if !dest.allowed_assets.is_empty() && !dest.allowed_assets.contains(&ctx.asset.asset_id) {
            return Err(OicError::scope("destination does not allow this asset"));
        }
        let psbt = candidate_psbt(candidate)?;
        let a = analyze(&psbt, &desc, dest.address.as_slice(), ctx.evidence)?;
        let decoded = decoded_from(&a, profile, &desc, dest.address.as_slice())?;

        // The signer derives payloads from evidence values; the candidate's array is only a comparison target.
        let payloads = payloads_for(&a.tx, &desc, &a.input_values, ctx.key)?;
        if candidate.signing_payloads != payloads {
            return Err(OicError::unverifiable("candidate signing payloads differ from payloads derived from the PSBT and evidence"));
        }

        let intent = match target {
            AuthorizationTarget::Intent(intent) => intent,
            AuthorizationTarget::Template(_) => {
                return Err(OicError::unsupported("bounded templates are not defined for Bitcoin; approve the exact candidate"))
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
            resources: a
                .tx
                .inputs
                .iter()
                .map(|i| NativeResource::BitcoinUtxo { network_id: profile.network_id.clone(), txid: Bytes(i.prevout.txid.to_vec()), vout: i.prevout.vout })
                .collect(),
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

    /// Payloads from the PSBT's own witness-UTXO values. Only meaningful
    /// after [`ChainAdapter::verify_candidate`] has checked those values
    /// against evidence; the verifier compares both derivations.
    fn signing_payloads(&self, native_unsigned_bytes: &Bytes, key: &KeyDescriptor) -> OicResult<Vec<NativeSigningPayload>> {
        let desc = check_key(key)?;
        let psbt = Psbt::decode_canonical(native_unsigned_bytes.as_slice())?;
        if let Some(t) = psbt.inputs.iter().filter_map(|i| i.sighash_type).find(|t| *t != SIGHASH_ALL) {
            return Err(OicError::unsupported(format!("PSBT requests sighash type 0x{t:02x}; only SIGHASH_ALL is authorized")));
        }
        payloads_for(&psbt.tx, &desc, &witness_values(&psbt)?, key)
    }

    fn assemble_signed_transaction(&self, candidate: &Candidate, key: &KeyDescriptor, signatures: &[SignatureBytes]) -> OicResult<SignedTransaction> {
        let desc = check_key(key)?;
        let psbt = candidate_psbt(candidate)?;
        if signatures.len() != psbt.tx.inputs.len() {
            return Err(OicError::invalid_signature(format!("need {} signatures (one per input), got {}", psbt.tx.inputs.len(), signatures.len())));
        }
        let mut tx = psbt.tx.clone();
        for (input, sig) in tx.inputs.iter_mut().zip(signatures) {
            let s = compact_signature(sig)?;
            let mut der = s.to_der().as_bytes().to_vec();
            der.push(SIGHASH_ALL as u8);
            input.witness = vec![der, desc.public_key.to_vec()];
        }
        let signed_bytes = tx.encode();
        let signed = SignedTransaction {
            candidate_id: candidate.candidate_id.clone(),
            candidate_revision: candidate.candidate_revision,
            chain_tx_id: ChainTxId::unchecked(tx::txid_display(&tx.txid())),
            signed_bytes: Bytes(signed_bytes),
        };
        self.verify_signed_transaction(&signed, candidate, key)?;
        Ok(signed)
    }

    fn verify_signed_transaction(&self, signed: &SignedTransaction, candidate: &Candidate, key: &KeyDescriptor) -> OicResult<VerifiedSignedTransaction> {
        if signed.candidate_id != candidate.candidate_id || signed.candidate_revision != candidate.candidate_revision {
            return Err(OicError::scope("signed transaction is for a different candidate/revision"));
        }
        let desc = check_key(key)?;
        let psbt = candidate_psbt(candidate)?;
        let tx = Transaction::decode(signed.signed_bytes.as_slice())?;
        if tx.encode() != signed.signed_bytes.as_slice() {
            return Err(OicError::unverifiable("signed transaction bytes are not canonical"));
        }
        if tx.stripped() != psbt.tx {
            return Err(OicError::unverifiable("signed transaction does not match the approved candidate's unsigned transaction"));
        }
        if signed.chain_tx_id.as_str() != tx::txid_display(&tx.txid()) {
            return Err(OicError::unverifiable("chain_tx_id is not the txid of the signed bytes"));
        }
        let values = witness_values(&psbt)?;
        let vk = VerifyingKey::from_sec1_bytes(&desc.public_key).map_err(|_| OicError::scope("key is not a valid secp256k1 point"))?;
        let kh = desc.key_hash();
        for (i, input) in tx.inputs.iter().enumerate() {
            let [sig, pk] = input.witness.as_slice() else {
                return Err(OicError::invalid_signature(format!("input {i} witness must be exactly [signature, public key]")));
            };
            if pk.as_slice() != desc.public_key {
                return Err(OicError::invalid_signature(format!("input {i} witness key is not the registered key")));
            }
            let s = parse_witness_signature(sig)?;
            let digest = tx.p2wpkh_sighash_all(i, &kh, values[i])?;
            vk.verify_prehash(&digest, &s).map_err(|_| OicError::invalid_signature(format!("input {i} signature does not verify")))?;
        }
        Ok(VerifiedSignedTransaction { signed: signed.clone(), verified_signers: vec![Bytes(desc.public_key.to_vec())] })
    }

    /// `Submitted` while not included; `Finalized` once the transaction has
    /// `profile.finality_depth` confirmations at the evidence head, or at
    /// least one confirmation in a *finality view* (a bundle whose
    /// `state.commitment` is `profile.finality_commitment`, which the source
    /// anchors `finality_depth - 1` blocks behind its head, as
    /// [`finality_view_anchor`] computes); `Included` otherwise. Inconsistent
    /// height/confirmation evidence fails with `StaleEvidence`.
    fn observe(&self, tx_id: &ChainTxId, profile: &ChainProfile, evidence: &EvidenceBundle) -> OicResult<ChainObservation> {
        check_profile(profile)?;
        check_evidence_scope(profile, evidence, None)?;
        let txid = tx::txid_from_display(tx_id.as_str())?;
        let obs = get_tx_observation(evidence, &txid)?;
        if !obs.included {
            let source = evidence.sources.first().cloned().ok_or_else(|| OicError::stale_evidence("evidence names no source"))?;
            return Ok(ChainObservation::Submitted { tx_id: tx_id.clone(), source, at: evidence.observed_at });
        }
        if obs.block_height > evidence.state.height || obs.confirmations != evidence.state.height - obs.block_height + 1 {
            return Err(OicError::stale_evidence("inclusion height/confirmations are inconsistent with the evidence head"));
        }
        if obs.confirmations >= final_confirmations(profile, evidence) {
            Ok(ChainObservation::Finalized {
                tx_id: tx_id.clone(),
                state: StateReference { height: obs.block_height, hash: obs.block_hash, commitment: profile.finality_commitment.clone() },
                execution_success: true,
                fee_paid: Amount(obs.fee_sats as u128),
                effects_hash: oic_canonical_encoding::sha256(get_item(evidence, &tx_key(&txid))?),
            })
        } else {
            Ok(ChainObservation::Included {
                tx_id: tx_id.clone(),
                state: StateReference { height: obs.block_height, hash: obs.block_hash, commitment: "included".to_string() },
                execution_success: true,
                fee_paid: Amount(obs.fee_sats as u128),
            })
        }
    }

    /// A family is invalidated only when, for every candidate, the evidence
    /// shows the candidate's own txid unconfirmed and one of its inputs spent
    /// by a transaction outside the family that is final: at least
    /// `profile.finality_depth` confirmations at the head, or at least one in
    /// a finality view (see [`ChainAdapter::observe`]). A family member
    /// confirming is execution, not invalidation, and yields `Unknown`.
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
        let mut txs = Vec::with_capacity(candidates.len());
        for c in candidates {
            if &c.operation_family_id != family {
                return Err(OicError::invalid_request("candidate does not belong to the operation family"));
            }
            check_candidate_scope(c, profile)?;
            txs.push(candidate_psbt(c)?.tx);
        }
        let family_txids: BTreeSet<[u8; 32]> = txs.iter().map(|t| t.txid()).collect();
        let depth = final_confirmations(profile, evidence);
        let mut conflicts = Vec::new();
        for t in &txs {
            let Ok(obs) = get_tx_observation(evidence, &t.txid()) else {
                return Ok(InvalidationEvidence::Unknown);
            };
            if obs.included {
                return Ok(InvalidationEvidence::Unknown);
            }
            let conflict = t.inputs.iter().find_map(|i| {
                let s = get_spend(evidence, &i.prevout).ok()?;
                let spender: [u8; 32] = s.spending_txid.as_slice().try_into().ok()?;
                (!family_txids.contains(&spender) && s.confirmations >= depth).then(|| (i.prevout.display(), tx::txid_display(&spender)))
            });
            match conflict {
                Some(c) => conflicts.push(c),
                None => return Ok(InvalidationEvidence::Unknown),
            }
        }
        conflicts.sort();
        conflicts.dedup();
        let detail: Vec<String> = conflicts.iter().map(|(o, s)| format!("{o} spent by {s}")).collect();
        Ok(InvalidationEvidence::Definitive {
            reason: format!("every family candidate has an input spent by a final non-family transaction (>= {depth} confirmations in this view): {}", detail.join(", ")),
            state: evidence.state.clone(),
        })
    }

    fn validity_constraints(&self, candidate: &Candidate, _evidence: &EvidenceBundle) -> OicResult<ChainValidityConstraints> {
        candidate_psbt(candidate)?;
        Ok(ChainValidityConstraints { expires_at_height: None, replacement_rule: REPLACEMENT_RULE.to_string() })
    }

    /// Returns `(P2WPKH scriptPubKey, "wpkh(<key>)#<checksum>")`. Use
    /// [`address::script_to_address`] for a network-specific bech32 form.
    fn derive_address(&self, key: &PublicKey) -> OicResult<(Bytes, String)> {
        if key.scheme != SCHEME {
            return Err(OicError::unsupported(format!("Bitcoin adapter does not support key scheme {:?}", key.scheme)));
        }
        let d = WalletDescriptor::from_public_key(key.bytes.as_slice())?;
        Ok((Bytes(d.script_pubkey()), d.to_string_with_checksum()))
    }
}
