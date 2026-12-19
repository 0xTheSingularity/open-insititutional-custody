//! O01.05 and O01.06 (0xTheSingularity/uvm#2301, #2302): the dedicated EVM
//! executor (cggmp24) and Solana executor (FROST Ed25519) sign real adapter
//! candidates with no user party. Not audited; never use with real funds.
//!
//! The EVM signer is recovered with `k256` from `keccak256(unsigned type-2
//! bytes)` computed here; the Solana aggregate is checked with
//! `ed25519-dalek` `verify_strict` over the candidate's message bytes.
//! Neither check uses the code under test.
//!
//! Verify: `cargo test --locked -p oic-cosign --test o01_executors -- --nocapture`
mod common;
mod o01;

use common::*;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use o01::*;
use oic_adapter_api::{AuthorizationTarget, ChainAdapter, ChainProfile};
use oic_canonical_encoding::{canonical_bytes, sha256};
use oic_cosign::executor::*;
use oic_crypto_provider::*;
use oic_domain_types::*;
use serde_json::json;
use sha3::{Digest, Keccak256};
use std::collections::BTreeMap;
use std::sync::atomic::Ordering;

// --- EVM ---------------------------------------------------------------------

const CHAIN_ID: u64 = 11_155_111;
const EVM_NONCE: u64 = 5;
const FEE_CEILING: u128 = 10u128.pow(16);
const DEST: [u8; 20] = [0xde; 20];
/// The funded account the executor acts for (K02 owns its enforcement).
const FUNDED: [u8; 20] = [0xf0; 20];

fn evm_address(key: &[u8]) -> [u8; 20] {
    let pk = k256::PublicKey::from_sec1_bytes(key).unwrap();
    Keccak256::digest(&pk.to_encoded_point(false).as_bytes()[1..])[12..].try_into().unwrap()
}

fn evm_registry(key: &KeyDescriptor) -> Registry {
    use oic_adapter_evm::evidence::*;
    use oic_adapter_evm::{network_binding, transfer_call, EvmFeeModel, VERSION_TYPE2};
    let profile = ChainProfile {
        evidence_sources: Vec::new(),
        chain_profile_id: ChainProfileId::unchecked("evm-sepolia-v1"),
        adapter_id: AdapterId::unchecked("evm"),
        network_id: NetworkId::unchecked(EVM_NETWORK),
        network_binding: network_binding(CHAIN_ID, [0x25; 32], EvmFeeModel::L1).unwrap(),
        display_name: "Sepolia".into(),
        accepted_versions: vec![VERSION_TYPE2.into()],
        finality_commitment: "finalized".into(),
        finality_depth: 2,
        max_evidence_age_seconds: 120,
        accepted_trust_levels: vec![EvidenceTrustLevel::DevelopmentSimulator],
    };
    let sender = evm_address(key.public_key.bytes.as_slice());
    let mut items = BTreeMap::new();
    items.insert(nonce_key(&sender), Bytes(EVM_NONCE.to_be_bytes().to_vec()));
    items.insert(KEY_BASE_FEE.to_string(), Bytes(10_000_000_000u128.to_be_bytes().to_vec()));
    items.insert(KEY_PRIORITY_FEE.to_string(), Bytes(1_000_000_000u128.to_be_bytes().to_vec()));
    items.insert(KEY_CHAIN_ID.to_string(), Bytes(CHAIN_ID.to_be_bytes().to_vec()));
    items.insert(KEY_GENESIS_HASH.to_string(), Bytes(vec![0x25; 32]));
    items.insert(code_key(&sender), Bytes(EMPTY_CODE_HASH.to_vec()));
    let inventory = AllowanceInventory { owner: Bytes(sender.to_vec()), as_of_height: 1000, as_of_hash: Bytes(vec![7; 32]), entries: vec![] };
    items.insert(allowances_key(&sender), Bytes(canonical_bytes(&inventory).unwrap()));
    let call = transfer_call(&AssetKind::Native, &DEST, AMOUNT).unwrap();
    let estimate = GasEstimate { from: Bytes(sender.to_vec()), to: Bytes(call.to.to_vec()), value: Amount(call.value), data: Bytes(call.data), gas: 54_166 };
    items.insert(KEY_GAS_ESTIMATE.to_string(), Bytes(canonical_bytes(&estimate).unwrap()));
    Registry {
        wallet: wallet(&profile, key, sender.to_vec(), format!("0x{}", hex(&sender))),
        destination: destination(&profile, DEST.to_vec(), format!("0x{}", hex(&DEST))),
        evidence: common::evidence(&profile, items),
        asset: Asset {
            asset_id: AssetId::unchecked("sepolia-eth"),
            network_id: profile.network_id.clone(),
            asset: AssetKind::Native,
            decimals: 18,
            symbol: "ETH".into(),
            behavior: AssetBehaviorProfile::Standard,
        },
        profile,
        key: key.clone(),
    }
}

/// The candidate's one payload and native slot, derived by the adapter.
fn derive(adapter: &dyn ChainAdapter, r: &Registry, candidate: &Candidate, amount: u128, max_fee: u128) -> (NativeSigningPayload, NativeNonceSlot) {
    let intent = r.build_ctx("cand-1", 1, "op", amount, max_fee).intent;
    let v = adapter.verify_candidate(candidate, &AuthorizationTarget::Intent(&intent), &r.ctx()).unwrap();
    let [p] = v.signing_payloads.as_slice() else { panic!("one payload") };
    (p.clone(), NativeNonceSlot::from_resources(&v.claims.resources).unwrap())
}

fn order_with(auth: &ExecutorAuthorities, role: ExecutorRole, p: &NativeSigningPayload, slot: NativeNonceSlot, operation: &str) -> ExecutorOrder {
    let mut payloads = synthetic_payloads(1, operation);
    payloads.0.insert(role, p.clone());
    let mut o = order(auth, &payloads, operation);
    o.actions.iter_mut().filter(|a| a.role == role).for_each(|a| a.nonce_slot = Some(slot.clone()));
    o
}

/// Recover the signer of an EVM signature over `keccak256(unsigned)`.
fn recover(unsigned: &[u8], signature: &SignatureBytes) -> Option<[u8; 20]> {
    let digest = Keccak256::digest(unsigned);
    let b = signature.bytes.as_slice();
    let sig = k256::ecdsa::Signature::from_slice(&b[..64]).ok()?;
    let recid = k256::ecdsa::RecoveryId::from_byte(b[64])?;
    let key = k256::ecdsa::VerifyingKey::recover_from_prehash(&digest, &sig, recid).ok()?;
    Some(evm_address(key.to_encoded_point(true).as_bytes()))
}

#[test]
fn the_evm_executor_quorum_signs_a_transfer_that_recovers_to_the_executor_alone() {
    let role = ExecutorRole::EvmExecution;
    let client = Client::new();
    let auth = authorities(1);
    let key = &auth.binding(role).key;
    let executor = evm_address(key.public_key.bytes.as_slice());
    let c6 = protected().into_iter().find(|p| p.key_use == KeyUse::C6 && p.public_key.scheme == SchemeId::EcdsaSecp256k1Keccak256Prehashed).unwrap();
    let c6_address = evm_address(c6.public_key.bytes.as_slice());
    assert!(executor != FUNDED && executor != c6_address, "a dedicated executor address");

    let r = evm_registry(key);
    let adapter = oic_adapter_evm::EvmAdapter;
    let candidate = adapter.build_candidate(&r.build_ctx("cand-1", 1, "op-o01-05", AMOUNT, FEE_CEILING)).unwrap();
    let (p, slot) = derive(&adapter, &r, &candidate, AMOUNT, FEE_CEILING);
    let unsigned = candidate.native_unsigned_bytes.as_slice();
    let digest: [u8; 32] = Keccak256::digest(unsigned).into();
    assert_eq!(p.message_or_digest.as_slice(), digest, "the payload is keccak256 of the unsigned bytes, computed here");
    assert_eq!(slot, NativeNonceSlot { network: NetworkId::unchecked(EVM_NETWORK), account: format!("0x{}", hex(&executor)), nonce: EVM_NONCE }, "the nonce is the executor's own");
    let signed = client.sign(&order_with(&auth, role, &p, slot.clone(), "op-o01-05")).unwrap();
    client.disconnect();

    let rig = Rig::new(role, 1, &client, 500);
    let vs = rig.validators();
    let done = rig.coordinator().sign(&SigningSessionId::unchecked("o01-05"), role, &signed, &p, &links(&vs, &[0, 2, 3]), &NoRelay).unwrap();
    assert_eq!(recover(unsigned, &done.signature), Some(executor), "k256 recovers the executor");
    let tx = adapter.assemble_signed_transaction(&candidate, key, std::slice::from_ref(&done.signature)).unwrap();
    adapter.verify_signed_transaction(&tx, &candidate, key).unwrap();
    // One changed unsigned byte: the signature no longer authenticates the executor.
    let mut changed = unsigned.to_vec();
    let last = changed.len() - 1;
    changed[last] ^= 1;
    let recovered = recover(&changed, &done.signature);
    assert_ne!(recovered, Some(executor));
    for (i, ledger) in rig.ledgers.iter().enumerate() {
        let want = usize::from([0, 2, 3].contains(&i));
        assert_eq!(ledger.claims(), want, "{}: the nonce claim of the signers only", MEMBERS[i]);
    }
    record(
        "o01.05",
        json!({"candidate_digest": hex(&digest), "expected_address": hex(&executor), "recovered_address": hex(&executor),
               "changed_byte_recovered": recovered.map(|a| hex(&a)), "funded_address": hex(&FUNDED), "c6_address": hex(&c6_address),
               "participants": done.participants, "client_calls": client.calls_after_disconnect.load(Ordering::SeqCst), "nonce_slot": slot.account}),
    );
    assert_eq!(client.calls_after_disconnect.load(Ordering::SeqCst), 0);

    // Another candidate for the same transfer (a fee bump) is a changed
    // commitment the order does not name: refused before any claim.
    let other = adapter.build_fee_replacement(&r.build_ctx("cand-2", 2, "op-o01-05", AMOUNT, FEE_CEILING), &candidate).unwrap();
    let (other_p, _) = derive(&adapter, &r, &other, AMOUNT, FEE_CEILING);
    assert_ne!(other_p.message_or_digest, p.message_or_digest);
    let before = rig.ledger_state();
    let err = rig.coordinator().sign(&SigningSessionId::unchecked("o01-05-changed"), role, &signed, &other_p, &links(&vs, &[0, 1, 2]), &NoRelay).unwrap_err();
    assert_eq!(err.abort, ExecutorAbort::OrderDiffers(OrderField::Action(role)));
    assert_eq!(rig.ledger_state(), before);
}

// --- Solana --------------------------------------------------------------------

const NONCE_ACCOUNT: [u8; 32] = [0x70; 32];
const NONCE_VALUE: [u8; 32] = [0xd0; 32];
const BLOCKHASH: [u8; 32] = [0xbb; 32];

fn solana_registry(key: &KeyDescriptor) -> Registry {
    use oic_adapter_solana::address::to_base58;
    use oic_adapter_solana::evidence::*;
    let profile = ChainProfile {
        evidence_sources: Vec::new(),
        chain_profile_id: ChainProfileId::unchecked("solana-devnet-v1"),
        adapter_id: AdapterId::unchecked("solana"),
        network_id: NetworkId::unchecked(SOLANA_NETWORK),
        network_binding: Bytes(vec![0x6e; 32]),
        display_name: "Solana devnet".into(),
        accepted_versions: vec![oic_adapter_solana::VERSION_LEGACY.into(), oic_adapter_solana::VERSION_V0.into(), oic_adapter_solana::FEATURE_DURABLE_NONCE.into()],
        finality_commitment: "finalized".into(),
        finality_depth: 32,
        max_evidence_age_seconds: 120,
        accepted_trust_levels: vec![EvidenceTrustLevel::DevelopmentSimulator],
    };
    let address = key.public_key.bytes.as_slice().to_vec();
    let recipient = [0x5a; 32];
    let mut items = BTreeMap::new();
    items.insert(KEY_GENESIS_HASH.to_string(), Bytes(vec![0x6e; 32]));
    items.insert(KEY_RECENT_BLOCKHASH.to_string(), Bytes(BLOCKHASH.to_vec()));
    items.insert(KEY_BLOCKHASH_LAST_VALID_HEIGHT.to_string(), Bytes(1_150u64.to_le_bytes().to_vec()));
    items.insert(KEY_LAMPORTS_PER_SIGNATURE.to_string(), Bytes(5_000u64.to_le_bytes().to_vec()));
    items.insert(KEY_RENT_TOKEN_ACCOUNT.to_string(), Bytes(2_039_280u64.to_le_bytes().to_vec()));
    items.insert(KEY_DURABLE_NONCE_ACCOUNT.to_string(), Bytes(NONCE_ACCOUNT.to_vec()));
    items.insert(
        nonce_account_key(&NONCE_ACCOUNT),
        Bytes(canonical_bytes(&NonceAccountEvidence { authority: Bytes(address.clone()), durable_nonce: Bytes(NONCE_VALUE.to_vec()) }).unwrap()),
    );
    Registry {
        wallet: wallet(&profile, key, address.clone(), to_base58(&address)),
        destination: destination(&profile, recipient.to_vec(), to_base58(&recipient)),
        evidence: common::evidence(&profile, items),
        asset: Asset {
            asset_id: AssetId::unchecked("devnet-sol"),
            network_id: profile.network_id.clone(),
            asset: AssetKind::Native,
            decimals: 9,
            symbol: "SOL".into(),
            behavior: AssetBehaviorProfile::Standard,
        },
        profile,
        key: key.clone(),
    }
}

fn dalek_ok(public_key: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let vk = ed25519_dalek::VerifyingKey::from_bytes(public_key.try_into().unwrap()).unwrap();
    vk.verify_strict(msg, &ed25519_dalek::Signature::from_slice(sig).unwrap()).is_ok()
}

#[test]
fn the_solana_executor_quorum_signs_the_exact_durable_nonce_message() {
    let role = ExecutorRole::SolanaExecution;
    let client = Client::new();
    let auth = authorities(1);
    let key = &auth.binding(role).key;
    let r = solana_registry(key);
    let adapter = oic_adapter_solana::SolanaAdapter;
    let candidate = adapter.build_candidate(&r.build_ctx("cand-1", 1, "op-o01-06", AMOUNT, 10_000_000)).unwrap();
    let (p, slot) = derive(&adapter, &r, &candidate, AMOUNT, 10_000_000);
    let message = candidate.native_unsigned_bytes.as_slice();
    assert_eq!(p.message_or_digest.as_slice(), message, "the payload is the whole message");
    let decoded = oic_adapter_solana::message::Message::decode(message).unwrap();
    assert_eq!(decoded.recent_blockhash, NONCE_VALUE, "signed against the durable nonce, not a recent blockhash");
    assert_eq!(decoded.account_keys[0].as_slice(), key.public_key.bytes.as_slice(), "the executor pays the fee");
    assert!(slot.account.starts_with(&oic_adapter_solana::address::to_base58(&NONCE_ACCOUNT)), "the slot is the nonce account and value: {}", slot.account);
    let signed = client.sign(&order_with(&auth, role, &p, slot.clone(), "op-o01-06")).unwrap();
    client.disconnect();

    let rig = Rig::new(role, 1, &client, 600);
    let vs = rig.validators();
    let done = rig.coordinator().sign(&SigningSessionId::unchecked("o01-06"), role, &signed, &p, &links(&vs, &[1, 2, 3]), &FrostRelay).unwrap();
    let sig = done.signature.bytes.as_slice();
    assert_eq!(sig.len(), 64);
    let executor = key.public_key.bytes.as_slice();
    assert!(dalek_ok(executor, message, sig), "verify_strict under the executor key");
    let tx = adapter.assemble_signed_transaction(&candidate, key, std::slice::from_ref(&done.signature)).unwrap();
    adapter.verify_signed_transaction(&tx, &candidate, key).unwrap();
    assert!(tx.signed_bytes.as_slice().ends_with(message), "the signed transaction carries the approved message byte for byte");
    let mut changed = message.to_vec();
    let last = changed.len() - 1;
    changed[last] ^= 1;
    let changed_ok = dalek_ok(executor, &changed, sig);
    let leaf = auth.binding(ExecutorRole::Invocation).key.public_key.bytes.as_slice();
    let wrong_key_ok = dalek_ok(leaf, message, sig);
    assert!(!changed_ok && !wrong_key_ok);
    record(
        "o01.06",
        json!({"public_key": hex(executor), "message_sha256": hex(&sha256(message).0), "nonce_account": hex(&NONCE_ACCOUNT), "nonce_value": hex(&NONCE_VALUE),
               "verified": true, "changed_message_verified": changed_ok, "wrong_key_verified": wrong_key_ok, "participants": done.participants}),
    );

    // An order whose slot names another network is refused before any claim.
    let before = rig.ledger_state();
    let mut wrong = slot.clone();
    wrong.network = NetworkId::unchecked(EVM_NETWORK);
    let bad = Client::new().sign(&order_with(&auth, role, &p, wrong, "op-o01-06-bad")).unwrap();
    let err = rig.coordinator().sign(&SigningSessionId::unchecked("o01-06-bad"), role, &bad, &p, &links(&vs, &[0, 1, 2]), &FrostRelay).unwrap_err();
    assert_eq!(err.abort, ExecutorAbort::OrderDiffers(OrderField::NonceSlot(role)));
    assert_eq!(rig.ledger_state(), before);
}
