//! OIC #129 review 6450035511: a Solana order-account `Open` and O02's
//! exact-payload authorization, checked on uvm `b0c6b44a6`'s K03 fixtures.
//!
//! `Open` carries the owner's signature over the `ExecutorOrder` whose
//! `actions` hash sits in the same instruction data. O02 takes an action's
//! `payloadDigest` to be [`payload_digest`] of the exact payload, and for
//! Solana the payload is the whole message. So an `Open` would have to
//! contain a hash of itself. These tests show that on the fixture `Open`
//! and that current cosign keeps the path closed: the Solana adapter it
//! calls refuses the order-account message. Synthetic keys only.
//!
//! Verify: `cargo test --locked -p oic-cosign --test o04_solana_open`
mod common;

use common::*;
use oic_adapter_api::{ChainAdapter, ChainProfile};
use oic_adapter_solana::address::{COMPUTE_BUDGET_PROGRAM_ID, SYSTEM_PROGRAM_ID, SYSVAR_RECENT_BLOCKHASHES_ID};
use oic_adapter_solana::evidence::*;
use oic_adapter_solana::restricted::order_account::{OrderInstruction, SolanaOrder, EXECUTOR_DOMAIN_NAME, EXECUTOR_DOMAIN_VERSION, EXECUTOR_ORDER_TYPE, OPEN, ORDER_LEN};
use oic_adapter_solana::{SolanaAdapter, ADAPTER_ID, ADAPTER_VERSION};
use oic_cosign::release0::*;
use oic_domain_types::*;
use sha3::{Digest, Keccak256};
use std::collections::BTreeMap;

const K03_02: &str = include_str!("../../adapter-solana/tests/fixtures/order_account_b0c6b44/k03_02_order_v0.txt");
const K03_07: &str = include_str!("../../adapter-solana/tests/fixtures/order_account_b0c6b44/k03_07_messages.txt");
const DEVNET: &str = "solana-devnet";

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn vector<const N: usize>(key: &str) -> [u8; N] {
    unhex(K03_02.lines().find_map(|l| l.strip_prefix(&format!("{key}="))).unwrap()).try_into().unwrap()
}

fn message(shape: &str) -> Vec<u8> {
    let section = K03_07.split(&format!("[{shape}]\n")).nth(1).unwrap();
    unhex(section.lines().find_map(|l| l.strip_prefix("message=")).unwrap())
}

/// Offset of the `Open` instruction data of order "o1" in `bytes`.
fn open_at(bytes: &[u8]) -> usize {
    let len = 1 + ORDER_LEN + 144 + 65;
    (0..=bytes.len() - len).find(|&i| bytes[i] == OPEN && bytes[i + 1..i + 3] == *b"o1").unwrap()
}

fn decode_open(bytes: &[u8]) -> (SolanaOrder, oic_adapter_solana::restricted::order_account::ExecutorEnvelope, [u8; 65]) {
    let at = open_at(bytes);
    match OrderInstruction::decode(&bytes[at..at + 1 + ORDER_LEN + 144 + 65]).unwrap() {
        OrderInstruction::Open { order, envelope, signature } => (order, envelope, signature),
        other => panic!("{other:?}"),
    }
}

/// The K03 executor key, `keypair(0x22)` of the program tests, as an
/// Ed25519 executor key descriptor.
fn executor_key() -> KeyDescriptor {
    let public = ed25519_dalek::SigningKey::from_bytes(&[0x22; 32]).verifying_key().to_bytes().to_vec();
    KeyDescriptor {
        key_id: KeyId::unchecked("key-solana-executor"),
        key_epoch: Epoch(1),
        scheme: SchemeId::Ed25519Pure,
        public_key: PublicKey { scheme: SchemeId::Ed25519Pure, bytes: Bytes(public) },
        backend_id: "frost-ed25519".into(),
        backend_commit: "test".into(),
        participants: vec![pid("v1"), pid("v2"), pid("v3")],
        threshold: 2,
        institution_id: InstitutionId::unchecked("inst"),
        environment_id: EnvironmentId::unchecked("dev"),
        networks: vec![NetworkId::unchecked(DEVNET)],
        recovery_profile: "dkg".into(),
    }
}

fn payload(bytes: &[u8]) -> NativeSigningPayload {
    let mut payloads = SolanaAdapter.signing_payloads(&Bytes(bytes.to_vec()), &executor_key()).unwrap();
    assert_eq!(payloads.len(), 1);
    payloads.remove(0)
}

#[test]
fn the_open_envelope_is_the_cosign_executor_order() {
    // Same EIP-712 type and domain, so the envelope's `actionsHash` is
    // `keccak(ExecutorAction struct hashes)` as cosign computes it.
    assert_eq!(EXECUTOR_ORDER_TYPE, ORDER_TYPE.as_bytes());
    assert_eq!((EXECUTOR_DOMAIN_NAME, EXECUTOR_DOMAIN_VERSION), (ORDER_DOMAIN_NAME.as_bytes(), ORDER_DOMAIN_VERSION.as_bytes()));
    // The fixture Open's signature recovers the owner through cosign's own
    // recovery, over the digest its envelope rebuilds (uihRoot = order id).
    let (order, envelope, signature) = decode_open(&message("open_with_credit"));
    let mandate = order.digest(&vector("account"), &vector("genesis"));
    let digest = Hash32(envelope.digest(&mandate, &order.order_id));
    assert_eq!(recover_order_signer(&digest, &signature), Some(vector::<20>("owner")));
}

#[test]
fn an_open_cannot_carry_an_order_whose_action_names_its_own_payload() {
    let owner = vector::<20>("owner");
    let mut bytes = message("open_with_credit");
    // actionsHash is the envelope's last word: after the tag, the order and
    // operation, wallet, walletRevision, grant and actionExpiryHeight.
    let at = open_at(&bytes) + 1 + ORDER_LEN + 32 + 32 + 8 + 32 + 8;
    let (order, envelope, signature) = decode_open(&bytes);
    assert_eq!(bytes[at..at + 32], envelope.actions_hash);
    let mandate = order.digest(&vector("account"), &vector("genesis"));

    // O02's payload for this message is the whole message, Open included.
    assert_eq!(payload(&bytes).message_or_digest.0, bytes);
    for round in 0..4 {
        let action = OrderAction { role: 2, executor: Hash32([0; 32]), payload_digest: payload_digest(&payload(&bytes)).unwrap(), nonce_slot: None };
        let actions_hash: [u8; 32] = Keccak256::digest(action.struct_hash()).into();
        // The message does not commit to its own payload digest ...
        assert_ne!(bytes[at..at + 32], actions_hash, "round {round}");
        // ... and committing to it changes the message, so the digest.
        let before = payload_digest(&payload(&bytes)).unwrap();
        bytes[at..at + 32].copy_from_slice(&actions_hash);
        assert_ne!(payload_digest(&payload(&bytes)).unwrap(), before, "round {round}");
        // It also voids the owner's signature, so the owner must sign again,
        // which changes the message once more.
        let (_, patched, _) = decode_open(&bytes);
        let digest = Hash32(patched.digest(&mandate, &order.order_id));
        assert_ne!(recover_order_signer(&digest, &signature), Some(owner), "round {round}");
    }
}

/// A verify context for the executor key on devnet. The asset and
/// destination are placeholders: the adapter refuses before it reads them.
fn ctx_parts() -> (ChainProfile, ChainWallet, KeyDescriptor, Asset, CounterpartyDestination, EvidenceBundle) {
    let profile = ChainProfile {
        evidence_sources: Vec::new(),
        chain_profile_id: ChainProfileId::unchecked("solana-devnet-v1"),
        adapter_id: AdapterId::unchecked(ADAPTER_ID),
        network_id: NetworkId::unchecked(DEVNET),
        network_binding: Bytes(vec![0x6e; 32]),
        display_name: "Solana devnet".into(),
        accepted_versions: vec![oic_adapter_solana::VERSION_LEGACY.into(), oic_adapter_solana::VERSION_V0.into()],
        finality_commitment: "finalized".into(),
        finality_depth: 32,
        max_evidence_age_seconds: 120,
        accepted_trust_levels: vec![EvidenceTrustLevel::DevelopmentSimulator],
    };
    let key = executor_key();
    let address = key.public_key.bytes.0.clone();
    let mut items = BTreeMap::new();
    items.insert(KEY_GENESIS_HASH.to_string(), Bytes(vec![0x6e; 32]));
    let asset = Asset {
        asset_id: AssetId::unchecked("devnet-sol"),
        network_id: profile.network_id.clone(),
        asset: AssetKind::Native,
        decimals: 9,
        symbol: "SOL".into(),
        behavior: AssetBehaviorProfile::Standard,
    };
    (
        profile.clone(),
        wallet(&profile, &key, address, "executor".into()),
        key,
        asset,
        destination(&profile, vec![0x43; 32], "recipient".into()),
        evidence(&profile, items),
    )
}

#[test]
fn cosign_cannot_reach_an_order_account_open_through_the_solana_adapter() {
    let (profile, wallet, key, asset, destination, evidence) = ctx_parts();
    let ctx = oic_adapter_api::VerifyContext { profile: &profile, wallet: &wallet, key: &key, asset: &asset, destination: &destination, evidence: &evidence };
    // D108 lets one key be payer, executor and nonce authority, which
    // passes the adapter's one-signer rule; the order-account program does not.
    let k = ed25519_dalek::SigningKey::from_bytes(&[0x22; 32]).verifying_key().to_bytes();
    let fixture = message("open_with_credit");
    let at = open_at(&fixture);
    let spec = |program_id, accounts: &[([u8; 32], bool, bool)], data| oic_adapter_solana::InstructionSpec { program_id, accounts: accounts.to_vec(), data };
    let single = oic_adapter_solana::compile_legacy_message(
        &k,
        &[
            spec(SYSTEM_PROGRAM_ID, &[(ed25519_dalek::SigningKey::from_bytes(&[0x33; 32]).verifying_key().to_bytes(), false, true), (SYSVAR_RECENT_BLOCKHASHES_ID, false, false), (k, true, false)], oic_adapter_solana::instruction::advance_nonce_account_data()),
            spec(COMPUTE_BUDGET_PROGRAM_ID, &[], oic_adapter_solana::instruction::set_compute_unit_limit_data(400_000)),
            spec([0x0a; 32], &[(k, true, true)], fixture[at..at + 1 + ORDER_LEN + 144 + 65].to_vec()),
        ],
        [0x77; 32],
    )
    .unwrap()
    .encode();
    let shapes = [("open_with_credit", fixture.clone()), ("swap", message("swap")), ("lock", message("lock")), ("single-signer open", single)];
    for (shape, bytes) in shapes {
        let candidate = Candidate {
            candidate_id: CandidateId::unchecked("cand-open"),
            candidate_revision: 1,
            intent_id: IntentId::unchecked("intent-1"),
            operation_family_id: OperationFamilyId::unchecked("op-open"),
            chain_profile_id: profile.chain_profile_id.clone(),
            adapter_id: AdapterId::unchecked(ADAPTER_ID),
            adapter_version: ADAPTER_VERSION.into(),
            native_unsigned_bytes: Bytes(bytes.clone()),
            signing_payloads: vec![payload(&bytes)],
            evidence_bundle_hash: oic_adapter_api::evidence_hash(&evidence).unwrap(),
            built_at: UnixSeconds(OBSERVED_AT + 10),
        };
        // O02's check_executor_candidate decodes with the adapter first.
        let err = SolanaAdapter.decode_candidate(&candidate, &ctx).unwrap_err();
        assert_eq!(err.code, ErrorCode::UnsupportedCapability, "{shape}: {err:?}");
        if shape == "single-signer open" {
            assert!(err.detail.contains("unknown program"), "{err:?}");
        }
    }
}
