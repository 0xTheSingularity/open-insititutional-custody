//! O01.04 (0xTheSingularity/uvm#2300): the validator quorum signs the
//! exact SIDCAP proof-of-possession challenge under the enrolled invocation
//! leaf. Not audited; never use with real funds.
//!
//! The challenge inputs are synthetic until F01.04 freezes them. The
//! preimage is compared with a vector assembled here from uvm's layout,
//! and signatures are checked with `ed25519-dalek` `verify_strict`, which
//! accepts a subset of what uvm's ZIP-215 verifier accepts. The public
//! vector `tests/fixtures/o01_invocation_vector.json` is what uvm's runtime
//! verifier checks in `runtime/tests/o01_threshold_pop.rs` on the uvm
//! branch `r0/pkg-oic-o01-uvm`. Regenerate it with `O01_WRITE_VECTORS=1`.
//!
//! Verify: `cargo test --locked -p oic-cosign --test o01_invocation -- --nocapture`
mod common;
mod o01;

use o01::*;
use oic_canonical_encoding::sha256;
use oic_cosign::executor::*;
use oic_crypto_provider::*;
use oic_domain_types::*;
use serde_json::json;
use std::collections::VecDeque;

const ROLE: ExecutorRole = ExecutorRole::Invocation;

/// F01's challenge inputs (synthetic).
struct Challenge {
    cap_id: [u8; 32],
    action_hash: [u8; 32],
    slot: u64,
    chain_nonce: [u8; 16],
    principal: [u8; 32],
}

fn challenge() -> Challenge {
    Challenge {
        cap_id: sha256(b"o01 synthetic SIDCAP token").0,
        action_hash: sha256(b"o01 synthetic action: settle order op-o01-04").0,
        slot: 4_242,
        chain_nonce: [0x4e; 16],
        principal: [0x9a; 32],
    }
}

impl Challenge {
    fn preimage(&self) -> [u8; POP_PREIMAGE_LEN] {
        pop_preimage(&self.cap_id, &self.action_hash, self.slot, &self.chain_nonce, &self.principal)
    }
}

/// uvm's layout, assembled field by field without the crate's function.
fn assembled(c: &Challenge) -> Vec<u8> {
    let mut v = Vec::with_capacity(120);
    v.extend_from_slice(&c.cap_id);
    v.extend_from_slice(&c.action_hash);
    v.extend_from_slice(&c.slot.to_le_bytes());
    v.extend_from_slice(&c.chain_nonce);
    v.extend_from_slice(&c.principal);
    v
}

fn dalek_ok(public_key: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let Ok(pk) = <[u8; 32]>::try_from(public_key) else {
        return false;
    };
    let Ok(vk) = ed25519_dalek::VerifyingKey::from_bytes(&pk) else {
        return false;
    };
    let Ok(s) = ed25519_dalek::Signature::from_slice(sig) else {
        return false;
    };
    vk.verify_strict(msg, &s).is_ok()
}

/// uvm's `principal_authorizes`: self-relay by the invoke key, or the bound
/// principal equals the source transaction's signer.
fn principal_authorizes(invoke_key: &[u8; 32], principal: &[u8; 32], source_signer: &[u8; 32]) -> bool {
    source_signer == invoke_key || principal == source_signer
}

/// A named change to one bound field.
type Mutation = (&'static str, fn(&mut Challenge));

#[test]
fn the_quorum_signs_the_exact_challenge_and_every_change_is_refused() {
    let client = Client::new();
    let auth = authorities(1);
    let c = challenge();
    let pre = c.preimage();
    assert_eq!(pre.as_slice(), assembled(&c).as_slice(), "matches the independently assembled 120-byte vector");
    assert_eq!(pre.len(), 120);
    let mut payloads = test_payloads(1, "o01.04");
    payloads.0.insert(ROLE, payload(ROLE, 1, &pre));
    let signed = client.sign(&order(&auth, &payloads, "op-o01-04")).unwrap();
    client.disconnect();
    let rig = Rig::new(ROLE, 1, &client, 400);
    let vs = rig.validators();
    let coordinator = rig.coordinator();
    let leaf = auth.binding(ROLE).key.public_key.bytes.as_slice().to_vec();

    let done = coordinator.sign(&SigningSessionId::unchecked("o01-04"), ROLE, &signed, payloads.get(ROLE), None, &links(&vs, &[1, 2, 3]), &FrostRelay).unwrap();
    let sig = done.signature.bytes.as_slice().to_vec();
    assert_eq!(sig.len(), 64);
    assert!(dalek_ok(&leaf, &pre, &sig), "the aggregate verifies under the leaf");
    let leaf32: [u8; 32] = leaf.as_slice().try_into().unwrap();
    assert!(principal_authorizes(&leaf32, &c.principal, &c.principal), "the bound principal as source signer authorizes");
    record(
        "o01.04-accept",
        json!({"preimage_sha256": hex(&sha256(&pre).0), "expected_sha256": hex(&sha256(&assembled(&c)).0), "verified": true, "participants": names(&[1, 2, 3])}),
    );

    // Each bound field changed on its own: the signature no longer verifies,
    // and the quorum refuses to sign the changed challenge under this order.
    let mutations: [Mutation; 5] = [
        ("cap_id", |c| c.cap_id[0] ^= 1),
        ("action_hash", |c| c.action_hash[31] ^= 1),
        ("slot", |c| c.slot += 1),
        ("chain_nonce", |c| c.chain_nonce[7] ^= 1),
        ("principal", |c| c.principal[0] ^= 1),
    ];
    for (n, (field, mutate)) in mutations.iter().enumerate() {
        let mut m = challenge();
        mutate(&mut m);
        let changed = m.preimage();
        assert_eq!(changed.as_slice(), assembled(&m).as_slice());
        assert_ne!(changed, pre, "{field}");
        assert!(!dalek_ok(&leaf, &changed, &sig), "{field}: the proof does not carry over");
        let err = coordinator
            .sign(&SigningSessionId::unchecked(format!("o01-04-{field}")), ROLE, &signed, &payload(ROLE, 1, &changed), None, &links(&vs, &[0, 1, 2]), &FrostRelay)
            .unwrap_err();
        assert_eq!(err.abort, ExecutorAbort::OrderDiffers(OrderField::Action(ROLE)), "{field}");
        assert!(err.opened.is_empty());
        record(
            "o01.04-mutation",
            json!({"n": n, "field": field, "expected_sha256": hex(&sha256(&pre).0), "actual_sha256": hex(&sha256(&changed).0), "proof_verdict": false, "sign_verdict": format!("{:?}", err.abort)}),
        );
    }
    // A changed principal that is not the source signer is unauthorized too.
    assert!(!principal_authorizes(&leaf32, &c.principal, &[0x33; 32]), "a relayer that merely saw the proof");

    // Substituted keys: the Solana executor, the EVM executor and a stray key do
    // not verify the proof, and the Solana quorum's signature over the same
    // bytes does not verify under the leaf.
    let solana = auth.binding(ExecutorRole::SolanaExecution).key.public_key.bytes.as_slice().to_vec();
    let evm = auth.binding(ExecutorRole::EvmExecution).key.public_key.bytes.as_slice().to_vec();
    let stray = ed25519_dalek::SigningKey::from_bytes(&[0x77; 32]).verifying_key().to_bytes().to_vec();
    for (name, k) in [("solana_executor", &solana), ("evm_executor", &evm), ("stray", &stray)] {
        assert!(!dalek_ok(k, &pre, &sig), "{name}");
        record("o01.04-key-substitution", json!({"key": name, "verdict": false}));
    }
    // The Solana executor signs only a Solana candidate, so its validators
    // refuse the preimage even under an order that names it...
    let sol_rig = Rig::new(ExecutorRole::SolanaExecution, 1, &client, 450);
    let sol_vs = sol_rig.validators();
    let mut sol_payloads = test_payloads(1, "o01.04-sol");
    sol_payloads.0.insert(ExecutorRole::SolanaExecution, payload(ExecutorRole::SolanaExecution, 1, &pre));
    let signer = Client::new();
    let sol_order = signer.sign(&order(&auth, &sol_payloads, "op-o01-04-sol")).unwrap();
    let pre_payload = sol_payloads.get(ExecutorRole::SolanaExecution);
    let sol_links = links(&sol_vs, &[0, 1, 2]);
    let sid = SigningSessionId::unchecked("o01-04-sol");
    for native in [None, sol_payloads.native(ExecutorRole::SolanaExecution)] {
        let err = sol_rig.coordinator().sign(&sid, ExecutorRole::SolanaExecution, &sol_order, pre_payload, native, &sol_links, &FrostRelay).unwrap_err();
        assert!(matches!(err.abort, ExecutorAbort::Candidate(_) | ExecutorAbort::OrderDiffers(OrderField::Action(ExecutorRole::SolanaExecution))), "{:?}", err.abort);
    }
    assert_eq!(sol_rig.ledger_state(), vec![(0, 0, 0); 4]);
    // ...and the Solana quorum's signature over the same bytes, made at
    // the backend, does not verify under the leaf.
    let sol = backend_sign(&sol_rig, pre_payload);
    assert!(dalek_ok(&solana, &pre, sol.bytes.as_slice()));
    assert!(!dalek_ok(&leaf, &pre, sol.bytes.as_slice()), "an executor key cannot stand in for the leaf");
    // And the invocation role refuses a payload for the executor key.
    let err = coordinator
        .sign(&SigningSessionId::unchecked("o01-04-swap"), ROLE, &signed, &payload(ExecutorRole::SolanaExecution, 1, &pre), None, &links(&vs, &[0, 1, 2]), &FrostRelay)
        .unwrap_err();
    assert_eq!(err.abort, ExecutorAbort::OrderDiffers(OrderField::Action(ROLE)));

    write_or_check_vector(&json!({
        "comment": "O01.04 public test vector (0xTheSingularity/uvm#2300): a 3-of-4 FROST(Ed25519) invocation leaf signed uvm's 120-byte PoP preimage. Test keys only.",
        "leaf_public_key": hex(&leaf),
        "cap_id": hex(&c.cap_id),
        "action_hash": hex(&c.action_hash),
        "slot": c.slot,
        "chain_nonce": hex(&c.chain_nonce),
        "authenticated_principal": hex(&c.principal),
        "preimage": hex(&pre),
        "preimage_sha256": hex(&sha256(&pre).0),
        "signature": hex(&sig),
        "participants": done.participants,
        "solana_executor_public_key": hex(&solana),
    }));
}

/// A 3-of-4 FROST session over `payload` run straight on the rig's backends,
/// with none of the executor's checks.
fn backend_sign(rig: &Rig, payload: &NativeSigningPayload) -> SignatureBytes {
    let ids = [pid("val-a"), pid("val-b"), pid("val-c")];
    let sid = SigningSessionId::unchecked("o01-04-backend");
    let key = &payload.required_key_id;
    let (mut queue, mut shares, mut seen) = (VecDeque::new(), Vec::new(), Vec::new());
    let mut absorb = |i: usize, step: ProtocolStep, queue: &mut VecDeque<PeerMessage>| match step {
        ProtocolStep::Send(m) => queue.extend(m),
        ProtocolStep::Share(s) => shares.push((ids[i].clone(), s)),
        other => assert!(matches!(other, ProtocolStep::Waiting), "{other:?}"),
    };
    for i in 0..3 {
        absorb(i, rig.providers[i].start_signing_session(&sid, key, payload, &ids, &rig.ledgers[i], Epoch(1)).unwrap(), &mut queue);
    }
    loop {
        while let Some(m) = queue.pop_front() {
            for i in (0..3).filter(|i| ids[*i] != m.from && m.to.as_ref().is_none_or(|to| *to == ids[*i])) {
                absorb(i, rig.providers[i].advance_protocol(&sid, &m, &rig.ledgers[i]).unwrap(), &mut queue);
            }
            seen.push(m);
        }
        let relayed = FrostRelay.relay(&seen, payload, &ids).unwrap();
        if relayed.is_empty() {
            break;
        }
        queue.extend(relayed);
    }
    rig.providers[0].aggregate(&sid, &shares).unwrap()
}

/// The committed vector must match what the code produces; `O01_WRITE_VECTORS=1`
/// rewrites it.
fn write_or_check_vector(v: &serde_json::Value) {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/o01_invocation_vector.json");
    let text = serde_json::to_string_pretty(v).unwrap() + "\n";
    if std::env::var_os("O01_WRITE_VECTORS").is_some() {
        std::fs::create_dir_all(std::path::Path::new(path).parent().unwrap()).unwrap();
        std::fs::write(path, &text).unwrap();
    }
    let committed = std::fs::read_to_string(path).expect("committed vector; run with O01_WRITE_VECTORS=1 to create it");
    assert_eq!(committed, text, "the committed vector is stale");
}
