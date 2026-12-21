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

use common::AMOUNT;
use o01::*;
use oic_canonical_encoding::sha256;
use oic_cosign::executor::*;
use oic_crypto_provider::*;
use oic_domain_types::*;
use serde_json::json;
use sha3::{Digest, Keccak256};
use std::collections::BTreeMap;
use std::sync::atomic::Ordering;

/// An order whose `role` action is `native`'s candidate, declaring `slot`.
fn order_with(auth: &ExecutorAuthorities, role: ExecutorRole, native: Native, slot: NativeNonceSlot, operation: &str) -> (ExecutorOrder, Payloads) {
    let mut payloads = test_payloads(1, operation);
    payloads.set(role, native);
    let mut o = order(auth, &payloads, operation);
    o.actions.iter_mut().filter(|a| a.role == role).for_each(|a| a.nonce_slot = Some(slot.clone()));
    (o, payloads)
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

    let native = Native::build(role, key, "op-o01-05", AMOUNT);
    let (p, slot) = (native.payload.clone(), native.slot.clone());
    let (o, payloads) = order_with(&auth, role, native, slot.clone(), "op-o01-05");
    let native = &payloads.1[&role];
    let (adapter, r, candidate) = (native.adapter.as_ref(), &native.registry, &native.candidate);
    let unsigned = candidate.native_unsigned_bytes.as_slice();
    let digest: [u8; 32] = Keccak256::digest(unsigned).into();
    assert_eq!(p.message_or_digest.as_slice(), digest, "the payload is keccak256 of the unsigned bytes, computed here");
    assert_eq!(slot, NativeNonceSlot { network: NetworkId::unchecked(EVM_NETWORK), account: format!("0x{}", hex(&executor)), nonce: EVM_NONCE }, "the nonce is the executor's own");
    let signed = client.sign(&o).unwrap();
    client.disconnect();

    let rig = Rig::new(role, 1, &client, 500);
    let vs = rig.validators();
    let done = rig.coordinator().sign(&SigningSessionId::unchecked("o01-05"), role, &signed, &p, payloads.native(role), &links(&vs, &[0, 2, 3]), &NoRelay).unwrap();
    assert_eq!(recover(unsigned, &done.signature), Some(executor), "k256 recovers the executor");
    let tx = adapter.assemble_signed_transaction(candidate, key, std::slice::from_ref(&done.signature)).unwrap();
    adapter.verify_signed_transaction(&tx, candidate, key).unwrap();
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
    let bump = r.build_ctx("cand-2", 2, "op-o01-05", AMOUNT, FEE_CEILING);
    let other = adapter.build_fee_replacement(&bump, candidate).unwrap();
    let other = Native::of(Box::new(oic_adapter_evm::EvmAdapter), evm_registry(key, AMOUNT), bump.intent, other);
    assert_ne!(other.payload.message_or_digest, p.message_or_digest);
    assert_eq!(other.slot, slot, "the bump spends the same nonce");
    let before = rig.ledger_state();
    // Its own payload, or the approved payload over the bump's bytes.
    for (n, payload) in [&other.payload, &p].into_iter().enumerate() {
        let err = rig
            .coordinator()
            .sign(&SigningSessionId::unchecked(format!("o01-05-changed-{n}")), role, &signed, payload, Some(other.view()), &links(&vs, &[0, 1, 2]), &NoRelay)
            .unwrap_err();
        assert_eq!(err.abort, ExecutorAbort::OrderDiffers(OrderField::Action(role)), "{n}");
    }
    // The approved payload with no candidate at all.
    let err = rig.coordinator().sign(&SigningSessionId::unchecked("o01-05-bare"), role, &signed, &p, None, &links(&vs, &[0, 1, 2]), &NoRelay).unwrap_err();
    assert!(matches!(err.abort, ExecutorAbort::Candidate(_)), "{:?}", err.abort);
    let req = ExecutorRequest {
        session_id: SigningSessionId::unchecked("o01-05-bare-direct"),
        role,
        order: &signed,
        payload: &p,
        native: None,
        participants: vec![pid("val-a"), pid("val-b"), pid("val-c")],
    };
    assert!(matches!(vs[0].open(&req).unwrap_err(), ExecutorAbort::Candidate(_)));
    assert_eq!(rig.ledger_state(), before);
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
    let native = Native::build(role, key, "op-o01-06", AMOUNT);
    let (p, slot) = (native.payload.clone(), native.slot.clone());
    let (o, payloads) = order_with(&auth, role, native, slot.clone(), "op-o01-06");
    let native = &payloads.1[&role];
    let (adapter, candidate) = (native.adapter.as_ref(), &native.candidate);
    let message = candidate.native_unsigned_bytes.as_slice();
    assert_eq!(p.message_or_digest.as_slice(), message, "the payload is the whole message");
    let decoded = oic_adapter_solana::message::Message::decode(message).unwrap();
    assert_eq!(decoded.recent_blockhash, NONCE_VALUE, "signed against the durable nonce, not a recent blockhash");
    assert_eq!(decoded.account_keys[0].as_slice(), key.public_key.bytes.as_slice(), "the executor pays the fee");
    assert!(slot.account.starts_with(&oic_adapter_solana::address::to_base58(&NONCE_ACCOUNT)), "the slot is the nonce account and value: {}", slot.account);
    let signed = client.sign(&o).unwrap();
    client.disconnect();

    let rig = Rig::new(role, 1, &client, 600);
    let vs = rig.validators();
    let done = rig.coordinator().sign(&SigningSessionId::unchecked("o01-06"), role, &signed, &p, payloads.native(role), &links(&vs, &[1, 2, 3]), &FrostRelay).unwrap();
    let sig = done.signature.bytes.as_slice();
    assert_eq!(sig.len(), 64);
    let executor = key.public_key.bytes.as_slice();
    assert!(dalek_ok(executor, message, sig), "verify_strict under the executor key");
    let tx = adapter.assemble_signed_transaction(candidate, key, std::slice::from_ref(&done.signature)).unwrap();
    adapter.verify_signed_transaction(&tx, candidate, key).unwrap();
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
    let (bad, bad_payloads) = order_with(&auth, role, Native::build(role, key, "op-o01-06", AMOUNT), wrong, "op-o01-06-bad");
    let bad = Client::new().sign(&bad).unwrap();
    let err = rig.coordinator().sign(&SigningSessionId::unchecked("o01-06-bad"), role, &bad, &p, bad_payloads.native(role), &links(&vs, &[0, 1, 2]), &FrostRelay).unwrap_err();
    assert_eq!(err.abort, ExecutorAbort::OrderDiffers(OrderField::NonceSlot(role)));
    assert_eq!(rig.ledger_state(), before);
}

/// Finding 1 of the O01 review: two orders for two transactions at the
/// same native nonce. The second order declares another slot; the
/// validators claim the slot the adapter derives from the candidate's
/// bytes, so they refuse it before any claim and no second share leaves.
/// Declaring the true slot instead hits the first order's claim.
#[test]
fn a_second_order_at_the_same_native_nonce_cannot_declare_another_slot() {
    let client = Client::new();
    let auth = authorities(1);
    for (n, role) in [ExecutorRole::EvmExecution, ExecutorRole::SolanaExecution].into_iter().enumerate() {
        let key = &auth.binding(role).key;
        let first = Native::build(role, key, "op-o01-double-a", AMOUNT);
        let second = Native::build(role, key, "op-o01-double-b", AMOUNT + 1);
        assert_ne!(first.payload, second.payload, "two different transactions");
        assert_eq!(first.slot, second.slot, "at the same native nonce");
        let spent = first.slot.clone();
        let mut declared = spent.clone();
        declared.nonce += 1;
        declared.account.push_str("-elsewhere");
        let (a, pa) = order_with(&auth, role, first, spent.clone(), "op-o01-double-a");
        let (b_lie, pb) = order_with(&auth, role, Native::build(role, key, "op-o01-double-b", AMOUNT + 1), declared.clone(), "op-o01-double-b");
        let (b_true, pb_true) = order_with(&auth, role, second, spent.clone(), "op-o01-double-b");
        let (a, b_lie, b_true) = (client.sign(&a).unwrap(), client.sign(&b_lie).unwrap(), client.sign(&b_true).unwrap());

        let rig = Rig::new(role, 1, &client, 700 + 10 * n as u64);
        let vs = rig.validators();
        let sid = |s: &str| SigningSessionId::unchecked(format!("o01-double-{}-{s}", role_name(role)));
        let done = rig.coordinator().sign(&sid("a"), role, &a, pa.get(role), pa.native(role), &links(&vs, &[0, 1, 2]), relay(role)).unwrap();
        assert!(verify_independently(role, &key.public_key, pa.get(role), &done.signature));
        let after_first = rig.ledger_state();
        assert_eq!(rig.consumed(), 3);

        // The lying order: refused by the coordinator and by each validator, before any claim.
        let err = rig.coordinator().sign(&sid("b-lie"), role, &b_lie, pb.get(role), pb.native(role), &links(&vs, &[1, 2, 3]), relay(role)).unwrap_err();
        assert_eq!(err.abort, ExecutorAbort::OrderDiffers(OrderField::NonceSlot(role)));
        assert!(err.opened.is_empty() && err.abort.before_claim());
        for v in &vs {
            let req = ExecutorRequest {
                session_id: sid("b-lie-direct"),
                role,
                order: &b_lie,
                payload: pb.get(role),
                native: pb.native(role),
                participants: vec![pid("val-b"), pid("val-c"), pid("val-d")],
            };
            if req.participants.contains(&v.participant) {
                assert_eq!(v.open(&req).unwrap_err(), ExecutorAbort::OrderDiffers(OrderField::NonceSlot(role)), "{}", v.participant);
            }
        }
        assert_eq!(rig.ledger_state(), after_first, "no claim and no second share");

        // Declaring the true slot: the first operation's claim refuses it.
        let err = rig.coordinator().sign(&sid("b-true"), role, &b_true, pb_true.get(role), pb_true.native(role), &links(&vs, &[0, 1, 2]), relay(role)).unwrap_err();
        assert!(matches!(err.abort, ExecutorAbort::SlotClaimed(_)), "{:?}", err.abort);
        assert_eq!(rig.consumed(), 3, "still one signature at the nonce");
        record(
            "o01-double-authorization",
            json!({"role": role_name(role), "spent_slot": spent.account, "declared_slot": declared.account, "lie": "NonceSlot", "true_slot": format!("{:?}", err.abort), "consumed": rig.consumed()}),
        );
    }
}

/// A slot a release0 validator already bound to a candidate digest
/// (`claim_bound_nonce`) refuses the executor's generic claim. Every
/// validator refuses at open, before its backend session starts, so no
/// record is allocated and no share leaves; the coordinator opens nobody.
#[test]
fn a_slot_bound_by_release0_refuses_the_executor_claim_before_any_share() {
    let client = Client::new();
    let auth = authorities(1);
    for (n, role) in [ExecutorRole::EvmExecution, ExecutorRole::SolanaExecution].into_iter().enumerate() {
        let operation = format!("op-o01-bound-{}", role_name(role));
        let payloads = test_payloads(1, &operation);
        let signed = client.sign(&order(&auth, &payloads, &operation)).unwrap();
        let native = &payloads.1[&role];
        // The release0 binding: the same slot, its own operation and the candidate digest.
        let bound = BoundNonceClaim {
            slot: native.slot.clone(),
            operation: OperationFamilyId::unchecked(format!("release0-{operation}")),
            candidate_digest: oic_cosign::release0::candidate_digest(&native.candidate),
        };
        let rig = Rig::new(role, 1, &client, 800 + 10 * n as u64);
        for l in &rig.ledgers {
            l.inner.claim_bound_nonce(&bound).unwrap();
        }
        let vs = rig.validators();
        let p = payloads.get(role);
        let err = rig
            .coordinator()
            .sign(&SigningSessionId::unchecked(format!("o01-bound-{n}")), role, &signed, p, payloads.native(role), &links(&vs, &[0, 1, 2]), relay(role))
            .unwrap_err();
        assert!(matches!(&err.abort, ExecutorAbort::SlotClaimed(e) if e.code == ErrorCode::ResourceConflict), "{:?}", err.abort);
        assert_eq!(err.party, Some(pid("val-a")));
        assert!(err.opened.is_empty(), "no validator opened a session");
        for v in &vs {
            let req = ExecutorRequest {
                session_id: SigningSessionId::unchecked(format!("o01-bound-direct-{n}")),
                role,
                order: &signed,
                payload: p,
                native: payloads.native(role),
                participants: vec![pid("val-a"), pid("val-b"), pid("val-c")],
            };
            if req.participants.contains(&v.participant) {
                assert!(matches!(v.open(&req).unwrap_err(), ExecutorAbort::SlotClaimed(_)), "{}", v.participant);
            }
        }
        assert_eq!(rig.ledger_state(), vec![(0, 0, 0); 4], "no record, no share and no generic claim");
        assert!(vs.iter().all(|v| v.open_sessions() == 0));
        for l in &rig.ledgers {
            assert_eq!(l.inner.bound_nonce(&bound.slot).unwrap().map(|r| r.claim), Some(bound.clone()), "the release0 binding is unchanged");
        }
        record("o01-bound-slot", json!({"role": role_name(role), "slot": bound.slot.account, "refusal": format!("{:?}", err.abort), "opened": 0, "ledgers": rig.ledger_state()}));
    }
}

/// An adapter that delegates to a real one but reports another native nonce
/// slot than the candidate's bytes spend.
struct LyingAdapter(&'static dyn oic_adapter_api::ChainAdapter);

fn lie(r: &NativeResource) -> NativeResource {
    match r.clone() {
        NativeResource::EvmNonce { network_id, sender, nonce } => NativeResource::EvmNonce { network_id, sender, nonce: nonce + 1 },
        NativeResource::SolanaDurableNonce { network_id, nonce_account, mut nonce_value } => {
            nonce_value.0[0] ^= 1;
            NativeResource::SolanaDurableNonce { network_id, nonce_account, nonce_value }
        }
        other => panic!("no lie for {other:?}"),
    }
}

impl oic_adapter_api::ChainAdapter for LyingAdapter {
    fn manifest(&self) -> oic_adapter_api::AdapterManifest {
        self.0.manifest()
    }
    fn identify_network(&self, p: &oic_adapter_api::ChainProfile, e: &EvidenceBundle) -> OicResult<oic_adapter_api::VerifiedNetworkContext> {
        self.0.identify_network(p, e)
    }
    fn build_candidate(&self, ctx: &oic_adapter_api::BuildContext) -> OicResult<Candidate> {
        self.0.build_candidate(ctx)
    }
    fn decode_candidate(&self, c: &Candidate, ctx: &oic_adapter_api::VerifyContext<'_>) -> OicResult<DecodedOperation> {
        self.0.decode_candidate(c, ctx)
    }
    fn verify_candidate(&self, c: &Candidate, t: &oic_adapter_api::AuthorizationTarget<'_>, ctx: &oic_adapter_api::VerifyContext<'_>) -> OicResult<VerifiedOperation> {
        let mut v = self.0.verify_candidate(c, t, ctx)?;
        v.claims.resources = v.claims.resources.iter().map(lie).collect();
        Ok(v)
    }
    fn signing_payloads(&self, b: &Bytes, k: &KeyDescriptor) -> OicResult<Vec<NativeSigningPayload>> {
        self.0.signing_payloads(b, k)
    }
    fn assemble_signed_transaction(&self, c: &Candidate, k: &KeyDescriptor, s: &[SignatureBytes]) -> OicResult<oic_adapter_api::SignedTransaction> {
        self.0.assemble_signed_transaction(c, k, s)
    }
    fn verify_signed_transaction(&self, s: &oic_adapter_api::SignedTransaction, c: &Candidate, k: &KeyDescriptor) -> OicResult<oic_adapter_api::VerifiedSignedTransaction> {
        self.0.verify_signed_transaction(s, c, k)
    }
    fn observe(&self, id: &ChainTxId, p: &oic_adapter_api::ChainProfile, e: &EvidenceBundle) -> OicResult<ChainObservation> {
        self.0.observe(id, p, e)
    }
    fn prove_invalidation(
        &self,
        f: &OperationFamilyId,
        c: &[Candidate],
        p: &oic_adapter_api::ChainProfile,
        e: &EvidenceBundle,
    ) -> OicResult<oic_adapter_api::InvalidationEvidence> {
        self.0.prove_invalidation(f, c, p, e)
    }
    fn validity_constraints(&self, c: &Candidate, e: &EvidenceBundle) -> OicResult<ChainValidityConstraints> {
        self.0.validity_constraints(c, e)
    }
    fn derive_address(&self, k: &PublicKey) -> OicResult<(Bytes, String)> {
        self.0.derive_address(k)
    }
}

/// Review finding M1: the coordinator runs a lying adapter that reports
/// another slot than the candidate spends, and the order declares that
/// slot. The coordinator's own pre-flight accepts it, but each validator
/// derives the slot with its own adapter, refuses before any claim, and no
/// share leaves. A request cannot carry an adapter at all.
#[test]
fn a_lying_coordinator_adapter_cannot_move_the_slot_a_validator_claims() {
    static EVM: oic_adapter_evm::EvmAdapter = oic_adapter_evm::EvmAdapter;
    static SOLANA: oic_adapter_solana::SolanaAdapter = oic_adapter_solana::SolanaAdapter;
    static LYING_EVM: LyingAdapter = LyingAdapter(&EVM);
    static LYING_SOLANA: LyingAdapter = LyingAdapter(&SOLANA);
    let client = Client::new();
    let auth = authorities(1);
    for (n, role) in [ExecutorRole::EvmExecution, ExecutorRole::SolanaExecution].into_iter().enumerate() {
        let key = &auth.binding(role).key;
        let native = Native::build(role, key, "op-o01-m1", AMOUNT);
        let spent = native.slot.clone();
        let lied = NativeNonceSlot::from_resources(&[lie(&native_resource(&native))]).unwrap();
        assert_ne!(lied, spent);
        let (o, payloads) = order_with(&auth, role, native, lied.clone(), "op-o01-m1");
        let signed = client.sign(&o).unwrap();

        let rig = Rig::new(role, 1, &client, 950 + 10 * n as u64);
        let vs = rig.validators();
        let lying: Adapters<'static> =
            BTreeMap::from([(NetworkId::unchecked(EVM_NETWORK), &LYING_EVM as &dyn oic_adapter_api::ChainAdapter), (NetworkId::unchecked(SOLANA_NETWORK), &LYING_SOLANA as _)]);
        // The lie convinces a coordinator that trusts the adapter it runs...
        let p = payloads.get(role);
        assert!(check_order(&rig.authorities, &rig.orders, &signed, role, p, &lying, payloads.native(role).as_ref()).is_ok());
        // ...but not the validators, which derive the spent slot themselves.
        let coordinator = ExecutorCoordinator::new(&rig.authorities, &rig.orders, &rig.grants, lying);
        let err = coordinator.sign(&SigningSessionId::unchecked(format!("o01-m1-{n}")), role, &signed, p, payloads.native(role), &links(&vs, &[0, 1, 2]), relay(role)).unwrap_err();
        assert_eq!(err.abort, ExecutorAbort::OrderDiffers(OrderField::NonceSlot(role)));
        assert_eq!(err.party, Some(pid("val-a")), "refused by the first validator at open");
        assert!(err.opened.is_empty());
        assert_eq!(rig.ledger_state(), vec![(0, 0, 0); 4], "no claim, no record, no share");
        record("o01-m1-lying-adapter", json!({"role": role_name(role), "spent": spent.account, "lied": lied.account, "refusal": format!("{:?}", err.abort)}));
    }
}

fn native_resource(native: &Native) -> NativeResource {
    let v = native.adapter.verify_candidate(&native.candidate, &oic_adapter_api::AuthorizationTarget::Intent(&native.intent), &native.registry.ctx()).unwrap();
    let [r] = v.claims.resources.as_slice() else { panic!("one resource") };
    r.clone()
}
