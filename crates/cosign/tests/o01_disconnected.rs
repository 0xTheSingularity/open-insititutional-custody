//! O01.01–O01.03 (0xTheSingularity/uvm#2297, #2298, #2299): one user
//! signature, then validator-only signing for the three separate
//! authorities with the client disconnected. Not audited; never use with
//! real funds.
//!
//! Verify: `cargo test --locked -p oic-cosign --test o01_disconnected -- --nocapture`
mod common;
mod o01;

use o01::*;
use oic_canonical_encoding::{canonical_bytes, sha256};
use oic_cosign::executor::*;
use oic_crypto_provider::*;
use oic_domain_types::*;
use serde_json::json;
use std::sync::atomic::Ordering;

/// SHA-256 of `domain || canonical(v)`, computed here rather than through
/// the crate's helpers.
fn independent_hash<T: serde::Serialize>(domain: &str, v: &T) -> Hash32 {
    let mut bytes = domain.as_bytes().to_vec();
    bytes.extend(canonical_bytes(v).unwrap());
    sha256(&bytes)
}

fn keccak(bytes: &[u8]) -> [u8; 32] {
    use sha3::Digest;
    sha3::Keccak256::digest(bytes).into()
}

/// The Ethereum address that signed `digest` (`r || s || v`, v 27 or 28),
/// recovered with k256, not through the crate's verifier.
fn recover_owner(digest: &[u8; 32], sig: &[u8]) -> Option<[u8; 20]> {
    let s = k256::ecdsa::Signature::from_slice(&sig[..64]).ok()?;
    let recid = k256::ecdsa::RecoveryId::from_byte(sig[64].checked_sub(27)?)?;
    let key = k256::ecdsa::VerifyingKey::recover_from_prehash(digest, &s, recid).ok()?;
    keccak(&key.to_encoded_point(false).as_bytes()[1..])[12..].try_into().ok()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// D81: the order's EIP-712 encoding and the owner's signature equal a
/// vector that eth-account produced (tests/fixtures/o01_order_eip712_vector.json),
/// and the default verifier refuses a high-s twin, a bad v, another owner
/// and a changed order.
#[test]
fn the_order_signature_is_eip712_and_matches_an_independent_vector() {
    let v: serde_json::Value = serde_json::from_str(include_str!("fixtures/o01_order_eip712_vector.json")).unwrap();
    let field = |k: &str| unhex(v[k].as_str().unwrap());
    let slot = |network: &str, account: &str, nonce| Some(NativeNonceSlot { network: NetworkId::unchecked(network), account: account.into(), nonce });
    let slots = [None, slot("evm-11155111", &format!("0x{}", "ab".repeat(20)), 5), slot("solana-devnet", "8Wq7nonce/9Xvalue", 0)];
    let order = ExecutorOrder {
        operation: OperationFamilyId::unchecked("op-o01-eip712"),
        wallet: RootId(Hash32([0x11; 32])),
        wallet_revision: 7,
        mandate: Hash32([0x22; 32]),
        uih_root: Hash32([0x33; 32]),
        grant_id: v["grant_id"].as_str().unwrap().into(),
        action_expiry_height: 500,
        actions: ExecutorRole::ALL
            .into_iter()
            .zip(slots)
            .enumerate()
            .map(|(r, (role, nonce_slot))| OrderAction { role, executor: Hash32([0xa0 + r as u8; 32]), payload_digest: Hash32([0xb0 + r as u8; 32]), nonce_slot })
            .collect(),
    };
    for (r, a) in order.actions.iter().enumerate() {
        assert_eq!(eip712::hash_nonce_slot(a.nonce_slot.as_ref()).to_vec(), unhex(v["nonce_slots"][r].as_str().unwrap()));
    }
    assert_eq!(eip712::domain_separator().to_vec(), field("domain_separator"));
    assert_eq!(eip712::hash_order(&order).unwrap().to_vec(), field("struct_hash"));
    assert_eq!(order.digest().unwrap().0.to_vec(), field("digest"));
    let client = Client::new();
    assert_eq!(client.address().to_vec(), field("owner"));
    let signed = client.sign(&order).unwrap();
    assert_eq!(signed.signature.bytes.as_slice(), field("signature").as_slice(), "RFC 6979 signatures agree byte for byte");

    let verifier = client.verifier();
    let msg = order.signing_bytes().unwrap();
    verifier.verify(&msg, &signed.signature).unwrap();
    let sig = |bytes: Vec<u8>| SignatureBytes { scheme: SchemeId::EcdsaSecp256k1Keccak256Prehashed, bytes: Bytes(bytes) };
    // The high-s twin of the same signature: (r, n - s, v flipped).
    let n = unhex("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");
    let mut twin = signed.signature.bytes.as_slice().to_vec();
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let d = n[i] as i16 - twin[32 + i] as i16 - borrow;
        twin[32 + i] = d.rem_euclid(256) as u8;
        borrow = (d < 0) as i16;
    }
    twin[64] ^= 1;
    assert!(twin[32..64] > unhex("7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0")[..], "the twin's s is high");
    let mut bad_v = signed.signature.bytes.as_slice().to_vec();
    bad_v[64] -= 27;
    let mut other = order.clone();
    other.action_expiry_height += 1;
    let cases = [
        ("high_s_twin", verifier.verify(&msg, &sig(twin))),
        ("v_0_or_1", verifier.verify(&msg, &sig(bad_v))),
        ("ed25519_scheme", verifier.verify(&msg, &SignatureBytes { scheme: SchemeId::Ed25519Pure, bytes: signed.signature.bytes.clone() })),
        ("other_owner", Eip712OrderVerifier { owner: [0x42; 20] }.verify(&msg, &signed.signature)),
        ("changed_order", verifier.verify(&other.signing_bytes().unwrap(), &signed.signature)),
    ];
    for (name, out) in cases {
        assert_eq!(out.unwrap_err().code, ErrorCode::InvalidSignature, "{name}");
    }
    // D97: the order id the UIH root must equal, as the desk's ticketBinding
    // computes it (its test case "desk1"/"k1"), and length-prefixed.
    let id = |d: &str, k: &str| hex(&OrderTicket { desk: d.into(), client_order_id: k.into() }.order_id().0);
    assert_eq!(id("desk1", "k1"), "67456e30a80401b9b6a00a06869cf38750bb96f82e3f5b25f756af2a207adf98");
    assert_eq!(id("desk1k", "1"), "4e9ed5023b2070ca4974c85e57dcbb260e4d3c3041238dd6b747cf017250d53e");
    record("d81-order", json!({"digest": v["digest"], "owner": v["owner"], "refused": ["high_s_twin", "v_0_or_1", "ed25519_scheme", "other_owner", "changed_order"]}));
}

/// O01.01: verify the order once, disconnect the client, run all three
/// roles; one order signature, zero later client calls, digests that match
/// an independent computation, and no session involving the client.
#[test]
fn one_order_signature_then_three_roles_sign_with_the_client_disconnected() {
    let client = Client::new();
    let auth = authorities(1);
    let payloads = test_payloads(1, "o01.01");
    let order = order(&auth, &payloads, "op-o01-01");
    let signed = client.sign(&order).unwrap();
    // Verified once, independently, before the client goes away: k256
    // recovers the owner from Keccak-256 of the EIP-712 bytes, hashed here.
    let bytes = order.signing_bytes().unwrap();
    assert_eq!(bytes.len(), 66);
    assert_eq!(&bytes[..2], b"\x19\x01");
    assert_eq!(recover_owner(&keccak(&bytes), signed.signature.bytes.as_slice()), Some(client.address()));
    assert_eq!(order.digest().unwrap().0, keccak(&bytes));
    client.disconnect();

    for (n, role) in ExecutorRole::ALL.into_iter().enumerate() {
        let rig = Rig::new(role, 1, &client, 100 * n as u64);
        let vs = rig.validators();
        let p = payloads.get(role);
        assert_eq!(order.actions[n].payload_digest, independent_hash("oic-cosign/executor-payload/v1", p));
        let done =
            rig.coordinator().sign(&SigningSessionId::unchecked(format!("o01-01-{n}")), role, &signed, p, payloads.native(role), &links(&vs, &[0, 1, 2]), relay(role)).unwrap();
        let b = auth.binding(role);
        assert!(verify_independently(role, &b.key.public_key, p, &done.signature));
        assert_eq!(done.participants, vec![pid("val-a"), pid("val-b"), pid("val-c")]);
        assert!(vs.iter().all(|v| v.open_sessions() == 0), "no session left open");
        record(
            "o01.01-role",
            json!({"role": role_name(role), "participants": names(&[0, 1, 2]), "key_fingerprint": hex(&b.key_fingerprint().0),
                   "payload_digest": hex(&order.actions[n].payload_digest.0), "messages": done.messages, "verified": true, "ledgers": rig.ledger_state()}),
        );
    }
    assert_eq!(client.signatures.load(Ordering::SeqCst), 1, "exactly one user signature");
    assert_eq!(client.calls_after_disconnect.load(Ordering::SeqCst), 0, "no client call after the order");
    record(
        "o01.01-order",
        json!({"order_digest": hex(&order.digest().unwrap().0), "eip712_preimage": hex(&bytes), "owner": hex(&client.address()), "user_signatures": 1, "client_calls_after_disconnect": 0}),
    );
}

/// O01.01: a client party in the session, an order under another mandate
/// or wallet revision, a UIH root that is not the ticket's order id (D97),
/// and a changed order are refused before any ledger write, even when the
/// user signed them.
#[test]
fn a_client_party_or_a_changed_mandate_or_revision_is_refused_before_signing() {
    let client = Client::new();
    let auth = authorities(1);
    let payloads = test_payloads(1, "o01.01-refusals");
    let base = order(&auth, &payloads, "op-o01-01r");
    let mut other_mandate = base.clone();
    other_mandate.mandate = sha256(b"another mandate");
    let mut other_revision = base.clone();
    other_revision.wallet_revision += 1;
    // D97: the UIH root is the ticket's order id. An order naming another
    // root, and an order presented under another client order key.
    let mut other_uih = base.clone();
    other_uih.uih_root = sha256(b"another UIH root");
    let signed = [client.sign(&base).unwrap(), client.sign(&other_mandate).unwrap(), client.sign(&other_revision).unwrap(), client.sign(&other_uih).unwrap()];
    let mut other_ticket = signed[0].clone();
    other_ticket.ticket.client_order_id.push_str("-other");
    client.disconnect();
    let mut tampered = signed[0].clone();
    tampered.order.uih_root = sha256(b"swapped UIH root");

    let role = ExecutorRole::SolanaExecution;
    let rig = Rig::new(role, 1, &client, 7);
    let vs = rig.validators();
    let p = payloads.get(role);
    let coordinator = rig.coordinator();
    let cases: [(&str, &SignedOrder, ExecutorAbort); 5] = [
        ("mandate", &signed[1], ExecutorAbort::OrderDiffers(OrderField::Mandate)),
        ("wallet_revision", &signed[2], ExecutorAbort::OrderDiffers(OrderField::WalletRevision)),
        ("uih_root", &signed[3], ExecutorAbort::OrderDiffers(OrderField::UihRoot)),
        ("other_ticket", &other_ticket, ExecutorAbort::OrderDiffers(OrderField::UihRoot)),
        ("tampered_after_signing", &tampered, ExecutorAbort::OrderSignature(OicError::invalid_signature("order signature: not the enrolled owner"))),
    ];
    for (name, o, want) in cases {
        let err = coordinator.sign(&SigningSessionId::unchecked(format!("o01-01r-{name}")), role, o, p, payloads.native(role), &links(&vs, &[0, 1, 2]), relay(role)).unwrap_err();
        assert_eq!(err.abort, want, "{name}");
        assert!(err.opened.is_empty() && err.abort.before_claim(), "{name}");
        // Each validator refuses on its own too.
        let req = ExecutorRequest {
            session_id: SigningSessionId::unchecked(name),
            role,
            order: o,
            payload: p,
            native: payloads.native(role),
            participants: vec![pid("val-a"), pid("val-b"), pid("val-c")],
        };
        assert_eq!(vs[0].open(&req).unwrap_err(), want, "{name}");
        record("o01.01-refusal", json!({"case": name, "abort": format!("{:?}", err.abort), "opened": 0}));
    }
    // The client cannot be added as a party.
    let user = ParticipantId::unchecked(format!("sw-user:{}", hex(&root().0 .0)));
    let client_party = Unchecked { participant: user.clone(), provider: rig.providers[3].as_ref(), ledger: &rig.ledgers[3], claims: auth.digest(role) };
    let with_user: Vec<&dyn ExecutorLink> = vec![&vs[0], &vs[1], &client_party];
    let err = coordinator.sign(&SigningSessionId::unchecked("o01-01r-user"), role, &signed[0], p, payloads.native(role), &with_user, relay(role)).unwrap_err();
    assert_eq!(err.abort, ExecutorAbort::NotMember(user));
    assert!(err.opened.is_empty());
    assert_eq!(rig.ledger_state(), vec![(0, 0, 0); 4], "nothing reached any ledger");
    assert_eq!(client.calls_after_disconnect.load(Ordering::SeqCst), 0);
}

/// O01.02: the three executor keys are distinct, and every substitution
/// of another role's key, a C6 key, a consensus or recovery key, a shared
/// key id or a key allowed on several networks is refused before any
/// session can open.
#[test]
fn the_three_authorities_are_separate_and_every_substitution_is_refused() {
    let bindings: Vec<ExecutorBinding> = ExecutorRole::ALL.iter().map(|r| binding(*r, 1)).collect();
    let keys: Vec<&[u8]> = bindings.iter().map(|b| b.key.public_key.bytes.as_slice()).collect();
    assert!(keys[0] != keys[1] && keys[0] != keys[2] && keys[1] != keys[2], "three distinct public keys");
    for b in &bindings {
        assert!(protected().iter().all(|p| p.public_key.bytes.as_slice() != b.key.public_key.bytes.as_slice()));
        record(
            "o01.02-descriptor",
            json!({"role": role_name(b.role), "key_id": b.key.key_id.as_str(), "epoch": b.key.key_epoch.0,
            "fingerprint": hex(&b.key_fingerprint().0), "membership": hex(&b.membership_digest().unwrap().0), "network": b.key.networks[0].as_str()}),
        );
    }
    let build = |bs: Vec<ExecutorBinding>| ExecutorAuthorities::new(mandate(), bs, &protected(), AuthorityPolicy::REHEARSAL).err();
    assert!(build(bindings.clone()).is_none(), "the approved bindings pass");

    let mut matrix = Vec::new();
    for (i, role) in ExecutorRole::ALL.into_iter().enumerate() {
        let mut subs: Vec<(String, PublicKey, Option<KeyId>)> = Vec::new();
        for (j, other) in ExecutorRole::ALL.into_iter().enumerate().filter(|(j, _)| *j != i) {
            subs.push((format!("{}-key", role_name(other)), bindings[j].key.public_key.clone(), None));
            subs.push((format!("{}-key-id", role_name(other)), bindings[i].key.public_key.clone(), Some(bindings[j].key.key_id.clone())));
        }
        for p in protected() {
            subs.push((format!("{:?}:{}", p.key_use, p.key_id), p.public_key.clone(), None));
            subs.push((format!("{:?}:{}-id", p.key_use, p.key_id), bindings[i].key.public_key.clone(), Some(p.key_id.clone())));
        }
        for (name, pk, id) in subs {
            let mut bs = bindings.clone();
            bs[i].key.public_key = pk;
            if let Some(id) = id {
                bs[i].key.key_id = id;
            }
            let refusal = build(bs).unwrap_or_else(|| panic!("{} accepted {name}", role_name(role)));
            assert!(
                matches!(refusal, AuthorityRefusal::SharedKey { role: r, other } if r == role || other == KeyUse::Executor(role)) || refusal == AuthorityRefusal::WrongScheme(role),
                "{} {name}: {refusal:?}",
                role_name(role)
            );
            matrix.push(json!({"role": role_name(role), "substituted": name, "refusal": format!("{refusal:?}"), "sessions_opened": 0}));
        }
        // Blanket delegation: a key allowed on no network or on two.
        for networks in [vec![], vec![network(role), NetworkId::unchecked("any-other-network")]] {
            let mut bs = bindings.clone();
            bs[i].key.networks = networks;
            assert_eq!(build(bs), Some(AuthorityRefusal::BlanketNetwork(role)));
        }
        // A roster that is not three of four distinct members.
        for edit in [
            |k: &mut KeyDescriptor| k.threshold = 2,
            |k: &mut KeyDescriptor| k.participants[3] = k.participants[0].clone(),
            |k: &mut KeyDescriptor| {
                k.participants.pop();
            },
        ] {
            let mut bs = bindings.clone();
            edit(&mut bs[i].key);
            assert_eq!(build(bs), Some(AuthorityRefusal::Roster(role)));
        }
    }
    let mut bs = bindings.clone();
    bs[1].wallet_revision += 1;
    assert_eq!(build(bs), Some(AuthorityRefusal::Wallet(ExecutorRole::EvmExecution)));
    assert_eq!(build(bindings[..2].to_vec()), Some(AuthorityRefusal::MissingRole(ExecutorRole::SolanaExecution)));
    record("o01.02-matrix", json!(matrix));
    assert_eq!(matrix.len(), 3 * (4 + 2 * protected().len()));
}

/// O01.02 at session level: a payload for another role's key is refused
/// by the coordinator and by each validator before any ledger write.
#[test]
fn a_payload_for_another_roles_key_opens_no_session() {
    let client = Client::new();
    let auth = authorities(1);
    let payloads = test_payloads(1, "o01.02-cross");
    let signed = client.sign(&order(&auth, &payloads, "op-o01-02")).unwrap();
    client.disconnect();
    let rig = Rig::new(ExecutorRole::Invocation, 1, &client, 11);
    let vs = rig.validators();
    // The Solana payload, signed by the user for the Solana role, presented to the invocation key.
    let mut cross = payloads.get(ExecutorRole::SolanaExecution).clone();
    let err =
        rig.coordinator().sign(&SigningSessionId::unchecked("o01-02-cross"), ExecutorRole::Invocation, &signed, &cross, None, &links(&vs, &[0, 1, 2]), &FrostRelay).unwrap_err();
    assert_eq!(err.abort, ExecutorAbort::OrderDiffers(OrderField::Action(ExecutorRole::Invocation)));
    cross.required_key_id = key_id(ExecutorRole::Invocation);
    let req = ExecutorRequest {
        session_id: SigningSessionId::unchecked("x"),
        role: ExecutorRole::Invocation,
        order: &signed,
        payload: &cross,
        native: None,
        participants: vec![pid("val-a"), pid("val-b"), pid("val-c")],
    };
    assert_eq!(vs[1].open(&req).unwrap_err(), ExecutorAbort::OrderDiffers(OrderField::Action(ExecutorRole::Invocation)));
    assert_eq!(rig.ledger_state(), vec![(0, 0, 0); 4]);
}

/// O01.03: the coordinator completes without a user share or callback and
/// leaves no session open; an injected session id and a provider abort
/// each stop it with a typed outcome, abort every opened session and keep
/// the nonce claims.
#[test]
fn the_coordinator_completes_without_a_user_and_stops_on_a_mismatch_or_a_provider_abort() {
    let client = Client::new();
    let auth = authorities(1);
    for (n, role) in [ExecutorRole::SolanaExecution, ExecutorRole::EvmExecution].into_iter().enumerate() {
        let payloads = test_payloads(1, &format!("o01.03-{n}"));
        let signed = client.sign(&order(&auth, &payloads, &format!("op-o01-03-{n}"))).unwrap();
        let rig = Rig::new(role, 1, &client, 300 + 10 * n as u64);
        let vs = rig.validators();
        let p = payloads.get(role);
        let coordinator = rig.coordinator();

        // Injected session id on val-b's outgoing messages.
        let mut renamed = Faulty::new(&vs[1]);
        renamed.on_send = Box::new(|m: &mut PeerMessage| m.session_id = SigningSessionId::unchecked("someone-elses-session"));
        let set: Vec<&dyn ExecutorLink> = vec![&vs[0], &renamed, &vs[2]];
        let err = coordinator.sign(&SigningSessionId::unchecked(format!("o01-03-mismatch-{n}")), role, &signed, p, payloads.native(role), &set, relay(role)).unwrap_err();
        assert!(matches!(&err.abort, ExecutorAbort::SessionMismatch { got, .. } if got.as_str() == "someone-elses-session"), "{:?}", err.abort);
        assert_eq!(err.opened.len(), 3);
        assert!(vs.iter().all(|v| v.open_sessions() == 0), "every opened session aborted");
        assert_eq!(rig.consumed(), 0, "no share left any validator");
        let claims_after_mismatch = rig.claims();
        assert_eq!(claims_after_mismatch, role.spends_native_nonce() as usize * 3, "the claims stay");
        record(
            "o01.03-outcome",
            json!({"role": role_name(role), "case": "session_mismatch", "abort": format!("{:?}", err.abort), "opened": err.opened, "ledgers": rig.ledger_state()}),
        );

        // A provider abort at val-c: its backend drops the session mid-protocol.
        let mut dropped = Faulty::new(&vs[2]);
        let provider = rig.providers[2].as_ref();
        let session = SigningSessionId::unchecked(format!("o01-03-abort-{n}"));
        let s2 = session.clone();
        dropped.before_advance = Box::new(move |_m: &PeerMessage| {
            let _ = provider.abort_session(&s2, "injected provider abort");
        });
        let set: Vec<&dyn ExecutorLink> = vec![&vs[0], &vs[1], &dropped];
        let err = coordinator.sign(&session, role, &signed, p, payloads.native(role), &set, relay(role)).unwrap_err();
        assert!(matches!(&err.abort, ExecutorAbort::Provider { participant, .. } | ExecutorAbort::Aborted { participant, .. } if *participant == pid("val-c")), "{:?}", err.abort);
        assert!(vs.iter().all(|v| v.open_sessions() == 0));
        assert_eq!(rig.consumed(), 0);
        record(
            "o01.03-outcome",
            json!({"role": role_name(role), "case": "provider_abort", "abort": format!("{:?}", err.abort), "opened": err.opened, "ledgers": rig.ledger_state()}),
        );

        // A clean retry under the same claims completes.
        let done = coordinator.sign(&SigningSessionId::unchecked(format!("o01-03-ok-{n}")), role, &signed, p, payloads.native(role), &links(&vs, &[0, 1, 2]), relay(role)).unwrap();
        assert!(verify_independently(role, &auth.binding(role).key.public_key, p, &done.signature));
        assert!(vs.iter().all(|v| v.open_sessions() == 0));
        assert!(done.participants.iter().all(|q| q.as_str().starts_with("val-")), "validators only");
        assert_eq!(rig.consumed(), 3, "one consumed record per signer");
        record(
            "o01.03-outcome",
            json!({"role": role_name(role), "case": "complete", "participants": done.participants, "user_callbacks": 0, "open_sessions": 0, "ledgers": rig.ledger_state()}),
        );
    }
    assert_eq!(client.signatures.load(Ordering::SeqCst), 2);
}

/// Finding 2 of the O01 review: only a FROST session has a coordinator
/// step. On a cggmp24 (EVM) session a message from the coordinator's id is
/// refused, and on every session a validator refuses a message addressed
/// to another party; either refusal aborts the session with no share.
/// The coordinator refuses a validator that sends under another id.
#[test]
fn a_forged_coordinator_message_or_a_message_for_another_party_is_refused() {
    let client = Client::new();
    let auth = authorities(1);
    let payloads = test_payloads(1, "o01.forged");
    let signed = client.sign(&order(&auth, &payloads, "op-o01-forged")).unwrap();
    client.disconnect();
    let parts = vec![pid("val-a"), pid("val-b"), pid("val-c")];
    for (n, role) in [ExecutorRole::EvmExecution, ExecutorRole::SolanaExecution].into_iter().enumerate() {
        let rig = Rig::new(role, 1, &client, 900 + 10 * n as u64);
        let vs = rig.validators();
        let p = payloads.get(role);
        // val-a and val-b open a session; val-b's first message is the template.
        let open = |name: &str| {
            let req = ExecutorRequest {
                session_id: SigningSessionId::unchecked(format!("{name}-{}", role_name(role))),
                role,
                order: &signed,
                payload: p,
                native: payloads.native(role),
                participants: parts.clone(),
            };
            vs[0].open(&req).unwrap();
            let ProtocolStep::Send(msgs) = vs[1].open(&req).unwrap() else { panic!("val-b sends first") };
            vs[1].abort(&req.session_id);
            (req.session_id, msgs.into_iter().next().unwrap())
        };
        type Forgery = (&'static str, fn(&mut PeerMessage), ExecutorAbort);
        let mut cases: Vec<Forgery> = vec![("to_another_party", |m: &mut PeerMessage| m.to = Some(pid("val-c")), ExecutorAbort::UnexpectedParticipant(pid("val-c")))];
        if !role.has_relay() {
            cases.push((
                "from_coordinator",
                |m: &mut PeerMessage| m.from = ParticipantId::unchecked(COORDINATOR),
                ExecutorAbort::UnexpectedParticipant(ParticipantId::unchecked(COORDINATOR)),
            ));
        }
        for (name, forge, want) in cases {
            let (session, mut m) = open(name);
            forge(&mut m);
            assert_eq!(vs[0].advance(&session, &m).unwrap_err(), want, "{} {name}", role_name(role));
            assert_eq!(vs[0].open_sessions(), 0, "{name}: the session is aborted");
            record("o01-forged", json!({"role": role_name(role), "case": name, "refusal": format!("{want:?}")}));
        }
        // The unchanged message is accepted, so the refusals above are the forgery's.
        let (session, m) = open("control");
        assert!(vs[0].advance(&session, &m).is_ok());
        vs[0].abort(&session);
        assert_eq!(rig.consumed(), 0, "no share left any validator");

        // A validator that sends as the coordinator is refused by the coordinator.
        let mut forger = Faulty::new(&vs[1]);
        forger.on_send = Box::new(|m: &mut PeerMessage| m.from = ParticipantId::unchecked(COORDINATOR));
        let set: Vec<&dyn ExecutorLink> = vec![&vs[0], &forger, &vs[2]];
        let err = rig.coordinator().sign(&SigningSessionId::unchecked(format!("o01-forged-{n}")), role, &signed, p, payloads.native(role), &set, relay(role)).unwrap_err();
        assert_eq!(err.abort, ExecutorAbort::UnexpectedParticipant(ParticipantId::unchecked(COORDINATOR)));
        assert_eq!(err.party, Some(pid("val-b")));
        assert!(vs.iter().all(|v| v.open_sessions() == 0));
        assert_eq!(rig.consumed(), 0);
    }
}
