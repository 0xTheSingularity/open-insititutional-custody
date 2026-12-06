//! cggmp24 2-of-3 threshold ECDSA provider: key ceremony, signing for every
//! pair, sealed shares, and the refusals the crate docs promise.
//!
//! One key ceremony runs per test binary (`fixture`); every test loads its
//! sealed shares into fresh provider instances.

use k256::ecdsa::signature::hazmat::PrehashVerifier;
use k256::ecdsa::{RecoveryId, Signature as EcdsaSignature, VerifyingKey};
use oic_canonical_encoding::sha256;
use oic_crypto_provider::*;
use oic_crypto_provider_cggmp24_secp256k1::*;
use oic_domain_types::*;
use oic_one_time_state_ledger::{InMemoryLedger, OP_CONSUME};
use rand::rngs::StdRng;
use rand::SeedableRng;
use std::collections::{BTreeMap, VecDeque};
use std::sync::OnceLock;

const NAMES: [&str; 3] = ["alice", "bob", "carol"];

fn pid(s: &str) -> ParticipantId {
    ParticipantId::unchecked(s)
}

fn key() -> KeyId {
    KeyId::unchecked("evm-key-1")
}

fn sid(s: &str) -> SigningSessionId {
    SigningSessionId::unchecked(s)
}

fn sealing(i: usize) -> [u8; 32] {
    [0x30 + i as u8; 32]
}

fn provider(i: usize) -> Cggmp24Secp256k1Provider {
    Cggmp24Secp256k1Provider::new(pid(NAMES[i]), sealing(i), Box::new(StdRng::seed_from_u64(7000 + i as u64)))
}

fn ceremony(epoch: u64) -> KeygenCeremony {
    KeygenCeremony {
        key_id: key(),
        key_epoch: Epoch(epoch),
        institution_id: InstitutionId::unchecked("inst"),
        environment_id: EnvironmentId::unchecked("dev"),
        participants: NAMES.iter().map(|n| pid(n)).collect(),
        threshold: 2,
        networks: vec![NetworkId::unchecked("evm-devsim")],
        recovery_profile: "dkg".into(),
    }
}

fn primes() -> Vec<Primes> {
    serde_json::from_str(include_str!("fixtures/primes-128.json")).expect("prime fixture")
}

/// The one key ceremony of this test binary.
fn fixture() -> &'static DistributedKeyResult {
    static DKG: OnceLock<DistributedKeyResult> = OnceLock::new();
    DKG.get_or_init(|| {
        let ps: Vec<_> = (0..3).map(provider).collect();
        let refs: Vec<&Cggmp24Secp256k1Provider> = ps.iter().collect();
        run_dkg(&refs, &ceremony(1), primes()).expect("key ceremony")
    })
}

/// Fresh instances with the fixture's shares loaded.
fn loaded() -> Vec<Cggmp24Secp256k1Provider> {
    let dkg = fixture();
    (0..3)
        .map(|i| {
            let p = provider(i);
            p.load_share(&dkg.descriptor, &pid(NAMES[i]), &dkg.sealed_shares[i].1).expect("load share");
            p
        })
        .collect()
}

fn digest(tag: &str) -> [u8; 32] {
    sha256(tag.as_bytes()).0
}

fn payload(d: [u8; 32]) -> NativeSigningPayload {
    NativeSigningPayload {
        payload_index: 0,
        scheme_id: SchemeId::EcdsaSecp256k1Keccak256Prehashed,
        message_or_digest: Bytes(d.to_vec()),
        required_key_id: key(),
        native_signing_context: "evm-eip1559".into(),
    }
}

/// What a signing run produced.
struct Run {
    shares: BTreeMap<ParticipantId, Bytes>,
    aborted: Vec<String>,
}

/// Start a session on each `signers` instance with its own payload and
/// route every message (broadcasts to the other signers, p2p to `to`)
/// until nothing is left to deliver.
fn run_session(ps: &[&Cggmp24Secp256k1Provider], ledgers: &[&InMemoryLedger], session: &str, payloads: &[NativeSigningPayload]) -> Run {
    let set: Vec<ParticipantId> = ps.iter().map(|p| p.participant().clone()).collect();
    let mut queue = VecDeque::new();
    let mut run = Run { shares: BTreeMap::new(), aborted: Vec::new() };
    let absorb = |who: &ParticipantId, step: ProtocolStep, queue: &mut VecDeque<PeerMessage>, run: &mut Run| match step {
        ProtocolStep::Send(m) => queue.extend(m),
        ProtocolStep::Waiting => {}
        ProtocolStep::Share(b) => {
            run.shares.insert(who.clone(), b);
        }
        ProtocolStep::Aborted(r) => run.aborted.push(r),
        ProtocolStep::Complete(_) => panic!("cggmp24 never completes alone"),
    };
    for (i, p) in ps.iter().enumerate() {
        let step = p.start_signing_session(&sid(session), &payloads[i].required_key_id, &payloads[i], &set, ledgers[i], Epoch(1)).expect("start");
        absorb(p.participant(), step, &mut queue, &mut run);
    }
    while let Some(m) = queue.pop_front() {
        for (i, p) in ps.iter().enumerate().filter(|(_, p)| *p.participant() != m.from && m.to.as_ref().is_none_or(|to| to == p.participant())) {
            match p.advance_protocol(&sid(session), &m, ledgers[i]) {
                Ok(step) => absorb(p.participant(), step, &mut queue, &mut run),
                Err(e) => run.aborted.push(format!("{}: {:?} {}", p.participant(), e.code, e.detail)),
            }
        }
    }
    run
}

/// Independent check with k256: low-s, valid, and the recovery id recovers the key.
fn verify_k256(public_key: &PublicKey, d: &[u8; 32], sig: &SignatureBytes) {
    let vk = VerifyingKey::from_sec1_bytes(public_key.bytes.as_slice()).unwrap();
    let b = sig.bytes.as_slice();
    assert_eq!(b.len(), 65);
    let s = EcdsaSignature::from_slice(&b[..64]).unwrap();
    assert!(s.normalize_s().is_none(), "s must be low");
    vk.verify_prehash(d, &s).expect("k256 accepts the threshold signature");
    let recovered = VerifyingKey::recover_from_prehash(d, &s, RecoveryId::from_byte(b[64]).unwrap()).unwrap();
    assert_eq!(recovered, vk);
}

#[test]
fn two_of_three_signs_for_every_pair() {
    let dkg = fixture();
    let d0 = &dkg.descriptor;
    assert_eq!(d0.backend_id, BACKEND_ID);
    assert_eq!(d0.scheme, SchemeId::EcdsaSecp256k1Keccak256Prehashed);
    assert_eq!(d0.public_key.bytes.len(), 33, "compressed SEC1");
    assert_eq!(d0.threshold, 2);
    assert_eq!(dkg.sealed_shares.iter().map(|(p, _)| p.clone()).collect::<Vec<_>>(), d0.participants);

    let ps = loaded();
    for (n, pair) in [[0usize, 1], [1, 2], [0, 2], [2, 0]].iter().enumerate() {
        let ledgers = [InMemoryLedger::new(), InMemoryLedger::new()];
        let signers: Vec<&Cggmp24Secp256k1Provider> = pair.iter().map(|i| &ps[*i]).collect();
        let d = digest(&format!("tx-{n}"));
        let session = format!("sess-{n}");
        let run = run_session(&signers, &[&ledgers[0], &ledgers[1]], &session, &[payload(d), payload(d)]);
        assert!(run.aborted.is_empty(), "{pair:?}: {:?}", run.aborted);
        assert_eq!(run.shares.len(), 2, "{pair:?}");
        for (k, p) in signers.iter().enumerate() {
            let rec = ledgers[k].get(&p.session_record_id(&sid(&session)).unwrap()).unwrap().unwrap();
            assert!(rec.consumed && rec.bound_message_hash == Some(sha256(&d)), "{pair:?}: record consumed for the digest");
        }
        let shares: Vec<(ParticipantId, Bytes)> = run.shares.into_iter().collect();
        let sig = signers[1].aggregate(&sid(&session), &shares).expect("aggregate");
        verify_k256(&d0.public_key, &d, &sig);
        signers[0].verify_result(&d0.public_key, &payload(d), &sig).unwrap();
        // A different digest does not verify under the same signature.
        assert_eq!(signers[0].verify_result(&d0.public_key, &payload(digest("other")), &sig).unwrap_err().code, ErrorCode::InvalidSignature);
    }
}

#[test]
fn sealed_shares_bind_participant_and_sealing_key() {
    let dkg = fixture();
    let d = &dkg.descriptor;
    // Bob's sealed share does not open at Alice's instance or under another key.
    let alice = provider(0);
    assert_eq!(alice.load_share(d, &pid("alice"), &dkg.sealed_shares[1].1).unwrap_err().code, ErrorCode::InvalidSignature);
    assert_eq!(alice.load_share(d, &pid("bob"), &dkg.sealed_shares[1].1).unwrap_err().code, ErrorCode::ScopeMismatch);
    let stranger = Cggmp24Secp256k1Provider::new(pid("alice"), [0xee; 32], Box::new(StdRng::seed_from_u64(1)));
    assert!(stranger.load_share(d, &pid("alice"), &dkg.sealed_shares[0].1).is_err());
    // A descriptor with another public key or threshold is refused.
    let mut wrong = d.clone();
    wrong.public_key.bytes.0[5] ^= 1;
    assert_eq!(alice.load_share(&wrong, &pid("alice"), &dkg.sealed_shares[0].1).unwrap_err().code, ErrorCode::ScopeMismatch);
    // No trusted dealer.
    assert_eq!(alice.generate_distributed_key(&ceremony(9)).unwrap_err().code, ErrorCode::UnsupportedCapability);
    let caps = alice.capabilities();
    assert!(caps.security_note.starts_with("NOT AUDITED; NEVER USE WITH REAL FUNDS"));
    assert_eq!(caps.share_producing_round, wire::ROUND_3);
    assert!(!caps.supports_refresh && !caps.supports_recover_or_replace);
}

#[test]
fn signing_set_must_be_exactly_the_threshold_of_members() {
    let ps = loaded();
    let ledger = InMemoryLedger::new();
    let d = payload(digest("x"));
    let all: Vec<ParticipantId> = NAMES.iter().map(|n| pid(n)).collect();
    let e = ps[0].start_signing_session(&sid("s3"), &key(), &d, &all, &ledger, Epoch(1)).unwrap_err();
    assert_eq!(e.code, ErrorCode::InvalidRequest, "{}", e.detail);
    let e = ps[0].start_signing_session(&sid("s1"), &key(), &d, &all[..1], &ledger, Epoch(1)).unwrap_err();
    assert_eq!(e.code, ErrorCode::InvalidRequest);
    let e = ps[0].start_signing_session(&sid("so"), &key(), &d, &[pid("alice"), pid("mallory")], &ledger, Epoch(1)).unwrap_err();
    assert_eq!(e.code, ErrorCode::ScopeMismatch);
    let e = ps[0].start_signing_session(&sid("sn"), &key(), &d, &[pid("bob"), pid("carol")], &ledger, Epoch(1)).unwrap_err();
    assert_eq!(e.code, ErrorCode::ScopeMismatch);
    let mut short = d.clone();
    short.message_or_digest = Bytes(vec![1; 31]);
    assert_eq!(ps[0].start_signing_session(&sid("sd"), &key(), &short, &all[..2], &ledger, Epoch(1)).unwrap_err().code, ErrorCode::InvalidRequest);
    assert!(ledger.snapshot().is_empty(), "nothing allocated for refused sessions");
}

#[test]
fn signers_given_different_digests_produce_no_signature() {
    let ps = loaded();
    let ledgers = [InMemoryLedger::new(), InMemoryLedger::new()];
    let run = run_session(&[&ps[0], &ps[1]], &[&ledgers[0], &ledgers[1]], "split", &[payload(digest("pay alice")), payload(digest("pay mallory"))]);
    assert!(run.shares.is_empty(), "no partial signature leaves either signer");
    assert!(!run.aborted.is_empty());
    // The execution id binds the digest, so the very first proofs fail and
    // neither one-time record is ever consumed.
    for (k, p) in [&ps[0], &ps[1]].iter().enumerate() {
        let rec = ledgers[k].get(&p.session_record_id(&sid("split")).unwrap()).unwrap().unwrap();
        assert!(!rec.consumed);
    }
}

#[test]
fn a_session_signs_once_and_aggregation_rejects_a_bad_partial() {
    let ps = loaded();
    let ledgers = [InMemoryLedger::new(), InMemoryLedger::new()];
    let d = digest("once");
    let run = run_session(&[&ps[0], &ps[2]], &[&ledgers[0], &ledgers[1]], "once", &[payload(d), payload(d)]);
    assert_eq!(run.shares.len(), 2);
    let good: Vec<(ParticipantId, Bytes)> = run.shares.into_iter().collect();

    // A round-4 message cannot be fed; a released session answers Aborted.
    let probe = PeerMessage {
        session_id: sid("once"),
        key_id: key(),
        key_epoch: Epoch(1),
        from: pid("carol"),
        from_generation: Epoch(1),
        to: None,
        round: wire::ROUND_4,
        sequence: 1000,
        protocol_version: PROTOCOL_VERSION.into(),
        payload: Bytes(b"{}".to_vec()),
    };
    assert!(matches!(ps[0].advance_protocol(&sid("once"), &probe, &ledgers[0]).unwrap(), ProtocolStep::Aborted(_)));

    // Carol's partial altered by one bit: no signature, and the session is spent.
    let mut bad = good.clone();
    let carol = bad.iter_mut().find(|(p, _)| p.as_str() == "carol").unwrap();
    carol.1 .0[31] ^= 1;
    assert_eq!(ps[0].aggregate(&sid("once"), &bad).unwrap_err().code, ErrorCode::InvalidSignature);
    assert_eq!(ps[0].aggregate(&sid("once"), &good).unwrap_err().code, ErrorCode::InvalidRequest);
    // Carol still holds her run and combines the honest shares.
    let sig = ps[2].aggregate(&sid("once"), &good).unwrap();
    verify_k256(&fixture().descriptor.public_key, &d, &sig);
    // A session aggregates at most once.
    assert_eq!(ps[2].aggregate(&sid("once"), &good).unwrap_err().code, ErrorCode::InvalidRequest);
}

#[test]
fn failing_consume_aborts_before_any_partial_signature() {
    let ps = loaded();
    let failing = InMemoryLedger::new().with_fault_hook(Box::new(|op, _| if op == OP_CONSUME { Err(OicError::internal("disk full")) } else { Ok(()) }));
    let ok = InMemoryLedger::new();
    let d = digest("consume");
    let run = run_session(&[&ps[1], &ps[2]], &[&failing, &ok], "consume", &[payload(d), payload(d)]);
    assert!(!run.shares.contains_key(&pid("bob")), "bob never computes a partial without a consumed record");
    assert!(run.aborted.iter().any(|r| r.contains("bob") && r.contains("disk full")), "{:?}", run.aborted);
    // The session stays dead for later messages.
    let rec = failing.get(&ps[1].session_record_id(&sid("consume")).unwrap()).unwrap().unwrap();
    assert!(!rec.consumed);
}

#[test]
fn at_most_max_live_sessions_hold_a_protocol_thread() {
    let ps = loaded();
    let ledger = InMemoryLedger::new();
    let set = [pid("alice"), pid("bob")];
    for k in 0..=MAX_LIVE_SESSIONS {
        let step = ps[0].start_signing_session(&sid(&format!("live-{k}")), &key(), &payload(digest("live")), &set, &ledger, Epoch(1)).unwrap();
        assert!(matches!(step, ProtocolStep::Send(_)));
    }
    // The oldest running session was aborted to stay within the bound; the newest still runs.
    let probe = |session: &str| PeerMessage {
        session_id: sid(session),
        key_id: key(),
        key_epoch: Epoch(1),
        from: pid("bob"),
        from_generation: Epoch(1),
        to: None,
        round: wire::ROUND_1A,
        sequence: 1,
        protocol_version: PROTOCOL_VERSION.into(),
        payload: Bytes(b"{}".to_vec()),
    };
    assert!(matches!(ps[0].advance_protocol(&sid("live-0"), &probe("live-0"), &ledger).unwrap(), ProtocolStep::Aborted(r) if r.contains("evicted")));
    let newest = format!("live-{MAX_LIVE_SESSIONS}");
    assert_eq!(ps[0].advance_protocol(&sid(&newest), &probe(&newest), &ledger).unwrap_err().code, ErrorCode::InvalidRequest, "a running session only refuses the undecodable payload");
}

#[test]
fn bitcoin_sha256d_key_signs_and_stays_separate() {
    assert_eq!(
        Cggmp24Secp256k1Provider::for_scheme(SchemeId::Ed25519Pure, pid("alice"), [1; 32], Box::new(StdRng::seed_from_u64(1))).err().map(|e| e.code),
        Some(ErrorCode::UnsupportedCapability)
    );
    let btc = |i: usize| {
        Cggmp24Secp256k1Provider::for_scheme(SchemeId::EcdsaSecp256k1Sha256dPrehashed, pid(NAMES[i]), sealing(i), Box::new(StdRng::seed_from_u64(9000 + i as u64))).unwrap()
    };
    let ps: Vec<_> = (0..3).map(btc).collect();
    let refs: Vec<&Cggmp24Secp256k1Provider> = ps.iter().collect();
    let mut c = ceremony(1);
    c.key_id = KeyId::unchecked("btc-key-1");
    c.networks = vec![NetworkId::unchecked("bitcoin-regtest")];
    let dkg = run_dkg(&refs, &c, primes()).expect("bitcoin key ceremony");
    let d = &dkg.descriptor;
    assert_eq!((d.scheme, d.public_key.scheme), (SchemeId::EcdsaSecp256k1Sha256dPrehashed, SchemeId::EcdsaSecp256k1Sha256dPrehashed));
    assert_ne!(d.public_key.bytes, fixture().descriptor.public_key.bytes, "its own key, not the EVM key");
    assert_eq!(ps[0].capabilities().scheme, SchemeId::EcdsaSecp256k1Sha256dPrehashed);

    // The adapter supplies SHA-256(SHA-256(sighash preimage)).
    let digest = sha256(&sha256(b"bip143 sighash preimage").0).0;
    let btc_payload = NativeSigningPayload {
        payload_index: 0,
        scheme_id: SchemeId::EcdsaSecp256k1Sha256dPrehashed,
        message_or_digest: Bytes(digest.to_vec()),
        required_key_id: d.key_id.clone(),
        native_signing_context: "bitcoin-p2wpkh-bip143".into(),
    };
    let ledgers = [InMemoryLedger::new(), InMemoryLedger::new()];
    let run = run_session(&[&ps[1], &ps[2]], &[&ledgers[0], &ledgers[1]], "btc-1", &[btc_payload.clone(), btc_payload.clone()]);
    assert!(run.aborted.is_empty(), "{:?}", run.aborted);
    let shares: Vec<(ParticipantId, Bytes)> = run.shares.into_iter().collect();
    let sig = ps[1].aggregate(&sid("btc-1"), &shares).unwrap();
    assert_eq!(sig.scheme, SchemeId::EcdsaSecp256k1Sha256dPrehashed);
    verify_k256(&d.public_key, &digest, &sig);
    ps[0].verify_result(&d.public_key, &btc_payload, &sig).unwrap();

    // Schemes do not cross: an EVM instance refuses the Bitcoin share and
    // payload, and a Bitcoin instance refuses an EVM payload.
    let evm = provider(0);
    assert_eq!(evm.load_share(d, &pid("alice"), &dkg.sealed_shares[0].1).unwrap_err().code, ErrorCode::UnsupportedCapability);
    assert_eq!(evm.verify_result(&d.public_key, &btc_payload, &sig).unwrap_err().code, ErrorCode::UnsupportedCapability);
    let mut evm_payload = payload(digest);
    evm_payload.required_key_id = d.key_id.clone();
    let e = ps[0].start_signing_session(&sid("btc-x"), &d.key_id, &evm_payload, &[pid("alice"), pid("bob")], &InMemoryLedger::new(), Epoch(1)).unwrap_err();
    assert_eq!(e.code, ErrorCode::UnsupportedCapability);
}
