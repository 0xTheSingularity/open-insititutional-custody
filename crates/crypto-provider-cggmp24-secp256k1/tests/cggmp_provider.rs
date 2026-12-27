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
    let p = Cggmp24Secp256k1Provider::new(pid(NAMES[i]), sealing(i), Box::new(StdRng::seed_from_u64(7000 + i as u64)));
    p.set_identity_key(identity_seed(i));
    p
}

/// Seed of participant `i`'s Ed25519 identity key, which signs its round messages.
fn identity_seed(i: usize) -> [u8; 32] {
    [0x50 + i as u8; 32]
}

fn identity(i: usize) -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&identity_seed(i))
}

/// Pin every instance's identity public key at every other instance.
fn introduce(ps: &[&Cggmp24Secp256k1Provider]) {
    for a in ps {
        for b in ps {
            if a.participant() != b.participant() {
                a.set_peer_identity(b.participant(), b.identity_public_key().unwrap()).unwrap();
            }
        }
    }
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
    let ps: Vec<Cggmp24Secp256k1Provider> = (0..3)
        .map(|i| {
            let p = provider(i);
            p.load_share(&dkg.descriptor, &pid(NAMES[i]), &dkg.sealed_shares[i].1).expect("load share");
            p
        })
        .collect();
    introduce(&ps.iter().collect::<Vec<_>>());
    ps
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
    /// Errors `advance_protocol` returned, with the participant that returned them.
    errors: Vec<(ParticipantId, OicError)>,
}

/// Start a session on each `signers` instance with its own payload and
/// route every message (broadcasts to the other signers, p2p to `to`)
/// until nothing is left to deliver.
fn run_session(ps: &[&Cggmp24Secp256k1Provider], ledgers: &[&InMemoryLedger], session: &str, payloads: &[NativeSigningPayload]) -> Run {
    run_session_with(ps, ledgers, session, payloads, &|_| {})
}

/// [`run_session`] with `tamper` applied to every message before delivery,
/// to play a cheating sender or a corrupting relay.
fn run_session_with(
    ps: &[&Cggmp24Secp256k1Provider],
    ledgers: &[&InMemoryLedger],
    session: &str,
    payloads: &[NativeSigningPayload],
    tamper: &dyn Fn(&mut PeerMessage),
) -> Run {
    let set: Vec<ParticipantId> = ps.iter().map(|p| p.participant().clone()).collect();
    let mut queue = VecDeque::new();
    let mut run = Run { shares: BTreeMap::new(), aborted: Vec::new(), errors: Vec::new() };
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
    while let Some(mut m) = queue.pop_front() {
        tamper(&mut m);
        for (i, p) in ps.iter().enumerate().filter(|(_, p)| *p.participant() != m.from && m.to.as_ref().is_none_or(|to| to == p.participant())) {
            match p.advance_protocol(&sid(session), &m, ledgers[i]) {
                Ok(step) => absorb(p.participant(), step, &mut queue, &mut run),
                Err(e) => {
                    run.aborted.push(format!("{}: {:?} {}", p.participant(), e.code, e.detail));
                    run.errors.push((p.participant().clone(), e));
                }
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
    assert!(caps.supports_refresh && caps.supports_recover_or_replace, "refresh and repair: tests/refresh.rs");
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

    // Carol's signed partial altered by one bit on the way: her identity
    // signature no longer verifies, so nobody is blamed and the session
    // survives the forgery.
    let mut bad = good.clone();
    let carol = bad.iter_mut().find(|(p, _)| p.as_str() == "carol").unwrap();
    let last = carol.1 .0.len() - 1;
    carol.1 .0[last] ^= 1;
    let e = ps[0].aggregate(&sid("once"), &bad).unwrap_err();
    assert_eq!(e.code, ErrorCode::InvalidSignature, "{}", e.detail);
    assert!(e.culprits.is_empty());
    let sig = ps[0].aggregate(&sid("once"), &good).unwrap();
    verify_k256(&fixture().descriptor.public_key, &d, &sig);
    // Carol still holds her run and combines the honest shares to the same signature.
    assert_eq!(ps[2].aggregate(&sid("once"), &good).unwrap(), sig);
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
fn terminal_sessions_are_bounded() {
    let ps = loaded();
    let alice = &ps[0];
    let pair = |session: &str| {
        let ledgers = [InMemoryLedger::new(), InMemoryLedger::new()];
        let d = digest(session);
        let run = run_session(&[&ps[0], &ps[1]], &[&ledgers[0], &ledgers[1]], session, &[payload(d), payload(d)]);
        assert_eq!(run.shares.len(), 2);
        (ledgers, d, run.shares.into_iter().collect::<Vec<_>>())
    };
    // An aggregated session (no thread left) and a released one that can
    // still aggregate, both older than the flood.
    let (spent_ledgers, _, spent_shares) = pair("spent");
    alice.aggregate(&sid("spent"), &spent_shares).unwrap();
    let spent_record = alice.session_record_id(&sid("spent")).unwrap();
    let replayed = alice.session_transcript(&sid("spent")).unwrap().into_iter().find(|m| m.from != *alice.participant()).expect("a peer round message");
    let (_, released_digest, released_shares) = pair("released");

    let ledger = InMemoryLedger::new();
    let set = [pid("alice"), pid("bob")];
    alice.start_signing_session(&sid("open"), &key(), &payload(digest("open")), &set, &ledger, Epoch(1)).unwrap();
    let flood = |i: usize| {
        let id = sid(&format!("failed-{i}"));
        alice.start_signing_session(&id, &key(), &payload(digest("failed")), &set, &ledger, Epoch(1)).unwrap();
        alice.abort_session(&id, "attempt failed").unwrap();
    };
    for i in 0..MAX_TERMINAL_SESSIONS {
        flood(i);
    }
    // MAX_TERMINAL_SESSIONS + 1 sessions without a thread: nothing is dropped until the next start.
    assert_eq!(alice.session_record_id(&sid("spent")).unwrap(), spent_record);
    flood(MAX_TERMINAL_SESSIONS);
    assert_eq!(alice.session_record_id(&sid("spent")).unwrap_err().code, ErrorCode::NotFound);
    for i in MAX_TERMINAL_SESSIONS + 1..MAX_TERMINAL_SESSIONS + 10 {
        flood(i);
    }
    for i in 0..MAX_TERMINAL_SESSIONS + 10 {
        assert_eq!(alice.session_record_id(&sid(&format!("failed-{i}"))).is_ok(), i >= 9, "failed-{i}");
    }

    // The evicted session yields no share and its record stays consumed.
    assert_eq!(alice.advance_protocol(&sid("spent"), &replayed, &spent_ledgers[0]).unwrap_err().code, ErrorCode::NotFound);
    assert!(spent_ledgers[0].get(&spent_record).unwrap().unwrap().consumed);
    assert_eq!(alice.aggregate(&sid("spent"), &spent_shares).unwrap_err().code, ErrorCode::NotFound);

    // The released session kept its thread and still aggregates.
    verify_k256(&fixture().descriptor.public_key, &released_digest, &alice.aggregate(&sid("released"), &released_shares).unwrap());

    // The running session is never reclaimed: it still refuses only the undecodable payload.
    let probe = PeerMessage {
        session_id: sid("open"),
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
    assert_eq!(alice.advance_protocol(&sid("open"), &probe, &ledger).unwrap_err().code, ErrorCode::InvalidRequest);
}

#[test]
fn bitcoin_sha256d_key_signs_and_stays_separate() {
    assert_eq!(
        Cggmp24Secp256k1Provider::for_scheme(SchemeId::Ed25519Pure, pid("alice"), [1; 32], Box::new(StdRng::seed_from_u64(1))).err().map(|e| e.code),
        Some(ErrorCode::UnsupportedCapability)
    );
    let btc = |i: usize| {
        let p = Cggmp24Secp256k1Provider::for_scheme(SchemeId::EcdsaSecp256k1Sha256dPrehashed, pid(NAMES[i]), sealing(i), Box::new(StdRng::seed_from_u64(9000 + i as u64))).unwrap();
        p.set_identity_key(identity_seed(i));
        p
    };
    let ps: Vec<_> = (0..3).map(btc).collect();
    let refs: Vec<&Cggmp24Secp256k1Provider> = ps.iter().collect();
    introduce(&refs);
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
    // Bitcoin carries no recovery id: 64 bytes `r || s`, low s, which the
    // adapter DER-encodes into the witness.
    assert_eq!((sig.bytes.len(), signature_len(SchemeId::EcdsaSecp256k1Sha256dPrehashed)), (64, 64));
    let s = EcdsaSignature::from_slice(sig.bytes.as_slice()).unwrap();
    assert!(s.normalize_s().is_none(), "s must be low");
    VerifyingKey::from_sec1_bytes(d.public_key.bytes.as_slice()).unwrap().verify_prehash(&digest, &s).expect("k256 accepts the threshold signature");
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

/// Cosmos SDK `SIGN_MODE_DIRECT`: the adapter supplies `SHA-256(SignDoc)`
/// and the chain wants a 64-byte low-s `r || s` with no recovery id. The
/// Cosmos key is its own ceremony, and schemes do not cross.
#[test]
fn cosmos_sha256_key_signs_a_64_byte_low_s_signature_and_stays_separate() {
    let cosmos = |i: usize| {
        let p = Cggmp24Secp256k1Provider::for_scheme(SchemeId::EcdsaSecp256k1Sha256Prehashed, pid(NAMES[i]), sealing(i), Box::new(StdRng::seed_from_u64(9100 + i as u64))).unwrap();
        p.set_identity_key(identity_seed(i));
        p
    };
    let ps: Vec<_> = (0..3).map(cosmos).collect();
    let refs: Vec<&Cggmp24Secp256k1Provider> = ps.iter().collect();
    introduce(&refs);
    let mut c = ceremony(1);
    c.key_id = KeyId::unchecked("cosmos-key-1");
    c.networks = vec![NetworkId::unchecked("cosmos-devsim")];
    let dkg = run_dkg(&refs, &c, primes()).expect("cosmos key ceremony");
    let d = &dkg.descriptor;
    assert_eq!((d.scheme, d.public_key.scheme), (SchemeId::EcdsaSecp256k1Sha256Prehashed, SchemeId::EcdsaSecp256k1Sha256Prehashed));
    assert_ne!(d.public_key.bytes, fixture().descriptor.public_key.bytes, "its own key, not the EVM key");
    assert_eq!(signature_len(SchemeId::EcdsaSecp256k1Sha256Prehashed), 64);

    let digest = sha256(b"cosmos sign doc").0;
    let cosmos_payload = NativeSigningPayload {
        payload_index: 0,
        scheme_id: SchemeId::EcdsaSecp256k1Sha256Prehashed,
        message_or_digest: Bytes(digest.to_vec()),
        required_key_id: d.key_id.clone(),
        native_signing_context: "cosmos-sign-mode-direct".into(),
    };
    for (n, pair) in [[0usize, 1], [1, 2], [2, 0]].iter().enumerate() {
        let ledgers = [InMemoryLedger::new(), InMemoryLedger::new()];
        let signers: Vec<&Cggmp24Secp256k1Provider> = pair.iter().map(|i| &ps[*i]).collect();
        let session = format!("cosmos-{n}");
        let run = run_session(&signers, &[&ledgers[0], &ledgers[1]], &session, &[cosmos_payload.clone(), cosmos_payload.clone()]);
        assert!(run.aborted.is_empty(), "{pair:?}: {:?}", run.aborted);
        let shares: Vec<(ParticipantId, Bytes)> = run.shares.into_iter().collect();
        let sig = signers[0].aggregate(&sid(&session), &shares).unwrap();
        assert_eq!(sig.scheme, SchemeId::EcdsaSecp256k1Sha256Prehashed);
        let b = sig.bytes.as_slice();
        assert_eq!(b.len(), 64, "Cosmos TxRaw carries r || s only");
        let s = EcdsaSignature::from_slice(b).unwrap();
        assert!(s.normalize_s().is_none(), "the Cosmos ante handler rejects high s");
        VerifyingKey::from_sec1_bytes(d.public_key.bytes.as_slice()).unwrap().verify_prehash(&digest, &s).expect("k256 accepts it");
        ps[pair[1]].verify_result(&d.public_key, &cosmos_payload, &sig).unwrap();

        // A recovery id appended, a high s, or another digest are refused.
        let mut long = sig.clone();
        long.bytes.0.push(0);
        assert_eq!(ps[0].verify_result(&d.public_key, &cosmos_payload, &long).unwrap_err().code, ErrorCode::InvalidSignature);
        let high = EcdsaSignature::from_scalars(s.r(), -*s.s()).unwrap();
        let high = SignatureBytes { scheme: sig.scheme, bytes: Bytes(high.to_bytes().to_vec()) };
        assert_eq!(ps[0].verify_result(&d.public_key, &cosmos_payload, &high).unwrap_err().code, ErrorCode::InvalidSignature);
        let mut other = cosmos_payload.clone();
        other.message_or_digest = Bytes(sha256(b"another sign doc").0.to_vec());
        assert_eq!(ps[0].verify_result(&d.public_key, &other, &sig).unwrap_err().code, ErrorCode::InvalidSignature);
    }

    // Schemes do not cross: an EVM instance refuses the Cosmos share and
    // payload, and a Cosmos instance refuses an EVM payload.
    let evm = provider(0);
    assert_eq!(evm.load_share(d, &pid("alice"), &dkg.sealed_shares[0].1).unwrap_err().code, ErrorCode::UnsupportedCapability);
    let mut evm_payload = payload(digest);
    evm_payload.required_key_id = d.key_id.clone();
    let e = ps[0].start_signing_session(&sid("cosmos-x"), &d.key_id, &evm_payload, &[pid("alice"), pid("bob")], &InMemoryLedger::new(), Epoch(1)).unwrap_err();
    assert_eq!(e.code, ErrorCode::UnsupportedCapability);
}

/// `cheater` re-signs its own partial signature `sigma + 1` with its own
/// identity key, as a real cheater would.
fn cheat_on_partial(session: &str, cheater: usize, share: &Bytes) -> Bytes {
    use cggmp24::generic_ec::{curves::Secp256k1, Scalar};
    let me = pid(NAMES[cheater]);
    let header = wire::RoundHeader { session_id: &sid(session), key_id: &key(), key_epoch: Epoch(1), from: &me, to: None, round: wire::ROUND_4 };
    let sigma = wire::open_round(&identity(cheater).verifying_key(), &header, share.as_slice()).unwrap();
    let bad = Scalar::<Secp256k1>::from_be_bytes(sigma.as_slice()).unwrap() + Scalar::one();
    wire::seal_round(&identity(cheater), &header, bad.to_be_bytes().as_ref()).unwrap()
}

/// Identifiable abort for round 4, which cggmp24 0.7.0 lacks: a partial
/// signature that does not match its sender's signed round-3 values is
/// pinned on exactly that sender, at the aggregator and by anyone holding
/// the signed transcript and identity keys.
#[test]
fn a_bad_partial_signature_is_attributed_to_exactly_its_signer() {
    let ps = loaded();
    let identities: BTreeMap<ParticipantId, [u8; 32]> = ps.iter().map(|p| (p.participant().clone(), p.identity_public_key().unwrap())).collect();
    // (signing set, aggregator, cheater): the cheater is at signing index 1
    // and never the aggregator, so blaming index 0, the aggregator, or the
    // keygen position instead of the signing position all give a wrong name.
    for (n, (set, aggregator, cheater)) in [([1usize, 2], 1usize, 2usize), ([2, 0], 2, 0)].into_iter().enumerate() {
        let session = format!("cheat-{n}");
        let ledgers = [InMemoryLedger::new(), InMemoryLedger::new()];
        let d = digest(&session);
        let signers: Vec<&Cggmp24Secp256k1Provider> = set.iter().map(|i| &ps[*i]).collect();
        let run = run_session(&signers, &[&ledgers[0], &ledgers[1]], &session, &[payload(d), payload(d)]);
        assert!(run.aborted.is_empty(), "{:?}", run.aborted);
        let honest: Vec<(ParticipantId, Bytes)> = run.shares.into_iter().collect();
        let mut shares = honest.clone();
        let slot = shares.iter_mut().find(|(p, _)| *p == pid(NAMES[cheater])).unwrap();
        slot.1 = cheat_on_partial(&session, cheater, &slot.1);

        // An auditor with the aggregator's signed transcript recomputes the
        // same culprit, and finds none among the honest shares.
        let transcript = ps[aggregator].session_transcript(&sid(&session)).unwrap();
        let participants: Vec<ParticipantId> = set.iter().map(|i| pid(NAMES[*i])).collect();
        let facts = attribution::SigningSession { session_id: &sid(&session), key_id: &key(), key_epoch: Epoch(1), participants: &participants, digest: &d };
        assert_eq!(attribution::partial_signature_culprits(&facts, &identities, &transcript, &shares).unwrap(), vec![pid(NAMES[cheater])]);
        assert!(attribution::partial_signature_culprits(&facts, &identities, &transcript, &honest).unwrap().is_empty());

        let e = ps[aggregator].aggregate(&sid(&session), &shares).unwrap_err();
        assert_eq!(e.code, ErrorCode::MisbehavingParticipant, "{}", e.detail);
        assert_eq!(e.culprits, vec![pid(NAMES[cheater])]);
        // The session is spent at the aggregator.
        assert_eq!(ps[aggregator].aggregate(&sid(&session), &honest).unwrap_err().code, ErrorCode::InvalidRequest);
    }
}

/// Rounds 1 to 3: every message carries its sender's identity signature,
/// so cggmp24's own failed-proof blame names who signed the bad message.
/// Bytes altered after signing are refused without blaming anyone.
#[test]
fn a_bad_round_message_is_attributed_to_its_signed_sender() {
    use cggmp24::generic_ec::Point;
    use cggmp24::signing::msg::Msg;
    let ps = loaded();
    // Signing set [carol, alice]: alice is signing index 1 but key index 0,
    // so mapping cggmp24's index through the key's participant list names bob.
    let signers = [&ps[2], &ps[0]];
    let d = digest("round-cheat");

    // alice signs a round-2 message whose Gamma is off by G; her proofs no longer match it.
    let ledgers = [InMemoryLedger::new(), InMemoryLedger::new()];
    let cheat = |m: &mut PeerMessage| {
        if m.from == pid("alice") && m.round == wire::ROUND_2 {
            let resealed = {
                let header = wire::RoundHeader::of(m);
                let inner = wire::open_round(&identity(0).verifying_key(), &header, m.payload.as_slice()).unwrap();
                let Msg::Round2(mut r) = wire::decode::<wire::SigningMsg>(inner.as_slice()).unwrap() else { panic!("round 2") };
                r.Gamma += Point::generator().to_point();
                let bytes = wire::encode(&Msg::Round2(r)).unwrap();
                wire::seal_round(&identity(0), &header, bytes.as_slice()).unwrap()
            };
            m.payload = resealed;
        }
    };
    let run = run_session_with(&signers, &[&ledgers[0], &ledgers[1]], "round-cheat", &[payload(d), payload(d)], &cheat);
    assert!(run.shares.is_empty());
    let [(at, e)] = run.errors.as_slice() else { panic!("one refusal expected: {:?}", run.aborted) };
    assert_eq!(at, &pid("carol"));
    assert_eq!(e.code, ErrorCode::MisbehavingParticipant, "{}", e.detail);
    assert_eq!(e.culprits, vec![pid("alice")]);

    // The same change made by a relay, without alice's key: refused, nobody blamed.
    let ledgers = [InMemoryLedger::new(), InMemoryLedger::new()];
    let relay = |m: &mut PeerMessage| {
        if m.from == pid("alice") && m.round == wire::ROUND_2 {
            let last = m.payload.0.len() - 1;
            m.payload.0[last] ^= 1;
        }
    };
    let run = run_session_with(&signers, &[&ledgers[0], &ledgers[1]], "relay-cheat", &[payload(d), payload(d)], &relay);
    assert!(run.shares.is_empty());
    assert!(run.errors.iter().all(|(_, e)| e.code == ErrorCode::InvalidSignature && e.culprits.is_empty()), "{:?}", run.aborted);
    assert!(!run.errors.is_empty());

    // Honest run with the same set signs.
    let ledgers = [InMemoryLedger::new(), InMemoryLedger::new()];
    let run = run_session(&signers, &[&ledgers[0], &ledgers[1]], "round-honest", &[payload(d), payload(d)]);
    assert!(run.aborted.is_empty(), "{:?}", run.aborted);
    let shares: Vec<(ParticipantId, Bytes)> = run.shares.into_iter().collect();
    verify_k256(&fixture().descriptor.public_key, &d, &ps[0].aggregate(&sid("round-honest"), &shares).unwrap());
}

#[test]
fn signing_refuses_without_identity_keys() {
    let dkg = fixture();
    let bare = Cggmp24Secp256k1Provider::new(pid("alice"), sealing(0), Box::new(StdRng::seed_from_u64(1)));
    bare.load_share(&dkg.descriptor, &pid("alice"), &dkg.sealed_shares[0].1).unwrap();
    let ledger = InMemoryLedger::new();
    let set = [pid("alice"), pid("bob")];
    let e = bare.start_signing_session(&sid("no-id"), &key(), &payload(digest("x")), &set, &ledger, Epoch(1)).unwrap_err();
    assert_eq!(e.code, ErrorCode::UnsupportedCapability);
    bare.set_identity_key(identity_seed(0));
    let e = bare.start_signing_session(&sid("no-peer"), &key(), &payload(digest("x")), &set, &ledger, Epoch(1)).unwrap_err();
    assert_eq!(e.code, ErrorCode::UnsupportedCapability, "bob's identity key is not pinned");
    assert!(ledger.snapshot().is_empty(), "nothing allocated");
}

/// How to keep `insecure-assume-preimage-known` to its one reviewed use
/// (owner decision, 2026-12-07): `attribution.rs` calls it only to check
/// partial signatures from public transcript data, with no secret share.
/// Any other call site, such as issuing a signature from a presignature over
/// an unagreed hash, fails this test and needs a new review.
/// Verify: cargo test --locked -p oic-crypto-provider-cggmp24-secp256k1 --test cggmp_provider preimage
#[test]
fn insecure_assume_preimage_known_is_called_only_in_attribution() {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut callers = Vec::new();
    for entry in std::fs::read_dir(&src).unwrap() {
        let path = entry.unwrap().path();
        let text = std::fs::read_to_string(&path).unwrap();
        if text.contains(".insecure_assume_preimage_known(") {
            callers.push(path.file_name().unwrap().to_string_lossy().into_owned());
        }
    }
    assert_eq!(callers, vec!["attribution.rs".to_string()]);
    let manifest = std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml")).unwrap();
    assert!(!manifest.contains("insecure-possible-presignature-reuse"), "presignature reuse must stay off");
}
