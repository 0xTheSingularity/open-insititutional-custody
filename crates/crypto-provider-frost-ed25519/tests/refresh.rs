//! A33 (RFC 0001 §16): proactive share refresh and lost-share repair over
//! FROST(Ed25519). Not audited; never use with real funds.
//!
//! Run: `cargo test -p oic-crypto-provider-frost-ed25519 --test refresh`.
//! Signatures are checked with `ed25519-dalek` `verify_strict`, not with
//! the code under test.

use oic_crypto_provider::*;
use oic_crypto_provider_frost_ed25519::user_share::UserShareKey;
use oic_crypto_provider_frost_ed25519::*;
use oic_domain_types::*;
use oic_one_time_state_ledger::InMemoryLedger;
use rand::rngs::StdRng;
use rand::SeedableRng;
use std::collections::BTreeMap;

fn pid(s: &str) -> ParticipantId {
    ParticipantId::unchecked(s)
}

fn ceremony(names: &[&str], t: u16, epoch: u64) -> KeygenCeremony {
    KeygenCeremony {
        key_id: KeyId::unchecked("key-sol"),
        key_epoch: Epoch(epoch),
        institution_id: InstitutionId::unchecked("inst"),
        environment_id: EnvironmentId::unchecked("dev"),
        participants: names.iter().map(|n| pid(n)).collect(),
        threshold: t,
        networks: vec![NetworkId::unchecked("solana-devnet")],
        recovery_profile: "dkg".into(),
    }
}

/// A fresh instance for `name`; the sealing key depends only on the name,
/// so a second instance of the same participant opens its sealed shares.
fn instance(name: &str, seed: u64) -> FrostEd25519Provider {
    FrostEd25519Provider::new(pid(name), [name.as_bytes()[1]; 32], Box::new(StdRng::seed_from_u64(seed))).unwrap()
}

fn network() -> (Vec<FrostEd25519Provider>, DistributedKeyResult) {
    let vs: Vec<FrostEd25519Provider> = ["v1", "v2", "v3"].iter().enumerate().map(|(i, n)| instance(n, 10 + i as u64)).collect();
    let dkg = run_dkg(&vs.iter().collect::<Vec<_>>(), &ceremony(&["v1", "v2", "v3"], 2, 1)).unwrap();
    (vs, dkg)
}

fn sealed<'a>(result: &'a DistributedKeyResult, name: &str) -> &'a Bytes {
    &result.sealed_shares.iter().find(|(p, _)| p.as_str() == name).unwrap().1
}

fn payload(msg: &[u8]) -> NativeSigningPayload {
    NativeSigningPayload {
        payload_index: 0,
        scheme_id: SchemeId::Ed25519Pure,
        message_or_digest: Bytes(msg.to_vec()),
        required_key_id: KeyId::unchecked("key-sol"),
        native_signing_context: "solana-message-v0".into(),
    }
}

fn round2(session: &SigningSessionId, to: &ParticipantId, epoch: Epoch, package: &Bytes) -> PeerMessage {
    PeerMessage {
        session_id: session.clone(),
        key_id: KeyId::unchecked("key-sol"),
        key_epoch: epoch,
        from: pid("coordinator"),
        from_generation: Epoch(1),
        to: Some(to.clone()),
        round: 2,
        sequence: 2,
        protocol_version: PROTOCOL_VERSION.into(),
        payload: package.clone(),
    }
}

/// Run both rounds with `signers` and return every signer's share. With
/// `exchange_round1` false the round-1 commitments are not delivered
/// peer-to-peer (each signer then checks only its own commitment), which
/// lets shares of different key epochs meet in one signing package.
fn shares(signers: &[(&FrostEd25519Provider, Epoch)], session: &SigningSessionId, msg: &[u8], exchange_round1: bool) -> Vec<(ParticipantId, Bytes)> {
    let set: Vec<ParticipantId> = signers.iter().map(|(p, _)| p.participant().clone()).collect();
    let ledgers: Vec<InMemoryLedger> = signers.iter().map(|_| InMemoryLedger::new()).collect();
    let mut round1 = Vec::new();
    for ((signer, _), ledger) in signers.iter().zip(&ledgers) {
        match signer.start_signing_session(session, &KeyId::unchecked("key-sol"), &payload(msg), &set, ledger, Epoch(1)).unwrap() {
            ProtocolStep::Send(m) => round1.extend(m),
            other => panic!("unexpected {other:?}"),
        }
    }
    if exchange_round1 {
        for m in &round1 {
            for ((signer, _), ledger) in signers.iter().zip(&ledgers).filter(|((s, _), _)| *s.participant() != m.from) {
                signer.advance_protocol(session, m, ledger).unwrap();
            }
        }
    }
    let pairs: Vec<(ParticipantId, Bytes)> = round1.iter().map(|m| (m.from.clone(), m.payload.clone())).collect();
    let package = build_signing_package(&pairs, msg).unwrap();
    signers
        .iter()
        .zip(&ledgers)
        .map(|((signer, epoch), ledger)| match signer.advance_protocol(session, &round2(session, signer.participant(), *epoch, &package), ledger).unwrap() {
            ProtocolStep::Share(s) => (signer.participant().clone(), s),
            other => panic!("unexpected {other:?}"),
        })
        .collect()
}

fn dalek_verify(key: &PublicKey, msg: &[u8], sig: &SignatureBytes) -> bool {
    let vk = ed25519_dalek::VerifyingKey::from_bytes(key.bytes.as_slice().try_into().unwrap()).unwrap();
    vk.verify_strict(msg, &ed25519_dalek::Signature::from_slice(sig.bytes.as_slice()).unwrap()).is_ok()
}

#[test]
fn a33_refresh_keeps_the_group_key_and_old_shares_no_longer_combine() {
    let (vs, dkg) = network();
    let old_package = vs[0].network_public_package(&KeyId::unchecked("key-sol")).unwrap();
    // A session opened before the refresh, on the old share.
    let pending = SigningSessionId::unchecked("before-refresh");
    let ledger = InMemoryLedger::new();
    vs[1].start_signing_session(&pending, &KeyId::unchecked("key-sol"), &payload(b"m"), &[pid("v1"), pid("v2")], &ledger, Epoch(1)).unwrap();

    let refreshed = run_refresh(&vs.iter().collect::<Vec<_>>(), &ceremony(&["v1", "v2", "v3"], 2, 2)).unwrap();
    assert_eq!(refreshed.descriptor.public_key, dkg.descriptor.public_key, "the group key and the address stay the same");
    assert_eq!(refreshed.descriptor.key_epoch, Epoch(2));
    let new_package = vs[0].network_public_package(&KeyId::unchecked("key-sol")).unwrap();
    assert_ne!(new_package, old_package, "every verifying share changed");
    assert!(vs.iter().all(|v| v.network_public_package(&KeyId::unchecked("key-sol")).unwrap() == new_package));

    // Every pair of new shares signs under the unchanged key.
    for (n, (a, b)) in [(0, 1), (0, 2), (1, 2)].into_iter().enumerate() {
        let session = SigningSessionId::unchecked(format!("new-{n}"));
        let s = shares(&[(&vs[a], Epoch(2)), (&vs[b], Epoch(2))], &session, b"after refresh", true);
        let sig = vs[a].aggregate(&session, &s).unwrap();
        assert!(dalek_verify(&dkg.descriptor.public_key, b"after refresh", &sig));
    }

    // The session opened on the old share is dead.
    let late = round2(&pending, &pid("v2"), Epoch(1), &Bytes(vec![]));
    assert!(matches!(vs[1].advance_protocol(&pending, &late, &ledger).unwrap(), ProtocolStep::Aborted(_)));
    // A refreshed instance never loads its old share again.
    let err = vs[0].load_share(&dkg.descriptor, &pid("v1"), sealed(&dkg, "v1")).unwrap_err();
    assert_eq!(err.code, ErrorCode::ResourceConflict);

    // A stolen old share (v3's, loaded into another instance) produces a
    // well-formed share, but it does not combine with a new one: each side
    // checks every share against its own epoch's verifying shares, names
    // the share from the other epoch as the culprit, and no signature
    // comes out.
    let stolen = instance("v3", 99);
    stolen.load_share(&dkg.descriptor, &pid("v3"), sealed(&dkg, "v3")).unwrap();
    let session = SigningSessionId::unchecked("mixed");
    let mixed = shares(&[(&vs[0], Epoch(2)), (&stolen, Epoch(1))], &session, b"mixed epochs", false);
    let at_new = vs[0].aggregate(&session, &mixed).unwrap_err();
    assert_eq!(at_new.code, ErrorCode::MisbehavingParticipant);
    assert_eq!(at_new.culprits, vec![pid("v3")], "{}", at_new.detail);
    let at_old = stolen.aggregate(&session, &mixed).unwrap_err();
    assert_eq!(at_old.code, ErrorCode::MisbehavingParticipant);
    assert_eq!(at_old.culprits, vec![pid("v1")], "{}", at_old.detail);
    // With round 1 delivered the epochs are refused before any share exists.
    let mut msgs = match vs[0]
        .start_signing_session(&SigningSessionId::unchecked("mixed-2"), &KeyId::unchecked("key-sol"), &payload(b"x"), &[pid("v1"), pid("v3")], &InMemoryLedger::new(), Epoch(1))
        .unwrap()
    {
        ProtocolStep::Send(m) => m,
        other => panic!("unexpected {other:?}"),
    };
    stolen
        .start_signing_session(&SigningSessionId::unchecked("mixed-2"), &KeyId::unchecked("key-sol"), &payload(b"x"), &[pid("v1"), pid("v3")], &InMemoryLedger::new(), Epoch(1))
        .unwrap();
    let err = stolen.advance_protocol(&SigningSessionId::unchecked("mixed-2"), &msgs.remove(0), &InMemoryLedger::new()).unwrap_err();
    assert_eq!(err.code, ErrorCode::ScopeMismatch);
}

#[test]
fn a33_refresh_that_removes_a_member_cuts_off_its_share() {
    let (vs, dkg) = network();
    // v3 is removed: v1 and v2 refresh among themselves (still 2-of-2 of the
    // remaining committee, threshold unchanged); v3 is not told.
    let refreshed = run_refresh(&[&vs[0], &vs[1]], &ceremony(&["v1", "v2"], 2, 2)).unwrap();
    assert_eq!(refreshed.descriptor.public_key, dkg.descriptor.public_key);
    assert_eq!(refreshed.descriptor.participants, vec![pid("v1"), pid("v2")]);
    let session = SigningSessionId::unchecked("remaining");
    let s = shares(&[(&vs[0], Epoch(2)), (&vs[1], Epoch(2))], &session, b"remaining pair", true);
    assert!(dalek_verify(&dkg.descriptor.public_key, b"remaining pair", &vs[0].aggregate(&session, &s).unwrap()));

    // The removed member still holds its epoch-1 share. A refreshed member
    // refuses it as a peer (and the first test shows the shares would not
    // combine anyway).
    let err = vs[0]
        .start_signing_session(&SigningSessionId::unchecked("with-removed"), &KeyId::unchecked("key-sol"), &payload(b"m"), &[pid("v1"), pid("v3")], &InMemoryLedger::new(), Epoch(1))
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::ScopeMismatch);
    let stale_peer = instance("v1", 77);
    stale_peer.load_share(&dkg.descriptor, &pid("v1"), sealed(&dkg, "v1")).unwrap();
    // Only `t` old shares together still sign: refresh does not undo a
    // theft of a threshold of old shares (RFC 0001 §7.4: migrate instead).
    let session = SigningSessionId::unchecked("two-old");
    let old = shares(&[(&stale_peer, Epoch(1)), (&vs[2], Epoch(1))], &session, b"old threshold", true);
    assert!(dalek_verify(&dkg.descriptor.public_key, b"old threshold", &vs[2].aggregate(&session, &old).unwrap()));

    // Refresh cannot add members, change the threshold, or keep the epoch.
    assert_eq!(vs[0].refresh_part1(&ceremony(&["v1", "v4"], 2, 3)).unwrap_err().code, ErrorCode::ScopeMismatch);
    assert_eq!(vs[0].refresh_part1(&ceremony(&["v1", "v2", "v3"], 2, 3)).unwrap_err().code, ErrorCode::ScopeMismatch);
    assert_eq!(vs[0].refresh_part1(&ceremony(&["v1", "v2"], 2, 2)).unwrap_err().code, ErrorCode::InvalidRequest);
}

#[test]
fn a33_lost_share_is_repaired_by_t_helpers_and_signs() {
    let (vs, dkg) = network();
    // v2's instance and storage are lost; a replacement instance starts empty.
    let replacement = instance("v2", 300);
    let c = ceremony(&["v1", "v2", "v3"], 2, 1);

    // Fewer than t helpers, the lost member as a helper, or a helper set
    // that is not exactly the one dealt for, are refused.
    assert_eq!(vs[0].repair_part1(&c, &[pid("v1")], &pid("v2")).unwrap_err().code, ErrorCode::InvalidRequest);
    assert_eq!(vs[0].repair_part1(&c, &[pid("v1"), pid("v2")], &pid("v2")).unwrap_err().code, ErrorCode::InvalidRequest);

    // A helper that sends a wrong sigma is caught by the verifying-share check.
    let helpers = [pid("v1"), pid("v3")];
    let d1 = vs[0].repair_part1(&c, &helpers, &pid("v2")).unwrap();
    let d3 = vs[2].repair_part1(&c, &helpers, &pid("v2")).unwrap();
    let c1 = vs[0].repair_part2(&c.key_id, &BTreeMap::from([(pid("v3"), d3[&pid("v1")].clone())])).unwrap();
    let mut c3 = vs[2].repair_part2(&c.key_id, &BTreeMap::from([(pid("v1"), d1[&pid("v3")].clone())])).unwrap();
    c3.sigma[0] ^= 1;
    let wire = RepairContribution::from_bytes(&c3.to_bytes().unwrap()).unwrap();
    let err = replacement.repair_part3(&c, &helpers, &BTreeMap::from([(pid("v1"), c1), (pid("v3"), wire)])).unwrap_err();
    assert_eq!(err.code, ErrorCode::ScopeMismatch);

    // A clean run with t = 2 helpers rebuilds the share: same descriptor,
    // same epoch, and it loads in a later instance from its sealed form.
    let (descriptor, sealed_share) = run_repair(&[&vs[0], &vs[2]], &replacement, &c).unwrap();
    assert_eq!(descriptor, dkg.descriptor);
    let reloaded = instance("v2", 301);
    reloaded.load_share(&descriptor, &pid("v2"), &sealed_share).unwrap();
    assert_eq!(reloaded.network_public_package(&c.key_id).unwrap(), vs[0].network_public_package(&c.key_id).unwrap());
    // It signs with either other member.
    for (n, other) in [&vs[0], &vs[2]].into_iter().enumerate() {
        let session = SigningSessionId::unchecked(format!("repaired-{n}"));
        let s = shares(&[(&replacement, Epoch(1)), (other, Epoch(1))], &session, b"after repair", true);
        assert!(dalek_verify(&dkg.descriptor.public_key, b"after repair", &replacement.aggregate(&session, &s).unwrap()));
    }
    // An instance that still holds a share is not "repaired" over it.
    let again = run_repair(&[&vs[0], &vs[2]], &replacement, &c).unwrap_err();
    assert_eq!(again.code, ErrorCode::ResourceConflict);
}

#[test]
fn a33_user_share_participants_are_never_refreshed_or_repaired() {
    let (vs, _dkg) = network();
    let user = user_participant_id(&RootId::from_canonical_address("7EcDhSYGxXyscszYEp35KHN8vvw3svAuLKTzXwCFLtV").unwrap());
    let c = ceremony(&["v1", "v2", "v3"], 2, 1);
    let err = vs[0].repair_part1(&c, &[pid("v1"), pid("v3")], &user).unwrap_err();
    assert_eq!(err.code, ErrorCode::ScopeMismatch);
    let err = vs[0].repair_part1(&c, &[pid("v1"), user.clone()], &pid("v2")).unwrap_err();
    assert_eq!(err.code, ErrorCode::ScopeMismatch);
    let err = instance("v2", 1).repair_part3(&c, &[pid("v1"), user.clone()], &BTreeMap::new()).unwrap_err();
    assert_eq!(err.code, ErrorCode::ScopeMismatch);
    let mut with_user = ceremony(&["v1", "v2"], 2, 2);
    with_user.participants.push(user);
    assert_eq!(vs[0].refresh_part1(&with_user).unwrap_err().code, ErrorCode::ScopeMismatch);
}

#[test]
fn descriptor_declares_refresh_and_repair_but_one_instance_cannot_run_them() {
    let (vs, _) = network();
    let d = vs[0].capabilities();
    assert!(d.supports_refresh && d.supports_recover_or_replace);
    let c = ceremony(&["v1", "v2", "v3"], 2, 2);
    assert_eq!(vs[0].refresh_shares(&c).unwrap_err().code, ErrorCode::UnsupportedCapability);
    assert_eq!(vs[0].recover_or_replace(&c).unwrap_err().code, ErrorCode::UnsupportedCapability);
}

#[test]
fn user_deals_are_frozen_until_the_refresh_installs() {
    // A user deal that lands after round 3 would leave the refresh installing
    // over per-user shares it never re-dealt, so deals wait for the install.
    let (vs, _dkg) = network();
    let key = KeyId::unchecked("key-sol");
    let root = RootId::from_canonical_address("refresh-freeze").unwrap();
    let old = UserShareKey::derive(&root, &ShareSecret::from_prf_output([1; 32])).unwrap();
    let new = UserShareKey::derive(&root, &ShareSecret::from_prf_output([2; 32])).unwrap();
    let mut rng = StdRng::seed_from_u64(7);
    let reg = old.register(&root, &mut rng).unwrap();
    for v in &vs {
        v.register_user(&key, &reg).unwrap();
    }
    let c = ceremony(&["v1", "v2", "v3"], 2, 2);
    let mut round1 = BTreeMap::new();
    for v in &vs {
        round1.insert(v.participant().clone(), v.refresh_part1(&c).unwrap());
    }
    let others = |me: &ParticipantId| -> BTreeMap<ParticipantId, Bytes> { round1.iter().filter(|(k, _)| *k != me).map(|(k, b)| (k.clone(), b.clone())).collect() };
    let deal = old.rotation_deal(&new, &vs[0].user_view(&key, &root).unwrap(), &mut rng).unwrap();
    let accept = |v: &FrostEd25519Provider| v.accept_user_deal(&key, &deal.public, &deal.shares[v.participant()]);
    assert_eq!(accept(&vs[0]).unwrap_err().code, ErrorCode::ResourceConflict, "frozen during the rounds");
    let mut inbox: BTreeMap<ParticipantId, BTreeMap<ParticipantId, Bytes>> = BTreeMap::new();
    for v in &vs {
        for (to, pkg) in v.refresh_part2(&key, &others(v.participant())).unwrap() {
            inbox.entry(to).or_default().insert(v.participant().clone(), pkg);
        }
    }
    let share = vs[0].refresh_part3(&key, &others(vs[0].participant()), &inbox[vs[0].participant()]).unwrap();
    assert_eq!(accept(&vs[0]).unwrap_err().code, ErrorCode::ResourceConflict, "frozen until the new epoch loads");
    vs[0].load_share(&share.descriptor, vs[0].participant(), &share.sealed_share).unwrap();
    accept(&vs[0]).unwrap();
}

type Inbox = BTreeMap<ParticipantId, BTreeMap<ParticipantId, Bytes>>;

/// Refresh rounds 1 and 2 on `vs` for `c`: the round-1 packages and each
/// member's round-2 inbox.
fn rounds_1_and_2(vs: &[&FrostEd25519Provider], c: &KeygenCeremony) -> (BTreeMap<ParticipantId, Bytes>, Inbox) {
    let mut round1 = BTreeMap::new();
    for v in vs {
        round1.insert(v.participant().clone(), v.refresh_part1(c).unwrap());
    }
    let mut inbox: Inbox = BTreeMap::new();
    for v in vs {
        for (to, pkg) in v.refresh_part2(&c.key_id, &others(&round1, v.participant())).unwrap() {
            inbox.entry(to).or_default().insert(v.participant().clone(), pkg);
        }
    }
    (round1, inbox)
}

fn others(round1: &BTreeMap<ParticipantId, Bytes>, me: &ParticipantId) -> BTreeMap<ParticipantId, Bytes> {
    round1.iter().filter(|(k, _)| *k != me).map(|(k, b)| (k.clone(), b.clone())).collect()
}

/// Refresh `dkg` to epoch 2 on a second set of instances (same sealing
/// keys), so the result's sealed shares load into the first set.
fn refreshed_elsewhere(dkg: &DistributedKeyResult) -> DistributedKeyResult {
    refreshed_with_seed(dkg, 50)
}

fn refreshed_with_seed(dkg: &DistributedKeyResult, seed: u64) -> DistributedKeyResult {
    let ws: Vec<FrostEd25519Provider> = ["v1", "v2", "v3"].iter().enumerate().map(|(i, n)| instance(n, seed + i as u64)).collect();
    for w in &ws {
        w.load_share(&dkg.descriptor, w.participant(), sealed(dkg, w.participant().as_str())).unwrap();
    }
    run_refresh(&ws.iter().collect::<Vec<_>>(), &ceremony(&["v1", "v2", "v3"], 2, 2)).unwrap()
}

/// How to: check that a refresh output waiting for its install blocks a new
/// refresh of the key, and that aborting it (or loading it) releases it.
#[test]
fn a33_new_refresh_waits_for_the_pending_output() {
    let (vs, _dkg) = network();
    let key = KeyId::unchecked("key-sol");
    let (round1, inbox) = rounds_1_and_2(&vs.iter().collect::<Vec<_>>(), &ceremony(&["v1", "v2", "v3"], 2, 2));
    vs[0].refresh_part3(&key, &others(&round1, vs[0].participant()), &inbox[vs[0].participant()]).unwrap();
    let next = ceremony(&["v1", "v2", "v3"], 2, 3);
    assert_eq!(vs[0].refresh_part1(&next).unwrap_err().code, ErrorCode::ResourceConflict, "epoch 2 awaits its install");
    vs[0].dkg_abort(&key);
    vs[0].refresh_part1(&next).unwrap();
}

/// How to: check that `dkg_abort` racing refresh round 3 never leaves a
/// pending marker behind. The abort fires as soon as round 3 has taken its
/// round state (the window where it used to slip in before the marker was
/// published); afterwards user deals and a new refresh must be admitted.
#[test]
fn a33_abort_racing_round_3_never_leaves_deals_frozen() {
    let (vs, _dkg) = network();
    let key = KeyId::unchecked("key-sol");
    let (round1, inbox) = rounds_1_and_2(&vs.iter().collect::<Vec<_>>(), &ceremony(&["v1", "v2", "v3"], 2, 2));
    std::thread::scope(|s| {
        s.spawn(|| {
            let _ = vs[0].refresh_part3(&key, &others(&round1, vs[0].participant()), &inbox[vs[0].participant()]);
        });
        s.spawn(|| {
            while vs[0].refresh_source_epoch(&key).is_some() {
                std::hint::spin_loop();
            }
            vs[0].dkg_abort(&key);
        });
    });
    vs[0].refresh_part1(&ceremony(&["v1", "v2", "v3"], 2, 3)).unwrap();
}

/// How to: check that round 3 re-shares only the epoch round 1 checked. A
/// refresh to epoch 3 starts on epoch 1; epoch 2 loads in between; round 3
/// must refuse rather than refresh the epoch-2 share.
#[test]
fn a33_round_3_refuses_a_source_epoch_loaded_after_round_1() {
    let (vs, dkg) = network();
    let key = KeyId::unchecked("key-sol");
    let epoch2 = refreshed_elsewhere(&dkg);
    let (round1, inbox) = rounds_1_and_2(&vs.iter().collect::<Vec<_>>(), &ceremony(&["v1", "v2", "v3"], 2, 3));
    assert_eq!(vs[0].refresh_source_epoch(&key), Some(Epoch(1)));
    vs[0].load_share(&epoch2.descriptor, &pid("v1"), sealed(&epoch2, "v1")).unwrap();
    let err = vs[0].refresh_part3(&key, &others(&round1, vs[0].participant()), &inbox[vs[0].participant()]).unwrap_err();
    assert_eq!(err.code, ErrorCode::ResourceConflict);
    // An unchanged source still completes.
    vs[1].refresh_part3(&key, &others(&round1, vs[1].participant()), &inbox[vs[1].participant()]).unwrap();
}

/// How to: check that a failed `run_refresh` releases the members whose
/// round 1 it started and leaves another run's state alone.
#[test]
fn a33_failed_run_refresh_releases_the_members_it_started() {
    let (vs, _dkg) = network();
    let key = KeyId::unchecked("key-sol");
    let c = ceremony(&["v1", "v2", "v3"], 2, 2);
    vs[1].refresh_part1(&c).unwrap(); // another run's state on v2
    let err = run_refresh(&vs.iter().collect::<Vec<_>>(), &c).unwrap_err();
    assert_eq!(err.code, ErrorCode::ResourceConflict);
    assert_eq!(vs[0].refresh_source_epoch(&key), None, "v1's round 1 was aborted");
    assert_eq!(vs[1].refresh_source_epoch(&key), Some(Epoch(1)), "v2's own run is untouched");
    vs[0].refresh_part1(&c).unwrap();
}

/// How to: check that an install racing session starts and user
/// registrations leaves nothing on the retired epoch: every epoch-1
/// session is aborted before round 2 can consume its record, and every
/// registered user's view names epoch 2.
#[test]
fn a33_installs_racing_sessions_and_registrations_leave_nothing_on_the_retired_epoch() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let (vs, dkg) = network();
    let key = KeyId::unchecked("key-sol");
    let epoch2 = refreshed_elsewhere(&dkg);
    let mut rng = StdRng::seed_from_u64(9);
    let registrations: Vec<_> = (0..40)
        .map(|i| {
            let root = RootId::from_canonical_address(&format!("race-{i}")).unwrap();
            UserShareKey::derive(&root, &ShareSecret::from_prf_output([i as u8 + 1; 32])).unwrap().register(&root, &mut rng).unwrap()
        })
        .collect();
    let ledger = InMemoryLedger::new();
    let started = AtomicUsize::new(0);
    let (sessions, registered) = std::thread::scope(|s| {
        let sessions = s.spawn(|| {
            let mut out = Vec::new();
            for i in 0..120 {
                let id = SigningSessionId::unchecked(format!("race-{i}"));
                if let Ok(ProtocolStep::Send(m)) = vs[0].start_signing_session(&id, &key, &payload(b"m"), &[pid("v1"), pid("v2")], &ledger, Epoch(1)) {
                    out.push((id, m[0].key_epoch));
                }
                started.fetch_add(1, Ordering::SeqCst);
            }
            out
        });
        let registered = s.spawn(|| {
            registrations.iter().filter(|r| vs[0].register_user(&key, r).is_ok()).map(|r| r.root_id).collect::<Vec<_>>()
        });
        while started.load(Ordering::SeqCst) < 20 {
            std::hint::spin_loop();
        }
        vs[0].load_share(&epoch2.descriptor, &pid("v1"), sealed(&epoch2, "v1")).unwrap();
        (sessions.join().unwrap(), registered.join().unwrap())
    });
    assert!(sessions.iter().any(|(_, e)| *e == Epoch(1)));
    for (id, epoch) in &sessions {
        if *epoch == Epoch(1) {
            let step = vs[0].advance_protocol(id, &round2(id, &pid("v1"), Epoch(1), &Bytes(vec![])), &ledger).unwrap();
            assert!(matches!(step, ProtocolStep::Aborted(_)), "{id} stayed live on the retired epoch");
        }
    }
    for root in registered {
        assert_eq!(vs[0].user_view(&key, &root).unwrap().key_epoch, Epoch(2), "{root} kept an epoch-1 view");
    }
}

/// How to: check that refresh round 1 and a committee-change deal on one
/// instance take the `users` and `rng` locks in the same order. They used
/// to take them in opposite orders and could deadlock; this test then hangs.
#[test]
fn a33_refresh_round_1_and_reshare_deal_do_not_deadlock() {
    let (vs, _dkg) = network();
    let key = KeyId::unchecked("key-sol");
    let c = ceremony(&["v1", "v2", "v3"], 2, 2);
    std::thread::scope(|s| {
        s.spawn(|| {
            for _ in 0..150 {
                vs[0].reshare_deal(&key, &[pid("v1"), pid("v2")], &[pid("v1"), pid("v2"), pid("v3")], 2).unwrap();
            }
        });
        s.spawn(|| {
            for _ in 0..150 {
                vs[0].refresh_part1(&c).unwrap();
                vs[0].dkg_abort(&key);
            }
        });
    });
}

/// How to: check that `abort_refresh` drops only the run whose token it
/// gets, even against a new run of an identical ceremony: run A fails in
/// round 2 (which removes its state), run B of the same ceremony starts,
/// and A's late cleanup must leave B's round state and, after round 3, B's
/// pending output (the deal freeze) in place.
#[test]
fn a33_abort_refresh_removes_only_its_own_run() {
    let (vs, _dkg) = network();
    let key = KeyId::unchecked("key-sol");
    let c = ceremony(&["v1", "v2", "v3"], 2, 2);
    let (_, a) = vs[0].refresh_part1_run(&c).unwrap();
    assert!(vs[0].refresh_part2(&key, &BTreeMap::new()).is_err(), "run A fails in round 2");
    let (_, b) = vs[0].refresh_part1_run(&c).unwrap();
    assert_ne!(a, b);
    assert!(!vs[0].abort_refresh(&key, a), "A's cleanup leaves B's round state");
    assert_eq!(vs[0].refresh_source_epoch(&key), Some(Epoch(1)));
    assert!(vs[0].abort_refresh(&key, b));
    assert_eq!(vs[0].refresh_source_epoch(&key), None);
    // The same for the pending output of an identical run past round 3.
    let (round1, inbox) = rounds_1_and_2(&vs.iter().collect::<Vec<_>>(), &c);
    vs[0].refresh_part3(&key, &others(&round1, vs[0].participant()), &inbox[vs[0].participant()]).unwrap();
    let next = ceremony(&["v1", "v2", "v3"], 2, 3);
    assert!(!vs[0].abort_refresh(&key, a) && !vs[0].abort_refresh(&key, b), "stale tokens leave the freeze");
    assert_eq!(vs[0].refresh_part1(&next).unwrap_err().code, ErrorCode::ResourceConflict);
}

/// How to: check that `abort_repair` drops only the run whose token it gets,
/// even against a new run of an identical repair on the same helper.
#[test]
fn a33_abort_repair_removes_only_its_own_run() {
    let (vs, _dkg) = network();
    let key = KeyId::unchecked("key-sol");
    let c = ceremony(&["v1", "v2", "v3"], 2, 1);
    let helpers = [pid("v1"), pid("v3")];
    let (_, a) = vs[0].repair_part1_run(&c, &helpers, &pid("v2")).unwrap();
    assert!(vs[0].repair_part2(&key, &BTreeMap::new()).is_err(), "run A fails in step 2");
    let (_, b) = vs[0].repair_part1_run(&c, &helpers, &pid("v2")).unwrap();
    assert!(!vs[0].abort_repair(&key, a), "A's cleanup leaves B's helper state");
    assert_eq!(vs[0].repair_part1(&c, &helpers, &pid("v2")).unwrap_err().code, ErrorCode::ResourceConflict);
    assert!(vs[0].abort_repair(&key, b));
    vs[0].repair_part1(&c, &helpers, &pid("v2")).unwrap();
}

/// How to: check that a failed `run_repair` drops the helper state it
/// started (so the helper can repair again) and leaves another ceremony
/// on a later helper running.
#[test]
fn a33_failed_run_repair_releases_the_helpers_it_started() {
    let (vs, _dkg) = network();
    let key = KeyId::unchecked("key-sol");
    let c = ceremony(&["v1", "v2", "v3"], 2, 1);
    vs[2].refresh_part1(&ceremony(&["v1", "v2", "v3"], 2, 2)).unwrap(); // another run on v3
    let err = run_repair(&[&vs[0], &vs[2]], &instance("v2", 400), &c).unwrap_err();
    assert_eq!(err.code, ErrorCode::ResourceConflict);
    assert_eq!(vs[2].refresh_source_epoch(&key), Some(Epoch(1)), "v3's own run is untouched");
    vs[0].repair_part1(&c, &[pid("v1"), pid("v3")], &pid("v2")).unwrap();
}

/// A ledger that, inside `consume`, asks another thread to load a newer
/// epoch and then watches for up to 500 ms whether the provider's loaded
/// epoch moves while round 2 is between consuming and signing.
struct InstallDuringConsume<'a> {
    inner: InMemoryLedger,
    provider: &'a FrostEd25519Provider,
    go: std::sync::Mutex<Option<std::sync::mpsc::Sender<()>>>,
    moved: std::sync::atomic::AtomicBool,
}

impl OneTimeStateLedger for InstallDuringConsume<'_> {
    fn allocate(&self, key_id: &KeyId, key_epoch: Epoch, generation: Epoch, session_id: &SigningSessionId) -> OicResult<OneTimeStateRecord> {
        self.inner.allocate(key_id, key_epoch, generation, session_id)
    }
    fn consume(&self, record_id: &str, message_hash: Hash32) -> OicResult<()> {
        let result = self.inner.consume(record_id, message_hash);
        if let Some(go) = self.go.lock().unwrap().take() {
            go.send(()).unwrap();
            let until = std::time::Instant::now() + std::time::Duration::from_millis(500);
            while std::time::Instant::now() < until {
                if self.provider.key_descriptor(&KeyId::unchecked("key-sol")).unwrap().key_epoch != Epoch(1) {
                    self.moved.store(true, std::sync::atomic::Ordering::SeqCst);
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        }
        result
    }
    fn get(&self, record_id: &str) -> OicResult<Option<OneTimeStateRecord>> {
        self.inner.get(record_id)
    }
    fn tombstone_generations_before(&self, key_id: &KeyId, generation: Epoch) -> OicResult<u64> {
        self.inner.tombstone_generations_before(key_id, generation)
    }
}

/// How to: check that a new epoch cannot be published while round 2 sits
/// between its epoch check, consuming its one-time record and signing. The
/// ledger starts an epoch-2 install from inside `consume`; the install must
/// wait until round 2 has released its epoch-1 share, and then land.
#[test]
fn a33_install_waits_for_round_2_to_consume_and_sign() {
    let (vs, dkg) = network();
    let key = KeyId::unchecked("key-sol");
    let epoch2 = refreshed_elsewhere(&dkg);
    let (tx, rx) = std::sync::mpsc::channel();
    let ledger = InstallDuringConsume { inner: InMemoryLedger::new(), provider: &vs[0], go: std::sync::Mutex::new(Some(tx)), moved: Default::default() };
    let other = InMemoryLedger::new();
    let session = SigningSessionId::unchecked("consume-race");
    let set = [pid("v1"), pid("v2")];
    let mut commitments = Vec::new();
    for (v, l) in [(&vs[0], &ledger as &dyn OneTimeStateLedger), (&vs[1], &other)] {
        match v.start_signing_session(&session, &key, &payload(b"m"), &set, l, Epoch(1)).unwrap() {
            ProtocolStep::Send(m) => commitments.push((m[0].from.clone(), m[0].payload.clone())),
            other => panic!("unexpected {other:?}"),
        }
    }
    let package = build_signing_package(&commitments, b"m").unwrap();
    let step = std::thread::scope(|s| {
        let installer = &vs[0];
        s.spawn(move || {
            if rx.recv().is_ok() {
                installer.load_share(&epoch2.descriptor, &pid("v1"), sealed(&epoch2, "v1")).unwrap();
            }
        });
        let step = vs[0].advance_protocol(&session, &round2(&session, &pid("v1"), Epoch(1), &package), &ledger);
        drop(ledger.go.lock().unwrap().take());
        step
    });
    assert!(!ledger.moved.load(std::sync::atomic::Ordering::SeqCst), "epoch 2 was published inside round 2");
    assert!(matches!(step.unwrap(), ProtocolStep::Share(_)));
    assert_eq!(vs[0].key_descriptor(&key).unwrap().key_epoch, Epoch(2));
}

/// How to: check that an installed epoch is bound to one share set. Two
/// independent refreshes to epoch 2 give different shares; after loading
/// one, the other is refused, and an exact reload is still accepted.
#[test]
fn a33_installed_epoch_refuses_other_share_material() {
    let (vs, dkg) = network();
    let first = refreshed_elsewhere(&dkg);
    let second = refreshed_with_seed(&dkg, 70);
    assert_ne!(sealed(&first, "v1"), sealed(&second, "v1"));
    vs[0].load_share(&first.descriptor, &pid("v1"), sealed(&first, "v1")).unwrap();
    let err = vs[0].load_share(&second.descriptor, &pid("v1"), sealed(&second, "v1")).unwrap_err();
    assert_eq!(err.code, ErrorCode::ResourceConflict);
    vs[0].load_share(&first.descriptor, &pid("v1"), sealed(&first, "v1")).unwrap();
    // `erase_key` keeps the binding: after it only the same share set loads.
    vs[0].erase_key(&KeyId::unchecked("key-sol")).unwrap();
    let err = vs[0].load_share(&second.descriptor, &pid("v1"), sealed(&second, "v1")).unwrap_err();
    assert_eq!(err.code, ErrorCode::ResourceConflict, "other material after erase_key");
    vs[0].load_share(&first.descriptor, &pid("v1"), sealed(&first, "v1")).unwrap();
}

/// How to: check that a refresh output whose run was aborted never installs
/// over a per-user deal accepted after the abort (the refresh did not
/// re-deal it), and that the key keeps signing on its old epoch.
#[test]
fn a33_aborted_refresh_output_does_not_install_over_new_user_shares() {
    let (vs, _dkg) = network();
    let key = KeyId::unchecked("key-sol");
    let root = RootId::from_canonical_address("refresh-abort-deal").unwrap();
    let old = UserShareKey::derive(&root, &ShareSecret::from_prf_output([1; 32])).unwrap();
    let new = UserShareKey::derive(&root, &ShareSecret::from_prf_output([2; 32])).unwrap();
    let mut rng = StdRng::seed_from_u64(9);
    let reg = old.register(&root, &mut rng).unwrap();
    for v in &vs {
        v.register_user(&key, &reg).unwrap();
    }
    let (round1, inbox) = rounds_1_and_2(&vs.iter().collect::<Vec<_>>(), &ceremony(&["v1", "v2", "v3"], 2, 2));
    let share = vs[0].refresh_part3(&key, &others(&round1, vs[0].participant()), &inbox[vs[0].participant()]).unwrap();
    vs[0].dkg_abort(&key);
    let deal = old.rotation_deal(&new, &vs[0].user_view(&key, &root).unwrap(), &mut rng).unwrap();
    vs[0].accept_user_deal(&key, &deal.public, &deal.shares[vs[0].participant()]).unwrap();
    let err = vs[0].load_share(&share.descriptor, vs[0].participant(), &share.sealed_share).unwrap_err();
    assert_eq!(err.code, ErrorCode::UnsupportedCapability);
    assert_eq!(vs[0].user_view(&key, &root).unwrap().key_epoch, Epoch(1), "the views stay on epoch 1");
}

/// How to: check that a later round of an aborted run cannot touch the
/// state of a new run of the same ceremony: the stale run's round 2 is
/// refused and the new run's state stays.
#[test]
fn a33_stale_run_cannot_advance_a_new_run() {
    let (vs, _dkg) = network();
    let key = KeyId::unchecked("key-sol");
    let c = ceremony(&["v1", "v2", "v3"], 2, 2);
    let (_, a) = vs[0].refresh_part1_run(&c).unwrap();
    assert!(vs[0].abort_refresh(&key, a));
    let (_, b) = vs[0].refresh_part1_run(&c).unwrap();
    let err = vs[0].refresh_part2_run(&key, a, &BTreeMap::new()).unwrap_err();
    assert_eq!(err.code, ErrorCode::ResourceConflict);
    assert_eq!(vs[0].refresh_source_epoch(&key), Some(Epoch(1)), "run B is untouched");
    assert!(vs[0].abort_refresh(&key, b));
}

/// How to: check that a DKG output that was never loaded through
/// `load_share` does not bind its epoch: after `erase_key` a new DKG at the
/// same epoch installs. A share loaded through `load_share` stays bound
/// (`a33_installed_epoch_refuses_other_share_material`).
#[test]
fn erased_dkg_output_does_not_block_a_new_dkg_at_the_same_epoch() {
    let (vs, _first) = network();
    for v in &vs {
        v.erase_key(&KeyId::unchecked("key-sol")).unwrap();
    }
    run_dkg(&vs.iter().collect::<Vec<_>>(), &ceremony(&["v1", "v2", "v3"], 2, 1)).unwrap();
}

/// How to: check that a DKG never starts over a loaded key, so an aborted
/// DKG cannot retire the epoch the signer serves. Erase the key first.
#[test]
fn a33_dkg_refuses_a_loaded_key() {
    let (vs, dkg) = network();
    vs[0].load_share(&dkg.descriptor, &pid("v1"), sealed(&dkg, "v1")).unwrap();
    let err = vs[0].dkg_part1(&ceremony(&["v1", "v2", "v3"], 2, 2)).unwrap_err();
    assert_eq!(err.code, ErrorCode::ResourceConflict);
    vs[0].load_share(&dkg.descriptor, &pid("v1"), sealed(&dkg, "v1")).unwrap();
}

/// How to: check that refresh round 3 re-shares only the share set round 1
/// checked: if that unbound DKG output is erased and another share set of
/// the same epoch loads, round 3 refuses.
#[test]
fn a33_refresh_is_bound_to_its_source_share_set() {
    let (vs, _dkg) = network();
    let key = KeyId::unchecked("key-sol");
    let ws: Vec<FrostEd25519Provider> = ["v1", "v2", "v3"].iter().enumerate().map(|(i, n)| instance(n, 90 + i as u64)).collect();
    let other = run_dkg(&ws.iter().collect::<Vec<_>>(), &ceremony(&["v1", "v2", "v3"], 2, 1)).unwrap();
    let (round1, inbox) = rounds_1_and_2(&vs.iter().collect::<Vec<_>>(), &ceremony(&["v1", "v2", "v3"], 2, 2));
    vs[0].erase_key(&key).unwrap();
    vs[0].load_share(&other.descriptor, &pid("v1"), sealed(&other, "v1")).unwrap();
    let err = vs[0].refresh_part3(&key, &others(&round1, vs[0].participant()), &inbox[vs[0].participant()]).unwrap_err();
    assert_eq!(err.code, ErrorCode::ResourceConflict);
}

/// A33, durable floor: a validator that installed the refreshed epoch
/// records it outside its share store, so a fresh process of the same
/// validator restored from a backup taken before the refresh refuses the
/// old share. Without the floor the old share would load.
#[test]
fn a33_durable_floor_refuses_a_restored_old_share() {
    use oic_one_time_state_ledger::FileKeyEpochFloor;
    use std::sync::Arc;
    let (vs, dkg) = network();
    let refreshed = run_refresh(&vs.iter().collect::<Vec<_>>(), &ceremony(&["v1", "v2", "v3"], 2, 2)).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let floors = dir.path().join("floors");

    let moved = instance("v1", 50).with_epoch_floor(Arc::new(FileKeyEpochFloor::new(&floors)));
    moved.load_share(&refreshed.descriptor, &pid("v1"), sealed(&refreshed, "v1")).unwrap();
    drop(moved);

    // A restart restored from the old backup: same validator, same floor.
    let restarted = instance("v1", 51).with_epoch_floor(Arc::new(FileKeyEpochFloor::new(&floors)));
    let err = restarted.load_share(&dkg.descriptor, &pid("v1"), sealed(&dkg, "v1")).unwrap_err();
    assert_eq!(err.code, ErrorCode::ResourceConflict, "{}", err.detail);
    assert!(err.detail.contains("durable floor"), "{}", err.detail);
    restarted.load_share(&refreshed.descriptor, &pid("v1"), sealed(&refreshed, "v1")).expect("the current epoch still loads");

    // The memory-only floor of a fresh instance would have let it in.
    instance("v1", 52).load_share(&dkg.descriptor, &pid("v1"), sealed(&dkg, "v1")).expect("without a durable floor the old share loads");
}
