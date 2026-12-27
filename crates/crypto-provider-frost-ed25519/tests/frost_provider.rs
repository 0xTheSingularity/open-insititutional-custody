use ed25519_dalek::Verifier;
use frost_ed25519 as frost;
use oic_canonical_encoding::sha256;
use oic_crypto_provider::*;
use oic_crypto_provider_frost_ed25519::*;
use oic_domain_types::*;
use oic_one_time_state_ledger::{InMemoryLedger, OP_CONSUME};
use rand::rngs::StdRng;
use rand::SeedableRng;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

const KEY: &str = "frost-key-1";

fn pid(s: &str) -> ParticipantId {
    ParticipantId::unchecked(s)
}

fn key() -> KeyId {
    KeyId::unchecked(KEY)
}

fn sid(s: &str) -> SigningSessionId {
    SigningSessionId::unchecked(s)
}

fn make(names: &[&str], same_sealing: bool) -> Vec<FrostEd25519Provider> {
    names
        .iter()
        .enumerate()
        .map(|(i, n)| {
            let sealing = if same_sealing { [9u8; 32] } else { [i as u8 + 1; 32] };
            FrostEd25519Provider::new(pid(n), sealing, Box::new(StdRng::seed_from_u64(1000 + i as u64))).unwrap()
        })
        .collect()
}

fn ceremony(names: &[&str], t: u16, profile: &str) -> KeygenCeremony {
    KeygenCeremony {
        key_id: key(),
        key_epoch: Epoch(1),
        institution_id: InstitutionId::unchecked("inst"),
        environment_id: EnvironmentId::unchecked("dev"),
        participants: names.iter().map(|n| pid(n)).collect(),
        threshold: t,
        networks: vec![NetworkId::unchecked("solana-devnet")],
        recovery_profile: profile.into(),
    }
}

fn payload(msg: &[u8]) -> NativeSigningPayload {
    NativeSigningPayload {
        payload_index: 0,
        scheme_id: SchemeId::Ed25519Pure,
        message_or_digest: Bytes(msg.to_vec()),
        required_key_id: key(),
        native_signing_context: "solana-message-v0".into(),
    }
}

fn round2_msg(session: &SigningSessionId, to: &ParticipantId, pkg: &Bytes, seq: u64) -> PeerMessage {
    PeerMessage {
        session_id: session.clone(),
        key_id: key(),
        key_epoch: Epoch(1),
        from: pid("coordinator"),
        from_generation: Epoch(1),
        to: Some(to.clone()),
        round: 2,
        sequence: seq,
        protocol_version: PROTOCOL_VERSION.into(),
        payload: pkg.clone(),
    }
}

/// In-process coordinator + transport for one signing session.
struct Run<'a> {
    signers: Vec<&'a FrostEd25519Provider>,
    ledgers: BTreeMap<ParticipantId, InMemoryLedger>,
    session: SigningSessionId,
    round1: Vec<PeerMessage>,
}

impl<'a> Run<'a> {
    fn start(signers: Vec<&'a FrostEd25519Provider>, session: &str, msg: &[u8]) -> Run<'a> {
        let ledgers = signers.iter().map(|s| (s.participant().clone(), InMemoryLedger::new())).collect();
        Self::start_with(signers, ledgers, session, msg)
    }

    fn start_with(signers: Vec<&'a FrostEd25519Provider>, ledgers: BTreeMap<ParticipantId, InMemoryLedger>, session: &str, msg: &[u8]) -> Run<'a> {
        let set: Vec<ParticipantId> = signers.iter().map(|s| s.participant().clone()).collect();
        let session = sid(session);
        let mut round1 = Vec::new();
        for s in &signers {
            match s.start_signing_session(&session, &key(), &payload(msg), &set, &ledgers[s.participant()], Epoch(1)).unwrap() {
                ProtocolStep::Send(msgs) => {
                    assert_eq!(msgs.len(), 1);
                    assert_eq!(msgs[0].round, 1);
                    assert_eq!(msgs[0].to, None);
                    assert_eq!(msgs[0].protocol_version, "frost-ed25519/2");
                    round1.extend(msgs);
                }
                other => panic!("unexpected {other:?}"),
            }
        }
        let run = Run { signers, ledgers, session, round1 };
        run.exchange_round1();
        run
    }

    fn exchange_round1(&self) {
        for m in &self.round1 {
            for s in &self.signers {
                if s.participant() != &m.from {
                    assert_eq!(s.advance_protocol(&self.session, m, self.ledger(s)).unwrap(), ProtocolStep::Waiting);
                }
            }
        }
    }

    fn ledger(&self, s: &FrostEd25519Provider) -> &InMemoryLedger {
        &self.ledgers[s.participant()]
    }

    fn commitments(&self) -> Vec<(ParticipantId, Bytes)> {
        self.round1.iter().map(|m| (m.from.clone(), m.payload.clone())).collect()
    }

    fn package(&self, msg: &[u8]) -> Bytes {
        build_signing_package(&self.commitments(), msg).unwrap()
    }

    fn shares(&self, pkg: &Bytes) -> Vec<(ParticipantId, Bytes)> {
        self.signers
            .iter()
            .map(|s| match s.advance_protocol(&self.session, &round2_msg(&self.session, s.participant(), pkg, 10), self.ledger(s)).unwrap() {
                ProtocolStep::Share(b) => (s.participant().clone(), b),
                other => panic!("unexpected {other:?}"),
            })
            .collect()
    }

    fn sign(&self, msg: &[u8]) -> OicResult<SignatureBytes> {
        let pkg = self.package(msg);
        let shares = self.shares(&pkg);
        self.signers[0].aggregate(&self.session, &shares)
    }
}

fn dalek_verify(pk: &PublicKey, msg: &[u8], sig: &SignatureBytes) {
    let vk = ed25519_dalek::VerifyingKey::from_bytes(pk.bytes.as_slice().try_into().unwrap()).unwrap();
    let s = ed25519_dalek::Signature::from_slice(sig.bytes.as_slice()).unwrap();
    vk.verify(msg, &s).unwrap();
    vk.verify_strict(msg, &s).unwrap();
}

#[test]
fn descriptor() {
    let p = &make(&["a"], false)[0];
    let d = p.capabilities();
    assert_eq!(d.backend_id, "frost-ed25519");
    assert_eq!(d.scheme, SchemeId::Ed25519Pure);
    assert_eq!(d.message_convention, MessageConvention::PureMessage);
    assert_eq!(d.topology, ThresholdTopology::Threshold { max_participants: 16, min_threshold: 2 });
    assert!(d.native_verifier_compatible && d.has_one_time_state);
    // Declared: run per participant (tests/refresh.rs), never by one instance alone.
    assert!(d.supports_refresh && d.supports_recover_or_replace);
    assert_eq!(d.share_producing_round, 2);
    assert_eq!(p.refresh_shares(&ceremony(&["a", "b"], 2, "x")).unwrap_err().code, ErrorCode::UnsupportedCapability);
    assert_eq!(p.recover_or_replace(&ceremony(&["a", "b"], 2, "x")).unwrap_err().code, ErrorCode::UnsupportedCapability);
    assert!(FrostEd25519Provider::with_os_rng(pid("z"), [0; 32]).is_ok());
}

#[test]
fn pinned_versions_match_lockfile() {
    let lock = include_str!("../../../Cargo.lock");
    for pin in PINNED_VERSIONS.split(';') {
        let (name, ver) = pin.split_once('=').unwrap();
        assert!(lock.contains(&format!("name = \"{name}\"\nversion = \"{ver}\"")), "Cargo.lock does not resolve {name} to {ver}");
    }
}

#[test]
fn topology_rejects_1_of_1_and_oversize() {
    let ps = make(&["a"], false);
    let d = ps[0].capabilities();
    assert_eq!(check_topology(&d, 1, 1).unwrap_err().code, ErrorCode::UnsupportedCapability);
    assert!(check_topology(&d, 17, 2).is_err());
    assert!(check_topology(&d, 3, 2).is_ok());
    assert_eq!(ps[0].dkg_part1(&ceremony(&["a"], 1, "dkg")).unwrap_err().code, ErrorCode::UnsupportedCapability);
    assert!(ps[0].generate_distributed_key(&ceremony(&["a"], 1, DEALER_PROFILE)).is_err());
}

#[test]
fn dkg_2_of_3_every_subset_verifies_with_ed25519_dalek() {
    let names = ["alice", "bob", "carol"];
    let ps = make(&names, false);
    let refs: Vec<&FrostEd25519Provider> = ps.iter().collect();
    let res = run_dkg(&refs, &ceremony(&names, 2, "dkg")).unwrap();
    assert_eq!(res.descriptor.public_key.bytes.len(), 32);
    assert_eq!(res.descriptor.threshold, 2);
    assert_eq!(res.sealed_shares.len(), 3);
    for (i, j) in [(0, 1), (0, 2), (1, 2), (1, 0), (2, 0), (2, 1)] {
        let msg = format!("solana message signed by {i}{j}");
        let run = Run::start(vec![&ps[i], &ps[j]], &format!("s-{i}-{j}"), msg.as_bytes());
        let sig = run.sign(msg.as_bytes()).unwrap();
        assert_eq!(sig.bytes.len(), 64);
        dalek_verify(&res.descriptor.public_key, msg.as_bytes(), &sig);
        ps[2].verify_result(&res.descriptor.public_key, &payload(msg.as_bytes()), &sig).unwrap();
        assert!(ps[2].verify_result(&res.descriptor.public_key, &payload(b"other"), &sig).is_err());
        // Both signers' records consumed and bound to the message hash.
        for s in &run.signers {
            let rec = run.ledger(s).get(&s.session_record_id(&run.session).unwrap()).unwrap().unwrap();
            assert!(rec.consumed);
            assert_eq!(rec.bound_message_hash, Some(sha256(msg.as_bytes())));
        }
    }
    // run_dkg refuses a provider set that does not match the ceremony participants.
    assert!(run_dkg(&refs[..2], &ceremony(&names, 2, "dkg")).is_err());
}

#[test]
fn dkg_shares_are_sealed_per_instance_and_reload() {
    let names = ["alice", "bob", "carol"];
    let ps = make(&names, false);
    let refs: Vec<&FrostEd25519Provider> = ps.iter().collect();
    let res = run_dkg(&refs, &ceremony(&names, 2, "dkg")).unwrap();
    for (p, sealed) in &res.sealed_shares {
        assert!(sealed.as_slice().starts_with(b"OICSEAL1"));
        // bob's instance cannot open alice's share (different sealing key and participant).
        if p.as_str() == "alice" {
            assert!(ps[1].load_share(&res.descriptor, p, sealed).is_err());
        }
    }
    // Fresh instances (same participant + sealing key, i.e. restarted signers) reload and sign.
    let fresh = make(&names, false);
    for (i, (p, sealed)) in res.sealed_shares.iter().enumerate() {
        fresh[i].load_share(&res.descriptor, p, sealed).unwrap();
    }
    let run = Run::start(vec![&fresh[0], &fresh[2]], "reloaded", b"after restart");
    let sig = run.sign(b"after restart").unwrap();
    dalek_verify(&res.descriptor.public_key, b"after restart", &sig);

    // Descriptor tampering is caught on load.
    let mut d = res.descriptor.clone();
    d.threshold = 3;
    let again = make(&names, false);
    assert_eq!(again[0].load_share(&d, &pid("alice"), &res.sealed_shares[0].1).unwrap_err().code, ErrorCode::ScopeMismatch);
    let mut d2 = res.descriptor.clone();
    d2.public_key.bytes.0[0] ^= 1;
    assert!(again[0].load_share(&d2, &pid("alice"), &res.sealed_shares[0].1).is_err());
    let mut d3 = res.descriptor.clone();
    d3.backend_id = "dev-single-key".into();
    assert!(again[0].load_share(&d3, &pid("alice"), &res.sealed_shares[0].1).is_err());
}

/// A32 (loss of a permitted signer domain): the surviving quorum completes a
/// test transfer without the lost domain, and reviewed recovery (RFC 0001
/// §7.4 "restore one share") brings the lost participant back as an approved
/// replacement instance that signs again. The on-chain half of the scenario —
/// an actual transfer signed by a 2-subset against a live validator — runs in
/// services/chain-rpc's Solana loop; this test owns the loss and restore
/// mechanics. Fencing of the stale instance is covered by
/// peer_message_validation_and_stale_generation.
#[test]
fn a32_lost_domain_survivors_transfer_and_replacement_instance_restores() {
    let (ps, res) = dkg3();
    let transfer = b"test transfer: 1 SOL, vault -> beneficiary-42";

    // bob's domain is lost. The transfer completes with alice and carol
    // alone - no dependence on the lost domain or its cloud account.
    let survivors = Run::start(vec![&ps[0], &ps[2]], "a32-survivors", transfer);
    dalek_verify(&res.descriptor.public_key, transfer, &survivors.sign(transfer).unwrap());

    // Reviewed restore: bob's sealed share recovers into a fresh approved
    // replacement instance, configured with bob's sealing key ([2; 32] in
    // this harness). The sealed blob is all that leaves the backup.
    let replacement = FrostEd25519Provider::new(pid("bob"), [2; 32], Box::new(StdRng::seed_from_u64(7777))).unwrap();
    let (p, sealed) = &res.sealed_shares[1];
    assert_eq!(p.as_str(), "bob");
    replacement.load_share(&res.descriptor, p, sealed).unwrap();

    // The restored domain signs the next transfer with a surviving peer.
    let after = b"test transfer after recovery";
    let run = Run::start(vec![&replacement, &ps[0]], "a32-restored", after);
    dalek_verify(&res.descriptor.public_key, after, &run.sign(after).unwrap());

    // A replacement provisioned with the wrong sealing key - an unapproved
    // instance - cannot take over the share.
    let imposter = FrostEd25519Provider::new(pid("bob"), [0xEE; 32], Box::new(StdRng::seed_from_u64(7778))).unwrap();
    assert!(imposter.load_share(&res.descriptor, p, sealed).is_err());
}

/// A38 (unauthorized plugin/update or debug image attempts key unseal): an
/// image that does not carry the operator-provisioned sealing key cannot
/// unseal any share, whatever else it got right. The configuration-policy
/// half of the scenario is enforced at two higher layers: a signer refuses
/// an envelope whose verifier build is not an accepted build
/// (unknown_verifier_build_hash_is_unsupported in crates/signer), and the
/// signer core refuses to open a session whose verifier_build_hash is not in
/// the node's approved_build_hashes (services/signer-core/src/lib.rs).
#[test]
fn a38_image_without_the_provisioned_sealing_key_cannot_unseal() {
    let (ps, res) = dkg3();
    let (p, sealed) = &res.sealed_shares[0];

    // The unauthorized image knows the participant, descriptor and sealed
    // blob - everything on disk - but not the sealing key.
    let debug_image = FrostEd25519Provider::new(pid("alice"), [0xBD; 32], Box::new(StdRng::seed_from_u64(66))).unwrap();
    assert!(debug_image.load_share(&res.descriptor, p, sealed).is_err());

    // A descriptor rewritten to smuggle the share toward another backend or
    // key is refused even with the right sealing key (context binding).
    let mut d = res.descriptor.clone();
    d.backend_id = "dev-single-key".into();
    assert!(ps[0].load_share(&d, p, sealed).is_err());
}

/// Removal does not revoke: a removed signer that kept its old share still
/// reaches the 2-of-3 threshold with one colluding peer, on the unchanged
/// group key, and the backend declares no refresh or reshare capability
/// (descriptor test), so RFC 0001 §7.4 key replacement and asset migration
/// are the only remedies. The acceptance scenario for removal additionally
/// requires a residual-authority evaluation step in the roster-transition
/// path; that machinery does not exist yet, so this test documents the
/// threat fact without claiming the scenario closed.
#[test]
fn removed_signer_share_keeps_threshold_power_until_assets_migrate() {
    let (ps, res) = dkg3();
    // carol is removed from the roster. Honest nodes fence her stale
    // generation (peer_message_validation_and_stale_generation), but no
    // message reaches her share: with bob colluding, the two of them still
    // produce a valid signature for the vault's unchanged public key.
    let colluders = Run::start(vec![&ps[1], &ps[2]], "post-removal", b"spend after removal");
    let sig = colluders.sign(b"spend after removal").unwrap();
    dalek_verify(&res.descriptor.public_key, b"spend after removal", &sig);
}

#[test]
fn trusted_dealer_path_is_explicit_and_works() {
    let names = ["alice", "bob", "carol"];
    let ps = make(&names, true);
    let err = ps[0].generate_distributed_key(&ceremony(&names, 2, "production")).unwrap_err();
    assert_eq!(err.code, ErrorCode::UnsupportedCapability);
    assert!(err.detail.contains("run_dkg"));

    let res = ps[0].generate_distributed_key(&ceremony(&names, 2, DEALER_PROFILE)).unwrap();
    assert_eq!(res.descriptor.recovery_profile, "dev-trusted-dealer");
    for (i, (p, sealed)) in res.sealed_shares.iter().enumerate() {
        assert_eq!(p, ps[i].participant());
        ps[i].load_share(&res.descriptor, p, sealed).unwrap();
    }
    // Loading another participant's share into an instance is refused.
    assert!(ps[0].load_share(&res.descriptor, &pid("bob"), &res.sealed_shares[1].1).is_err());
    let run = Run::start(vec![&ps[1], &ps[2]], "dealer", b"dealer message");
    let sig = run.sign(b"dealer message").unwrap();
    dalek_verify(&res.descriptor.public_key, b"dealer message", &sig);
}

#[test]
fn dkg_3_of_5() {
    let names = ["p1", "p2", "p3", "p4", "p5"];
    let ps = make(&names, false);
    let refs: Vec<&FrostEd25519Provider> = ps.iter().collect();
    let res = run_dkg(&refs, &ceremony(&names, 3, "dkg")).unwrap();
    let run = Run::start(vec![&ps[0], &ps[2], &ps[4]], "s1", b"three of five");
    dalek_verify(&res.descriptor.public_key, b"three of five", &run.sign(b"three of five").unwrap());
    let run = Run::start(vec![&ps[1], &ps[2], &ps[3], &ps[4]], "s2", b"four of five");
    dalek_verify(&res.descriptor.public_key, b"four of five", &run.sign(b"four of five").unwrap());
    // Below threshold: refused before any record is allocated.
    let ledger = InMemoryLedger::new();
    let err = ps[0].start_signing_session(&sid("s3"), &key(), &payload(b"x"), &[pid("p1"), pid("p2")], &ledger, Epoch(1)).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidRequest);
    assert_eq!(ledger.sequence(), 0);
}

fn dkg3() -> (Vec<FrostEd25519Provider>, DistributedKeyResult) {
    let names = ["alice", "bob", "carol"];
    let ps = make(&names, false);
    let res = {
        let refs: Vec<&FrostEd25519Provider> = ps.iter().collect();
        run_dkg(&refs, &ceremony(&names, 2, "dkg")).unwrap()
    };
    (ps, res)
}

/// `share + 1` as a scalar: still a canonical encoding, but no longer the
/// share the participant's verifying share and commitment commit to.
fn tweak(share: &Bytes) -> Bytes {
    let s = curve25519_dalek::Scalar::from_canonical_bytes(share.as_slice().try_into().unwrap()).unwrap();
    Bytes((s + curve25519_dalek::Scalar::ONE).to_bytes().to_vec())
}

#[test]
fn malicious_share_is_attributed_to_exactly_its_sender() {
    let (ps, res) = dkg3();
    // bob's bogus share: one he produced for a different message in another session.
    let other = Run::start(vec![&ps[0], &ps[1]], "other", b"something else");
    let other_shares = other.shares(&other.package(b"something else"));
    let bogus = other_shares[1].1.clone();

    // All three sign, so a wrong attribution (first signer, last signer,
    // everyone) differs from the right one.
    let run = Run::start(vec![&ps[0], &ps[1], &ps[2]], "real", b"authorized");
    let pkg = run.package(b"authorized");
    let honest = run.shares(&pkg);
    assert_eq!(honest.iter().map(|(p, _)| p.as_str()).collect::<Vec<_>>(), ["alice", "bob", "carol"]);

    let mut shares = honest.clone();
    shares[1].1 = bogus;
    for aggregator in [&ps[0], &ps[2]] {
        let err = aggregator.aggregate(&run.session, &shares).unwrap_err();
        assert_eq!(err.code, ErrorCode::MisbehavingParticipant);
        assert_eq!(err.culprits, vec![pid("bob")], "{}", err.detail);
    }

    // Two cheaters are both named, not only the first one frost finds.
    shares[2].1 = tweak(&honest[2].1);
    let err = ps[0].aggregate(&run.session, &shares).unwrap_err();
    assert_eq!(err.code, ErrorCode::MisbehavingParticipant);
    assert_eq!(err.culprits, vec![pid("bob"), pid("carol")]);

    // Bytes that are not a share at all count against their sender too.
    let mut garbage = honest.clone();
    garbage[2].1 = Bytes(vec![0xff; 32]);
    let err = ps[0].aggregate(&run.session, &garbage).unwrap_err();
    assert_eq!((err.code, err.culprits), (ErrorCode::MisbehavingParticipant, vec![pid("carol")]));

    // Missing, duplicate and outsider shares are refused without blame.
    let err = ps[0].aggregate(&run.session, &shares[..2]).unwrap_err();
    assert!(err.culprits.is_empty() && err.code == ErrorCode::InvalidRequest);
    assert!(ps[0].aggregate(&run.session, &[honest[0].clone(), honest[0].clone(), honest[2].clone()]).unwrap_err().culprits.is_empty());
    assert!(ps[0].aggregate(&run.session, &[honest[0].clone(), honest[1].clone(), (pid("dave"), honest[2].1.clone())]).unwrap_err().culprits.is_empty());

    // The honest shares still aggregate to a valid signature.
    let sig = ps[0].aggregate(&run.session, &honest).unwrap();
    dalek_verify(&res.descriptor.public_key, b"authorized", &sig);
}

fn identity_seed(i: usize) -> [u8; 32] {
    [40 + i as u8; 32]
}

/// Give every provider an identity key and every other provider's public key.
fn with_identities(ps: &[FrostEd25519Provider]) {
    for (i, p) in ps.iter().enumerate() {
        p.set_identity_key(identity_seed(i));
    }
    for a in ps {
        for b in ps {
            if a.participant() != b.participant() {
                a.set_peer_identity(b.participant(), b.identity_public_key().unwrap()).unwrap();
            }
        }
    }
}

/// Gap 0001-15 item 4b: with identity keys every released share carries its
/// sender's signature, so a bad share is pinned on its proven sender, and a
/// relayer who moves, alters or invents shares cannot name anyone.
#[test]
fn signed_shares_prove_who_sent_a_bad_share_and_a_relayer_cannot_frame_anyone() {
    let (ps, res) = dkg3();
    with_identities(&ps);
    let run = Run::start(vec![&ps[0], &ps[1], &ps[2]], "signed", b"authorized");
    let pkg = run.package(b"authorized");
    let honest = run.shares(&pkg);
    assert!(honest.iter().all(|(_, b)| signed_share::is_signed_share(b.as_slice())), "every validator signs its share");

    let open = |i: usize, signed: &Bytes| {
        let vk = ed25519_dalek::SigningKey::from_bytes(&identity_seed(i)).verifying_key();
        signed_share::open_signed_share(&vk, &signed_share::ShareHeader { session_id: &run.session, key_id: &key(), key_epoch: Epoch(1), from: &honest[i].0 }, signed.as_slice()).unwrap()
    };
    let resign = |i: usize, inner: &[u8]| {
        let sk = ed25519_dalek::SigningKey::from_bytes(&identity_seed(i));
        signed_share::sign_share(&sk, &signed_share::ShareHeader { session_id: &run.session, key_id: &key(), key_epoch: Epoch(1), from: &honest[i].0 }, inner).unwrap()
    };

    // bob and carol each send a validly signed but wrong share: both are named, and the proof is theirs.
    let mut shares = honest.clone();
    shares[1].1 = resign(1, tweak(&open(1, &honest[1].1)).as_slice());
    for aggregator in [&ps[0], &ps[2]] {
        let err = aggregator.aggregate(&run.session, &shares).unwrap_err();
        assert_eq!((err.code, err.culprits), (ErrorCode::MisbehavingParticipant, vec![pid("bob")]));
    }
    shares[2].1 = resign(2, &[0xff; 32]);
    let err = ps[0].aggregate(&run.session, &shares).unwrap_err();
    assert_eq!((err.code, err.culprits), (ErrorCode::MisbehavingParticipant, vec![pid("bob"), pid("carol")]));

    // A relayer's tampering names nobody: relabelled, bit-flipped, unsigned, re-signed by another key.
    let nobody = |shares: &[(ParticipantId, Bytes)], code: ErrorCode, what: &str| {
        let err = ps[0].aggregate(&run.session, shares).unwrap_err();
        assert_eq!(err.code, code, "{what}: {}", err.detail);
        assert!(err.culprits.is_empty(), "{what}");
    };
    let mut relabelled = honest.clone();
    relabelled[1].1 = honest[2].1.clone();
    nobody(&relabelled, ErrorCode::InvalidSignature, "relabelled");
    let mut flipped = honest.clone();
    let mut bytes = flipped[2].1.as_slice().to_vec();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    flipped[2].1 = Bytes(bytes);
    nobody(&flipped, ErrorCode::InvalidSignature, "bit flipped");
    let mut unsigned = honest.clone();
    unsigned[1].1 = open(1, &honest[1].1);
    nobody(&unsigned, ErrorCode::InvalidRequest, "unsigned");
    let mut impostor = honest.clone();
    let thief = ed25519_dalek::SigningKey::from_bytes(&identity_seed(0));
    impostor[1].1 = signed_share::sign_share(&thief, &signed_share::ShareHeader { session_id: &run.session, key_id: &key(), key_epoch: Epoch(1), from: &honest[1].0 }, &[0; 32]).unwrap();
    nobody(&impostor, ErrorCode::InvalidSignature, "signed by another validator's key");
    // The same signed share does not verify in another session.
    let other = sid("signed-other");
    let bob = ed25519_dalek::SigningKey::from_bytes(&identity_seed(1));
    let mut replayed = honest.clone();
    replayed[1].1 = signed_share::sign_share(&bob, &signed_share::ShareHeader { session_id: &other, key_id: &key(), key_epoch: Epoch(1), from: &honest[1].0 }, open(1, &honest[1].1).as_slice()).unwrap();
    nobody(&replayed, ErrorCode::InvalidSignature, "replayed from another session");

    // The honest shares still make a valid signature.
    let sig = ps[0].aggregate(&run.session, &honest).unwrap();
    dalek_verify(&res.descriptor.public_key, b"authorized", &sig);
}

/// An instance with no identity key cannot read a signed share and says so
/// instead of blaming its honest sender; an instance with one refuses the
/// share of a peer whose key it does not hold.
#[test]
fn signed_shares_are_refused_unblamed_where_their_origin_cannot_be_checked() {
    // No identity key here: bob's share arrives signed.
    let (ps, _) = dkg3();
    let run = Run::start(vec![&ps[0], &ps[1]], "keyless", b"m");
    let mut shares = run.shares(&run.package(b"m"));
    let bob = ed25519_dalek::SigningKey::from_bytes(&identity_seed(1));
    shares[1].1 = signed_share::sign_share(&bob, &signed_share::ShareHeader { session_id: &run.session, key_id: &key(), key_epoch: Epoch(1), from: &shares[1].0 }, shares[1].1.as_slice()).unwrap();
    let err = ps[0].aggregate(&run.session, &shares).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidRequest, "{}", err.detail);
    assert!(err.culprits.is_empty(), "{}", err.detail);

    // alice has an identity key but none for bob, whose instance has no key and sends a plain share.
    let (qs, _) = dkg3();
    qs[0].set_identity_key(identity_seed(0));
    let run = Run::start(vec![&qs[0], &qs[1]], "no-peer-key", b"m");
    let shares = run.shares(&run.package(b"m"));
    assert!(signed_share::is_signed_share(shares[0].1.as_slice()) && !signed_share::is_signed_share(shares[1].1.as_slice()));
    let err = qs[0].aggregate(&run.session, &shares).unwrap_err();
    assert_eq!(err.code, ErrorCode::ScopeMismatch, "{}", err.detail);
    assert!(err.culprits.is_empty());
}

#[test]
fn honest_aggregate_after_rejections_and_aggregate_preconditions() {
    let (ps, res) = dkg3();
    let run = Run::start(vec![&ps[0], &ps[1]], "agg", b"m");
    // Before releasing a share the instance holds no package.
    assert_eq!(ps[0].aggregate(&run.session, &[]).unwrap_err().code, ErrorCode::InvalidRequest);
    let pkg = run.package(b"m");
    let shares = run.shares(&pkg);
    // carol never signed this session: unknown session for her.
    assert_eq!(ps[2].aggregate(&run.session, &shares).unwrap_err().code, ErrorCode::NotFound);
    let sig = ps[1].aggregate(&run.session, &shares).unwrap();
    dalek_verify(&res.descriptor.public_key, b"m", &sig);
    assert_eq!(ps[0].aggregate(&run.session, &shares).unwrap(), sig);
}

#[test]
fn coordinator_substitution_rejected_before_consumption() {
    let (ps, res) = dkg3();
    let run = Run::start(vec![&ps[0], &ps[1]], "sub", b"authorized message");
    let alice = &ps[0];
    let record = alice.session_record_id(&run.session).unwrap();
    let send = |pkg: &Bytes, seq: u64| alice.advance_protocol(&run.session, &round2_msg(&run.session, alice.participant(), pkg, seq), run.ledger(alice));

    // 1. Different message.
    let evil = build_signing_package(&run.commitments(), b"drain the vault").unwrap();
    assert_eq!(send(&evil, 2).unwrap_err().code, ErrorCode::ScopeMismatch);
    // 2. Own commitment replaced by a fresh one from elsewhere.
    let other = Run::start(vec![&ps[0], &ps[1]], "decoy", b"authorized message");
    let mut swapped = run.commitments();
    swapped[0].1 = other.commitments()[0].1.clone();
    assert_eq!(send(&build_signing_package(&swapped, b"authorized message").unwrap(), 3).unwrap_err().code, ErrorCode::ScopeMismatch);
    // 3. Peer commitment substituted (bob's).
    let mut swapped = run.commitments();
    swapped[1].1 = other.commitments()[1].1.clone();
    assert_eq!(send(&build_signing_package(&swapped, b"authorized message").unwrap(), 4).unwrap_err().code, ErrorCode::ScopeMismatch);
    // 4. Participant set changed (carol added).
    let carol_commit = match ps[2].start_signing_session(&sid("c"), &key(), &payload(b"x"), &[pid("alice"), pid("carol")], &InMemoryLedger::new(), Epoch(1)).unwrap() {
        ProtocolStep::Send(m) => m[0].payload.clone(),
        _ => unreachable!(),
    };
    let mut extended = run.commitments();
    extended.push((pid("carol"), carol_commit));
    assert_eq!(send(&build_signing_package(&extended, b"authorized message").unwrap(), 5).unwrap_err().code, ErrorCode::ScopeMismatch);
    // 5. Garbage package.
    assert!(send(&Bytes(vec![1, 2, 3]), 6).is_err());

    // Nothing consumed by any of the above.
    assert!(!run.ledger(alice).get(&record).unwrap().unwrap().consumed);
    assert_eq!(run.ledger(alice).sequence(), 1);

    // The honest package still works and the signature verifies.
    let pkg = run.package(b"authorized message");
    let a = match send(&pkg, 7).unwrap() {
        ProtocolStep::Share(b) => b,
        o => panic!("{o:?}"),
    };
    let b = match ps[1].advance_protocol(&run.session, &round2_msg(&run.session, ps[1].participant(), &pkg, 1), run.ledger(&ps[1])).unwrap() {
        ProtocolStep::Share(b) => b,
        o => panic!("{o:?}"),
    };
    let sig = alice.aggregate(&run.session, &[(pid("alice"), a), (pid("bob"), b)]).unwrap();
    dalek_verify(&res.descriptor.public_key, b"authorized message", &sig);
}

#[test]
fn replayed_round2_produces_no_second_share() {
    let (ps, _) = dkg3();
    let run = Run::start(vec![&ps[0], &ps[1]], "replay", b"once");
    let pkg = run.package(b"once");
    let _ = run.shares(&pkg);
    let alice = &ps[0];
    let again = alice.advance_protocol(&run.session, &round2_msg(&run.session, alice.participant(), &pkg, 99), run.ledger(alice)).unwrap();
    assert!(matches!(again, ProtocolStep::Aborted(_)));
    assert_eq!(run.ledger(alice).sequence(), 2, "one allocate + one consume");
    // Restarting the same session id is refused.
    let err = alice
        .start_signing_session(&run.session, &key(), &payload(b"once"), &[pid("alice"), pid("bob")], run.ledger(alice), Epoch(1))
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::ResourceConflict);
}

#[test]
fn terminal_sessions_are_bounded() {
    let (ps, res) = dkg3();
    let alice = &ps[0];
    // A spent session (share released) and an open one, both older than the flood.
    let spent = Run::start(vec![&ps[0], &ps[1]], "spent", b"m");
    let pkg = spent.package(b"m");
    let _ = spent.shares(&pkg);
    let spent_record = alice.session_record_id(&spent.session).unwrap();
    let open = Run::start(vec![&ps[0], &ps[1]], "open", b"o");

    let ledger = InMemoryLedger::new();
    let set = [pid("alice"), pid("bob")];
    let flood = |i: usize| {
        let id = sid(&format!("failed-{i}"));
        alice.start_signing_session(&id, &key(), &payload(b"f"), &set, &ledger, Epoch(1)).unwrap();
        alice.abort_session(&id, "attempt failed").unwrap();
    };
    for i in 0..MAX_TERMINAL_SESSIONS {
        flood(i);
    }
    // MAX_TERMINAL_SESSIONS + 1 terminal entries: nothing is dropped until the next start.
    assert_eq!(alice.session_record_id(&spent.session).unwrap(), spent_record);
    flood(MAX_TERMINAL_SESSIONS);
    assert_eq!(alice.session_record_id(&spent.session).unwrap_err().code, ErrorCode::NotFound);
    assert!(alice.session_record_id(&sid("failed-0")).is_ok());
    for i in MAX_TERMINAL_SESSIONS + 1..MAX_TERMINAL_SESSIONS + 100 {
        flood(i);
    }
    for i in 0..MAX_TERMINAL_SESSIONS + 100 {
        assert_eq!(alice.session_record_id(&sid(&format!("failed-{i}"))).is_ok(), i >= 99, "failed-{i}");
    }

    // The evicted spent session yields no share and its record stays consumed.
    let replay = alice.advance_protocol(&spent.session, &round2_msg(&spent.session, alice.participant(), &pkg, 99), spent.ledger(alice));
    assert_eq!(replay.unwrap_err().code, ErrorCode::NotFound);
    assert!(spent.ledger(alice).get(&spent_record).unwrap().unwrap().consumed);
    assert_eq!(spent.ledger(alice).sequence(), 2, "one allocate + one consume");
    assert_eq!(alice.aggregate(&spent.session, &[]).unwrap_err().code, ErrorCode::NotFound);

    // The open session is never reclaimed and still signs.
    dalek_verify(&res.descriptor.public_key, b"o", &open.sign(b"o").unwrap());
}

#[test]
fn consume_failure_produces_no_share_and_aborts() {
    let (ps, res) = dkg3();
    let fail = Arc::new(AtomicBool::new(true));
    let f2 = fail.clone();
    let mut ledgers = BTreeMap::new();
    ledgers.insert(
        pid("alice"),
        InMemoryLedger::new().with_fault_hook(Box::new(move |op, _| {
            if op == OP_CONSUME && f2.load(Ordering::SeqCst) {
                Err(OicError::internal("crash before consume write"))
            } else {
                Ok(())
            }
        })),
    );
    ledgers.insert(pid("bob"), InMemoryLedger::new());
    let run = Run::start_with(vec![&ps[0], &ps[1]], ledgers, "fault", b"m");
    let pkg = run.package(b"m");
    let alice = &ps[0];
    let err = alice.advance_protocol(&run.session, &round2_msg(&run.session, alice.participant(), &pkg, 5), run.ledger(alice)).unwrap_err();
    assert_eq!(err.code, ErrorCode::Internal);
    let record = alice.session_record_id(&run.session).unwrap();
    assert!(!run.ledger(alice).get(&record).unwrap().unwrap().consumed);
    // Ledger healthy again: the aborted session still never signs (nonces wiped).
    fail.store(false, Ordering::SeqCst);
    let again = alice.advance_protocol(&run.session, &round2_msg(&run.session, alice.participant(), &pkg, 6), run.ledger(alice)).unwrap();
    assert!(matches!(again, ProtocolStep::Aborted(_)));
    // Retry = new session, new record, fresh nonces.
    let retry = Run::start(vec![&ps[0], &ps[1]], "fault-retry", b"m");
    assert_ne!(alice.session_record_id(&retry.session).unwrap(), record);
    dalek_verify(&res.descriptor.public_key, b"m", &retry.sign(b"m").unwrap());
}

#[test]
fn abort_session_wipes_nonces() {
    let (ps, _) = dkg3();
    let run = Run::start(vec![&ps[0], &ps[1]], "abort", b"m");
    ps[0].abort_session(&run.session, "timeout").unwrap();
    let pkg = run.package(b"m");
    let r = ps[0].advance_protocol(&run.session, &round2_msg(&run.session, &pid("alice"), &pkg, 5), run.ledger(&ps[0])).unwrap();
    assert!(matches!(r, ProtocolStep::Aborted(ref s) if s.contains("timeout")));
    assert_eq!(ps[0].abort_session(&sid("nope"), "x").unwrap_err().code, ErrorCode::NotFound);
}

#[test]
fn peer_message_validation_and_stale_generation() {
    let (ps, _) = dkg3();
    let (alice, bob) = (&ps[0], &ps[1]);
    alice.set_roster_generation(&pid("bob"), Epoch(5)).unwrap();
    assert_eq!(alice.roster_generation(&pid("bob")), Epoch(5));
    assert_eq!(alice.roster_generation(&pid("carol")), Epoch(0));
    assert_eq!(alice.set_roster_generation(&pid("bob"), Epoch(4)).unwrap_err().code, ErrorCode::ResourceConflict);

    let la = InMemoryLedger::new();
    let lb = InMemoryLedger::new();
    let set = [pid("alice"), pid("bob")];
    let s = sid("gen");
    alice.start_signing_session(&s, &key(), &payload(b"m"), &set, &la, Epoch(1)).unwrap();
    let mut bob_r1 = match bob.start_signing_session(&s, &key(), &payload(b"m"), &set, &lb, Epoch(4)).unwrap() {
        ProtocolStep::Send(m) => m[0].clone(),
        _ => unreachable!(),
    };
    assert_eq!(bob_r1.from_generation, Epoch(4));
    // Stale generation (4 < roster 5) rejected.
    assert_eq!(alice.advance_protocol(&s, &bob_r1, &la).unwrap_err().code, ErrorCode::ScopeMismatch);

    let check = |m: &PeerMessage| alice.advance_protocol(&s, m, &la);
    bob_r1.from_generation = Epoch(5);
    let mut m = bob_r1.clone();
    m.protocol_version = "frost-ed25519/1".into();
    assert!(check(&m).is_err());
    let mut m = bob_r1.clone();
    m.session_id = sid("other");
    assert_eq!(check(&m).unwrap_err().code, ErrorCode::ScopeMismatch);
    let mut m = bob_r1.clone();
    m.key_epoch = Epoch(9);
    assert!(check(&m).is_err());
    let mut m = bob_r1.clone();
    m.from = pid("carol");
    assert_eq!(check(&m).unwrap_err().code, ErrorCode::ScopeMismatch, "carol is not in the signing set");
    let mut m = bob_r1.clone();
    m.from = pid("alice");
    assert!(check(&m).is_err(), "spoofed self");
    let mut m = bob_r1.clone();
    m.to = Some(pid("carol"));
    assert!(check(&m).is_err());
    let mut m = bob_r1.clone();
    m.round = 3;
    assert!(check(&m).is_err());
    let mut m = bob_r1.clone();
    m.payload = Bytes(vec![0; 5]);
    assert!(check(&m).is_err());
    assert_eq!(alice.advance_protocol(&sid("unknown"), &bob_r1, &la).unwrap_err().code, ErrorCode::NotFound);

    // Current generation accepted once; duplicates and non-monotonic sequences rejected.
    assert_eq!(check(&bob_r1).unwrap(), ProtocolStep::Waiting);
    assert_eq!(check(&bob_r1).unwrap_err().code, ErrorCode::ResourceConflict);
    let mut dup = bob_r1.clone();
    dup.sequence = 2;
    assert_eq!(check(&dup).unwrap_err().code, ErrorCode::ResourceConflict, "duplicate commitment");

    // The roster snapshot is per session: raising it later does not affect this session,
    // but a new session enforces it.
    alice.set_roster_generation(&pid("bob"), Epoch(6)).unwrap();
    let s2 = sid("gen2");
    alice.start_signing_session(&s2, &key(), &payload(b"m"), &set, &la, Epoch(1)).unwrap();
    let mut m = bob_r1.clone();
    m.session_id = s2.clone();
    assert_eq!(alice.advance_protocol(&s2, &m, &la).unwrap_err().code, ErrorCode::ScopeMismatch);
}

#[test]
fn start_session_rejections() {
    let (ps, _) = dkg3();
    let l = InMemoryLedger::new();
    let set = [pid("alice"), pid("bob")];
    let mut pl = payload(b"m");
    pl.scheme_id = SchemeId::EcdsaSecp256k1Keccak256Prehashed;
    assert_eq!(ps[0].start_signing_session(&sid("a"), &key(), &pl, &set, &l, Epoch(1)).unwrap_err().code, ErrorCode::UnsupportedCapability);
    let mut pl = payload(b"m");
    pl.required_key_id = KeyId::unchecked("other");
    assert_eq!(ps[0].start_signing_session(&sid("a"), &key(), &pl, &set, &l, Epoch(1)).unwrap_err().code, ErrorCode::ScopeMismatch);
    assert_eq!(
        ps[0].start_signing_session(&sid("a"), &KeyId::unchecked("other"), &pl, &set, &l, Epoch(1)).unwrap_err().code,
        ErrorCode::NotFound
    );
    assert_eq!(
        ps[0].start_signing_session(&sid("a"), &key(), &payload(b"m"), &[pid("bob"), pid("carol")], &l, Epoch(1)).unwrap_err().code,
        ErrorCode::ScopeMismatch,
        "self not in set"
    );
    assert_eq!(
        ps[0].start_signing_session(&sid("a"), &key(), &payload(b"m"), &[pid("alice"), pid("mallory")], &l, Epoch(1)).unwrap_err().code,
        ErrorCode::ScopeMismatch
    );
    assert!(ps[0].start_signing_session(&sid("a"), &key(), &payload(b"m"), &[pid("alice"), pid("alice")], &l, Epoch(1)).is_err());
    assert_eq!(l.sequence(), 0);
}

#[test]
fn serialized_share_round_trips() {
    let (ps, _) = dkg3();
    let run = Run::start(vec![&ps[0], &ps[1]], "rt", b"m");
    let shares = run.shares(&run.package(b"m"));
    for (_, b) in &shares {
        assert_eq!(b.len(), 32);
        let parsed = frost::round2::SignatureShare::deserialize(b.as_slice()).unwrap();
        assert_eq!(parsed.serialize(), b.0);
    }
    // Round-1 commitments and the package also round-trip.
    let c = frost::round1::SigningCommitments::deserialize(run.round1[0].payload.as_slice()).unwrap();
    assert_eq!(c.serialize().unwrap(), run.round1[0].payload.0);
    let pkg = run.package(b"m");
    let parsed = frost::SigningPackage::deserialize(pkg.as_slice()).unwrap();
    assert_eq!(parsed.message().as_slice(), b"m");
    assert_eq!(parsed.serialize().unwrap(), pkg.0);
}

#[test]
fn build_signing_package_rejects_duplicates_and_garbage() {
    let (ps, _) = dkg3();
    let run = Run::start(vec![&ps[0], &ps[1]], "b", b"m");
    let mut c = run.commitments();
    c.push(c[0].clone());
    assert!(build_signing_package(&c, b"m").is_err());
    assert!(build_signing_package(&[(pid("alice"), Bytes(vec![1]))], b"m").is_err());
    assert_ne!(participant_identifier(&pid("alice")).unwrap(), participant_identifier(&pid("bob")).unwrap());
}

#[test]
fn dkg_per_participant_misuse() {
    let names = ["alice", "bob", "carol"];
    let ps = make(&names, false);
    let c = ceremony(&names, 2, "dkg");
    // Outsider cannot join.
    let outsider = &make(&["mallory"], false)[0];
    assert_eq!(outsider.dkg_part1(&c).unwrap_err().code, ErrorCode::ScopeMismatch);
    // Out-of-order calls.
    assert_eq!(ps[0].dkg_part2(&key(), &BTreeMap::new()).unwrap_err().code, ErrorCode::NotFound);
    assert_eq!(ps[0].dkg_part3(&key(), &BTreeMap::new(), &BTreeMap::new()).unwrap_err().code, ErrorCode::NotFound);
    let r1: BTreeMap<ParticipantId, Bytes> = ps.iter().map(|p| (p.participant().clone(), p.dkg_part1(&c).unwrap())).collect();
    assert_eq!(ps[0].dkg_part1(&c).unwrap_err().code, ErrorCode::ResourceConflict);
    assert!(ps[0].dkg_part3(&key(), &BTreeMap::new(), &BTreeMap::new()).is_err(), "round 3 before round 2");
    // Missing a peer's round-1 package fails and ends that participant's run.
    let only_bob: BTreeMap<_, _> = r1.iter().filter(|(k, _)| k.as_str() == "bob").map(|(k, v)| (k.clone(), v.clone())).collect();
    assert!(ps[0].dkg_part2(&key(), &only_bob).is_err());
    assert_eq!(ps[0].dkg_part2(&key(), &only_bob).unwrap_err().code, ErrorCode::NotFound);
    // run_dkg requires exactly one provider per participant.
    let fresh = make(&names, false);
    assert!(run_dkg(&[&fresh[0], &fresh[1]], &c).is_err());
}
