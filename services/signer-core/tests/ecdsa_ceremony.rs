//! A33 for cggmp24 secp256k1 (EVM): share refresh and lost-share repair run
//! as signer-core ceremonies over signed, participant-addressed
//! `mpc.ceremony` frames, with every deal and protocol message encrypted to
//! its recipient. Three in-process cores; this test relays the frames.
//!
//! Not audited; never use with real funds. The reshare construction awaits
//! Naman's specialist cryptography review. Signatures are checked with
//! `k256`, not with the code under test.
//!
//! Each run proves Paillier parameters twice, so the test is #[ignore]d in
//! the build job and runs in the CI job "ECDSA user-share acceptance":
//! `cargo test --release --locked -p oic-service-signer-core --test ecdsa_ceremony -- --ignored`.

#[path = "../../coordinator/tests/common/mod.rs"]
mod common;

use common::*;
use ed25519_dalek::{Signer as _, SigningKey};
use k256::ecdsa::{RecoveryId, Signature as EcdsaSignature, VerifyingKey as K256Key};
use oic_adapter_api::ChainProfile;
use oic_audit::{AuditLog, AuditLogConfig, FileAuditLog};
use oic_canonical_encoding::{canonical_bytes, from_canonical_bytes};
use oic_chain_simulator::{evm::{EvmSimConfig, EvmSimulator}, SimClock};
use oic_crypto_provider::*;
use oic_crypto_provider_cggmp24_secp256k1::user_share::UserShareKey;
use oic_crypto_provider_cggmp24_secp256k1::{run_dkg, Cggmp24Secp256k1Provider, Primes};
use oic_domain_types::*;
use oic_membership::Node;
use oic_membership::*;
use oic_one_time_state_ledger::{FileKeyEpochFloor, InMemoryLedger};
use oic_peer_wire::{CeremonyOpen, CeremonyProcedure};
use oic_service_signer_core::{ceremony_key_paths, staged_key_dir, CeremonyStatus, CoreConfig, PrimeSource, SignerCore};
use std::collections::{BTreeMap, VecDeque};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

fn node_id(n: usize) -> NodeId {
    NodeId::unchecked(format!("node-{n}"))
}

fn public(seed: u8) -> PublicKey {
    PublicKey { scheme: SchemeId::Ed25519Pure, bytes: SigningKey::from_bytes(&[seed; 32]).verifying_key().to_bytes().to_vec().into() }
}

fn fixture_primes() -> Vec<Primes> {
    serde_json::from_str(include_str!("../../../crates/crypto-provider-cggmp24-secp256k1/tests/fixtures/primes-128.json")).unwrap()
}

/// Participant `i`'s primes from the fixture (test only: a deployment uses
/// each set once). Each source first answers "not ready", like a pool still
/// generating, so every ceremony starts from an outbound sweep's retry.
fn primes_for(i: usize) -> PrimeSource {
    let asked = Arc::new(std::sync::atomic::AtomicBool::new(false));
    Arc::new(move || Ok(asked.swap(true, std::sync::atomic::Ordering::SeqCst).then(|| fixture_primes().swap_remove(i))))
}

fn identity_seed(i: usize) -> [u8; 32] {
    [0x90 + i as u8; 32]
}

struct Member {
    provider: Arc<Cggmp24Secp256k1Provider>,
    signer: Arc<oic_signer::Signer>,
    keys: PathBuf,
}

struct Fixture {
    world: World,
    profile: ChainProfile,
    adapter: Arc<dyn oic_adapter_api::ChainAdapter>,
    key: KeyDescriptor,
    sealed: Vec<(ParticipantId, Bytes)>,
    floors: PathBuf,
}

/// A cggmp24 2-of-3 EVM key at epoch 1 from the offline key ceremony.
fn fixture(dir: &Path) -> Fixture {
    let world = World::new();
    let sim = EvmSimulator::new(EvmSimConfig::with_seed([7; 32]), SimClock::new(now())).unwrap();
    let profile = sim.profile();
    let providers: Vec<Cggmp24Secp256k1Provider> = (0..3).map(|i| Cggmp24Secp256k1Provider::with_os_rng(pid(i + 1), [0x61 + i; 32])).collect();
    let dkg = run_dkg(
        &providers.iter().collect::<Vec<_>>(),
        &KeygenCeremony {
            key_id: KeyId::unchecked("key-evm-cggmp"),
            key_epoch: Epoch(1),
            institution_id: inst(),
            environment_id: env_id(),
            participants: (1..=3).map(pid).collect(),
            threshold: 2,
            networks: vec![profile.network_id.clone()],
            recovery_profile: "dkg".into(),
        },
        fixture_primes(),
    )
    .unwrap();
    // Each node's floor directory goes inside it, as `oic-node` keeps its
    // floor beside the ledger witness: a floor needs an existing parent.
    std::fs::DirBuilder::new().mode(0o700).create(dir.join("floors")).unwrap();
    Fixture { world, profile, adapter: Arc::new(oic_adapter_evm::EvmAdapter), key: dkg.descriptor, sealed: dkg.sealed_shares, floors: dir.join("floors") }
}

/// Participant `i` (0-based): a fresh provider with its durable epoch
/// floor, a signer, and a key store; with `loaded`, the epoch-1 share is
/// loaded and stored as a completed ceremony's output.
fn member(dir: &Path, f: &Fixture, i: usize, loaded: bool) -> Member {
    let p = pid(i as u8 + 1);
    let provider = Cggmp24Secp256k1Provider::with_os_rng(p.clone(), [0x61 + i as u8; 32])
        .with_epoch_floor(Arc::new(FileKeyEpochFloor::new(f.floors.join(format!("node-{i}")))));
    provider.set_identity_key(identity_seed(i));
    for peer in (0..3).filter(|peer| *peer != i) {
        provider.set_peer_identity(&pid(peer as u8 + 1), SigningKey::from_bytes(&identity_seed(peer)).verifying_key().to_bytes()).unwrap();
    }
    let provider = Arc::new(provider);
    let roots = f.world.trust_roots(vec![f.profile.clone()]);
    let node = open_node(&p, roots, f.adapter.clone(), provider.clone());
    let keys = dir.join(format!("keys-{i}-{}", rand::random::<u32>()));
    std::fs::DirBuilder::new().mode(0o700).create(&keys).unwrap();
    if loaded {
        let sealed = &f.sealed[i].1;
        node.signer.load_key(&f.key, sealed).unwrap();
        let (descriptor_path, share_path) = ceremony_key_paths(&keys, &f.key.key_id, f.key.key_epoch);
        std::fs::DirBuilder::new().mode(0o700).create(descriptor_path.parent().unwrap()).unwrap();
        std::fs::write(&share_path, sealed.as_slice()).unwrap();
        std::fs::write(&descriptor_path, canonical_bytes(&f.key).unwrap()).unwrap();
    }
    Member { provider, signer: node.signer, keys }
}

/// Three signer nodes, key committees for epochs 1 to 5 (the whole
/// committee each time), and the `mpc.ceremony` channel.
fn roster(f: &Fixture, members: &[Member]) -> (SignedRoster, AdminTrust) {
    let backend = members[0].signer.backend().clone();
    let mut nodes: Vec<Node> = members
        .iter()
        .enumerate()
        .map(|(i, m)| Node {
            node_id: node_id(i),
            domain_id: TrustDomainId::unchecked(format!("domain-{i}")),
            roles: vec![Role::Signer],
            transport_key: public(120 + i as u8),
            consensus_key: None,
            attestation_key: Some(public(140 + i as u8)),
            address: format!("127.0.0.1:{}", 33000 + i).parse().unwrap(),
            peer_class: PeerClass::Primary,
            participant_keys: BTreeMap::from([(pid(i as u8 + 1), public(80 + i as u8))]),
            approved_build_hashes: vec![f.adapter.manifest().verifier_build_hash],
            signer_instance_generation: m.signer.generation(),
            required_attestation: None,
        })
        .collect();
    nodes.push(Node {
        node_id: node_id(4),
        domain_id: TrustDomainId::unchecked("domain-4"),
        roles: vec![Role::Authority],
        transport_key: public(124),
        consensus_key: None,
        attestation_key: None,
        address: "127.0.0.1:33004".parse().unwrap(),
        peer_class: PeerClass::Primary,
        participant_keys: BTreeMap::new(),
        approved_build_hashes: vec![],
        signer_instance_generation: Epoch(0),
        required_attestation: None,
    });
    let committee = |epoch: u64| Committee {
        committee_id: CommitteeId::unchecked(format!("evm-key-{epoch}")),
        kind: CommitteeKind::Key { key_id: f.key.key_id.clone(), key_epoch: Epoch(epoch), participants: f.key.participants.clone(), backend: backend.clone() },
        members: (0..3).map(node_id).collect(),
        threshold: 2,
    };
    let body = RosterBody {
        institution_id: inst(),
        environment_id: env_id(),
        roster_epoch: 0,
        previous_roster_hash: Hash32::ZERO,
        genesis_hash: Hash32::ZERO,
        commonware_release: COMMONWARE_RELEASE.into(),
        wire_version: WIRE_VERSION,
        trust_domains: nodes
            .iter()
            .map(|n| TrustDomain {
                domain_id: n.domain_id.clone(),
                administrators: vec![f.world.admins[0].0.clone()],
                failure_domain_notes: "Independent IAM, hardware, backups and operators".into(),
            })
            .collect(),
        nodes,
        committees: vec![
            committee(1),
            committee(2),
            committee(3),
            committee(4),
            committee(5),
            committee(6),
            Committee { committee_id: CommitteeId::unchecked("authority"), kind: CommitteeKind::AuthorityD1, members: vec![node_id(4)], threshold: 1 },
        ],
        channel_acl: vec![ChannelSpec { channel: 21, sender_roles: vec![Role::Signer], receiver_roles: vec![Role::Signer], max_message_size: 65536, quota: 100 }],
        tolerated_domain_compromises: 1,
        activation: Activation { not_before: now(), authority_commit_reference: None },
    };
    let hash = roster_hash(&body).unwrap();
    let signatures = f.world.admins[..2]
        .iter()
        .map(|(id, key)| CredentialSignature {
            credential_id: id.clone(),
            signature: SignatureBytes { scheme: SchemeId::Ed25519Pure, bytes: key.sign(hash.as_ref()).to_bytes().to_vec().into() },
        })
        .collect();
    let admins = AdminTrust {
        threshold: 2,
        credentials: f.world.admins.iter().map(|(id, key)| (id.clone(), PublicKey { scheme: SchemeId::Ed25519Pure, bytes: key.verifying_key().to_bytes().to_vec().into() })).collect(),
    };
    (SignedRoster { body, signatures }, admins)
}

struct Core {
    core: SignerCore,
    audit: Arc<FileAuditLog>,
}

fn core(dir: &Path, f: &Fixture, roster: &SignedRoster, admins: &AdminTrust, i: usize, m: &Member, tag: &str) -> Core {
    let audit = Arc::new(
        FileAuditLog::open(
            dir.join(format!("audit-{i}-{tag}")),
            Some(0),
            AuditLogConfig::new(KeyId::unchecked(format!("audit-{i}")), SigningKey::from_bytes(&[200 + i as u8; 32]), f.world.clock.clone()),
        )
        .unwrap(),
    );
    let core = SignerCore::open(
        CoreConfig {
            node_id: node_id(i),
            roster: roster.clone(),
            previous_roster: None,
            admins: admins.clone(),
            committed_roster_hash: roster_hash(&roster.body).unwrap(),
            halt_state_path: dir.join(format!("halt-{i}-{tag}")),
            minimum_halt_sequence: 0,
            audit: audit.clone(),
        },
        m.signer.clone(),
        SigningKey::from_bytes(&[80 + i as u8; 32]),
        f.world.clock.clone(),
    )
    .unwrap()
    .with_ecdsa_ceremonies(m.provider.clone(), m.keys.clone(), primes_for(i))
    .unwrap();
    Core { core, audit }
}

/// Relay every queued frame to its recipient (every other sweep in reverse
/// order) until no core reports `Running` for `id`. Frames to the last core
/// wait until no other core has a new frame to receive, so it derives after
/// its peers and completes on their results while its own result to them is
/// still queued (the order a real network produces).
fn run(cores: &[&Core], id: &SigningSessionId) -> Vec<Option<CeremonyStatus>> {
    let lagging = node_id(cores.len() - 1);
    let mut relayed = std::collections::HashSet::new();
    let mut refused: BTreeMap<usize, String> = BTreeMap::new();
    for sweep in 0..400 {
        let mut frames = Vec::new();
        for (from, c) in cores.iter().enumerate() {
            let mut offset = 0;
            while let Some(m) = c.core.outbound_at(offset) {
                frames.push((node_id(from), m));
                offset += 1;
            }
        }
        if sweep % 2 == 1 {
            frames.reverse();
        }
        if frames.iter().any(|(_, f)| f.to != lagging && !relayed.contains(&f.frame)) {
            frames.retain(|(_, f)| f.to != lagging);
        }
        for (from, frame) in frames {
            relayed.insert(frame.frame.clone());
            let to = (0..cores.len()).find(|i| node_id(*i) == frame.to).unwrap();
            if let Err(e) = cores[to].core.deliver_ceremony(&from, &frame.frame) {
                refused.insert(to, format!("{:?}: {}", e.code, e.detail));
            }
        }
        let statuses: Vec<Option<CeremonyStatus>> = cores.iter().map(|c| c.core.ceremony_status(id).ok()).collect();
        if sweep > 0 && statuses.iter().all(|s| !matches!(s, Some(CeremonyStatus::Running))) {
            return statuses;
        }
    }
    let statuses: Vec<Option<CeremonyStatus>> = cores.iter().map(|c| c.core.ceremony_status(id).ok()).collect();
    panic!("ceremony {id} did not settle: {statuses:?}; last refusal per core: {refused:?}");
}

fn actions(audit: &FileAuditLog) -> Vec<String> {
    audit.events_since(0, 1024).unwrap().iter().map(|e| e.body.action.clone()).collect()
}

fn open(f: &Fixture, id: &str, epoch: u64, procedure: CeremonyProcedure) -> CeremonyOpen {
    CeremonyOpen {
        ceremony_id: SigningSessionId::unchecked(id),
        ceremony: KeygenCeremony {
            key_id: f.key.key_id.clone(),
            key_epoch: Epoch(epoch),
            institution_id: inst(),
            environment_id: env_id(),
            participants: f.key.participants.clone(),
            threshold: f.key.threshold,
            networks: f.key.networks.clone(),
            recovery_profile: f.key.recovery_profile.clone(),
        },
        procedure,
        deadline: UnixSeconds(now().0 + 600),
    }
}

/// A validator-only cggmp24 signature by `a` and `b` over `digest`, checked
/// with `k256` against `key` (65-byte `r || s || recid`, low s).
fn signs(a: &Cggmp24Secp256k1Provider, b: &Cggmp24Secp256k1Provider, key: &KeyDescriptor, session: &str, digest: [u8; 32]) -> bool {
    let set = vec![a.participant().clone(), b.participant().clone()];
    let payload = NativeSigningPayload {
        payload_index: 0,
        scheme_id: SchemeId::EcdsaSecp256k1Keccak256Prehashed,
        message_or_digest: Bytes(digest.to_vec()),
        required_key_id: key.key_id.clone(),
        native_signing_context: "test".into(),
    };
    let session = SigningSessionId::unchecked(session);
    let ledgers = [InMemoryLedger::new(), InMemoryLedger::new()];
    let signers = [a, b];
    let mut queue = VecDeque::new();
    let mut shares = Vec::new();
    for (s, l) in signers.iter().zip(&ledgers) {
        match s.start_signing_session(&session, &key.key_id, &payload, &set, l, Epoch(1)) {
            Ok(ProtocolStep::Send(m)) => queue.extend(m),
            Ok(ProtocolStep::Share(sh)) => shares.push((s.participant().clone(), sh)),
            _ => return false,
        }
    }
    while let Some(m) = queue.pop_front() {
        for (s, l) in signers.iter().zip(&ledgers).filter(|(s, _)| *s.participant() != m.from && m.to.as_ref().is_none_or(|t| t == s.participant())) {
            match s.advance_protocol(&session, &m, l) {
                Ok(ProtocolStep::Send(out)) => queue.extend(out),
                Ok(ProtocolStep::Share(sh)) => shares.push((s.participant().clone(), sh)),
                Ok(ProtocolStep::Waiting) => {}
                _ => return false,
            }
        }
    }
    let Ok(sig) = a.aggregate(&session, &shares) else { return false };
    let bytes = sig.bytes.as_slice();
    // A native EVM signature is exactly r ‖ s ‖ v.
    if bytes.len() != 65 {
        return false;
    }
    let Ok(vk) = K256Key::from_sec1_bytes(key.public_key.bytes.as_slice()) else { return false };
    let Ok(s) = EcdsaSignature::from_slice(&bytes[..64]) else { return false };
    let Some(recid) = RecoveryId::from_byte(bytes[64]) else { return false };
    s.normalize_s().is_none()
        && k256::ecdsa::signature::hazmat::PrehashVerifier::verify_prehash(&vk, &digest, &s).is_ok()
        && K256Key::recover_from_prehash(&digest, &s, recid).is_ok_and(|k| k == vk)
}

#[test]
#[ignore = "cggmp24 aux-info generation over three cores takes minutes in debug; CI runs it with --release in the ECDSA user-share acceptance job"]
fn cggmp24_refresh_and_repair_run_as_ceremonies_and_retire_old_shares() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let f = fixture(dir.path());
    let old = f.key.clone();
    let members: Vec<Member> = (0..3).map(|i| member(dir.path(), &f, i, true)).collect();
    let (roster, admins) = roster(&f, &members);
    let cores: Vec<Core> = members.iter().enumerate().map(|(i, m)| core(dir.path(), &f, &roster, &admins, i, m, "a")).collect();
    assert!(signs(&members[0].provider, &members[1].provider, &old, "before", [1; 32]), "the epoch-1 key signs");

    // The networked cggmp24 key ceremony is not offered here, and a repair
    // must name the whole committee.
    assert_eq!(cores[0].core.open_ceremony(open(&f, "dkg", 2, CeremonyProcedure::Dkg)).unwrap_err().code, ErrorCode::UnsupportedCapability);
    let one = open(&f, "repair-one", 2, CeremonyProcedure::Repair { helpers: vec![pid(1)], target: pid(2) });
    assert_eq!(cores[0].core.open_ceremony(one).unwrap_err().code, ErrorCode::InvalidRequest);

    // --- Refresh epoch 1 -> 2. ---------------------------------------------
    let refresh = open(&f, "refresh-1", 2, CeremonyProcedure::Refresh);
    cores[0].core.open_ceremony(refresh.clone()).unwrap();
    let statuses = run(&cores.iter().collect::<Vec<_>>(), &refresh.ceremony_id);
    let new = match &statuses[0] {
        Some(CeremonyStatus::Complete(d)) => (**d).clone(),
        other => panic!("refresh did not complete: {other:?}"),
    };
    assert!(statuses.iter().all(|s| *s == Some(CeremonyStatus::Complete(Box::new(new.clone())))), "{statuses:?}");
    assert_eq!((new.public_key.clone(), new.key_epoch), (old.public_key.clone(), Epoch(2)), "refresh keeps X_net and the address");
    let public = members[0].provider.network_public(&old.key_id).unwrap();
    assert!(members.iter().all(|m| m.provider.network_public(&old.key_id).unwrap() == public), "every core holds the same share set");
    for (i, m) in members.iter().enumerate() {
        let (new_descriptor, _) = ceremony_key_paths(&m.keys, &old.key_id, Epoch(2));
        let stored: KeyDescriptor = from_canonical_bytes(&std::fs::read(new_descriptor).unwrap()).unwrap();
        assert_eq!(stored, new);
        let (old_descriptor, old_share) = ceremony_key_paths(&m.keys, &old.key_id, Epoch(1));
        assert!(!old_descriptor.exists() && !old_share.exists(), "node-{i} kept its retired share");
        assert_eq!(m.signer.loaded_key(&old.key_id).unwrap().key_epoch, Epoch(2));
        assert_eq!(m.provider.load_share(&old, &pid(i as u8 + 1), &f.sealed[i].1).unwrap_err().code, ErrorCode::ResourceConflict);
        assert_eq!(actions(&cores[i].audit).iter().filter(|a| *a == "signer.refresh_completed").count(), 1);
    }
    assert!(signs(&members[0].provider, &members[2].provider, &new, "refreshed", [2; 32]), "the refreshed shares sign for the same key");
    // A fresh process of node-0 restored from before the refresh, with its
    // durable floor: the old share no longer loads.
    let restored = Cggmp24Secp256k1Provider::with_os_rng(pid(1), [0x61; 32]).with_epoch_floor(Arc::new(FileKeyEpochFloor::new(f.floors.join("node-0"))));
    assert_eq!(restored.load_share(&old, &pid(1), &f.sealed[0].1).unwrap_err().code, ErrorCode::ResourceConflict);

    // --- node-1 (participant 2) loses its share; repair it at epoch 3. -----
    let replacement = member(dir.path(), &f, 1, false);
    assert_eq!(replacement.signer.generation(), members[1].signer.generation());
    let repaired_core = core(dir.path(), &f, &roster, &admins, 1, &replacement, "b");
    let repair = open(&f, "repair-1", 3, CeremonyProcedure::Repair { helpers: vec![pid(1), pid(3)], target: pid(2) });
    // A core that still holds the key is not a repair target.
    assert_eq!(cores[1].core.open_ceremony(repair.clone()).unwrap_err().code, ErrorCode::Conflict);
    cores[0].core.open_ceremony(repair.clone()).unwrap();
    let parties = [&cores[0], &repaired_core, &cores[2]];
    let statuses = run(&parties, &repair.ceremony_id);
    let repaired = match &statuses[0] {
        Some(CeremonyStatus::Complete(d)) => (**d).clone(),
        other => panic!("repair did not complete: {other:?}"),
    };
    assert!(statuses.iter().all(|s| *s == Some(CeremonyStatus::Complete(Box::new(repaired.clone())))), "{statuses:?}");
    assert_eq!((repaired.public_key.clone(), repaired.key_epoch), (old.public_key.clone(), Epoch(3)));
    assert_eq!(replacement.signer.loaded_key(&old.key_id).unwrap(), repaired);
    assert!(actions(&repaired_core.audit).iter().any(|a| a == "signer.repair_completed"));
    for helper in [&cores[0], &cores[2]] {
        assert!(actions(&helper.audit).iter().any(|a| a == "signer.repair_helped"));
    }
    assert!(signs(&replacement.provider, &members[0].provider, &repaired, "repaired-1", [3; 32]), "the repaired share signs");
    assert!(signs(&members[2].provider, &replacement.provider, &repaired, "repaired-3", [4; 32]));

    // A super wallet user on the key, loaded into every signer at epoch 3.
    // From now on validators alone never sign under the key
    // (docs/super-wallet-ecdsa-findings.md, section 5.2).
    let root = RootId::from_canonical_address("0x8ba1f109551bd432803012645ac136ddd64dba72").unwrap();
    let user_share = UserShareKey::derive(old.scheme, &root, &ShareSecret::from_prf_output([5; 32])).unwrap();
    let registration = user_share.register(&root, &mut rand::rngs::OsRng).unwrap();
    let user = UserKeyId::new(root, old.scheme);
    let holders = [&members[0], &replacement, &members[2]];
    for m in holders {
        let view = m.provider.register_user(&old.key_id, &registration).unwrap();
        assert_eq!(m.signer.load_user_key(&old.key_id, &user).unwrap(), user_key_descriptor(&repaired, &user, view.address_public_key()).unwrap());
    }
    let user_at = |network: &KeyDescriptor| user_key_descriptor(network, &user, members[0].provider.user_view(&old.key_id, &root).unwrap().address_public_key()).unwrap();
    let payload = NativeSigningPayload {
        payload_index: 0,
        scheme_id: SchemeId::EcdsaSecp256k1Keccak256Prehashed,
        message_or_digest: Bytes(vec![5; 32]),
        required_key_id: old.key_id.clone(),
        native_signing_context: "test".into(),
    };
    let set = vec![pid(1), pid(2)];
    let refused = members[0].provider.start_signing_session(&SigningSessionId::unchecked("validators-only"), &old.key_id, &payload, &set, &InMemoryLedger::new(), Epoch(1)).unwrap_err();
    assert_eq!(refused.code, ErrorCode::ScopeMismatch, "{}", refused.detail);
    assert!(refused.detail.contains("validators alone never sign"), "{}", refused.detail);

    // --- node-2 stages epoch 4 and restarts before installing it. ---------
    // Its peers install as soon as its result reaches them, so the staged
    // share is the only copy of its new share: the restarted core puts it
    // back in the provider, freezing user changes until it is resumed.
    let refresh4 = open(&f, "refresh-4", 4, CeremonyProcedure::Refresh);
    cores[0].core.open_ceremony(refresh4.clone()).unwrap();
    let parties = [&cores[0], &repaired_core, &cores[2]];
    let staged4 = staged_key_dir(&members[2].keys, &old.key_id, Epoch(4));
    let mut relayed = std::collections::HashSet::new();
    for sweep in 0.. {
        assert!(sweep < 400, "the refresh to epoch 4 did not settle on node-0 and node-1");
        let done = |c: &Core| matches!(c.core.ceremony_status(&refresh4.ceremony_id), Ok(CeremonyStatus::Complete(_)));
        if done(parties[0]) && done(parties[1]) {
            break;
        }
        for (from, c) in parties.iter().enumerate() {
            let mut offset = 0;
            while let Some(m) = c.core.outbound_at(offset) {
                offset += 1;
                // Once node-2 staged its share, nothing more reaches it.
                if relayed.contains(&m.frame) || (m.to == node_id(2) && staged4.exists()) {
                    continue;
                }
                relayed.insert(m.frame.clone());
                let to = (0..3).find(|i| node_id(*i) == m.to).unwrap();
                let _ = parties[to].core.deliver_ceremony(&node_id(from), &m.frame);
            }
        }
    }
    assert!(staged4.exists() && matches!(cores[2].core.ceremony_status(&refresh4.ceremony_id), Ok(CeremonyStatus::Running)), "node-2 staged epoch 4 without installing it");
    let Ok(CeremonyStatus::Complete(epoch4)) = cores[0].core.ceremony_status(&refresh4.ceremony_id) else { panic!("node-0 did not complete epoch 4") };
    for signer in [&members[0].signer, &replacement.signer] {
        assert_eq!(signer.loaded_key(&user.key_id()).unwrap(), user_at(&epoch4), "the user key follows the refresh, on the repaired member too");
    }
    let mut restarted = member(dir.path(), &f, 2, false);
    restarted.keys = members[2].keys.clone();
    let (descriptor3, share3) = ceremony_key_paths(&restarted.keys, &old.key_id, Epoch(3));
    let epoch3: KeyDescriptor = from_canonical_bytes(&std::fs::read(descriptor3).unwrap()).unwrap();
    restarted.signer.load_key(&epoch3, &Bytes(std::fs::read(share3).unwrap())).unwrap();
    let restarted_core = core(dir.path(), &f, &roster, &admins, 2, &restarted, "c");
    assert_eq!(restarted.provider.staged_refresh(&old.key_id).map(|d| d.key_epoch), Some(Epoch(4)), "the restart restored the staged refresh");
    let other = RootId::from_canonical_address("0x0000000000000000000000000000000000000042").unwrap();
    let late = UserShareKey::derive(old.scheme, &other, &ShareSecret::from_prf_output([6; 32])).unwrap().register(&other, &mut rand::rngs::OsRng).unwrap();
    assert_eq!(restarted.provider.register_user(&old.key_id, &late).unwrap_err().code, ErrorCode::ResourceConflict, "user changes stay frozen while a refresh is staged");
    let resumed = restarted_core.core.resume_refresh(&old.key_id, Epoch(4)).unwrap();
    assert_eq!((resumed.key_epoch, &resumed.public_key), (Epoch(4), &old.public_key));
    assert_eq!(restarted.signer.loaded_key(&user.key_id()).unwrap(), user_at(&resumed), "the resumed share carries the user to epoch 4");
    assert_eq!(restarted.provider.network_public(&old.key_id).unwrap(), members[0].provider.network_public(&old.key_id).unwrap(), "the resumed share joins its peers' share set");
    // The resumed core answers for the ceremony by id from its durable
    // record, though this process never ran it.
    assert_eq!(restarted_core.core.ceremony_status(&refresh4.ceremony_id).unwrap(), CeremonyStatus::Complete(Box::new(resumed.clone())));

    // --- node-1 loses its share again, now with the user registered. -----
    // The replacement learns the user's record in the repair, and refuses a
    // validators-only signature just as its peers do.
    let second = member(dir.path(), &f, 1, false);
    let second_core = core(dir.path(), &f, &roster, &admins, 1, &second, "d");
    // Its node's durable floor is epoch 4: a stale open of the finished
    // epoch-3 repair is refused rather than holding the key.
    let stale = open(&f, "repair-1", 3, CeremonyProcedure::Repair { helpers: vec![pid(1), pid(3)], target: pid(2) });
    assert_eq!(second_core.core.open_ceremony(stale).unwrap_err().code, ErrorCode::ScopeMismatch);
    // The earlier ceremonies' deadlines pass first, so their queued frames
    // are swept: a stale open of the epoch-3 repair would otherwise reach
    // the share-less replacement, which would join it.
    f.world.clock.advance(601);
    let mut repair5 = open(&f, "repair-5", 5, CeremonyProcedure::Repair { helpers: vec![pid(1), pid(3)], target: pid(2) });
    repair5.deadline = UnixSeconds(NOW + 601 + 600);
    cores[0].core.open_ceremony(repair5.clone()).unwrap();
    let parties = [&cores[0], &second_core, &restarted_core];
    let statuses = run(&parties, &repair5.ceremony_id);
    let epoch5 = match &statuses[0] {
        Some(CeremonyStatus::Complete(d)) => (**d).clone(),
        other => panic!("repair with a user did not complete: {other:?}"),
    };
    assert!(statuses.iter().all(|s| *s == Some(CeremonyStatus::Complete(Box::new(epoch5.clone())))), "{statuses:?}");
    assert_eq!((epoch5.key_epoch, &epoch5.public_key), (Epoch(5), &old.public_key));
    assert_eq!(second.provider.registered_users(&old.key_id), vec![root], "the replacement holds the user's record");
    assert_eq!(second.signer.loaded_key(&user.key_id()).unwrap(), user_at(&epoch5), "the replacement serves the user key at the repaired epoch");
    let refused = second.provider.start_signing_session(&SigningSessionId::unchecked("replacement-alone"), &old.key_id, &payload, &set, &InMemoryLedger::new(), Epoch(1)).unwrap_err();
    assert_eq!(refused.code, ErrorCode::ScopeMismatch, "{}", refused.detail);
    assert!(refused.detail.contains("validators alone never sign"), "{}", refused.detail);
    // After a restart, node-0 still reports the repair by id, and no longer
    // reports ceremonies whose share sets it has since replaced.
    let reopened = core(dir.path(), &f, &roster, &admins, 0, &members[0], "e");
    assert_eq!(reopened.core.ceremony_status(&repair5.ceremony_id).unwrap(), CeremonyStatus::Complete(Box::new(epoch5)));
    for gone in [&refresh.ceremony_id, &refresh4.ceremony_id, &SigningSessionId::unchecked("never-ran")] {
        assert_eq!(reopened.core.ceremony_status(gone).unwrap_err().code, ErrorCode::NotFound, "{gone}");
    }

    // --- node-0 installs epoch 6 but cannot store it. ----------------------
    // Its key store turns read-only after it staged its share, so the
    // provider installs the new epoch and the store of the result fails.
    // Once storage is writable again, the same process resumes it.
    let mut refresh6 = open(&f, "refresh-6", 6, CeremonyProcedure::Refresh);
    refresh6.deadline = UnixSeconds(NOW + 601 + 600);
    reopened.core.open_ceremony(refresh6.clone()).unwrap();
    let parties = [&reopened, &second_core, &restarted_core];
    let staged6 = staged_key_dir(&members[0].keys, &old.key_id, Epoch(6));
    let epoch6_dir = ceremony_key_paths(&members[0].keys, &old.key_id, Epoch(6)).0.parent().unwrap().to_path_buf();
    let mut relayed = std::collections::HashSet::new();
    let mut refused6: BTreeMap<usize, String> = BTreeMap::new();
    let settled = |c: &Core| !matches!(c.core.ceremony_status(&refresh6.ceremony_id), Ok(CeremonyStatus::Running));
    for sweep in 0.. {
        let statuses: Vec<_> = parties.iter().map(|c| c.core.ceremony_status(&refresh6.ceremony_id).map_err(|e| e.code)).collect();
        assert!(sweep < 400, "the refresh to epoch 6 did not settle: {statuses:?}; refusals {refused6:?}");
        if parties.iter().all(|c| settled(c)) {
            break;
        }
        // node-2 derives last (as in `run`), so node-0's result has reached
        // its peers before node-0 installs, fails to store and aborts.
        let mut frames = Vec::new();
        for (from, c) in parties.iter().enumerate() {
            let mut offset = 0;
            while let Some(m) = c.core.outbound_at(offset) {
                offset += 1;
                if !relayed.contains(&m.frame) {
                    frames.push((node_id(from), m));
                }
            }
        }
        if frames.iter().any(|(_, m)| m.to != node_id(2)) {
            frames.retain(|(_, m)| m.to != node_id(2));
        }
        for (from, m) in frames {
            relayed.insert(m.frame.clone());
            let to = (0..3).find(|i| node_id(*i) == m.to).unwrap();
            if let Err(e) = parties[to].core.deliver_ceremony(&from, &m.frame) {
                refused6.insert(to, format!("{:?}: {}", e.code, e.detail));
            }
            // A regular file where the epoch-6 directory goes makes the
            // store fail (a directory cannot be renamed onto it), with or
            // without root's permission override.
            if staged6.exists() && !epoch6_dir.exists() {
                std::fs::write(&epoch6_dir, b"obstruction").unwrap();
            }
        }
    }
    std::fs::remove_file(&epoch6_dir).unwrap();
    let Ok(CeremonyStatus::Complete(epoch6)) = second_core.core.ceremony_status(&refresh6.ceremony_id) else { panic!("node-1 did not complete epoch 6") };
    let epoch6 = *epoch6;
    assert_eq!(reopened.core.ceremony_status(&refresh6.ceremony_id).unwrap(), CeremonyStatus::Aborted, "node-0's store of epoch 6 failed");
    assert_eq!(members[0].provider.network_public(&old.key_id).unwrap().descriptor, epoch6, "node-0's provider installed epoch 6");
    assert_eq!(members[0].signer.loaded_key(&old.key_id).unwrap().key_epoch, Epoch(5), "node-0's signer still serves epoch 5");
    // node-0 installed epoch 6 but did not publish it: the staged copy is
    // its only share at the floor, so it cannot be discarded.
    assert_eq!(reopened.core.discard_staged_refresh(&old.key_id, Epoch(6)).unwrap_err().code, ErrorCode::Conflict, "an installed, unpublished stage is resumed, not discarded");
    assert!(staged6.exists(), "the refused discard kept the staged share");
    // The first resume loads epoch 6 but cannot erase epoch 5 (a directory
    // stands in for its share file, which no unlink removes); the retry
    // finishes the retirement.
    let (_, share5) = ceremony_key_paths(&members[0].keys, &old.key_id, Epoch(5));
    let epoch5_dir = share5.parent().unwrap().to_path_buf();
    let moved5 = dir.path().join("share5");
    std::fs::rename(&share5, &moved5).unwrap();
    std::fs::create_dir(&share5).unwrap();
    assert_eq!(reopened.core.resume_refresh(&old.key_id, Epoch(6)).unwrap_err().code, ErrorCode::RecoveryRequired);
    std::fs::remove_dir(&share5).unwrap();
    std::fs::rename(&moved5, &share5).unwrap();
    assert_eq!(members[0].signer.loaded_key(&old.key_id).unwrap().key_epoch, Epoch(6), "the failed resume loaded epoch 6");
    assert!(epoch5_dir.exists(), "epoch 5 is still stored");
    // The retry runs on a core whose roster no longer lists epoch 5: the
    // retired copy is found in the key store, not through the roster.
    let mut pruned = roster.clone();
    pruned.body.committees.retain(|c| !matches!(&c.kind, CommitteeKind::Key { key_epoch, .. } if *key_epoch == Epoch(5)));
    let hash = roster_hash(&pruned.body).unwrap();
    pruned.signatures = f.world.admins[..2]
        .iter()
        .map(|(id, key)| CredentialSignature {
            credential_id: id.clone(),
            signature: SignatureBytes { scheme: SchemeId::Ed25519Pure, bytes: key.sign(hash.as_ref()).to_bytes().to_vec().into() },
        })
        .collect();
    let pruned_core = core(dir.path(), &f, &pruned, &admins, 0, &members[0], "f");
    let resumed6 = pruned_core.core.resume_refresh(&old.key_id, Epoch(6)).unwrap();
    assert_eq!(resumed6, epoch6);
    assert_eq!(members[0].signer.loaded_key(&old.key_id).unwrap(), epoch6);
    assert_eq!(members[0].signer.loaded_key(&user.key_id()).unwrap(), user_at(&epoch6), "the resumed core serves the user at epoch 6");
    let (stored6, _) = ceremony_key_paths(&members[0].keys, &old.key_id, Epoch(6));
    assert_eq!(from_canonical_bytes::<KeyDescriptor>(&std::fs::read(stored6).unwrap()).unwrap(), epoch6);
    assert!(!ceremony_key_paths(&members[0].keys, &old.key_id, Epoch(5)).0.exists() && !staged6.exists(), "the retired and staged copies are gone");
    assert_eq!(reopened.core.ceremony_status(&refresh6.ceremony_id).unwrap(), CeremonyStatus::Complete(Box::new(epoch6.clone())), "the resumed ceremony reads complete");
    assert_eq!(reopened.core.resume_refresh(&old.key_id, Epoch(6)).unwrap_err().code, ErrorCode::NotFound, "nothing is left to resume");
    // node-0's first process still caches the epoch-5 repair as complete
    // (its deadline has not passed), but epoch 6 replaced that share set.
    assert_eq!(cores[0].core.ceremony_status(&repair5.ceremony_id).unwrap_err().code, ErrorCode::NotFound, "a replaced epoch is no longer reported complete");
}
