//! A33 (RFC 0001 §6.1, §7.4): share refresh and lost-share repair run as
//! signer-core ceremonies over signed, participant-addressed `mpc.ceremony`
//! frames, with every secret payload encrypted to its recipient's roster
//! participant key. Three in-process cores; this test relays the frames.
//! Not audited; never use with real funds.
//!
//! Run: `cargo test -p oic-service-signer-core --test ceremony`.

#[path = "../../coordinator/tests/common/mod.rs"]
mod common;

use common::*;
use ed25519_dalek::{Signer as _, SigningKey};
use oic_audit::{AuditLog, AuditLogConfig, FileAuditLog};
use oic_canonical_encoding::{canonical_bytes, from_canonical_bytes};
use oic_crypto_provider::*;
use oic_crypto_provider_frost_ed25519::user_share::UserShareKey;
use oic_crypto_provider_frost_ed25519::{build_signing_package, FrostEd25519Provider, PROTOCOL_VERSION};
use rand::{rngs::StdRng, SeedableRng};
use oic_domain_types::*;
use oic_membership::Node;
use oic_membership::*;
use oic_one_time_state_ledger::InMemoryLedger;
use oic_peer_wire::{CeremonyOpen, CeremonyProcedure, FrameKind, SignedPeerMessage, CEREMONY_RESULT, MAX_BODY_LEN};
use oic_service_signer_core::{ceremony_key_paths, CeremonyStatus, CoreConfig, SignerCore};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::{collections::BTreeMap, sync::Arc};

fn node_id(n: usize) -> NodeId {
    NodeId::unchecked(format!("node-{n}"))
}

fn public(seed: u8) -> PublicKey {
    PublicKey { scheme: SchemeId::Ed25519Pure, bytes: SigningKey::from_bytes(&[seed; 32]).verifying_key().to_bytes().to_vec().into() }
}

/// One signer's process state: its provider (with its share), signer and key store.
struct Member {
    provider: Arc<FrostEd25519Provider>,
    signer: Arc<oic_signer::Signer>,
    keys: PathBuf,
}

/// A signer for participant `i` (0-based) with a fresh provider; with
/// `share`, the sealed share is loaded and also stored as a completed
/// ceremony's output under its key store.
fn member(dir: &Path, sol: &SolChain, world: &World, i: usize, share: Option<&Bytes>) -> Member {
    let p = pid(i as u8 + 1);
    let provider = Arc::new(FrostEd25519Provider::with_os_rng(p.clone(), [0x50 + i as u8; 32]).unwrap());
    let mut roots = world.trust_roots(vec![sol.chain.profile.clone()]);
    roots.enrolled_materials = Some(world.enroll(&sol.chain.asset, &sol.chain.wallet, &sol.chain.key, &sol.chain.destination));
    let node = open_node(&p, roots, sol.chain.adapter.clone(), provider.clone());
    let keys = dir.join(format!("keys-{i}-{}", rand::random::<u32>()));
    std::fs::DirBuilder::new().mode(0o700).create(&keys).unwrap();
    if let Some(sealed) = share {
        node.signer.load_key(&sol.chain.key, sealed).unwrap();
        let (descriptor_path, share_path) = ceremony_key_paths(&keys, &sol.chain.key.key_id, sol.chain.key.key_epoch);
        std::fs::DirBuilder::new().mode(0o700).create(descriptor_path.parent().unwrap()).unwrap();
        std::fs::write(&share_path, sealed.as_slice()).unwrap();
        std::fs::write(&descriptor_path, canonical_bytes(&sol.chain.key).unwrap()).unwrap();
    }
    Member { provider, signer: node.signer, keys }
}

/// Roster: three signer nodes, a key committee for epochs 1 and 2 of the
/// chain key (2 is the refreshed share set), and the `mpc.ceremony` channel.
fn roster(world: &World, sol: &SolChain, members: &[Member]) -> (SignedRoster, AdminTrust) {
    roster_with(world, sol, members, &sol.chain.key.participants)
}

/// [`roster`] with `epoch2` as the participants of the epoch-2 committee.
fn roster_with(world: &World, sol: &SolChain, members: &[Member], epoch2: &[ParticipantId]) -> (SignedRoster, AdminTrust) {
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
            address: format!("127.0.0.1:{}", 32000 + i).parse().unwrap(),
            peer_class: PeerClass::Primary,
            participant_keys: BTreeMap::from([(pid(i as u8 + 1), public(80 + i as u8))]),
            approved_build_hashes: vec![sol.chain.adapter.manifest().verifier_build_hash],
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
        address: "127.0.0.1:32004".parse().unwrap(),
        peer_class: PeerClass::Primary,
        participant_keys: BTreeMap::new(),
        approved_build_hashes: vec![],
        signer_instance_generation: Epoch(0),
        required_attestation: None,
    });
    let key_committee = |epoch: u64| Committee {
        committee_id: CommitteeId::unchecked(format!("chain-key-{epoch}")),
        kind: CommitteeKind::Key {
            key_id: sol.chain.key.key_id.clone(),
            key_epoch: Epoch(epoch),
            participants: if epoch == 2 { epoch2.to_vec() } else { sol.chain.key.participants.clone() },
            backend: backend.clone(),
        },
        // Node i holds participant i + 1.
        members: if epoch == 2 {
            epoch2.iter().map(|p| node_id((1..=3).find(|n| pid(*n as u8) == *p).unwrap() - 1)).collect()
        } else {
            (0..3).map(node_id).collect()
        },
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
                administrators: vec![world.admins[0].0.clone()],
                failure_domain_notes: "Independent IAM, hardware, backups and operators".into(),
            })
            .collect(),
        nodes,
        committees: vec![
            key_committee(1),
            key_committee(2),
            key_committee(3),
            Committee { committee_id: CommitteeId::unchecked("authority"), kind: CommitteeKind::AuthorityD1, members: vec![node_id(4)], threshold: 1 },
        ],
        channel_acl: vec![ChannelSpec {
            channel: 21,
            sender_roles: vec![Role::Signer],
            receiver_roles: vec![Role::Signer],
            max_message_size: 65536,
            quota: 100,
        }],
        tolerated_domain_compromises: 1,
        activation: Activation { not_before: now(), authority_commit_reference: None },
    };
    let hash = roster_hash(&body).unwrap();
    let signatures = world.admins[..2]
        .iter()
        .map(|(id, key)| CredentialSignature {
            credential_id: id.clone(),
            signature: SignatureBytes { scheme: SchemeId::Ed25519Pure, bytes: key.sign(hash.as_ref()).to_bytes().to_vec().into() },
        })
        .collect();
    let admins = AdminTrust {
        threshold: 2,
        credentials: world
            .admins
            .iter()
            .map(|(id, key)| (id.clone(), PublicKey { scheme: SchemeId::Ed25519Pure, bytes: key.verifying_key().to_bytes().to_vec().into() }))
            .collect(),
    };
    (SignedRoster { body, signatures }, admins)
}

struct Core {
    core: SignerCore,
    audit: Arc<FileAuditLog>,
}

fn core(dir: &Path, world: &World, roster: &SignedRoster, admins: &AdminTrust, i: usize, m: &Member, tag: &str) -> Core {
    let audit = Arc::new(
        FileAuditLog::open(
            dir.join(format!("audit-{i}-{tag}")),
            Some(0),
            AuditLogConfig::new(KeyId::unchecked(format!("audit-{i}")), SigningKey::from_bytes(&[200 + i as u8; 32]), world.clock.clone()),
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
        world.clock.clone(),
    )
    .unwrap()
    .with_ceremonies(m.provider.clone(), m.keys.clone())
    .unwrap();
    Core { core, audit }
}

/// Relay every queued frame to its recipient, newest sweep reversed, until
/// no core reports `Running` for `id` (a core that never joined reports
/// `NotFound` and does not count). Returns every party's final status.
fn run(cores: &[&Core], id: &SigningSessionId) -> Vec<Option<CeremonyStatus>> {
    for sweep in 0..50 {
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
        for (from, frame) in frames {
            let to = (0..cores.len()).find(|i| node_id(*i) == frame.to).unwrap();
            let _ = cores[to].core.deliver_ceremony(&from, &frame.frame);
        }
        let statuses: Vec<Option<CeremonyStatus>> = cores.iter().map(|c| c.core.ceremony_status(id).ok()).collect();
        if sweep > 0 && statuses.iter().all(|s| !matches!(s, Some(CeremonyStatus::Running))) {
            return statuses;
        }
    }
    panic!("ceremony {id} did not settle");
}

fn actions(audit: &FileAuditLog) -> Vec<String> {
    audit.events_since(0, 256).unwrap().iter().map(|e| e.body.action.clone()).collect()
}

/// Sign `msg` with two providers' loaded shares and check the result with
/// `ed25519-dalek` under the descriptor's key. Any refusal on the way
/// (a peer's commitment, a share, aggregation) is returned as the error.
fn signs(a: &FrostEd25519Provider, b: &FrostEd25519Provider, descriptor: &KeyDescriptor, name: &str, msg: &[u8]) -> OicResult<()> {
    let session = SigningSessionId::unchecked(name);
    let set = vec![a.participant().clone(), b.participant().clone()];
    let ledgers = [InMemoryLedger::new(), InMemoryLedger::new()];
    let payload = NativeSigningPayload {
        payload_index: 0,
        scheme_id: SchemeId::Ed25519Pure,
        message_or_digest: Bytes(msg.to_vec()),
        required_key_id: descriptor.key_id.clone(),
        native_signing_context: "solana-message-v0".into(),
    };
    let signers = [a, b];
    let mut round1 = Vec::new();
    for (s, l) in signers.iter().zip(&ledgers) {
        match s.start_signing_session(&session, &descriptor.key_id, &payload, &set, l, Epoch(1))? {
            ProtocolStep::Send(m) => round1.extend(m),
            other => panic!("unexpected {other:?}"),
        }
    }
    for m in &round1 {
        for (s, l) in signers.iter().zip(&ledgers).filter(|(s, _)| *s.participant() != m.from) {
            s.advance_protocol(&session, m, l)?;
        }
    }
    let pairs: Vec<(ParticipantId, Bytes)> = round1.iter().map(|m| (m.from.clone(), m.payload.clone())).collect();
    let package = build_signing_package(&pairs, msg)?;
    let mut shares = Vec::new();
    for (s, l) in signers.iter().zip(&ledgers) {
        let round2 = PeerMessage {
            session_id: session.clone(),
            key_id: descriptor.key_id.clone(),
            key_epoch: descriptor.key_epoch,
            from: ParticipantId::unchecked("coordinator"),
            from_generation: Epoch(1),
            to: Some(s.participant().clone()),
            round: 2,
            sequence: 2,
            protocol_version: PROTOCOL_VERSION.into(),
            payload: package.clone(),
        };
        match s.advance_protocol(&session, &round2, l)? {
            ProtocolStep::Share(share) => shares.push((s.participant().clone(), share)),
            other => panic!("unexpected {other:?}"),
        }
    }
    let signature = a.aggregate(&session, &shares)?;
    let vk = ed25519_dalek::VerifyingKey::from_bytes(descriptor.public_key.bytes.as_slice().try_into().unwrap()).unwrap();
    vk.verify_strict(msg, &ed25519_dalek::Signature::from_slice(signature.bytes.as_slice()).unwrap())
        .map_err(|_| OicError::invalid_signature("signature does not verify under the group key"))
}

fn open(sol: &SolChain, id: &str, epoch: u64, procedure: CeremonyProcedure) -> CeremonyOpen {
    let key = &sol.chain.key;
    CeremonyOpen {
        ceremony_id: SigningSessionId::unchecked(id),
        ceremony: KeygenCeremony {
            key_id: key.key_id.clone(),
            key_epoch: Epoch(epoch),
            institution_id: inst(),
            environment_id: env_id(),
            participants: key.participants.clone(),
            threshold: key.threshold,
            networks: key.networks.clone(),
            recovery_profile: key.recovery_profile.clone(),
        },
        procedure,
        deadline: UnixSeconds(NOW + 300),
    }
}

#[test]
fn a33_refresh_and_repair_run_as_ceremonies_and_retire_old_shares() {
    let world = World::new();
    let (sol, sealed) = sol_chain_with_sealed_shares(&world, false);
    let old = sol.chain.key.clone();
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let share = |i: usize| &sealed.iter().find(|(p, _)| *p == pid(i as u8 + 1)).unwrap().1;
    let members: Vec<Member> = (0..3).map(|i| member(dir.path(), &sol, &world, i, Some(share(i)))).collect();
    let (roster, admins) = roster(&world, &sol, &members);
    let cores: Vec<Core> = members.iter().enumerate().map(|(i, m)| core(dir.path(), &world, &roster, &admins, i, m, "a")).collect();

    // A super wallet user registered under the key, loaded into each signer.
    let root = RootId::from_canonical_address("refresh-user").unwrap();
    let registration = UserShareKey::derive(&root, &ShareSecret::from_prf_output([7; 32])).unwrap().register(&root, &mut StdRng::seed_from_u64(9)).unwrap();
    let user_key = UserKeyId::new(root, old.scheme);
    for m in &members {
        m.provider.register_user(&old.key_id, &registration).unwrap();
        assert_eq!(m.signer.load_user_key(&old.key_id, &user_key).unwrap().key_epoch, Epoch(1));
    }

    // --- Refresh epoch 1 -> 2 over mpc.ceremony. -------------------------
    let refresh = open(&sol, "refresh-1", 2, CeremonyProcedure::Refresh);
    // The new epoch must be a roster committee, exactly as listed.
    let mut unlisted = refresh.clone();
    unlisted.ceremony.key_epoch = Epoch(4);
    assert_eq!(cores[0].core.open_ceremony(unlisted).unwrap_err().code, ErrorCode::PeerNotAdmitted);
    cores[0].core.open_ceremony(refresh.clone()).unwrap();
    let statuses = run(&cores.iter().collect::<Vec<_>>(), &refresh.ceremony_id);
    let new = match &statuses[0] {
        Some(CeremonyStatus::Complete(d)) => (**d).clone(),
        other => panic!("refresh did not complete: {other:?}"),
    };
    assert!(statuses.iter().all(|s| *s == Some(CeremonyStatus::Complete(Box::new(new.clone())))), "{statuses:?}");
    assert_eq!(new.public_key, old.public_key, "refresh keeps the group key and the address");
    assert_eq!(new.key_epoch, Epoch(2));
    let package = members[0].provider.network_public_package(&old.key_id).unwrap();
    assert!(members.iter().all(|m| m.provider.network_public_package(&old.key_id).unwrap() == package));
    for (i, m) in members.iter().enumerate() {
        // The epoch-2 share is stored; the retired epoch-1 copy is erased.
        let (new_descriptor, _) = ceremony_key_paths(&m.keys, &old.key_id, Epoch(2));
        let stored: KeyDescriptor = from_canonical_bytes(&std::fs::read(new_descriptor).unwrap()).unwrap();
        assert_eq!(stored, new);
        let (old_descriptor, old_share) = ceremony_key_paths(&m.keys, &old.key_id, Epoch(1));
        assert!(!old_descriptor.exists() && !old_share.exists(), "node-{i} kept its retired share");
        // Neither the signer nor the provider loads the retired share again.
        assert_eq!(m.signer.load_key(&old, share(i)).unwrap_err().code, ErrorCode::Conflict);
        assert_eq!(m.provider.load_share(&old, &pid(i as u8 + 1), share(i)).unwrap_err().code, ErrorCode::ResourceConflict);
        let journal = actions(&cores[i].audit);
        assert_eq!(journal.iter().filter(|a| *a == "signer.ceremony_opened").count(), 1);
        assert_eq!(journal.iter().filter(|a| *a == "signer.refresh_completed").count(), 1);
        // The user's key moved to the new epoch with the network key.
        assert_eq!(m.signer.loaded_key(&user_key.key_id()).unwrap().key_epoch, Epoch(2), "node-{i} kept the user key at the retired epoch");
    }
    signs(&members[0].provider, &members[2].provider, &new, "refreshed", b"after refresh").unwrap();
    // After a restart the core still reports the refresh by id, from its
    // durable record of the share set it derived; unknown ids stay unknown.
    let reopened = core(dir.path(), &world, &roster, &admins, 0, &members[0], "reopened");
    assert_eq!(reopened.core.ceremony_status(&refresh.ceremony_id).unwrap(), CeremonyStatus::Complete(Box::new(new.clone())));
    assert_eq!(reopened.core.ceremony_status(&SigningSessionId::unchecked("never-ran")).unwrap_err().code, ErrorCode::NotFound);
    // Its id stays taken after the sweep: another ceremony under it would
    // replace the record that answers for the refresh.
    let mut reused = open(&sol, "repair-reused", 2, CeremonyProcedure::Repair { helpers: vec![pid(1), pid(3)], target: pid(2) });
    reused.ceremony_id = refresh.ceremony_id.clone();
    assert_eq!(reopened.core.open_ceremony(reused).unwrap_err().code, ErrorCode::Conflict);
    assert_eq!(reopened.core.ceremony_status(&refresh.ceremony_id).unwrap(), CeremonyStatus::Complete(Box::new(new.clone())));
    // An old share kept elsewhere (a removed signer's copy) does not combine
    // with a refreshed one: the refreshed peer refuses its commitment
    // (crates/crypto-provider-frost-ed25519/tests/refresh.rs shows that the
    // shares would not aggregate either).
    let thief = FrostEd25519Provider::with_os_rng(pid(2), [0x51; 32]).unwrap();
    thief.load_share(&old, &pid(2), share(1)).unwrap();
    assert_eq!(signs(&members[0].provider, &thief, &new, "mixed", b"mixed epochs").unwrap_err().code, ErrorCode::ScopeMismatch);

    // --- node-1 (participant 2) loses its share; repair it. ---------------
    // User participants are refused as the target or as a helper.
    let user = user_participant_id(&RootId::from_canonical_address("7EcDhSYGxXyscszYEp35KHN8vvw3svAuLKTzXwCFLtV").unwrap());
    let for_user = open(&sol, "repair-user", 2, CeremonyProcedure::Repair { helpers: vec![pid(1), pid(3)], target: user.clone() });
    assert_eq!(cores[0].core.open_ceremony(for_user).unwrap_err().code, ErrorCode::ScopeMismatch);
    let by_user = open(&sol, "repair-by-user", 2, CeremonyProcedure::Repair { helpers: vec![pid(1), user], target: pid(2) });
    assert_eq!(cores[0].core.open_ceremony(by_user).unwrap_err().code, ErrorCode::ScopeMismatch);
    // Fewer than t helpers are refused.
    let one = open(&sol, "repair-one", 2, CeremonyProcedure::Repair { helpers: vec![pid(1)], target: pid(2) });
    assert_eq!(cores[0].core.open_ceremony(one).unwrap_err().code, ErrorCode::InvalidRequest);

    let replacement = member(dir.path(), &sol, &world, 1, None);
    assert_eq!(replacement.signer.generation(), members[1].signer.generation());
    let repaired_core = core(dir.path(), &world, &roster, &admins, 1, &replacement, "b");
    let repair = open(&sol, "repair-1", 2, CeremonyProcedure::Repair { helpers: vec![pid(1), pid(3)], target: pid(2) });
    // A core that still holds the key is not a repair target.
    assert_eq!(cores[1].core.open_ceremony(repair.clone()).unwrap_err().code, ErrorCode::Conflict);
    cores[0].core.open_ceremony(repair.clone()).unwrap();
    let parties = [&cores[0], &repaired_core, &cores[2]];
    let statuses = run(&parties, &repair.ceremony_id);
    assert!(statuses.iter().all(|s| *s == Some(CeremonyStatus::Complete(Box::new(new.clone())))), "{statuses:?}");
    assert_eq!(replacement.provider.network_public_package(&old.key_id).unwrap(), package);
    let (descriptor_path, _) = ceremony_key_paths(&replacement.keys, &old.key_id, Epoch(2));
    assert!(descriptor_path.exists());
    assert!(actions(&repaired_core.audit).iter().any(|a| a == "signer.repair_completed"));
    for helper in [&cores[0], &cores[2]] {
        assert!(actions(&helper.audit).iter().any(|a| a == "signer.repair_helped"));
    }
    // The repaired share signs with either other member.
    signs(&replacement.provider, &members[0].provider, &new, "repaired-1", b"after repair").unwrap();
    signs(&members[2].provider, &replacement.provider, &new, "repaired-3", b"after repair").unwrap();
}

/// How to: check that ceremonies only run on the signer's own provider
/// instance. A second instance of the participant (same sealing key) has its
/// own, empty user records, so a refresh there would skip the signer
/// instance's per-user secret check and deal freeze; `with_ceremonies`
/// refuses it, and accepts the signer's own `Arc`.
#[test]
fn with_ceremonies_refuses_a_provider_other_than_the_signers_instance() {
    let world = World::new();
    let (sol, sealed) = sol_chain_with_sealed_shares(&world, false);
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let share = |i: usize| &sealed.iter().find(|(p, _)| *p == pid(i as u8 + 1)).unwrap().1;
    let members: Vec<Member> = (0..3).map(|i| member(dir.path(), &sol, &world, i, Some(share(i)))).collect();
    let (roster, admins) = roster(&world, &sol, &members);
    let second = Arc::new(FrostEd25519Provider::with_os_rng(pid(1), [0x50; 32]).unwrap());
    second.load_share(&sol.chain.key, &pid(1), share(0)).unwrap();
    let open_with = |provider: Arc<FrostEd25519Provider>, tag: &str| {
        let audit = Arc::new(
            FileAuditLog::open(
                dir.path().join(format!("audit-0-{tag}")),
                Some(0),
                AuditLogConfig::new(KeyId::unchecked("audit-0"), SigningKey::from_bytes(&[200; 32]), world.clock.clone()),
            )
            .unwrap(),
        );
        SignerCore::open(
            CoreConfig {
                node_id: node_id(0),
                roster: roster.clone(),
                previous_roster: None,
                admins: admins.clone(),
                committed_roster_hash: roster_hash(&roster.body).unwrap(),
                halt_state_path: dir.path().join(format!("halt-0-{tag}")),
                minimum_halt_sequence: 0,
                audit,
            },
            members[0].signer.clone(),
            SigningKey::from_bytes(&[80; 32]),
            world.clock.clone(),
        )
        .unwrap()
        .with_ceremonies(provider, members[0].keys.clone())
    };
    assert_eq!(open_with(second, "second").err().unwrap().code, ErrorCode::UnsupportedCapability);
    assert!(open_with(members[0].provider.clone(), "own").is_ok());
}

/// How to: check that a refresh where one core never gets the last result
/// does not strand the key. A 2-of-2 refresh (v1, v2; v3 removed) where
/// node-0's result never reaches node-1: node-0 completes and erases epoch
/// 1, node-1 aborts at the deadline. node-1 kept the share it staged before
/// sending its result, so `resume_refresh` moves it to epoch 2 and the pair
/// signs again; before, node-1 discarded that share and the key could never
/// sign with this pair.
#[test]
fn a33_refresh_core_that_misses_the_last_result_resumes() {
    let world = World::new();
    let (sol, sealed) = sol_chain_with_sealed_shares(&world, false);
    let key_id = sol.chain.key.key_id.clone();
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let share = |i: usize| &sealed.iter().find(|(p, _)| *p == pid(i as u8 + 1)).unwrap().1;
    let members: Vec<Member> = (0..3).map(|i| member(dir.path(), &sol, &world, i, Some(share(i)))).collect();
    let pair = [pid(1), pid(2)];
    let (roster, admins) = roster_with(&world, &sol, &members, &pair);
    let cores: Vec<Core> = members.iter().enumerate().map(|(i, m)| core(dir.path(), &world, &roster, &admins, i, m, "strand")).collect();
    let mut refresh = open(&sol, "refresh-2of2", 2, CeremonyProcedure::Refresh);
    refresh.ceremony.participants = pair.to_vec();
    cores[0].core.open_ceremony(refresh.clone()).unwrap();
    // Relay everything except node-0's result to node-1.
    for _ in 0..20 {
        for (from, to) in [(0usize, 1usize), (1, 0)] {
            let mut offset = 0;
            while let Some(m) = cores[from].core.outbound_at(offset) {
                offset += 1;
                let round = SignedPeerMessage::decode_point_to_point(&m.frame, 0, FrameKind::MpcCeremony, MAX_BODY_LEN).unwrap().round();
                if m.to == node_id(to) && !(from == 0 && round == CEREMONY_RESULT) {
                    let _ = cores[to].core.deliver_ceremony(&node_id(from), &m.frame);
                }
            }
        }
    }
    let new = match cores[0].core.ceremony_status(&refresh.ceremony_id).unwrap() {
        CeremonyStatus::Complete(d) => *d,
        other => panic!("node-0 did not complete: {other:?}"),
    };
    assert_eq!(cores[1].core.ceremony_status(&refresh.ceremony_id).unwrap(), CeremonyStatus::Running);
    world.clock.advance(400);
    assert_eq!(cores[1].core.ceremony_status(&refresh.ceremony_id).unwrap(), CeremonyStatus::Aborted);
    // node-0 moved on and erased epoch 1; node-1 is still on epoch 1, so the
    // only remaining pair cannot sign.
    assert!(!ceremony_key_paths(&members[0].keys, &key_id, Epoch(1)).0.exists());
    assert_eq!(members[1].provider.key_descriptor(&key_id).unwrap().key_epoch, Epoch(1));
    assert!(signs(&members[0].provider, &members[1].provider, &new, "stranded", b"before resume").is_err());
    // node-1 staged its share before its abort, so per-user deals stay
    // frozen there until it resumes (a deal now would not be re-dealt).
    let root = RootId::from_canonical_address("staged-freeze").unwrap();
    let mut rng = StdRng::seed_from_u64(5);
    let user = UserShareKey::derive(&root, &ShareSecret::from_prf_output([3; 32])).unwrap();
    let next = UserShareKey::derive(&root, &ShareSecret::from_prf_output([4; 32])).unwrap();
    let view = members[1].provider.register_user(&key_id, &user.register(&root, &mut rng).unwrap()).unwrap();
    let deal = user.rotation_deal(&next, &view, &mut rng).unwrap();
    let frozen = members[1].provider.accept_user_deal(&key_id, &deal.public, &deal.shares[&pid(2)]).unwrap_err();
    assert_eq!(frozen.code, ErrorCode::ResourceConflict);
    // A crash on node-0 after publishing epoch 2 but before loading it
    // restarts on epoch 1 with epoch 2 published beside it: deals stay
    // frozen there too, since that epoch can still be installed.
    let restarted = member(dir.path(), &sol, &world, 0, Some(share(0)));
    let (published, _) = ceremony_key_paths(&members[0].keys, &key_id, Epoch(2));
    let (target, _) = ceremony_key_paths(&restarted.keys, &key_id, Epoch(2));
    std::fs::DirBuilder::new().mode(0o700).create(target.parent().unwrap()).unwrap();
    for entry in std::fs::read_dir(published.parent().unwrap()).unwrap() {
        let entry = entry.unwrap();
        std::fs::copy(entry.path(), target.parent().unwrap().join(entry.file_name())).unwrap();
    }
    let _restarted_core = core(dir.path(), &world, &roster, &admins, 0, &restarted, "published");
    let view0 = restarted.provider.register_user(&key_id, &user.register(&root, &mut rng).unwrap()).unwrap();
    let deal0 = user.rotation_deal(&next, &view0, &mut rng).unwrap();
    let frozen0 = restarted.provider.accept_user_deal(&key_id, &deal0.public, &deal0.shares[&pid(1)]).unwrap_err();
    assert_eq!(frozen0.code, ErrorCode::ResourceConflict, "a published, unloaded epoch keeps deals frozen after a restart");
    // A repair of epoch 1 that node-1 helps with and that aborts drops only
    // its own run: the staged refresh keeps deals frozen.
    let mut repair = open(&sol, "repair-while-staged", 1, CeremonyProcedure::Repair { helpers: vec![pid(2), pid(3)], target: pid(1) });
    repair.deadline = UnixSeconds(NOW + 1000);
    cores[1].core.open_ceremony(repair.clone()).unwrap();
    world.clock.advance(1000);
    assert_eq!(cores[1].core.ceremony_status(&repair.ceremony_id).unwrap(), CeremonyStatus::Aborted);
    let still = members[1].provider.accept_user_deal(&key_id, &deal.public, &deal.shares[&pid(2)]).unwrap_err();
    assert_eq!(still.code, ErrorCode::ResourceConflict, "a repair abort keeps the staged refresh's freeze");
    // A core with nothing staged has nothing to resume.
    assert_eq!(cores[0].core.resume_refresh(&key_id, Epoch(2)).unwrap_err().code, ErrorCode::NotFound);
    // node-1 published epoch 2 and its provider took it, but its signer did
    // not (as when `Signer::load_key` fails after `load_share`). The install
    // lifted the freeze, so a user deal lands on epoch 2 before the retry;
    // the resume still finishes from the published copy, as an exact reload.
    let (descriptor_path, share_path) = ceremony_key_paths(&members[1].keys, &key_id, Epoch(2));
    let mut staged = descriptor_path.parent().unwrap().as_os_str().to_owned();
    staged.push(".staged");
    std::fs::rename(&staged, descriptor_path.parent().unwrap()).unwrap();
    let published_share = Bytes(std::fs::read(&share_path).unwrap());
    members[1].provider.load_share(&new, &pid(2), &published_share).unwrap();
    let moved = members[1].provider.user_view(&key_id, &root).unwrap();
    let late = user.rotation_deal(&next, &moved, &mut rng).unwrap();
    members[1].provider.accept_user_deal(&key_id, &late.public, &late.shares[&pid(2)]).unwrap();
    assert_eq!(cores[1].core.resume_refresh(&key_id, Epoch(2)).unwrap(), new);
    assert_eq!(members[1].signer.loaded_key(&key_id).unwrap().key_epoch, Epoch(2));
    assert_eq!(members[1].provider.key_descriptor(&key_id).unwrap().key_epoch, Epoch(2));
    let (new_descriptor, _) = ceremony_key_paths(&members[1].keys, &key_id, Epoch(2));
    assert!(new_descriptor.exists());
    assert!(!ceremony_key_paths(&members[1].keys, &key_id, Epoch(1)).0.exists(), "the replaced epoch is erased");
    let entries: Vec<_> = std::fs::read_dir(&members[1].keys).unwrap().map(|e| e.unwrap().file_name()).filter(|n| n != "ceremonies").collect();
    assert_eq!(entries.len(), 1, "the staged directory was published: {entries:?}");
    assert!(actions(&cores[1].audit).iter().any(|a| a == "signer.refresh_resumed"));
    signs(&members[0].provider, &members[1].provider, &new, "resumed", b"after resume").unwrap();
}

/// How to: check that the startup scan in `with_ceremonies` freezes per-user
/// deals only for a share it can install later. A `.staging-*` directory (a
/// write that crashed before its rename) and a directory under any other name
/// hold an epoch-2 descriptor but are not a staged or published epoch: the
/// first is removed, the second ignored, and refresh round 1 is still
/// admitted. The canonical `.staged` directory does freeze the key.
#[test]
fn a33_startup_scan_ignores_leftover_staging_directories() {
    let world = World::new();
    let (sol, sealed) = sol_chain_with_sealed_shares(&world, false);
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let share = |i: usize| &sealed.iter().find(|(p, _)| *p == pid(i as u8 + 1)).unwrap().1;
    let members: Vec<Member> = (0..3).map(|i| member(dir.path(), &sol, &world, i, Some(share(i)))).collect();
    let (roster, admins) = roster(&world, &sol, &members);
    let mut ahead = sol.chain.key.clone();
    ahead.key_epoch = Epoch(2);
    let plant = |name: &str| {
        let d = members[0].keys.join(name);
        std::fs::DirBuilder::new().mode(0o700).create(&d).unwrap();
        std::fs::write(d.join("descriptor.bin"), canonical_bytes(&ahead).unwrap()).unwrap();
        d
    };
    let leftover = plant(".staging-crashed");
    let stray = plant("not-a-key-dir");
    let refresh = open(&sol, "refresh-after-crash", 2, CeremonyProcedure::Refresh).ceremony;
    let _core = core(dir.path(), &world, &roster, &admins, 0, &members[0], "scan");
    assert!(!leftover.exists(), "the crashed staging directory is removed");
    assert!(stray.exists());
    members[0].provider.refresh_part1(&refresh).unwrap();
    members[0].provider.dkg_abort(&sol.chain.key.key_id);
    // Control: the canonical staged directory does freeze.
    let (published, _) = ceremony_key_paths(&members[0].keys, &ahead.key_id, Epoch(2));
    let mut staged = published.parent().unwrap().as_os_str().to_owned();
    staged.push(".staged");
    std::fs::rename(&stray, &staged).unwrap();
    let _again = core(dir.path(), &world, &roster, &admins, 0, &members[0], "scan-2");
    assert_eq!(members[0].provider.refresh_part1(&refresh).unwrap_err().code, ErrorCode::ResourceConflict);
}

/// How to: check that a DKG whose cores derived their shares but never
/// stored them (every result lost, so all abort at the deadline) can be run
/// again at the same epoch: the abort erases the unconfirmed share and the
/// provider keeps no epoch binding for it.
#[test]
fn dkg_aborted_after_round_3_can_be_retried_at_the_same_epoch() {
    let world = World::new();
    let (sol, _) = sol_chain_with_sealed_shares(&world, false);
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let members: Vec<Member> = (0..3).map(|i| member(dir.path(), &sol, &world, i, None)).collect();
    let (roster, admins) = roster(&world, &sol, &members);
    let cores: Vec<Core> = members.iter().enumerate().map(|(i, m)| core(dir.path(), &world, &roster, &admins, i, m, "dkg-retry")).collect();
    let first = open(&sol, "dkg-lost-results", 1, CeremonyProcedure::Dkg);
    cores[0].core.open_ceremony(first.clone()).unwrap();
    for _ in 0..20 {
        for from in 0..3 {
            let mut offset = 0;
            while let Some(m) = cores[from].core.outbound_at(offset) {
                offset += 1;
                let round = SignedPeerMessage::decode_point_to_point(&m.frame, 0, FrameKind::MpcCeremony, MAX_BODY_LEN).unwrap().round();
                let to = (0..3).find(|i| node_id(*i) == m.to).unwrap();
                if round != CEREMONY_RESULT {
                    let _ = cores[to].core.deliver_ceremony(&node_id(from), &m.frame);
                }
            }
        }
    }
    let key_id = &sol.chain.key.key_id;
    assert!(members.iter().all(|m| m.provider.key_descriptor(key_id).is_ok()), "round 3 ran everywhere");
    world.clock.advance(400);
    for c in &cores {
        assert_eq!(c.core.ceremony_status(&first.ceremony_id).unwrap(), CeremonyStatus::Aborted);
    }
    let mut again = open(&sol, "dkg-retry", 1, CeremonyProcedure::Dkg);
    again.deadline = UnixSeconds(NOW + 700);
    cores[0].core.open_ceremony(again.clone()).unwrap();
    let statuses = run(&cores.iter().collect::<Vec<_>>(), &again.ceremony_id);
    assert!(statuses.iter().all(|s| matches!(s, Some(CeremonyStatus::Complete(_)))), "{statuses:?}");
}

/// How to: check that a staged refresh whose source epoch was replaced
/// stays discardable. node-0 misses every result of a refresh 1 → 3 and
/// keeps its staged epoch-3 share; a same-group epoch 2 then loads there.
/// `resume_refresh` must refuse (epoch 3 re-shared epoch 1) and leave the
/// share staged, so `discard_staged_refresh` removes it.
#[test]
fn a33_refused_resume_leaves_the_share_staged() {
    let world = World::new();
    let (sol, sealed) = sol_chain_with_sealed_shares(&world, false);
    let key_id = sol.chain.key.key_id.clone();
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let share = |i: usize| &sealed.iter().find(|(p, _)| *p == pid(i as u8 + 1)).unwrap().1;
    let members: Vec<Member> = (0..3).map(|i| member(dir.path(), &sol, &world, i, Some(share(i)))).collect();
    let (roster, admins) = roster(&world, &sol, &members);
    let cores: Vec<Core> = members.iter().enumerate().map(|(i, m)| core(dir.path(), &world, &roster, &admins, i, m, "stale")).collect();
    let refresh = open(&sol, "refresh-to-3", 3, CeremonyProcedure::Refresh);
    cores[0].core.open_ceremony(refresh.clone()).unwrap();
    for _ in 0..20 {
        for from in 0..3 {
            let mut offset = 0;
            while let Some(m) = cores[from].core.outbound_at(offset) {
                offset += 1;
                let round = SignedPeerMessage::decode_point_to_point(&m.frame, 0, FrameKind::MpcCeremony, MAX_BODY_LEN).unwrap().round();
                let to = (0..3).find(|i| node_id(*i) == m.to).unwrap();
                if !(to == 0 && round == CEREMONY_RESULT) {
                    let _ = cores[to].core.deliver_ceremony(&node_id(from), &m.frame);
                }
            }
        }
    }
    world.clock.advance(400);
    assert_eq!(cores[0].core.ceremony_status(&refresh.ceremony_id).unwrap(), CeremonyStatus::Aborted);
    // A same-group epoch 2 from a refresh run elsewhere (same sealing keys).
    let others: Vec<FrostEd25519Provider> =
        (0..3).map(|i| FrostEd25519Provider::with_os_rng(pid(i as u8 + 1), [0x50 + i as u8; 32]).unwrap()).collect();
    for (i, o) in others.iter().enumerate() {
        o.load_share(&sol.chain.key, &pid(i as u8 + 1), share(i)).unwrap();
    }
    let mut to2 = open(&sol, "elsewhere", 2, CeremonyProcedure::Refresh).ceremony;
    to2.participants = sol.chain.key.participants.clone();
    let epoch2 = oic_crypto_provider_frost_ed25519::run_refresh(&others.iter().collect::<Vec<_>>(), &to2).unwrap();
    let sealed2 = &epoch2.sealed_shares.iter().find(|(p, _)| *p == pid(1)).unwrap().1;
    members[0].signer.load_key(&epoch2.descriptor, sealed2).unwrap();
    assert!(cores[0].core.resume_refresh(&key_id, Epoch(3)).is_err());
    let (published, _) = ceremony_key_paths(&members[0].keys, &key_id, Epoch(3));
    assert!(!published.parent().unwrap().exists(), "the refused share is not left published");
    cores[0].core.discard_staged_refresh(&key_id, Epoch(3)).unwrap();
    // The aborted ceremony recorded the result it derived, but its share set
    // is gone: after a restart it is not reported complete.
    let reopened = core(dir.path(), &world, &roster, &admins, 0, &members[0], "after-discard");
    assert_eq!(reopened.core.ceremony_status(&refresh.ceremony_id).unwrap_err().code, ErrorCode::NotFound);
}

/// How to: check that a DKG abort keeps a staged refresh's deal freeze. A
/// restarted core with nothing loaded finds a staged epoch-2 share and
/// freezes the key; a DKG for the key then times out; the freeze is still
/// held (lifting it for epoch 2 succeeds only once).
#[test]
fn a33_dkg_abort_keeps_a_staged_refresh_frozen() {
    let world = World::new();
    let (sol, _) = sol_chain_with_sealed_shares(&world, false);
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let members: Vec<Member> = (0..3).map(|i| member(dir.path(), &sol, &world, i, None)).collect();
    let (roster, admins) = roster(&world, &sol, &members);
    let mut ahead = sol.chain.key.clone();
    ahead.key_epoch = Epoch(2);
    let (published, _) = ceremony_key_paths(&members[0].keys, &ahead.key_id, Epoch(2));
    let mut staged = published.parent().unwrap().as_os_str().to_owned();
    staged.push(".staged");
    std::fs::DirBuilder::new().mode(0o700).create(&staged).unwrap();
    std::fs::write(PathBuf::from(&staged).join("descriptor.bin"), canonical_bytes(&ahead).unwrap()).unwrap();
    let c = core(dir.path(), &world, &roster, &admins, 0, &members[0], "dkg-abort");
    let dkg = open(&sol, "dkg-times-out", 1, CeremonyProcedure::Dkg);
    c.core.open_ceremony(dkg.clone()).unwrap();
    world.clock.advance(400);
    assert_eq!(c.core.ceremony_status(&dkg.ceremony_id).unwrap(), CeremonyStatus::Aborted);
    assert!(members[0].provider.lift_refresh_freeze(&ahead.key_id, Epoch(2)), "the staged refresh's freeze survived the DKG abort");
}

/// How to: check that an aborted DKG never retires the confirmed epoch in
/// the erase-first case. Every core loads epoch 1, its provider share is
/// erased (the signer keeps its descriptor), a DKG at epoch 2 derives its
/// shares but loses every result and aborts; epoch 1 then reloads.
#[test]
fn aborted_dkg_after_erase_key_leaves_the_confirmed_epoch_loadable() {
    let world = World::new();
    let (sol, sealed) = sol_chain_with_sealed_shares(&world, false);
    let key_id = sol.chain.key.key_id.clone();
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let share = |i: usize| &sealed.iter().find(|(p, _)| *p == pid(i as u8 + 1)).unwrap().1;
    let members: Vec<Member> = (0..3).map(|i| member(dir.path(), &sol, &world, i, Some(share(i)))).collect();
    let (roster, admins) = roster(&world, &sol, &members);
    let cores: Vec<Core> = members.iter().enumerate().map(|(i, m)| core(dir.path(), &world, &roster, &admins, i, m, "erase-dkg")).collect();
    for m in &members {
        m.provider.erase_key(&key_id).unwrap();
    }
    let dkg = open(&sol, "dkg-after-erase", 2, CeremonyProcedure::Dkg);
    cores[0].core.open_ceremony(dkg.clone()).unwrap();
    for _ in 0..20 {
        for from in 0..3 {
            let mut offset = 0;
            while let Some(m) = cores[from].core.outbound_at(offset) {
                offset += 1;
                let round = SignedPeerMessage::decode_point_to_point(&m.frame, 0, FrameKind::MpcCeremony, MAX_BODY_LEN).unwrap().round();
                let to = (0..3).find(|i| node_id(*i) == m.to).unwrap();
                if round != CEREMONY_RESULT {
                    let _ = cores[to].core.deliver_ceremony(&node_id(from), &m.frame);
                }
            }
        }
    }
    assert!(members.iter().all(|m| m.provider.key_descriptor(&key_id).is_ok_and(|d| d.key_epoch == Epoch(2))), "round 3 ran everywhere");
    world.clock.advance(400);
    for (i, (c, m)) in cores.iter().zip(&members).enumerate() {
        assert_eq!(c.core.ceremony_status(&dkg.ceremony_id).unwrap(), CeremonyStatus::Aborted);
        m.signer.load_key(&sol.chain.key, share(i)).unwrap();
        assert_eq!(m.provider.key_descriptor(&key_id).unwrap().key_epoch, Epoch(1));
    }
}

/// How to: check that a re-enrollment after a refresh honors the signer
/// trust configuration's expansion delay. The enrollment adds the new key
/// epoch's hash, so it widens: with a delay the core reports it scheduled
/// (`signer.enrollment_scheduled`), the signer keeps the old enrollment, and
/// the outbound sweep puts it in force only once the delay has passed
/// (`signer.enrollment_advanced`). Not audited; never use with real funds.
#[test]
fn a_widening_reenrollment_waits_the_expansion_delay_on_a_running_core() {
    let world = World::new();
    let (sol, sealed) = sol_chain_with_sealed_shares(&world, false);
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let members: Vec<Member> = (0..3).map(|i| member(dir.path(), &sol, &world, i, Some(&sealed[i].1))).collect();
    let (roster, admins) = roster(&world, &sol, &members);
    // Participant 1 again, on a signer whose trust waits 600 seconds.
    let mut roots = world.trust_roots(vec![sol.chain.profile.clone()]);
    world.resign_trust(&mut roots, |c| c.privilege_expansion_delay_seconds = 600);
    let first = world.enroll(&sol.chain.asset, &sol.chain.wallet, &sol.chain.key, &sol.chain.destination);
    roots.enrolled_materials = Some(first.clone());
    let provider = Arc::new(FrostEd25519Provider::with_os_rng(pid(1), [0x50; 32]).unwrap());
    let node = open_node(&pid(1), roots, sol.chain.adapter.clone(), provider.clone());
    let delayed = Member { provider, signer: node.signer, keys: members[0].keys.clone() };
    let core = core(dir.path(), &world, &roster, &admins, 0, &delayed, "delayed");

    let refreshed = KeyDescriptor { key_epoch: Epoch(2), ..sol.chain.key.clone() };
    let next = oic_policy_kernel::sign_material_enrollment(
        oic_policy_kernel::material_enrollment(inst(), env_id(), Epoch(2), [&sol.chain.asset], [&sol.chain.wallet], [&vault()], [&refreshed], [&sol.chain.destination]).unwrap(),
        &world.admins[..2],
    )
    .unwrap();
    let state = core.core.advance_material_enrollment(next.clone()).unwrap();
    assert_eq!(state, oic_signer::TrustChangeState::Scheduled { activates_at: UnixSeconds(NOW + 600) });
    assert_eq!(delayed.signer.material_enrollment(), Some(first.clone()), "not in force before the delay");
    let _ = core.core.outbound_at(0);
    assert_eq!(delayed.signer.material_enrollment(), Some(first), "a sweep before the delay changes nothing");
    world.clock.advance(600);
    let _ = core.core.outbound_at(0);
    assert_eq!(delayed.signer.material_enrollment(), Some(next), "the sweep puts it in force once the delay passed");
    let journal = actions(&core.audit);
    let at = |a: &str| journal.iter().position(|x| x == a).unwrap_or_else(|| panic!("no {a} in {journal:?}"));
    assert!(at("signer.enrollment_scheduled") < at("signer.enrollment_advanced"));
    assert!(!core.core.status().halted, "the core keeps running");
}
