#[path = "../../coordinator/tests/common/mod.rs"]
mod common;

use common::*;
use ed25519_dalek::{Signer as _, SigningKey};
use oic_audit::{AuditLog, AuditLogConfig, FileAuditLog};
use oic_domain_types::*;
use oic_membership::Node;
use oic_membership::*;
use oic_peer_wire::SessionControl;
use oic_service_coordinator::{InMemoryOperationStore, SignerEndpoint};
use oic_service_signer_core::{
    ipc, sign_halt,
    remote::{LocalClient, RemoteSigner},
    CoreConfig, HaltBody, SignerCore,
};
use std::os::unix::fs::PermissionsExt;
use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};

fn node_id(n: usize) -> NodeId {
    NodeId::unchecked(format!("node-{n}"))
}
fn public(seed: u8) -> PublicKey {
    PublicKey { scheme: SchemeId::Ed25519Pure, bytes: SigningKey::from_bytes(&[seed; 32]).verifying_key().to_bytes().to_vec().into() }
}

fn roster(world: &World, chain: &Chain) -> (SignedRoster, AdminTrust) {
    let mut nodes = chain
        .nodes
        .iter()
        .enumerate()
        .map(|(i, n)| Node {
            node_id: node_id(i),
            domain_id: TrustDomainId::unchecked(format!("domain-{i}")),
            roles: vec![Role::Signer],
            transport_key: public(120 + i as u8),
            consensus_key: None,
            attestation_key: Some(public(140 + i as u8)),
            address: format!("127.0.0.1:{}", 31000 + i).parse().unwrap(),
            peer_class: PeerClass::Primary,
            participant_keys: BTreeMap::from([(n.id.clone(), public(80 + i as u8))]),
            required_attestation: None,
            approved_build_hashes: vec![chain.adapter.manifest().verifier_build_hash],
            signer_instance_generation: n.signer.generation(),
        })
        .collect::<Vec<_>>();
    for (n, role) in [(3, Role::Gateway), (4, Role::Authority), (5, Role::Witness)] {
        nodes.push(Node {
            node_id: node_id(n),
            domain_id: TrustDomainId::unchecked(format!("domain-{n}")),
            roles: vec![role],
            transport_key: public(120 + n as u8),
            consensus_key: None,
            attestation_key: None,
            address: format!("127.0.0.1:{}", 31000 + n).parse().unwrap(),
            peer_class: if role == Role::Witness { PeerClass::Secondary } else { PeerClass::Primary },
            participant_keys: BTreeMap::new(),
            required_attestation: None,
            approved_build_hashes: vec![],
            signer_instance_generation: Epoch(0),
        });
    }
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
            Committee {
                committee_id: CommitteeId::unchecked("chain-key"),
                kind: CommitteeKind::Key {
                    key_id: chain.key.key_id.clone(),
                    key_epoch: chain.key.key_epoch,
                    participants: chain.key.participants.clone(),
                    backend: chain.nodes[0].signer.backend().clone(),
                },
                members: (0..3).map(node_id).collect(),
                threshold: 2,
            },
            Committee { committee_id: CommitteeId::unchecked("authority"), kind: CommitteeKind::AuthorityD1, members: vec![node_id(4)], threshold: 1 },
        ],
        channel_acl: vec![
            ChannelSpec {
                channel: 0,
                sender_roles: vec![Role::Gateway, Role::Signer, Role::Authority],
                receiver_roles: vec![Role::Gateway, Role::Signer, Role::Authority],
                max_message_size: 4096,
                quota: 100,
            },
            ChannelSpec {
                channel: 10,
                sender_roles: vec![Role::Gateway, Role::Signer],
                receiver_roles: vec![Role::Gateway, Role::Signer],
                max_message_size: 65536,
                quota: 100,
            },
            ChannelSpec { channel: 20, sender_roles: vec![Role::Signer], receiver_roles: vec![Role::Signer], max_message_size: 65536, quota: 100 },
        ],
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

struct Harness {
    _dir: tempfile::TempDir,
    clients: Vec<ipc::Client>,
    audits: Vec<Arc<FileAuditLog>>,
    stop: Arc<AtomicBool>,
    tasks: Vec<std::thread::JoinHandle<()>>,
    pump_stop: Arc<AtomicBool>,
    pump: Option<std::thread::JoinHandle<()>>,
}

impl Harness {
    fn new(world: &World, chain: &Chain) -> Self {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let (roster, admins) = roster(world, chain);
        let stop = Arc::new(AtomicBool::new(false));
        let mut clients = Vec::new();
        let mut audits = Vec::new();
        let mut tasks = Vec::new();
        for (i, node) in chain.nodes.iter().enumerate() {
            let audit = Arc::new(
                FileAuditLog::open(
                    dir.path().join(format!("audit-{i}")),
                    Some(0),
                    AuditLogConfig::new(KeyId::unchecked(format!("audit-{i}")), SigningKey::from_bytes(&[200 + i as u8; 32]), world.clock.clone()),
                )
                .unwrap(),
            );
            let core = Arc::new(
                SignerCore::open(
                    CoreConfig {
                        node_id: node_id(i),
                        roster: roster.clone(),
                        previous_roster: None,
                        admins: admins.clone(),
                        committed_roster_hash: roster_hash(&roster.body).unwrap(),
                        halt_state_path: dir.path().join(format!("halt-{i}")),
                        minimum_halt_sequence: 0,
                        audit: audit.clone(),
                    },
                    node.signer.clone(),
                    SigningKey::from_bytes(&[80 + i as u8; 32]),
                    world.clock.clone(),
                )
                .unwrap(),
            );
            let path = dir.path().join(format!("core-{i}.sock"));
            let server = ipc::Server::bind(&path, core.clone()).unwrap();
            let stopping = stop.clone();
            tasks.push(std::thread::spawn(move || server.serve(&stopping).unwrap()));
            clients.push(ipc::Client::new(path));
            audits.push(audit);
        }
        Self { _dir: dir, clients, audits, stop, tasks, pump_stop: Arc::new(AtomicBool::new(false)), pump: None }
    }

    fn endpoints(&self) -> Vec<Arc<dyn SignerEndpoint>> {
        self.clients
            .iter()
            .enumerate()
            .map(|(i, client)| {
                Arc::new(RemoteSigner::new(
                    pid(i as u8 + 1),
                    Epoch(1),
                    Arc::new(LocalClient { ipc: client.clone(), gateway: node_id(3) }),
                    Duration::from_secs(5),
                )) as Arc<dyn SignerEndpoint>
            })
            .collect()
    }

    fn pump(&mut self) {
        let clients = self.clients.clone();
        let stop = self.pump_stop.clone();
        self.pump = Some(std::thread::spawn(move || {
            let mut sweep = 0;
            while !stop.load(Ordering::Acquire) {
                let mut frames = Vec::new();
                for (from, client) in clients.iter().enumerate() {
                    let mut offset = 0;
                    while let Some(message) = client.outbound_at(offset).unwrap() {
                        frames.push((node_id(from), message));
                        offset += 1;
                    }
                }
                // Drop the first sweep and reorder later sweeps. Core retries
                // must not reuse nonces or release a second share.
                if sweep > 0 {
                    frames.reverse();
                    for (from, frame) in frames {
                        let target = (0..clients.len()).find(|i| node_id(*i) == frame.to).unwrap();
                        let _ = clients[target].deliver(&from, frame.frame);
                    }
                }
                sweep += 1;
                std::thread::sleep(Duration::from_millis(5));
            }
        }));
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        // Finish every in-flight poll before closing its IPC server. A shared
        // stop flag races socket teardown against the final outbox request.
        self.pump_stop.store(true, Ordering::Release);
        if let Some(pump) = self.pump.take() {
            pump.join().unwrap();
        }
        self.stop.store(true, Ordering::Release);
        for task in self.tasks.drain(..) {
            task.join().unwrap();
        }
    }
}

fn authorization(world: &World, chain: &Chain, name: &str) -> (AuthorizationEnvelope, oic_signer::SigningMaterials) {
    let intent = chain.intent(name, (SOL / 3).into(), 10_000, ApprovalMode::ExactCandidate);
    let pol = world.sign_policy(policy(1, vec![rule(&chain.asset.asset_id, 1, 100 * SOL as u128)]));
    world.register(&pol, &intent);
    let job = job(world, chain, &pol, &intent, &format!("candidate-{name}"), 1, vec![pid(1), pid(2)]);
    let body = oic_service_builder::envelope_body(
        &job.built,
        chain.adapter.as_ref(),
        &chain.profile,
        job.grants,
        SigningSessionId::unchecked(format!("session-{name}")),
        job.participant_set,
        UnixSeconds(DEADLINE),
    )
    .unwrap();
    let envelope = world.reserve(&job.built, &pol.rules[0], body);
    (envelope, oic_service_builder::signing_materials(&job.built.package))
}

#[test]
fn frost_private_ipc_to_native_solana_with_reordered_rounds() {
    let world = World::new();
    let sol = sol_chain(&world, false);
    let chain = &sol.chain;
    let mut network = Harness::new(&world, chain);
    network.pump();
    let intent = chain.intent("ipc-native", (SOL / 3).into(), 10_000, ApprovalMode::ExactCandidate);
    let pol = world.sign_policy(policy(1, vec![rule(&chain.asset.asset_id, 1, 100 * SOL as u128)]));
    world.register(&pol, &intent);
    let coord = coordinator(&world, chain, network.endpoints(), Arc::new(InMemoryOperationStore::new()));
    let issued = coord.execute(job(&world, chain, &pol, &intent, "ipc-candidate", 1, vec![pid(1), pid(2)])).unwrap();
    let txid = sol.sim.submit(issued.signed.signed.signed_bytes.as_slice()).unwrap();
    sol.sim.advance_slot().unwrap();
    assert_eq!(sol.sim.lamports(&sol_dest_owner()), SOL / 3);
    assert!(!txid.as_str().is_empty());
    for node in &chain.nodes[..2] {
        assert_eq!(node.shares_produced(), 1);
        let events = node.events();
        let release = events.iter().position(|e| matches!(e, oic_signer::SignerEvent::Released { .. })).unwrap();
        let share = events.iter().position(|e| matches!(e, oic_signer::SignerEvent::ShareProduced { .. })).unwrap();
        assert!(release < share);
    }
    assert_eq!(chain.nodes[2].shares_produced(), 0);
    for audit in &network.audits[..2] {
        let events = audit.events_since(0, 16).unwrap();
        let release = events.iter().find(|e| e.body.action == "signer.share_released").unwrap();
        assert_eq!(release.body.object_commitments["envelope"], oic_signer::envelope_body_hash(&issued.envelope.body).unwrap());
        assert_eq!(
            release.body.object_commitments["release_receipt"],
            oic_canonical_encoding::sha256(&oic_canonical_encoding::canonical_bytes(&issued.release_receipt).unwrap())
        );
        oic_audit::verify_checkpoint(&audit.checkpoint().unwrap(), &audit.verifying_key()).unwrap();
    }
}

/// EVM simulator with a cggmp24 2-of-3 wallet holding an ERC-20; three
/// signer nodes, each with its own provider instance (identities pinned)
/// that loaded its sealed share. Fixture primes keep the key ceremony short.
fn evm_cggmp_chain(world: &World) -> EvmChain {
    use oic_chain_simulator::{evm::{EvmSimConfig, EvmSimulator}, SimClock};
    use oic_crypto_provider::KeygenCeremony;
    use oic_crypto_provider_cggmp24_secp256k1::{run_dkg, Cggmp24Secp256k1Provider, Primes};
    let sim = Arc::new(EvmSimulator::new(EvmSimConfig::with_seed([7; 32]), SimClock::new(UnixSeconds(T0))).unwrap());
    let profile = sim.profile();
    let primes: Vec<Primes> = serde_json::from_str(include_str!("../../../crates/crypto-provider-cggmp24-secp256k1/tests/fixtures/primes-128.json")).unwrap();
    let providers: Vec<Arc<Cggmp24Secp256k1Provider>> = (0..3u8)
        .map(|i| {
            let provider = Cggmp24Secp256k1Provider::with_os_rng(pid(i + 1), [0x61 + i; 32]);
            provider.set_identity_key([0x90 + i; 32]);
            Arc::new(provider)
        })
        .collect();
    for a in &providers {
        for b in providers.iter().filter(|b| b.participant() != a.participant()) {
            a.set_peer_identity(b.participant(), b.identity_public_key().unwrap()).unwrap();
        }
    }
    let dkg = run_dkg(
        &providers.iter().map(|p| p.as_ref()).collect::<Vec<_>>(),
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
        primes,
    )
    .unwrap();
    let key = dkg.descriptor.clone();
    let adapter: Arc<dyn oic_adapter_api::ChainAdapter> = Arc::new(oic_adapter_evm::EvmAdapter);
    let wallet = wallet_for(adapter.as_ref(), &profile, &key, "wallet-evm-cggmp");
    let sender: [u8; 20] = wallet.address.as_slice().try_into().unwrap();
    sim.fund(sender, 10u128.pow(18)).unwrap();
    let token = sim.deploy_erc20("USDC", 6, sender, 1_000_000_000_000).unwrap();
    sim.mine().unwrap();
    let asset = Asset {
        asset_id: AssetId::unchecked("devsim-usdc"),
        network_id: profile.network_id.clone(),
        asset: AssetKind::Erc20 { contract: Bytes(token.to_vec()) },
        decimals: 6,
        symbol: "USDC".into(),
        behavior: AssetBehaviorProfile::Standard,
    };
    let dest = [0xde; 20];
    let destination = world.sign_destination(destination(&profile, "dest-evm", dest.to_vec(), oic_adapter_evm::address::eip55(&dest)));
    let mut nodes = Vec::new();
    for ((p, sealed), provider) in dkg.sealed_shares.iter().zip(providers) {
        let mut roots = world.trust_roots(vec![profile.clone()]);
        roots.enrolled_materials = Some(world.enroll(&asset, &wallet, &key, &destination));
        let node = open_node(p, roots, adapter.clone(), provider);
        node.signer.load_key(&key, sealed).unwrap();
        nodes.push(node);
    }
    let chain = Chain { profile, adapter, source: Arc::new(oic_service_builder::EvmSimulatorEvidence(sim.clone())), key, wallet, asset, destination, nodes };
    EvmChain { chain, sim, token }
}

/// RFC 0001 §6.1 on the signer network: a validator-only cggmp24 2-of-3
/// session runs between signer cores over private IPC, its rounds carried
/// core-to-core on `mpc.sign` (reordered, first sweep dropped), and signs a
/// native EVM transfer the simulator accepts. Not audited; never use with
/// real funds.
#[test]
fn cggmp24_validator_session_over_private_ipc_signs_native_evm() {
    let world = World::new();
    let evm = evm_cggmp_chain(&world);
    let chain = &evm.chain;
    let mut network = Harness::new(&world, chain);
    network.pump();
    let intent = chain.intent("ipc-evm", 1_000_000, 10u128.pow(16), ApprovalMode::ExactCandidate);
    let pol = world.sign_policy(policy(1, vec![rule(&chain.asset.asset_id, 1, 10_000_000)]));
    world.register(&pol, &intent);
    let coord = coordinator(&world, chain, network.endpoints(), Arc::new(InMemoryOperationStore::new()));
    let issued = coord.execute(job(&world, chain, &pol, &intent, "ipc-evm-candidate", 1, vec![pid(1), pid(3)])).unwrap();
    let txid = evm.sim.submit(issued.signed.signed.signed_bytes.as_slice()).unwrap();
    evm.sim.mine().unwrap();
    assert!(evm.sim.receipt(&txid).unwrap().expect("mined").success);
    assert_eq!(evm.sim.erc20_balance(&evm.token, &[0xde; 20]).unwrap(), 1_000_000);
    assert_eq!([chain.nodes[0].shares_produced(), chain.nodes[1].shares_produced(), chain.nodes[2].shares_produced()], [1, 0, 1]);
    for i in [0, 2] {
        assert!(network.audits[i].events_since(0, 16).unwrap().iter().any(|e| e.body.action == "signer.share_released"));
    }
}

/// Gap 0001-15 (c): when the envelope's signed deadline passes before a core
/// is prepared, its signed journal names the peers it never heard from, as a
/// finding about silence. Before the deadline nothing is swept, and a core
/// that never opened the session journals nothing.
#[test]
fn a_core_names_the_peers_it_never_heard_from_when_the_signed_deadline_passes() {
    let world = World::new();
    let sol = sol_chain(&world, false);
    let chain = &sol.chain;
    let network = Harness::new(&world, chain); // no pump: no peer message arrives
    let (envelope, materials) = authorization(&world, chain, "silent-peer");
    let endpoints = network.endpoints();
    endpoints[0].open_session(&envelope, &materials, now()).unwrap();
    let aborted = |i: usize| network.audits[i].events_since(0, 16).unwrap().into_iter().filter(|e| e.body.action == "signer.session_aborted").collect::<Vec<_>>();

    network.clients[0].outbound_at(0).unwrap();
    assert!(aborted(0).is_empty(), "nothing is swept before the deadline");
    world.clock.set(envelope.body.issuance_deadline.0 + 1);
    network.clients[0].outbound_at(0).unwrap();
    network.clients[1].outbound_at(0).unwrap();
    let events = aborted(0);
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].body.detail, format!("reason=deadline silent=[\"{}\"]", pid(2)));
    assert!(aborted(1).is_empty(), "a core that never opened the session names nobody");
    oic_audit::verify_checkpoint(&network.audits[0].checkpoint().unwrap(), &network.audits[0].verifying_key()).unwrap();
}

#[test]
fn tampered_open_and_gateway_mpc_forgery_produce_no_output() {
    let world = World::new();
    let sol = sol_chain(&world, false);
    let network = Harness::new(&world, &sol.chain);
    let (envelope, materials) = authorization(&world, &sol.chain, "tamper");
    let mut changed = materials.clone();
    changed.candidate.native_unsigned_bytes.0[0] ^= 1;
    let refs = |m: &oic_signer::SigningMaterials| oic_peer_wire::MaterialRefs::of(m).unwrap();
    // A net process that passes an object other than the one the gateway
    // named by hash is refused before verification.
    let reply = network.clients[0]
        .control(&node_id(3), SessionControl::Open { request_id: 1, envelope: envelope.clone(), materials: refs(&materials) }, Some(changed.clone()))
        .unwrap();
    assert_eq!(reply.result.unwrap_err().code, ErrorCode::ScopeMismatch);
    let reply = network.clients[0].control(&node_id(3), SessionControl::Open { request_id: 1, envelope: envelope.clone(), materials: refs(&materials) }, None).unwrap();
    assert_eq!(reply.result.unwrap_err().code, ErrorCode::ScopeMismatch);
    // Consistently referenced but tampered materials fail signer verification.
    let reply = network.clients[0].control(&node_id(3), SessionControl::Open { request_id: 1, envelope: envelope.clone(), materials: refs(&changed) }, Some(changed)).unwrap();
    assert!(reply.result.is_err());
    // Audit 0003-11: the refused open is journaled with its reason code.
    let rejected: Vec<_> = network.audits[0]
        .events_since(0, 1000)
        .unwrap()
        .into_iter()
        .filter(|event| event.body.action == "signer.session_rejected")
        .collect();
    assert_eq!(rejected.len(), 2, "refused opens 1 and 2 are journaled, 3 is not a power of two");
    // The attacker-chosen session id is committed by hash, never as text.
    let session_hash = oic_canonical_encoding::sha256(envelope.body.signer_session_id.as_str().as_bytes());
    assert_eq!(rejected[0].body.object_commitments.get("session"), Some(&session_hash));
    assert!(!rejected[0].body.detail.contains(envelope.body.signer_session_id.as_str()));
    assert!(rejected[0].body.detail.contains("code=ScopeMismatch") && rejected[0].body.detail.contains("refused_from_sender=1"));
    // Senders outside the roster share one counter, so invented identities
    // cannot each start a fresh count; the detail never names them.
    for outsider in ["outsider-1", "outsider-2"] {
        let reply = network.clients[0]
            .control(&NodeId::unchecked(outsider), SessionControl::Open { request_id: 9, envelope: envelope.clone(), materials: refs(&materials) }, Some(materials.clone()))
            .unwrap();
        assert!(reply.result.is_err());
    }
    let unadmitted: Vec<_> = network.audits[0]
        .events_since(0, 1000)
        .unwrap()
        .into_iter()
        .filter(|event| event.body.action == "signer.session_rejected" && event.body.detail.contains("from=unadmitted"))
        .collect();
    assert_eq!(unadmitted.len(), 2, "pooled counts 1 and 2 are both powers of two");
    assert!(unadmitted.iter().all(|e| !e.body.detail.contains("outsider")));
    assert!(network.clients[0].outbound_at(0).unwrap().is_none());
    assert_eq!(network.clients[0].deliver(&node_id(3), vec![0; 16]).unwrap_err().code, ErrorCode::PeerNotAdmitted);

    let mut replay = envelope.clone();
    replay.body.signer_session_id = SigningSessionId::unchecked("different-session-same-reservation");
    assert!(network.clients[0]
        .control(&node_id(3), SessionControl::Open { request_id: 2, envelope: replay, materials: refs(&materials) }, Some(materials.clone()))
        .unwrap()
        .result
        .is_err());
    assert!(network.clients[0].outbound_at(0).unwrap().is_none());
    for client in &network.clients[..2] {
        client.control(&node_id(3), SessionControl::Open { request_id: 3, envelope: envelope.clone(), materials: refs(&materials) }, Some(materials.clone())).unwrap().result.unwrap();
    }

    // Even the authenticated sender's own transport key cannot impersonate
    // the participant key sealed inside its core. Rejection must not poison
    // the round: the real core's frame still succeeds afterwards.
    let (roster, _) = roster(&world, &sol.chain);
    let forged = oic_peer_wire::SignedPeerMessage::sign(
        oic_crypto_provider::PeerMessage {
            session_id: envelope.body.signer_session_id.clone(),
            key_id: materials.key.key_id.clone(),
            key_epoch: materials.key.key_epoch,
            from: pid(1),
            from_generation: Epoch(1),
            to: Some(pid(2)),
            round: 1,
            sequence: 1,
            protocol_version: oic_crypto_provider_frost_ed25519::PROTOCOL_VERSION.into(),
            payload: Bytes(b"forged commitment".to_vec()),
        },
        oic_peer_wire::MessageScope { institution_id: inst(), environment_id: env_id(), roster_epoch: 0, roster_hash: roster_hash(&roster.body).unwrap() },
        &SigningKey::from_bytes(&[120; 32]),
    )
    .unwrap()
    .encode_point_to_point(oic_peer_wire::FrameKind::MpcSign, oic_peer_wire::MAX_BODY_LEN)
    .unwrap();
    assert_eq!(network.clients[1].deliver(&node_id(0), forged).unwrap_err().code, ErrorCode::InvalidSignature);
    let authentic = network.clients[0].outbound_at(0).unwrap().unwrap();
    assert_eq!(authentic.to, node_id(1));
    network.clients[1].deliver(&node_id(0), authentic.frame).unwrap();
    assert_eq!(sol.chain.nodes[0].shares_produced(), 0);
    assert_eq!(sol.chain.nodes[1].shares_produced(), 0);
}

#[test]
fn local_halt_is_signed_durable_and_stops_active_sessions() {
    let world = World::new();
    let sol = sol_chain(&world, false);
    let network = Harness::new(&world, &sol.chain);
    let (envelope, materials) = authorization(&world, &sol.chain, "halt");
    let id = envelope.body.signer_session_id.clone();
    let refs = oic_peer_wire::MaterialRefs::of(&materials).unwrap();
    network.clients[0].control(&node_id(3), SessionControl::Open { request_id: 1, envelope, materials: refs }, Some(materials)).unwrap().result.unwrap();
    assert!(network.clients[0].outbound_at(0).unwrap().is_some());
    let body = HaltBody {
        institution_id: inst(),
        environment_id: env_id(),
        node_id: node_id(0),
        roster_epoch: 0,
        sequence: 1,
        halted: true,
        issued_at: now(),
        expires_at: UnixSeconds(NOW + 30),
    };
    // The roster names world.admins[0] as the administrator of every domain.
    let forged = sign_halt(body.clone(), world.admins[0].0.clone(), &SigningKey::from_bytes(&[219; 32])).unwrap();
    assert_eq!(network.clients[0].halt(forged).unwrap_err().code, ErrorCode::InvalidSignature);
    let command = sign_halt(body.clone(), world.admins[0].0.clone(), &world.admins[0].1).unwrap();
    // The session is visible to the node API before the halt, by hash only.
    let before = network.clients[0].session(&id).unwrap().expect("open session summary");
    assert_eq!(before.state, "waiting");
    network.clients[0].halt(command.clone()).unwrap();
    // RFC 0003 §9: the halt journals the session abort with its reason, and
    // the core's public status reports the halt and the abort count.
    assert_eq!(network.clients[0].session(&id).unwrap().unwrap().state, "aborted");
    let status = network.clients[0].status().unwrap();
    assert!(status.halted && status.halt_sequence == 1 && status.sessions_aborted == 1, "{status:?}");
    let journal = network.audits[0].events_since(0, 64).unwrap();
    let aborted: Vec<_> = journal.iter().filter(|e| e.body.action == "signer.session_aborted").collect();
    assert_eq!(aborted.len(), 1);
    assert_eq!(aborted[0].body.detail, "reason=halt");
    assert_eq!(aborted[0].body.object_commitments["envelope"], before.envelope_hash);
    assert_eq!(network.clients[0].halt(command).unwrap_err().code, ErrorCode::InvalidRequest);
    assert!(network.clients[0].outbound_at(0).unwrap().is_none());
    assert_eq!(
        network.clients[0].control(&node_id(3), SessionControl::Status { request_id: 2, session_id: id }, None).unwrap().result.unwrap_err().code,
        ErrorCode::NodeHalted
    );
    assert!(sol.chain.nodes[0].aborted(&SigningSessionId::unchecked("session-halt")));
    assert_eq!(sol.chain.nodes[0].shares_produced(), 0);
    let (roster, admins) = roster(&world, &sol.chain);
    let reopened = SignerCore::open(
        CoreConfig {
            node_id: node_id(0),
            roster: roster.clone(),
            previous_roster: None,
            admins,
            committed_roster_hash: roster_hash(&roster.body).unwrap(),
            halt_state_path: network._dir.path().join("halt-0"),
            minimum_halt_sequence: 1,
            audit: network.audits[0].clone(),
        },
        sol.chain.nodes[0].signer.clone(),
        SigningKey::from_bytes(&[80; 32]),
        world.clock.clone(),
    )
    .unwrap();
    assert!(reopened.outbound_at(0).is_none());
    assert_eq!(
        reopened.control(&node_id(3), &SessionControl::Status { request_id: 3, session_id: SigningSessionId::unchecked("missing") }, None).result.unwrap_err().code,
        ErrorCode::NodeHalted
    );
    drop(reopened);
    // Audit 0003-14: deleting or restoring the halt file must not un-halt the
    // node, even with no configured minimum. The signer's ledger floor holds
    // the halt sequence this node reached.
    std::fs::remove_file(network._dir.path().join("halt-0")).unwrap();
    let rolled_back = SignerCore::open(
        CoreConfig {
            node_id: node_id(0),
            roster: roster.clone(),
            previous_roster: None,
            admins: roster_admins(&world, &sol.chain),
            committed_roster_hash: roster_hash(&roster.body).unwrap(),
            halt_state_path: network._dir.path().join("halt-0"),
            minimum_halt_sequence: 0,
            audit: network.audits[0].clone(),
        },
        sol.chain.nodes[0].signer.clone(),
        SigningKey::from_bytes(&[80; 32]),
        world.clock.clone(),
    );
    assert_eq!(rolled_back.err().map(|e| e.code), Some(ErrorCode::RecoveryRequired));
}

fn roster_admins(world: &World, chain: &Chain) -> AdminTrust {
    roster(world, chain).1
}

#[test]
fn core_rejects_audit_keys_enrolled_for_other_purposes() {
    let world = World::new();
    let sol = sol_chain(&world, false);
    let (roster, admins) = roster(&world, &sol.chain);
    let dir = tempfile::tempdir().unwrap();
    let aliases = [
        SigningKey::from_bytes(&[121; 32]), // Another node's transport key.
        SigningKey::from_bytes(&[81; 32]),  // Another node's participant key.
        SigningKey::from_bytes(&[141; 32]), // Another node's attestation key.
        world.admins[0].1.clone(),          // An administrative credential.
    ];
    for (index, (audit, accepted)) in std::iter::once((SigningKey::from_bytes(&[200; 32]), true))
        .chain(aliases.iter().map(|alias| (alias.clone(), false)))
        .enumerate()
    {
        let audit = Arc::new(
            FileAuditLog::open(dir.path().join(format!("audit-{index}")), Some(0), AuditLogConfig::new(KeyId::unchecked("audit"), audit, world.clock.clone()))
                .unwrap(),
        );
        let result = SignerCore::open(
            CoreConfig {
                node_id: node_id(0),
                roster: roster.clone(),
                previous_roster: None,
                admins: admins.clone(),
                committed_roster_hash: roster_hash(&roster.body).unwrap(),
                halt_state_path: dir.path().join(format!("halt-{index}")),
                minimum_halt_sequence: 0,
                audit: audit.clone(),
            },
            sol.chain.nodes[0].signer.clone(),
            SigningKey::from_bytes(&[80; 32]),
            world.clock.clone(),
        );
        if accepted {
            assert!(result.is_ok());
        } else {
            assert_eq!(result.err().expect("cross-purpose key must be rejected").code, ErrorCode::InvalidRequest);
            assert!(audit.events_since(0, 16).unwrap().is_empty(), "rejection precedes startup evidence");
        }
    }
}

/// Re-sign `roster` with the node-0 domain administered only by `domain0`
/// and the node-1 domain by `domain1`.
fn with_domain_admins(world: &World, mut roster: SignedRoster, domain0: &CredentialId, domain1: &CredentialId) -> SignedRoster {
    for domain in &mut roster.body.trust_domains {
        if domain.domain_id.as_str() == "domain-0" {
            domain.administrators = vec![domain0.clone()];
        } else if domain.domain_id.as_str() == "domain-1" {
            domain.administrators = vec![domain1.clone()];
        }
    }
    let hash = roster_hash(&roster.body).unwrap();
    roster.signatures = world.admins[..2]
        .iter()
        .map(|(id, key)| CredentialSignature {
            credential_id: id.clone(),
            signature: SignatureBytes { scheme: SchemeId::Ed25519Pure, bytes: key.sign(hash.as_ref()).to_bytes().to_vec().into() },
        })
        .collect();
    roster
}

/// Audit 0003-14 (RFC 0003 §10.1): only an administrator of the node's own
/// trust domain may halt or unhalt it, the issuer's floor
/// (`minimum_halt_sequence`) refuses a rolled-back halt file, and removing
/// the administrator who signed the last unhalt reopens the node halted.
#[test]
fn local_halt_is_bound_to_the_node_domain_administrators() {
    let world = World::new();
    let sol = sol_chain(&world, false);
    let (base, admins) = roster(&world, &sol.chain);
    let (own, other, outsider) = (&world.admins[1], &world.admins[2], &world.admins[0]);
    let roster = with_domain_admins(&world, base.clone(), &own.0, &other.0);
    let dir = tempfile::tempdir().unwrap();
    let audit = Arc::new(
        FileAuditLog::open(dir.path().join("audit"), Some(0), AuditLogConfig::new(KeyId::unchecked("audit"), SigningKey::from_bytes(&[200; 32]), world.clock.clone()))
            .unwrap(),
    );
    let open = |roster: &SignedRoster, minimum_halt_sequence: u64| {
        SignerCore::open(
            CoreConfig {
                node_id: node_id(0),
                roster: roster.clone(),
                previous_roster: None,
                admins: admins.clone(),
                committed_roster_hash: roster_hash(&roster.body).unwrap(),
                halt_state_path: dir.path().join("halt"),
                minimum_halt_sequence,
                audit: audit.clone(),
            },
            sol.chain.nodes[0].signer.clone(),
            SigningKey::from_bytes(&[80; 32]),
            world.clock.clone(),
        )
    };
    let body = |sequence: u64, halted: bool| HaltBody {
        institution_id: inst(),
        environment_id: env_id(),
        node_id: node_id(0),
        roster_epoch: 0,
        sequence,
        halted,
        issued_at: now(),
        expires_at: UnixSeconds(NOW + 30),
    };
    let status = |core: &SignerCore| {
        core.control(&node_id(3), &SessionControl::Status { request_id: 1, session_id: SigningSessionId::unchecked("missing") }, None).result.unwrap_err().code
    };

    let core = open(&roster, 0).unwrap();
    assert_eq!(status(&core), ErrorCode::NotFound, "a fresh node is not halted");
    // An enrolled administrator of another domain, and the admin quorum's
    // own credential that administers no domain of this node, are refused.
    for (id, key) in [other, outsider] {
        assert_eq!(core.halt(&sign_halt(body(1, true), id.clone(), key).unwrap()).unwrap_err().code, ErrorCode::InvalidSignature);
    }
    // Right credential id, wrong key; and an unknown credential.
    assert_eq!(core.halt(&sign_halt(body(1, true), own.0.clone(), &other.1).unwrap()).unwrap_err().code, ErrorCode::InvalidSignature);
    assert_eq!(core.halt(&sign_halt(body(1, true), CredentialId::unchecked("nobody"), &own.1).unwrap()).unwrap_err().code, ErrorCode::InvalidSignature);
    assert_eq!(status(&core), ErrorCode::NotFound, "refused halts change nothing");

    core.halt(&sign_halt(body(1, true), own.0.clone(), &own.1).unwrap()).unwrap();
    assert_eq!(status(&core), ErrorCode::NodeHalted);
    assert_eq!(core.halt(&sign_halt(body(2, false), other.0.clone(), &other.1).unwrap()).unwrap_err().code, ErrorCode::InvalidSignature);
    core.halt(&sign_halt(body(2, false), own.0.clone(), &own.1).unwrap()).unwrap();
    assert_eq!(status(&core), ErrorCode::NotFound);
    let actions: Vec<_> = audit.events_since(0, 16).unwrap().into_iter().map(|e| e.body.action).collect();
    assert!(actions.ends_with(&["node.halted".to_string(), "node.unhalted".to_string()]), "{actions:?}");
    drop(core);

    // The issuer delivered sequence 3 but the disk holds 2 (a restored
    // snapshot that lost the halt): refuse to start rather than run unhalted.
    assert_eq!(open(&roster, 3).err().map(|e| e.code), Some(ErrorCode::RecoveryRequired));

    // A roster that no longer lists `own` for this domain: the persisted
    // unhalt it signed no longer counts, so the node reopens halted until the
    // current domain administrator signs the next unhalt.
    let rotated = with_domain_admins(&world, base, &other.0, &own.0);
    let core = open(&rotated, 2).unwrap();
    assert_eq!(status(&core), ErrorCode::NodeHalted);
    assert_eq!(core.halt(&sign_halt(body(3, false), own.0.clone(), &own.1).unwrap()).unwrap_err().code, ErrorCode::InvalidSignature);
    core.halt(&sign_halt(body(3, false), other.0.clone(), &other.1).unwrap()).unwrap();
    assert_eq!(status(&core), ErrorCode::NotFound);
}

/// RFC 0003 §7 (audit 0003-10): signer-core measures the verifier builds it
/// links and refuses to start when its roster entry does not list them; with
/// the build listed it opens and reports that measured hash for `Hello`.
#[test]
fn core_refuses_to_start_on_an_unlisted_build() {
    let world = World::new();
    let sol = sol_chain(&world, false);
    let (roster, admins) = roster(&world, &sol.chain);
    let measured = sol.chain.adapter.manifest().verifier_build_hash;
    let mut unlisted = roster.clone();
    unlisted.body.nodes[0].approved_build_hashes = vec![Hash32([99; 32])];
    let hash = roster_hash(&unlisted.body).unwrap();
    unlisted.signatures = world.admins[..2]
        .iter()
        .map(|(id, key)| CredentialSignature {
            credential_id: id.clone(),
            signature: SignatureBytes { scheme: SchemeId::Ed25519Pure, bytes: key.sign(hash.as_ref()).to_bytes().to_vec().into() },
        })
        .collect();
    let dir = tempfile::tempdir().unwrap();
    let open = |roster: &SignedRoster, n: usize| {
        let audit = Arc::new(
            FileAuditLog::open(dir.path().join(format!("audit-{n}")), Some(0), AuditLogConfig::new(KeyId::unchecked("audit"), SigningKey::from_bytes(&[200; 32]), world.clock.clone()))
                .unwrap(),
        );
        SignerCore::open(
            CoreConfig {
                node_id: node_id(0),
                roster: roster.clone(),
                previous_roster: None,
                admins: admins.clone(),
                committed_roster_hash: roster_hash(&roster.body).unwrap(),
                halt_state_path: dir.path().join(format!("halt-{n}")),
                minimum_halt_sequence: 0,
                audit,
            },
            sol.chain.nodes[0].signer.clone(),
            SigningKey::from_bytes(&[80; 32]),
            world.clock.clone(),
        )
    };
    assert_eq!(open(&unlisted, 0).err().expect("unlisted build must not start").code, ErrorCode::UnsupportedCapability);
    let core = open(&roster, 1).unwrap();
    assert_eq!(core.status().build_hash, measured);
    assert_eq!(core.status().generation, sol.chain.nodes[0].signer.generation());
    assert_eq!(core.measured_builds().len(), 1);
}
