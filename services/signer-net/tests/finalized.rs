//! Real TCP Simplex -> two admitted keyless followers -> private IPC cores ->
//! TCP participant-authenticated FROST 2-of-3 -> native Solana verification.
//! No certificate fixture, synthetic VerifiedLog or D1 receipt key is used.
#[path = "../../signer-core/tests/common/finalized.rs"]
mod support;

use commonware_runtime::{Runner as _, Supervisor as _, tokio as runtime};
use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use oic_adapter_api::ChainAdapter;
use oic_approval_verifier::sign_grant;
use oic_audit::AuditLog;
use oic_authorization_state::{AuthorityCommand, ReleaseRequest, ReservationState, SystemClock};
use oic_canonical_encoding::{domain_hash, sha256};
use oic_crypto_provider::ProtocolStep;
use oic_domain_types::*;
use oic_membership::{ChannelSpec, Role, roster_hash};
use oic_node::{Config, PaddingProfile, Transport};
use oic_peer_wire::{FrameKind, PeerFrameV1, RosterState, SessionControl, SessionResult};
use oic_replicated_authority::{Command, FinalityTrust, FinalizedFloor, Follower, FollowerConfig, ReplicatedState};
use oic_service_coordinator::SignerEndpoint;
use oic_service_signer_net::{
    consensus::ConsensusHost,
    d2::FinalizedCoordinator,
    http::{NodeApi, NodeCredential},
    submit::{ProposalClient, ProposalServer, Submitter},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::TcpListener,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use support::{
    Contract, Harness,
    common::{admin_signatures, authority, signer},
    core_id,
};
use oic_chain_simulator::{
    SimClock,
    solana::{SolanaEvidenceQuery, SolanaSimConfig, SolanaSimulator, parse_tx_id},
};
use oic_service_broadcaster::{ChainBroadcaster, ChainClient, Commitment, MemorySubmissionStore, SolanaSimulatorClient, SubmissionStore};
use oic_service_authority_rpc::LifecycleEndpoint;
use oic_service_signer_net::settle::{ChainObserver, D2Lifecycle};
use tokio::time::{Instant, sleep, timeout};

/// Simulator time for evidence freshness on the broadcaster and observers.
struct SimTime(SimClock);
impl oic_authorization_state::Clock for SimTime {
    fn now(&self) -> UnixSeconds {
        self.0.now()
    }
}

fn signed_tx_id(progress: &tokio::sync::watch::Receiver<oic_replicated_authority::runtime::FinalizedSnapshot>, reservation: &ReservationId) -> ChainTxId {
    progress.borrow().state.authority.reservations[reservation].observed_signature.clone().unwrap().signed_tx_id
}

fn now() -> UnixSeconds {
    UnixSeconds(SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs())
}

/// `gateway_signer` also gives signer core-0 the `Gateway` role and admits
/// channel 12, so that keyless follower can submit to a replica. With
/// `chain`, the candidate is built for that Solana simulator: its profile,
/// its finalized evidence, and a wallet it funded, so the signed transaction
/// can be broadcast and settle there.
fn live_contract(gateway_signer: bool, chain: Option<&SolanaSimulator>) -> Contract {
    let clock = now();
    let mut contract = Contract::with_inputs(|inputs| {
        if let Some(sim) = chain {
            let profile = sim.profile();
            let wallet: [u8; 32] = inputs.wallet.address.as_slice().try_into().unwrap();
            sim.airdrop(&wallet, 10_000_000_000).unwrap();
            sim.advance_slots(sim.config().finality_depth + 1).unwrap();
            inputs.key.networks = vec![profile.network_id.clone()];
            inputs.wallet.chain_profile_id = profile.chain_profile_id.clone();
            inputs.wallet.network_id = profile.network_id.clone();
            inputs.asset.network_id = profile.network_id.clone();
            inputs.destination.network_id = profile.network_id.clone();
            inputs.intent.chain_profile_id = profile.chain_profile_id.clone();
            inputs.evidence = sim.evidence(&SolanaEvidenceQuery::finalized()).unwrap();
            inputs.profile = profile;
        }
        inputs.intent.created_at = UnixSeconds(clock.0 - 100);
        inputs.built_at = clock;
        inputs.evidence.observed_at = clock;
        // Real TCP startup can require 300s because of Commonware's per-IP
        // admission retry limit. Keep an explicit, checked 900s window.
        inputs.evidence.max_staleness_seconds = 900;
        inputs.profile.max_evidence_age_seconds = 900;
        inputs.policy.max_evidence_age_seconds = 900;
    });
    contract.fixture.profile = contract.fixture.executor.registry.profiles[0].clone();
    for (index, grant) in contract.fixture.grants.iter_mut().enumerate() {
        let mut body = grant.body.clone();
        body.issued_at = clock;
        body.expires_at = UnixSeconds(clock.0 + 900);
        *grant = sign_grant(&SigningKey::from_bytes(&[61 + index as u8; 32]), body).unwrap();
    }
    contract.proof = contract.fixture.proof();
    contract.proof.envelope.participant_set.truncate(2);
    contract.proof.envelope.issuance_deadline = UnixSeconds(clock.0 + 900);
    contract.proof.request.issuance_deadline = contract.proof.envelope.issuance_deadline;
    contract.proof.request.envelope_body_hash = domain_hash(domains::AUTHORIZATION, &contract.proof.envelope).unwrap();

    let committee = &mut contract.committee;
    // Reserve every address together, including offline roster members.
    let listeners: Vec<_> = committee
        .roster
        .body
        .nodes
        .iter()
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    for (node, listener) in committee.roster.body.nodes.iter_mut().zip(&listeners) {
        node.address = listener.local_addr().unwrap();
    }
    for acl in &mut committee.roster.body.channel_acl {
        if [0, 2, 4, 5].contains(&acl.channel) && !acl.receiver_roles.contains(&Role::Signer) {
            acl.receiver_roles.push(Role::Signer);
        }
        if [0, 5].contains(&acl.channel) && !acl.sender_roles.contains(&Role::Signer) {
            acl.sender_roles.push(Role::Signer);
        }
    }
    if gateway_signer {
        let node = committee.roster.body.nodes.iter_mut().find(|node| node.node_id == core_id(0)).unwrap();
        node.roles.push(Role::Gateway);
        committee.roster.body.channel_acl.push(ChannelSpec {
            channel: 12,
            sender_roles: vec![Role::Gateway, Role::Authority],
            receiver_roles: vec![Role::Gateway, Role::Authority],
            max_message_size: 65536,
            quota: 100,
        });
    }
    committee.anchor = roster_hash(&committee.roster.body).unwrap();
    committee.roster.signatures = admin_signatures(committee.anchor);
    committee.trust = FinalityTrust::from_genesis(
        committee.roster.clone(),
        &committee.admins,
        &signer::inst(),
        &signer::env_id(),
        committee.anchor,
        clock,
    )
    .unwrap();
    contract
}

fn follower(contract: &Contract, index: usize, floor: FinalizedFloor) -> FollowerConfig {
    FollowerConfig {
        partition: format!("native-signing-{index}"),
        executor: contract.fixture.executor.clone(),
        trust: contract.committee.trust.clone(),
        genesis: contract.fixture.genesis(&contract.committee),
        genesis_state: ReplicatedState::default(),
        minimum_floor: floor,
        local_now: now(),
        // Every replica and keyless follower seals its finalized journal.
        storage_key: Some(oic_at_rest::AtRestKey::from_bytes([200 + index as u8; 32])),
    }
}

async fn boot(context: &runtime::Context, contract: &Contract, index: usize, floor: FinalizedFloor) -> ConsensusHost {
    let node = &contract.committee.roster.body.nodes[index];
    let transport = Transport::start_loopback(
        context.child("transport").with_attribute("index", index),
        Config {
            roster: contract.committee.roster.clone(),
            admins: contract.committee.admins.clone(),
            previous: None,
            institution_id: signer::inst(),
            environment_id: signer::env_id(),
            genesis_hash: contract.committee.anchor,
            committed_roster_hash: contract.committee.anchor,
            now: now(),
            node_id: node.node_id.clone(),
            transport_key: SigningKey::from_bytes(&[if index < 4 { 110 + index as u8 } else { 120 + index as u8 - 4 }; 32]),
            generation: oic_node::unmeasured_identity(&contract.committee.roster, &node.node_id).unwrap().0,
            build_hash: oic_node::unmeasured_identity(&contract.committee.roster, &node.node_id).unwrap().1,
            journal: None,
        },
        PaddingProfile::Disabled,
    )
    .unwrap();
    let context = context.child("consensus").with_attribute("index", index);
    if index < 4 {
        assert_ne!(node.transport_key, *node.consensus_key.as_ref().unwrap());
        ConsensusHost::start(
            context,
            transport,
            follower(contract, index, floor),
            contract.committee.keys[index].1.clone(),
        )
        .await
        .unwrap()
    } else {
        assert_eq!(node.node_id, core_id(index - 4));
        assert!(node.roles.contains(&Role::Signer) && !node.roles.contains(&Role::Authority));
        assert!(node.consensus_key.is_none());
        assert!(!node.participant_keys.values().any(|key| *key == node.transport_key));
        let host = ConsensusHost::start_follower(context, transport, follower(contract, index, floor))
            .await
            .unwrap();
        assert!(host.runtime().proposer.is_none());
        host
    }
}

fn host_id(contract: &Contract, index: usize) -> NodeId {
    contract.committee.roster.body.nodes[index].node_id.clone()
}

async fn ready(hosts: &mut [ConsensusHost], contract: &Contract) {
    let frame = PeerFrameV1::encode_public(
        &RosterState {
            roster_epoch: 0,
            roster_hash: contract.committee.anchor,
        },
        0,
        FrameKind::Control,
        1024,
    )
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(300);
    let mut seen = BTreeSet::new();
    while seen.len() != hosts.len() * (hosts.len() - 1) {
        assert!(Instant::now() < deadline, "production TCP convergence exceeded 300s: {seen:?}");
        for (from, host) in hosts.iter().enumerate() {
            for (to, node) in contract.committee.roster.body.nodes[..hosts.len()].iter().enumerate() {
                // Probe only paths not yet proven, so no probe outlives
                // readiness in a custody queue.
                if from != to && !seen.contains(&(host_id(contract, from), to)) {
                    // Only harmless readiness hints retry here; ordered
                    // mutations below go to one actual proposer.
                    let _ = host.sender().send(&node.node_id, 0, frame.clone()).await;
                }
            }
        }
        for (to, host) in hosts.iter_mut().enumerate() {
            while let Ok(Some(event)) = timeout(Duration::from_millis(5), host.recv()).await {
                if event.channel == 0 && event.bytes == frame {
                    seen.insert((event.from, to));
                }
            }
        }
        sleep(Duration::from_millis(200)).await;
    }
    println!("30 directed authenticated TCP paths ready: four voting replicas and two independent keyless Signers");
}

async fn wait_for(mut predicate: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(45);
    while !predicate() {
        assert!(Instant::now() < deadline, "live finality did not converge");
        sleep(Duration::from_millis(50)).await;
    }
}

async fn ipc<T: Send + 'static>(harness: &Arc<Harness>, call: impl FnOnce(&Harness) -> T + Send + 'static) -> T {
    let harness = harness.clone();
    tokio::task::spawn_blocking(move || call(&harness)).await.unwrap()
}

async fn prepare_over_tcp(hosts: &mut [ConsensusHost], harness: &Arc<Harness>, session: &SigningSessionId) {
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut delivered = BTreeSet::new();
    loop {
        let frames = ipc(harness, |harness| {
            let mut frames = Vec::new();
            for (from, client) in harness.clients.iter().enumerate() {
                let mut offset = 0;
                while let Some(frame) = client.outbound_at(offset).unwrap() {
                    frames.push((from, frame));
                    offset += 1;
                }
            }
            frames
        })
        .await;
        for (from, frame) in frames {
            // Exact retained signed frames may retransmit. There is no direct
            // IPC peer relay: actual TCP origin comes from host.recv below.
            hosts[from].sender().send(&frame.to, 20, frame.frame).await.unwrap();
        }
        for (to, host) in hosts.iter_mut().enumerate() {
            while let Ok(Some(event)) = timeout(Duration::from_millis(10), host.recv()).await {
                if event.channel == 20 {
                    assert_eq!(event.from, core_id(1 - to));
                    delivered.insert((to, sha256(&event.bytes)));
                    ipc(harness, move |harness| harness.clients[to].deliver(&event.from, event.bytes).unwrap()).await;
                }
            }
        }
        let session = session.clone();
        let prepared = ipc(harness, move |harness| {
            harness.clients.iter().all(|client| {
                matches!(
                    client
                        .control(
                            &NodeId::unchecked("gateway"),
                            SessionControl::Status {
                                request_id: 1,
                                session_id: session.clone()
                            },
                            None
                        )
                        .unwrap()
                        .result,
                    Ok(SessionResult::Accepted)
                )
            })
        })
        .await;
        if prepared {
            // Two commitments and two signed round-two packages crossed TCP.
            assert_eq!(delivered.len(), 4);
            println!("four distinct participant-authenticated FROST round frames delivered over the followers' real TCP custody lane");
            break;
        }
        assert!(Instant::now() < deadline, "FROST TCP rounds did not prepare both cores");
        sleep(Duration::from_millis(20)).await;
    }
}

#[test]
fn live_simplex_keyless_followers_and_tcp_mpc_gate_one_native_threshold_signature() {
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let config = runtime::Config::default();
    let _cleanup = Cleanup(config.storage_directory().to_owned());
    runtime::Runner::new(config).start(|context| async move {
        timeout(Duration::from_secs(700), async {
            let contract = Arc::new(live_contract(false, None));
            let genesis = contract.fixture.genesis(&contract.committee);
            let floor = FinalizedFloor::at(&genesis);
            let mut commands = contract.fixture.bootstrap();
            commands.extend(contract.fixture.approvals());
            commands.push(Command::Reserve(Box::new(contract.proof.clone())));
            contract.fixture.executor.execute(ReplicatedState::default(), &commands, now()).expect("live native fixture must independently verify");
            let mut hosts = Vec::new();
            for index in 0..6 { hosts.push(boot(&context, &contract, index, floor).await); }
            ready(&mut hosts, &contract).await;
            hosts[0].runtime().proposer.as_ref().unwrap().submit(commands).unwrap();
            wait_for(|| hosts.iter().all(|host| host.runtime().progress.borrow().state.authority.reservations.len() == 1)).await;
            let sources = vec![hosts[4].runtime().verified_log.clone(), hosts[5].runtime().verified_log.clone()];
            for source in &sources {
                assert_eq!(source.borrow().as_ref().unwrap().authorize(&contract.proof.envelope).unwrap_err().code, ErrorCode::SessionRejected);
            }
            let setup = contract.clone();
            let harness = Arc::new(tokio::task::spawn_blocking(move || {
                let mut pins = setup.pins();
                pins.max_age_seconds = 900;
                Harness::start_sources(&setup, &sources, pins, Some(Arc::new(SystemClock))).unwrap()
            }).await.unwrap());
            let proof = contract.proof.clone();
            let materials = oic_service_builder::signing_materials(&contract.fixture.built.package);
            let initial_materials = materials.clone();
            ipc(&harness, move |harness| {
                for index in 0..2 {
                    assert_eq!(harness.remote(index, "gateway").open_finalized(&proof.envelope, &initial_materials).unwrap_err().code, ErrorCode::SessionRejected);
                    assert!(harness.clients[index].outbound_at(0).unwrap().is_none());
                }
                harness.assert_no_release();
            }).await;
            println!("reserve-only actual finalized logs rejected both IPC opens with no MPC frame or share audit");

            let body = &contract.proof.envelope;
            hosts[0].runtime().proposer.as_ref().unwrap().submit(vec![authority(AuthorityCommand::Release { request: ReleaseRequest {
                reservation_id: body.budget_reservation_id.clone(),
                reservation_version: body.reservation_version,
                envelope_body_hash: contract.proof.request.envelope_body_hash,
                signer_session_id: body.signer_session_id.clone(),
                expected_policy_epoch: body.policy_epoch,
                freshness: FreshnessContext { now: now() },
            }})]).unwrap();
            wait_for(|| hosts.iter().all(|host| host.runtime().verified_log.borrow().as_ref().is_some_and(|log| log.authorize(body).is_ok()))).await;
            for host in &hosts { assert_eq!(host.runtime().progress.borrow().state.authority.issuance.len(), 1); }

            // Stop voters only after both live followers durably re-execute
            // Release. Their still-running keyless runtimes and TCP MPC remain
            // live, but no new empty blocks can race the audit-floor assertion.
            let mut signers = hosts.split_off(4);
            for host in hosts { host.shutdown().await.unwrap(); }
            sleep(Duration::from_secs(2)).await;
            let floors: Vec<_> = signers.iter().map(|host| host.runtime().verified_log.borrow().as_ref().unwrap().floor()).collect();
            let open_body = body.clone();
            ipc(&harness, move |harness| {
                for index in 0..2 {
                    assert!(matches!(harness.remote(index, "gateway").open_finalized(&open_body, &materials).unwrap(), ProtocolStep::Waiting));
                }
                harness.assert_no_release();
            }).await;
            prepare_over_tcp(&mut signers, &harness, &body.signer_session_id).await;
            let session = body.signer_session_id.clone();
            let signature = ipc(&harness, move |harness| {
                harness.assert_no_release();
                let shares: Vec<_> = (0..2).map(|index| {
                    let mut steps = harness.remote(index, "gateway").release_finalized(&session).unwrap();
                    assert_eq!(steps.len(), 1);
                    let ProtocolStep::Share(share) = steps.remove(0) else { panic!("expected a FROST share") };
                    (signer::pid(index as u8 + 1), share)
                }).collect();
                let signature = harness.remote(0, "gateway").aggregate(&session, &shares).unwrap();
                // Retries return the same signature/share, not another release.
                assert_eq!(harness.remote(0, "gateway").aggregate(&session, &shares).unwrap(), signature);
                for (index, (_, share)) in shares.iter().enumerate() {
                    assert!(matches!(&harness.remote(index, "gateway").release_finalized(&session).unwrap()[0], ProtocolStep::Share(retry) if retry == share));
                }
                signature
            }).await;
            assert_eq!(signature.scheme, SchemeId::Ed25519Pure);
            let materials = oic_service_builder::signing_materials(&contract.fixture.built.package);
            let public = VerifyingKey::from_bytes(materials.key.public_key.bytes.as_slice().try_into().unwrap()).unwrap();
            let native = Signature::from_slice(signature.bytes.as_slice()).unwrap();
            let payload = &body.native_signing_payloads[0].message_or_digest;
            public.verify_strict(payload.as_slice(), &native).unwrap();
            let mut changed = payload.clone();
            changed.0[0] ^= 1;
            assert!(public.verify_strict(changed.as_slice(), &native).is_err());
            let adapter = oic_adapter_solana::SolanaAdapter;
            let signed = adapter.assemble_signed_transaction(&materials.candidate, &materials.key, &[signature]).unwrap();
            assert_eq!(adapter.verify_signed_transaction(&signed, &materials.candidate, &materials.key).unwrap().verified_signers, vec![materials.key.public_key.bytes.clone()]);

            for (index, audit) in harness.audits.iter().enumerate() {
                let events = audit.events_since(0, 128).unwrap();
                let releases: Vec<_> = events.iter().filter(|event| event.body.action == "signer.share_released").collect();
                assert_eq!(releases.len(), 1);
                assert_eq!(releases[0].body.object_commitments["finalized_block"], floors[index].digest);
                assert_eq!(releases[0].body.object_commitments["envelope"], contract.proof.request.envelope_body_hash);
                oic_audit::verify_checkpoint(&audit.checkpoint().unwrap(), &audit.verifying_key()).unwrap();
                assert_eq!(signers[index].runtime().progress.borrow().floor, floors[index]);
            }
            for host in signers { host.shutdown().await.unwrap(); }
            let mut rng = context.child("independent_certificate_check");
            for (index, floor) in floors.into_iter().enumerate() {
                let recovered = Follower::open(context.child("replay").with_attribute("index", index), follower(&contract, index + 4, floor), &mut rng).await.unwrap();
                assert_eq!(recovered.floor(), floor);
                let finalization = recovered.finalization().unwrap();
                contract.committee.trust.verify(&mut rng, recovered.tip(), finalization).unwrap();
                assert_eq!(finalization.certificate.signers.count(), 3);
                recovered.verified_log().unwrap().authorize(body).unwrap();
            }
            println!("native Solana signature independently verified; exactly one release per core, with each audit block tied to its own durable real 3-of-4 certificate");
            tokio::task::spawn_blocking(move || drop(harness)).await.unwrap();
        }).await.expect("live signing integration deadline");
    });
}

const APPROVER_TOKENS: [&str; 2] = ["test-only-first-approver-gateway-session", "test-only-second-approver-gateway-session"];
const INSTALLED_ORIGIN: &str = "https://approver.example.test";

async fn post_approval(api: &axum::Router, token: &str, command: &Command) -> axum::http::StatusCode {
    use tower::ServiceExt as _;
    let request = axum::http::Request::builder()
        .method("POST")
        .uri("/v1/node/approvals")
        .header("origin", INSTALLED_ORIGIN)
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {token}"))
        .body(axum::body::Body::from(serde_json::to_vec(command).unwrap()))
        .unwrap();
    api.clone().oneshot(request).await.unwrap().status()
}

/// RFC 0003 §5 steps 3-7 in D2 over real TCP, driven entirely from a node
/// that is not a replica: signer core-0's keyless follower also holds the
/// `Gateway` role. It submits the bootstrap and, through its node API, the
/// approvals to replica 0 over channel 12 (its API refused them with 403
/// before forwarding was configured); `FinalizedCoordinator` then reserves,
/// releases, runs the FROST session against finalized release evidence, and
/// orders `RecordSignature`, which every replica verifies natively before
/// `SIGNATURE_OBSERVED`. Signer cores relay MPC rounds over channel 20.
/// Every submission goes through `Submitter::submit_until`, which resubmits
/// until the effect is finalized, so the test starts submitting as soon as
/// the paths are ready, with no settling delay. It then continues through
/// step 8: a gateway whose observation sequence another gateway took
/// resubmits at the next one (PR #51 finding 3), the unchanged broadcaster
/// reaches `FINALIZED_SUCCESS` through `settle::D2Lifecycle`, and a lying
/// observer's contradicting attestation is ordered as equivocation evidence.
#[test]
fn gateway_drives_the_d2_lifecycle_through_replica_submission() {
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let config = runtime::Config::default();
    let _cleanup = Cleanup(config.storage_directory().to_owned());
    runtime::Runner::new(config).start(|context| async move {
        timeout(Duration::from_secs(900), async {
            let sim = Arc::new(SolanaSimulator::new(SolanaSimConfig::with_seed([12; 32]), SimClock::new(now())).unwrap());
            let contract = Arc::new(live_contract(true, Some(&sim)));
            let fixture = &contract.fixture;
            let genesis = fixture.genesis(&contract.committee);
            let floor = FinalizedFloor::at(&genesis);
            let roster = contract.committee.roster.clone();
            let replica = roster.body.nodes[0].node_id.clone();
            let mut hosts = Vec::new();
            for index in 0..6 { hosts.push(boot(&context, &contract, index, floor).await); }
            ready(&mut hosts, &contract).await;

            // Replica 0 serves gateway batches; the gateway follower has no proposer.
            let server = Arc::new(ProposalServer::new(hosts[0].runtime(), fixture.executor.clone(), roster.clone(), replica.clone(), Arc::new(SystemClock)).unwrap());
            assert!(hosts[4].runtime().proposer.is_none());
            let client = ProposalClient::new(hosts[4].sender(), &roster, &core_id(0), &replica).unwrap();
            assert_eq!(ProposalClient::new(hosts[5].sender(), &roster, &core_id(1), &replica).err().unwrap().code, ErrorCode::PeerNotAdmitted);
            let probe = oic_peer_wire::ProposalRequest::Submit { request_id: 1, commands: fixture.bootstrap() }.encode(0, 65536 - 16).unwrap();
            assert_eq!(server.handle(&core_id(1), &probe).unwrap_err().code, ErrorCode::PeerNotAdmitted, "a non-gateway signer cannot submit");
            let credentials = || {
                fixture.grants.iter().zip(APPROVER_TOKENS).map(|(grant, token)| NodeCredential {
                    token_hash: sha256(token.as_bytes()),
                    approver: Some(grant.body.approver_credential_id.clone()),
                }).collect::<Vec<_>>()
            };
            let api = |forwarding: bool| {
                let api = NodeApi::new(hosts[4].runtime(), fixture.executor.clone(), credentials(), INSTALLED_ORIGIN.into(), Arc::new(SystemClock)).unwrap();
                if forwarding { api.with_forwarding(client.clone()).router() } else { api.router() }
            };
            let (unforwarded, forwarding) = (api(false), api(true));
            let progress = hosts[4].runtime().progress.clone();
            let sources = vec![hosts[4].runtime().verified_log.clone(), hosts[5].runtime().verified_log.clone()];
            let setup = contract.clone();
            let harness = Arc::new(tokio::task::spawn_blocking(move || {
                let mut pins = setup.pins();
                pins.max_age_seconds = 900;
                Harness::start_sources(&setup, &sources, pins, Some(Arc::new(SystemClock))).unwrap()
            }).await.unwrap());

            // Replica 0's custody loop answers channel 12.
            let mut replicas = hosts;
            let signers = replicas.split_off(4);
            let replica0 = replicas.remove(0);
            let (stop_serving, mut serving_stopped) = tokio::sync::oneshot::channel::<()>();
            let serving = tokio::spawn(async move {
                let mut host = replica0;
                loop {
                    tokio::select! {
                        _ = &mut serving_stopped => break,
                        event = host.recv() => match event {
                            Some(event) => server.answer(event, &host.sender()).await,
                            None => break,
                        },
                    }
                }
                host
            });
            // The signer nodes' custody loops: MPC frames between cores on
            // channel 20, proposal replies to the gateway's client on 12.
            let (stop_relay, relay_stopped) = tokio::sync::oneshot::channel::<()>();
            let (relay_harness, relay_client) = (harness.clone(), client.clone());
            let relay = tokio::spawn(async move {
                let mut hosts = signers;
                let mut relay_stopped = relay_stopped;
                while relay_stopped.try_recv().is_err() {
                    let frames = ipc(&relay_harness, |harness| {
                        let mut frames = Vec::new();
                        for (from, client) in harness.clients.iter().enumerate() {
                            let mut offset = 0;
                            while let Ok(Some(frame)) = client.outbound_at(offset) {
                                frames.push((from, frame));
                                offset += 1;
                            }
                        }
                        frames
                    }).await;
                    for (from, frame) in frames {
                        let _ = hosts[from].sender().send(&frame.to, 20, frame.frame).await;
                    }
                    for (to, host) in hosts.iter_mut().enumerate() {
                        while let Ok(Some(event)) = timeout(Duration::from_millis(10), host.recv()).await {
                            match event.channel {
                                20 => { let _ = ipc(&relay_harness, move |harness| harness.clients[to].deliver(&event.from, event.bytes)).await; }
                                12 => { relay_client.deliver(&event); }
                                _ => {}
                            }
                        }
                    }
                    sleep(Duration::from_millis(50)).await;
                }
                hosts
            });

            // No settling delay and no wait for the first block: the gateway
            // resubmits until the bootstrap is finalized.
            let gateway = Submitter::Gateway(client.clone());
            gateway.submit_until(fixture.bootstrap(), &progress, |state| state.authority.policy.is_some(), Duration::from_secs(120)).await.unwrap();
            let approvals = fixture.approvals();
            assert_eq!(post_approval(&unforwarded, APPROVER_TOKENS[0], &approvals[0]).await, axum::http::StatusCode::FORBIDDEN);
            for (command, token) in approvals.iter().zip(APPROVER_TOKENS) {
                assert_eq!(post_approval(&forwarding, token, command).await, axum::http::StatusCode::ACCEPTED);
            }
            wait_for(|| {
                progress.borrow().state.authority.ordered_approvals.as_ref().is_some_and(|a| a.grants.values().map(BTreeMap::len).sum::<usize>() == approvals.len())
            }).await;
            println!("bootstrap and node-API approvals ordered through replica 0 from a non-replica gateway");

            let signers = (0..2).map(|index| Arc::new(harness.remote(index, "gateway"))).collect();
            let coordinator = FinalizedCoordinator::new(
                Submitter::Gateway(client.clone()),
                progress.clone(),
                signers,
                vec![Arc::new(oic_adapter_solana::SolanaAdapter) as Arc<dyn ChainAdapter>],
                Arc::new(SystemClock),
                Duration::from_secs(60),
            ).unwrap();
            let materials = oic_service_builder::signing_materials(&fixture.built.package);
            let signed = coordinator.execute(contract.proof.clone(), materials.clone()).await.unwrap();
            assert_eq!(signed.verified_signers, vec![materials.key.public_key.bytes.clone()]);

            let body = &contract.proof.envelope;
            wait_for(|| replicas.iter().all(|host| host.runtime().progress.borrow().state.authority.reservations[&body.budget_reservation_id].observed_signature.is_some())).await;
            for state in replicas.iter().map(|host| host.runtime().progress.borrow().state.clone()).chain([progress.borrow().state.clone()]) {
                let record = &state.authority.reservations[&body.budget_reservation_id];
                let observed = record.observed_signature.as_ref().unwrap();
                assert_eq!(observed.signed_tx_id, signed.signed.chain_tx_id);
                assert_eq!(observed.signed_transaction_hash, sha256(signed.signed.signed_bytes.as_slice()));
                assert_eq!(state.authority.families[&body.operation_family_id].lifecycle, LifecycleState::SignatureObserved);
            }
            for audit in &harness.audits {
                let events = audit.events_since(0, 128).unwrap();
                assert_eq!(events.iter().filter(|event| event.body.action == "signer.share_released").count(), 1);
            }
            println!("D2 lifecycle Reserve -> Release -> FROST -> RecordSignature finalized on all replicas from a gateway submission");

            // PR #51 finding 3: another gateway takes this family's next
            // observation sequence while this gateway's finalized view still
            // lags behind it. The lagging gateway's observation is refused at
            // that sequence; once its view catches up it must see that the
            // slot holds the other observation and resubmit at the next one,
            // not report success for an observation that was never ordered.
            let family = body.operation_family_id.clone();
            let tx_id = signed.signed.chain_tx_id.clone();
            let submitted_by = |source: &str| ChainObservation::Submitted { tx_id: tx_id.clone(), source: EvidenceSourceId::unchecked(source), at: now() };
            let (theirs, ours) = (submitted_by("other-gateway"), submitted_by("lagging-gateway"));
            let identity = |observation: &ChainObservation| oic_replicated_authority::observation_identity(&body.candidate_id, observation).unwrap();
            let (lag, lagging_view) = tokio::sync::watch::channel(progress.borrow().clone());
            let lagging = Arc::new(D2Lifecycle::new(
                Submitter::Gateway(client.clone()), lagging_view, vec![], fixture.executor.registry.settlement.clone().unwrap(),
                Arc::new(MemorySubmissionStore::new()), Duration::from_secs(60),
            ).unwrap());
            let other_family = family.clone();
            Submitter::Gateway(client.clone())
                .submit_until(
                    vec![Command::RecordObservation { family_id: family.clone(), candidate_id: body.candidate_id.clone(), sequence: 1, observation: theirs.clone(), attestations: vec![] }],
                    &progress,
                    move |state| state.observations.get(&other_family).is_some_and(|log| log.applied() >= 1),
                    Duration::from_secs(60),
                )
                .await
                .unwrap();
            let (racer, race_family, race_candidate, race_observation) = (lagging.clone(), family.clone(), body.candidate_id.clone(), ours.clone());
            let racing = tokio::task::spawn_blocking(move || racer.record_observation(&race_family, &race_candidate, race_observation));
            sleep(Duration::from_secs(3)).await;
            let mut replica_view = progress.clone();
            let catch_up = tokio::spawn(async move {
                loop {
                    let snapshot = replica_view.borrow_and_update().clone();
                    if lag.send(snapshot).is_err() || replica_view.changed().await.is_err() { break; }
                }
            });
            assert_eq!(racing.await.unwrap().unwrap(), LifecycleState::Submitted);
            catch_up.abort();
            let entries = progress.borrow().state.observations[&family].entries.clone();
            assert_eq!(entries, vec![identity(&theirs), identity(&ours)], "the lagging gateway's observation was ordered at the next sequence");
            println!("a gateway whose observation sequence was taken by another gateway resubmitted at the next sequence");

            // RFC 0003 §5 step 8 in D2 (gap 0003-02): the unchanged broadcaster
            // hands the signed bytes to the chain and orders what it sees
            // through the D2 committee. Three pinned observers read the chain
            // through their own sources; observer-2 alone uses "provider-2".
            let profile = fixture.profile.clone();
            let adapter: Arc<dyn ChainAdapter> = Arc::new(oic_adapter_solana::SolanaAdapter);
            let liar = EvidenceSourceId::unchecked("provider-2");
            let clients: [Arc<dyn ChainClient>; 3] = [
                Arc::new(SolanaSimulatorClient::new(sim.clone())),
                Arc::new(SolanaSimulatorClient::with_sources(sim.clone(), vec![EvidenceSourceId::unchecked("provider-1a"), EvidenceSourceId::unchecked("provider-1b")]).unwrap()),
                Arc::new(SolanaSimulatorClient::with_sources(sim.clone(), vec![liar.clone()]).unwrap()),
            ];
            let observers = clients.iter().enumerate().map(|(index, chain)| {
                Arc::new(ChainObserver::new(
                    support::common::observer_id(index as u8), support::common::observer_key(index as u8), signer::inst(), signer::env_id(),
                    profile.clone(), adapter.clone(), chain.clone(), Arc::new(SimTime(sim.clock().clone())),
                ).unwrap())
            }).collect();
            let store: Arc<dyn SubmissionStore> = Arc::new(MemorySubmissionStore::new());
            let trust = fixture.executor.registry.settlement.clone().unwrap();
            let lifecycle = Arc::new(D2Lifecycle::new(Submitter::Gateway(client.clone()), progress.clone(), observers, trust.clone(), store.clone(), Duration::from_secs(60)).unwrap());
            let (chain, sim2, lifecycle2, family2, candidate, profile2, adapter2) =
                (clients[0].clone(), sim.clone(), lifecycle.clone(), family.clone(), materials.candidate.clone(), profile.clone(), adapter.clone());
            tokio::task::spawn_blocking(move || {
                let mut broadcaster = ChainBroadcaster::new(lifecycle2, store, Arc::new(SimTime(sim2.clock().clone())));
                broadcaster.register_network(profile2.clone(), adapter2, chain).unwrap();
                assert_eq!(broadcaster.submit(&family2, &candidate, &signed, &profile2.chain_profile_id).unwrap().lifecycle, LifecycleState::Submitted);
                sim2.advance_slot().unwrap();
                assert_eq!(broadcaster.poll(&family2).unwrap(), LifecycleState::Included);
                sim2.advance_slots(sim2.config().finality_depth).unwrap();
                assert_eq!(broadcaster.poll(&family2).unwrap(), LifecycleState::FinalizedSuccess);
            }).await.unwrap();
            wait_for(|| replicas.iter().all(|host| host.runtime().progress.borrow().state.authority.families[&family].lifecycle == LifecycleState::FinalizedSuccess)).await;
            let IntentOperation::AssetTransfer { amount_base_units, .. } = &fixture.built.package.intent.operation;
            for state in replicas.iter().map(|host| host.runtime().progress.borrow().state.clone()).chain([progress.borrow().state.clone()]) {
                let record = &state.authority.reservations[&body.budget_reservation_id];
                assert!(matches!(record.state, ReservationState::Settled { success: true, .. }), "settled on every replica");
                assert_eq!(state.observations[&family].applied(), 5, "two racing Submitted, then the broadcaster's Submitted, Included, Finalized, each once");
                assert_eq!(state.observations[&family].settlements.len(), 3, "all three observers attested finality");
                assert!(state.authority.ledger.iter().any(|entry| entry.amount == *amount_base_units), "settled outflow charged like D1");
            }
            let beneficiary: [u8; 32] = fixture.built.package.destination.address.as_slice().try_into().unwrap();
            assert_eq!(sim.lamports(&beneficiary) as u128, amount_base_units.0);
            println!("D2 broadcaster observations ordered to FINALIZED_SUCCESS on all replicas with a 3-of-3 observer attestation (threshold 2)");

            // Observer-2's provider now lies that the transaction failed. The
            // honest observers refuse to sign it, so it never settles, and
            // observer-2's contradicting signature becomes ordered evidence.
            let tx_id = signed_tx_id(&progress, &body.budget_reservation_id);
            let honest = adapter.observe(&tx_id, &profile, &clients[2].evidence_for_tx(&liar, &tx_id, Commitment::Finalized).unwrap()).unwrap();
            let ChainObservation::Finalized { state: finalized_at, fee_paid, .. } = &honest else { panic!("{honest:?}") };
            sim.set_lie(&liar, parse_tx_id(&tx_id).unwrap(), oic_adapter_solana::evidence::TxObservation {
                slot: finalized_at.height,
                block_hash: finalized_at.hash.clone(),
                commitment: finalized_at.commitment.clone(),
                success: false,
                fee: fee_paid.0 as u64,
                account_funding: 0,
                err: Some("observer-2's provider lies".into()),
            }).unwrap();
            let lie = adapter.observe(&tx_id, &profile, &clients[2].evidence_for_tx(&liar, &tx_id, Commitment::Finalized).unwrap()).unwrap();
            assert!(oic_replicated_authority::settlements_conflict(&honest, &lie));
            let (lifecycle2, family2, candidate_id) = (lifecycle.clone(), family.clone(), body.candidate_id.clone());
            let refused = tokio::task::spawn_blocking(move || lifecycle2.record_observation(&family2, &candidate_id, lie)).await.unwrap();
            assert_eq!(refused.unwrap_err().code, ErrorCode::UnverifiableTransaction, "two honest observers refuse the lie");
            wait_for(|| replicas.iter().all(|host| host.runtime().progress.borrow().state.authority.families[&family].quarantined)).await;
            for state in replicas.iter().map(|host| host.runtime().progress.borrow().state.clone()) {
                let [evidence] = state.observer_equivocations.as_slice() else { panic!("one equivocation expected") };
                assert_eq!(evidence.verify(&trust, &signer::inst(), &signer::env_id()).unwrap(), support::common::observer_id(2));
                assert!(matches!(state.authority.reservations[&body.budget_reservation_id].state, ReservationState::Settled { success: true, .. }));
                assert_eq!(state.observations[&family].applied(), 5, "the lie was never ordered");
            }
            println!("observer-2's contradicting finality attestation ordered as equivocation evidence; family quarantined on every replica");

            let _ = stop_serving.send(());
            let _ = stop_relay.send(());
            let mut all = vec![serving.await.unwrap()];
            all.extend(replicas);
            all.extend(relay.await.unwrap());
            for host in all { host.shutdown().await.unwrap(); }
            tokio::task::spawn_blocking(move || drop(harness)).await.unwrap();
        }).await.expect("live D2 gateway lifecycle deadline");
    });
}

