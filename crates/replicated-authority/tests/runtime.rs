//! Executed Simplex/marshal/follower composition, not a model or fabricated
//! certificate feed. Transport is Commonware's deterministic simulated network;
//! native signing and production socket admission are separate acceptance paths.
mod common;

use common::{Chain, Committee, Fixture, NOW};
use commonware_cryptography::{Signer as _, certificate::Scheme as _, ed25519::PublicKey};
use commonware_p2p::simulated;
use commonware_runtime::{Blob as _, Clock as _, Metrics as _, Quota, ReadOptions, Runner as _, Storage, Supervisor as _, WriteOptions, deterministic, telemetry::metrics::count_running_tasks};
use commonware_utils::{NZU32, NZUsize, probability};
use oic_replicated_authority::{
    Command, FinalizedFloor, Follower, FollowerConfig, ReplicatedState,
    runtime::{self, Networks, Running, RuntimeConfig},
    sealed_storage::{self, SealedContext},
};
use std::time::{Duration, UNIX_EPOCH};

type Oracle = simulated::Oracle<PublicKey, deterministic::Context>;
type Send = simulated::Sender<PublicKey, deterministic::Context>;
type Receive = simulated::Receiver<PublicKey>;

fn link() -> simulated::Link {
    simulated::Link { latency: Duration::from_millis(30), jitter: Duration::from_millis(5), success_rate: probability!(1.0) }
}

fn follower_config(
    context: &deterministic::Context,
    fixture: &Fixture,
    committee: &Committee,
    index: usize,
    floor: FinalizedFloor,
) -> FollowerConfig {
    FollowerConfig {
        partition: format!("replica-{index}"),
        executor: fixture.executor.clone(),
        trust: committee.trust.clone(),
        genesis: fixture.genesis(committee),
        genesis_state: ReplicatedState::default(),
        minimum_floor: floor,
        local_now: oic_domain_types::UnixSeconds(context.current().duration_since(UNIX_EPOCH).unwrap().as_secs()),
        storage_key: oic_at_rest::AtRestKey::from_bytes(KEY),
    }
}

async fn boot(
    context: &deterministic::Context,
    oracle: &Oracle,
    fixture: &Fixture,
    committee: &Committee,
    index: usize,
    floor: FinalizedFloor,
    voting: bool,
) -> Running {
    let (id, key) = &committee.keys[index];
    let control = oracle.control(key.public_key());
    let quota = Quota::per_second(NZU32!(1000));
    let channels: Networks<Send, Receive> = Networks {
        vote: control.register(1, quota).await.unwrap(),
        certificate: control.register(2, quota).await.unwrap(),
        consensus_resolver: control.register(3, quota).await.unwrap(),
        blocks: control.register(4, quota).await.unwrap(),
        backfill: control.register(5, quota).await.unwrap(),
    };
    runtime::start(
        context.child("replica").with_attribute("index", index),
        RuntimeConfig {
            follower: follower_config(context, fixture, committee, index, floor),
            node_id: id.clone(),
            public_key: key.public_key(),
            vote_key: voting.then(|| key.clone()),
            peers: oracle.manager(),
            blocker: control,
        },
        channels,
    )
    .await
    .unwrap()
}

async fn wait_for(context: &deterministic::Context, mut predicate: impl FnMut() -> bool) {
    for _ in 0..600 {
        if predicate() {
            return;
        }
        context.sleep(Duration::from_millis(50)).await;
    }
    panic!("replicated runtime did not reach expected public state in 30 simulated seconds\n{}", context.encode());
}

#[test]
fn four_real_engines_halt_below_quorum_then_finalize_release_and_recover() {
    let config = deterministic::Config::default()
        .with_seed(812)
        .with_start_time(UNIX_EPOCH + Duration::from_secs(NOW))
        .with_timeout(Some(Duration::from_secs(150)));
    deterministic::Runner::new(config).start(|context| async move {
        let fixture = Fixture::new(Chain::Evm, 2);
        let committee = Committee::new();
        let peers: Vec<_> = committee.keys.iter().map(|(_, key)| key.public_key()).collect();
        let (network, oracle) = simulated::Network::new_with_peers(
            context.child("network"),
            simulated::Config { max_size: 128 * 1024, max_peers_per_set: NZUsize!(4), disconnect_on_block: true, tracked_peer_sets: NZUsize!(1) },
            peers.clone(),
        )
        .await;
        network.start();
        for from in &peers {
            for to in &peers {
                if from != to {
                    oracle.add_link(from.clone(), to.clone(), link()).await.unwrap();
                }
            }
        }
        let genesis = fixture.genesis(&committee);
        let mut nodes = Vec::new();
        for index in 0..4 {
            let node = boot(&context, &oracle, &fixture, &committee, index, FinalizedFloor::at(&genesis), true).await;
            if index == 0 {
                assert!(node.verified_log.borrow().is_none(), "genesis is not finalized release evidence");
            }
            nodes.push(node);
        }
        // Round-robin starts view one at participant one in the sorted set,
        // not fixture vector order. Submit once to that actual first leader.
        let leader = committee.trust.verifier().participants().iter().nth(1).unwrap().clone();
        let leader = peers.iter().position(|key| key == &leader).unwrap();
        let mut commands = fixture.bootstrap();
        commands.extend(fixture.approvals());
        commands.push(Command::Reserve(Box::new(fixture.proof())));
        nodes[leader].proposer.as_ref().unwrap().submit(commands).unwrap();
        let rid = fixture.proof().envelope.budget_reservation_id;
        wait_for(&context, || nodes.iter().all(|node| node.progress.borrow().state.authority.reservations.contains_key(&rid))).await;
        assert!(nodes.iter().all(|node| node.progress.borrow().state.authority.issuance.is_empty()));
        for node in &nodes {
            assert_eq!(
                node.verified_log.borrow().as_ref().unwrap().authorize(&fixture.proof().envelope).unwrap_err().code,
                oic_domain_types::ErrorCode::SessionRejected
            );
        }
        println!("four engines reserved under genuine finality; no capability authorizes before Release");

        // Install two disjoint components before submitting release. A valid
        // local transition/proposal is not a finalization or issuance.
        for left in 0..2 {
            for right in 2..4 {
                oracle.remove_link(peers[left].clone(), peers[right].clone()).await.unwrap();
                oracle.remove_link(peers[right].clone(), peers[left].clone()).await.unwrap();
            }
        }
        context.sleep(Duration::from_secs(10)).await;
        let stopped: Vec<_> = nodes.iter().map(|node| node.progress.borrow().floor).collect();
        let mut release = fixture.release();
        let Command::Authority(command) = &mut release else { unreachable!() };
        let oic_authorization_state::AuthorityCommand::Release { request } = command.as_mut() else { unreachable!() };
        request.freshness.now = oic_domain_types::UnixSeconds(context.current().duration_since(UNIX_EPOCH).unwrap().as_secs());
        for node in &nodes {
            node.proposer.as_ref().unwrap().submit(vec![release.clone()]).unwrap();
        }
        context.sleep(Duration::from_secs(20)).await;
        for (node, floor) in nodes.iter().zip(&stopped) {
            assert_eq!(node.progress.borrow().floor, *floor, "two votes cannot finalize a new block");
            assert!(node.progress.borrow().state.authority.issuance.is_empty(), "no finalization means no issuance");
            assert_eq!(node.verified_log.borrow().as_ref().unwrap().floor(), *floor);
            assert!(node.verified_log.borrow().as_ref().unwrap().authorize(&fixture.proof().envelope).is_err());
        }
        println!("2+2 partition: 20 simulated seconds, no floor advance or release authorization");

        // Restore only a third replica. The fourth stays isolated while a
        // genuine 3-of-4 certificate drives each connected follower's release.
        oracle.remove_link(peers[2].clone(), peers[3].clone()).await.unwrap();
        oracle.remove_link(peers[3].clone(), peers[2].clone()).await.unwrap();
        for left in 0..2 {
            oracle.add_link(peers[left].clone(), peers[2].clone(), link()).await.unwrap();
            oracle.add_link(peers[2].clone(), peers[left].clone(), link()).await.unwrap();
        }
        wait_for(&context, || nodes[..3].iter().all(|node| node.progress.borrow().state.authority.issuance.len() == 1)).await;
        let expected = nodes[0].progress.borrow().state.hash().unwrap();
        assert!(nodes[..3].iter().all(|node| node.progress.borrow().state.hash().unwrap() == expected));
        assert!(nodes[3].progress.borrow().state.authority.issuance.is_empty());
        for node in &nodes[..3] {
            let log = node.verified_log.borrow();
            let log = log.as_ref().unwrap();
            assert_eq!(log.floor(), node.progress.borrow().floor);
            assert_eq!(log.anchor().genesis, FinalizedFloor::at(&genesis).digest);
            assert_eq!(log.anchor().roster, committee.anchor);
            assert_eq!(log.approvers().len(), 2);
            log.authorize(&fixture.proof().envelope).unwrap();
        }
        println!("healed 3-of-4 component: one issuance, matching state roots and verified capabilities");

        // Stop/reopen one real engine plus its application and storage from
        // its caller-retained independent floor. It must not reset issuance.
        let old = nodes.remove(2);
        let floor = old.progress.borrow().floor;
        let stale_proposer = old.proposer.clone().unwrap();
        old.shutdown().await.unwrap();
        let restarted = boot(&context, &oracle, &fixture, &committee, 2, floor, true).await;
        assert!(restarted.progress.borrow().floor.height >= floor.height);
        assert_eq!(restarted.progress.borrow().state.authority.issuance.len(), 1);
        assert_eq!(restarted.progress.borrow().state.hash().unwrap(), expected);
        restarted.verified_log.borrow().as_ref().unwrap().authorize(&fixture.proof().envelope).unwrap();

        // The formerly isolated fourth replica restarts with NO voting key.
        // Real certificate gossip and marshal backfill must reconstruct Release.
        let isolated = nodes.pop().unwrap();
        let isolated_floor = isolated.progress.borrow().floor;
        isolated.shutdown().await.unwrap();
        let observer = boot(&context, &oracle, &fixture, &committee, 3, isolated_floor, false).await;
        assert!(observer.proposer.is_none());
        assert!(observer.verified_log.borrow().as_ref().unwrap().authorize(&fixture.proof().envelope).is_err());
        for peer in &peers[..3] {
            oracle.add_link(peer.clone(), peers[3].clone(), link()).await.unwrap();
            oracle.add_link(peers[3].clone(), peer.clone(), link()).await.unwrap();
        }
        wait_for(&context, || observer.verified_log.borrow().as_ref().is_some_and(|log| log.authorize(&fixture.proof().envelope).is_ok())).await;
        assert_eq!(observer.progress.borrow().state.hash().unwrap(), expected);
        println!("keyless follower: real certificate gossip/backfill reconstructed the finalized Release");
        observer.shutdown().await.unwrap();
        restarted.shutdown().await.unwrap();
        for node in nodes {
            node.shutdown().await.unwrap();
        }
        wait_for(&context, || count_running_tasks(&context, "replica") == 0).await;
        assert_eq!(stale_proposer.submit(vec![fixture.freeze()]).unwrap_err().code, oic_domain_types::ErrorCode::AuthorityUnavailable);

        // Inspect only after every writer is stopped. This certificate came
        // from the actual engines and survived sync/replay, not fixture.certify.
        let mut rng = context.child("replay_rng");
        let recovered = Follower::open(context.child("replay"), follower_config(&context, &fixture, &committee, 2, floor), &mut rng).await.unwrap();
        let certificate = recovered.finalization().unwrap();
        committee.trust.verify(&mut rng, recovered.tip(), certificate).unwrap();
        assert_eq!(certificate.certificate.signers.count(), 3);
        assert_eq!(recovered.state().hash().unwrap(), expected);
        recovered.verified_log().unwrap().authorize(&fixture.proof().envelope).unwrap();
        println!("durable reopen: real 3-signature certificate verified, issuance retained, all runtime descendants stopped");

        // Class C at rest (RFC 0003 §8.1, audit 0003-12): no blob of any
        // replica partition holds the intent id in clear, while the same
        // blobs read through the sealed context do hold it.
        let marker = fixture.built.package.intent.intent_id.as_str().as_bytes().to_vec();
        let key = oic_at_rest::AtRestKey::from_bytes(KEY);
        let epoch = committee.trust.epoch();
        let contains = |files: &[Vec<u8>]| files.iter().any(|bytes| bytes.windows(marker.len()).any(|w| w == marker));
        for index in 0..4 {
            let mut raw = Vec::new();
            let mut opened = Vec::new();
            let admission = sealed_storage::admit(&context, &key, &format!("replica-{index}"), epoch).await.unwrap();
            let sealed = SealedContext::new(context.child("inspect"), &admission);
            for partition in partitions(&format!("replica-{index}"), epoch) {
                raw.extend(blobs(&context, &partition).await);
                if partition.contains("-blocks-") || partition.contains("-marshal-") {
                    opened.extend(blobs(&sealed, &partition).await);
                }
            }
            assert!(!contains(&raw), "replica-{index} stores the intent id in plaintext");
            assert!(contains(&opened), "control: replica-{index}'s sealed block storage holds the intent");
        }
        println!("every replica partition is free of Class C plaintext; the sealed archives decrypt to the blocks");

        // Opening that storage under another key, or D2 storage written in
        // plaintext before its archives were sealed, is refused unchanged.
        let other = oic_at_rest::AtRestKey::from_bytes([0x5b; 32]);
        assert_eq!(sealed_storage::admit(&context, &other, "replica-2", epoch).await.unwrap_err().code, oic_domain_types::ErrorCode::RecoveryRequired);
        let (blob, _) = context.open("legacy-blocks-values", b"0").await.unwrap();
        blob.write_at(0, b"plaintext block".to_vec(), WriteOptions::SYNC).await.unwrap();
        let refused = sealed_storage::admit(&context, &key, "legacy", epoch).await.unwrap_err();
        assert_eq!(refused.code, oic_domain_types::ErrorCode::RecoveryRequired);
        // Scan for the marker by name: `blobs` skips empty blobs, and an
        // empty marker would be a write too.
        assert!(
            matches!(context.scan("legacy-at-rest").await, Err(commonware_runtime::Error::PartitionMissing(_))),
            "a refused admission created its marker partition"
        );
    });
}

const KEY: [u8; 32] = [0x5a; 32];

/// Every storage partition one replica runtime writes under `prefix`.
fn partitions(prefix: &str, epoch: commonware_consensus::types::Epoch) -> Vec<String> {
    let mut names = vec![prefix.to_string(), format!("{prefix}-votes"), format!("{prefix}-equivocations"), format!("{prefix}-at-rest")];
    for archive in ["blocks", "certificates"] {
        for part in ["metadata", "table", "keys", "values", "ordinal"] {
            names.push(format!("{prefix}-{archive}-{part}"));
        }
    }
    names.push(format!("{prefix}-marshal-application-metadata"));
    names.push(format!("{prefix}-marshal-cache-metadata"));
    for cache in ["verified", "notarized", "certified", "notarizations", "finalizations"] {
        for part in ["metadata", "key", "value"] {
            names.push(format!("{prefix}-marshal-cache-cache-{epoch}-{cache}-{part}"));
        }
    }
    names
}

/// The content of every non-empty blob in `partition`; none when the
/// partition does not exist. Any other scan failure fails the test, so a
/// partition that could not be read never passes a plaintext check.
async fn blobs<S: Storage>(storage: &S, partition: &str) -> Vec<Vec<u8>> {
    let names = match storage.scan(partition).await {
        Ok(names) => names,
        Err(commonware_runtime::Error::PartitionMissing(_)) => Vec::new(),
        Err(error) => panic!("scanning {partition}: {error}"),
    };
    let mut out = Vec::new();
    for name in names {
        let (blob, len) = storage.open(partition, &name).await.unwrap();
        if len > 0 {
            out.push(blob.read_at(0, len as usize, ReadOptions::default()).await.unwrap().coalesce().as_ref().to_vec());
        }
    }
    out
}

/// N15 (RFC 0003 §6.3, §9; audit 0003-04): a D2 replica equivocates. The
/// fourth committee key signs two different proposals for every view and
/// sends both to the three honest engines. Safety holds (the honest three
/// still finalize one history), each honest replica keeps the fault as
/// verified, durable `EquivocationEvidence` attributed to `replica-3`, the
/// evidence survives a restart, and an auditor holding only the committee's
/// public trust verifies it offline and rejects a misattributed copy.
#[test]
fn replicated_runtime_keeps_and_exports_equivocation_evidence() {
    use commonware_codec::Encode as _;
    use commonware_consensus::{
        simplex::types::{Notarize, Proposal, Vote},
        types::{Round, View},
    };
    use commonware_cryptography::{Hasher as _, Sha256};
    use commonware_p2p::{Recipients, Sender as _};
    use commonware_runtime::Spawner as _;
    use oic_replicated_authority::{EquivocationEvidence, EquivocationKind};

    let config = deterministic::Config::default()
        .with_seed(1515)
        .with_start_time(UNIX_EPOCH + Duration::from_secs(NOW))
        .with_timeout(Some(Duration::from_secs(150)));
    deterministic::Runner::new(config).start(|context| async move {
        let fixture = Fixture::new(Chain::Evm, 2);
        let committee = Committee::new();
        let peers: Vec<_> = committee.keys.iter().map(|(_, key)| key.public_key()).collect();
        let (network, oracle) = simulated::Network::new_with_peers(
            context.child("network"),
            simulated::Config { max_size: 128 * 1024, max_peers_per_set: NZUsize!(4), disconnect_on_block: true, tracked_peer_sets: NZUsize!(1) },
            peers.clone(),
        )
        .await;
        network.start();
        for from in &peers {
            for to in &peers {
                if from != to {
                    oracle.add_link(from.clone(), to.clone(), link()).await.unwrap();
                }
            }
        }
        let genesis = fixture.genesis(&committee);
        let mut honest = Vec::new();
        for index in 0..3 {
            honest.push(boot(&context, &oracle, &fixture, &committee, index, FinalizedFloor::at(&genesis), true).await);
        }

        // The Byzantine replica runs no engine: it only signs, with its real
        // enrolled vote key, two notarizes per view for different payloads.
        let (byzantine_id, byzantine_key) = committee.keys[3].clone();
        let scheme = committee.trust.signer(&byzantine_id, byzantine_key.clone()).unwrap();
        let (mut votes, _) = oracle.control(byzantine_key.public_key()).register(1, Quota::per_second(NZU32!(1000))).await.unwrap();
        let epoch = committee.trust.epoch();
        let equivocate = context.child("byzantine").spawn(move |context| async move {
            loop {
                for view in 1..=40u64 {
                    for payload in [b"fork-a".as_slice(), b"fork-b".as_slice()] {
                        let proposal = Proposal::new(Round::new(epoch, View::new(view)), View::new(view - 1), Sha256::hash(&[payload]));
                        let vote = Vote::Notarize(Notarize::sign(&scheme, proposal).unwrap());
                        votes.send(Recipients::All, vote.encode(), false);
                    }
                }
                context.sleep(Duration::from_millis(500)).await;
            }
        });

        // Liveness and safety with one Byzantine replica of four.
        let leader = committee.trust.verifier().participants().iter().nth(1).unwrap().clone();
        let leader = peers.iter().position(|key| key == &leader).unwrap();
        let mut commands = fixture.bootstrap();
        commands.extend(fixture.approvals());
        commands.push(Command::Reserve(Box::new(fixture.proof())));
        honest[leader].proposer.as_ref().unwrap().submit(commands).unwrap();
        let rid = fixture.proof().envelope.budget_reservation_id;
        wait_for(&context, || honest.iter().all(|node| node.progress.borrow().state.authority.reservations.contains_key(&rid))).await;
        let expected = honest[0].progress.borrow().state.hash().unwrap();
        assert!(honest.iter().all(|node| node.progress.borrow().state.hash().unwrap() == expected), "honest replicas agree");

        // Each honest replica keeps the verified fault exactly once.
        wait_for(&context, || honest.iter().all(|node| !node.equivocations.borrow().is_empty())).await;
        equivocate.abort();
        let mut rng = context.child("auditor");
        for node in &honest {
            let kept = node.equivocations.borrow().clone();
            let distinct: std::collections::BTreeSet<_> = kept.iter().map(|record| record.hash().unwrap()).collect();
            assert_eq!(distinct.len(), kept.len(), "each fault is kept once");
            for record in kept.iter() {
                assert_eq!((record.kind, &record.replica, record.epoch), (EquivocationKind::ConflictingNotarize, &byzantine_id, epoch.get()));
                record.verify(&committee.trust, &mut rng).unwrap();
                // Offline export: only the canonical bytes travel.
                let exported: EquivocationEvidence =
                    oic_canonical_encoding::from_canonical_bytes(&oic_canonical_encoding::canonical_bytes(record).unwrap()).unwrap();
                exported.verify(&committee.trust, &mut rng).unwrap();
                let mut blamed = exported.clone();
                blamed.replica = committee.keys[0].0.clone();
                assert!(blamed.verify(&committee.trust, &mut rng).is_err(), "evidence cannot be re-attributed to an honest replica");
                let mut moved = exported.clone();
                moved.view += 1;
                assert!(moved.verify(&committee.trust, &mut rng).is_err(), "the index must match the signed votes");
                let mut forged = exported;
                let last = forged.activity.0.len() - 1;
                forged.activity.0[last] ^= 1;
                assert!(forged.verify(&committee.trust, &mut rng).is_err(), "a tampered vote does not verify");
            }
        }
        println!("N15: 3 honest replicas finalized one history and each kept verified evidence against replica-3");

        // The evidence is durable: a restarted replica replays it.
        let kept = honest[0].equivocations.borrow().clone();
        let old = honest.remove(0);
        let floor = old.progress.borrow().floor;
        old.shutdown().await.unwrap();
        let restarted = boot(&context, &oracle, &fixture, &committee, 0, floor, true).await;
        assert_eq!(*restarted.equivocations.borrow(), kept);
        restarted.shutdown().await.unwrap();
        for node in honest {
            node.shutdown().await.unwrap();
        }
    });
}

/// The other two simplex fault kinds become evidence the same way, and
/// activities that are not faults are ignored (audit 0003-04).
#[test]
fn every_simplex_fault_kind_becomes_attributable_evidence() {
    use commonware_consensus::{
        simplex::types::{Activity, ConflictingFinalize, Finalize, Notarize, Nullify, NullifyFinalize, Proposal},
        types::{Round, View},
    };
    use commonware_cryptography::{Hasher as _, Sha256, sha256::Digest};
    use oic_replicated_authority::{EquivocationEvidence, EquivocationKind};

    deterministic::Runner::default().start(|mut context| async move {
        let committee = Committee::new();
        let (id, key) = committee.keys[2].clone();
        let scheme = committee.trust.signer(&id, key).unwrap();
        let round = Round::new(committee.trust.epoch(), View::new(7));
        let proposal = |payload: &[u8]| Proposal::new(round, View::new(6), Sha256::hash(&[payload]));
        let finalize = |payload: &[u8]| Finalize::<_, Digest>::sign(&scheme, proposal(payload)).unwrap();
        let cases = [
            (Activity::ConflictingFinalize(ConflictingFinalize::new(finalize(b"a"), finalize(b"b"))), EquivocationKind::ConflictingFinalize),
            (Activity::NullifyFinalize(NullifyFinalize::new(Nullify::sign::<Digest>(&scheme, round).unwrap(), finalize(b"a"))), EquivocationKind::NullifyFinalize),
        ];
        for (activity, kind) in cases {
            let evidence = EquivocationEvidence::from_activity(&committee.trust, &mut context, &activity).unwrap().unwrap();
            assert_eq!((evidence.kind, evidence.replica.clone(), evidence.view), (kind, id.clone(), 7));
            evidence.verify(&committee.trust, &mut context).unwrap();
        }
        let vote = Activity::Notarize(Notarize::sign(&scheme, proposal(b"a")).unwrap());
        assert!(EquivocationEvidence::from_activity(&committee.trust, &mut context, &vote).unwrap().is_none(), "an honest vote is not a fault");
        // Evidence under another committee (different namespace and keys) does not verify here.
        let foreign = Committee::with_seed(900);
        let (fid, fkey) = foreign.keys[0].clone();
        let fscheme = foreign.trust.signer(&fid, fkey).unwrap();
        let ffinalize = |payload: &[u8]| Finalize::<_, Digest>::sign(&fscheme, Proposal::new(round, View::new(6), Sha256::hash(&[payload]))).unwrap();
        let foreign_fault = Activity::ConflictingFinalize(ConflictingFinalize::new(ffinalize(b"a"), ffinalize(b"b")));
        assert!(EquivocationEvidence::from_activity(&committee.trust, &mut context, &foreign_fault).is_err());
    });
}
