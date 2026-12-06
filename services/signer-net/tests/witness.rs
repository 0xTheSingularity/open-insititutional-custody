//! Production Commonware sockets -> Audit frame -> synced witness -> replay.
//! The fixture module registers no tests; witness contracts run only once.
#[path = "../../witness/tests/common/mod.rs"]
mod common;

use common::{checkpoint, key, node_id, sign_roster, trust};
use commonware_runtime::{Runner as _, Supervisor as _, tokio as runtime};
use oic_authorization_state::ManualClock;
use oic_domain_types::*;
use oic_membership::{ChannelSpec, PeerClass, Role, roster_hash};
use oic_node::{Config, Transport};
use oic_peer_wire::{FrameKind, HEADER_LEN, PeerFrameV1};
use oic_service_signer_net::witness::{WitnessProgress, follow_witness};
use oic_service_witness::{
    EvidenceKind, JournalFloor, WITNESS_CHANNEL, Witness, WitnessMessage, WitnessTrust,
};
use std::{collections::BTreeMap, net::TcpListener, sync::Arc, time::Duration};
use tokio::{
    sync::{oneshot, watch},
    time::{sleep, timeout},
};

const NOW: UnixSeconds = UnixSeconds(110);
const FRAME_CAP: usize = 65536 - HEADER_LEN;

fn socket_trust() -> WitnessTrust {
    let mut trust = trust();
    // Reserve simultaneously so the OS cannot assign the same port twice.
    let listeners: Vec<_> = (0..trust.rosters[0].body.nodes.len())
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let mut genesis = trust.rosters[0].body.clone();
    for (node, listener) in genesis.nodes.iter_mut().zip(&listeners) {
        node.address = listener.local_addr().unwrap();
    }
    let roles = vec![Role::Authority, Role::Gateway, Role::Verifier];
    genesis.channel_acl.push(ChannelSpec {
        channel: 0,
        sender_roles: roles.clone(),
        receiver_roles: roles,
        max_message_size: 4096,
        quota: 100,
    });
    let mut next = genesis.clone();
    let genesis_hash = roster_hash(&genesis).unwrap();
    next.roster_epoch = 1;
    next.genesis_hash = genesis_hash;
    next.previous_roster_hash = genesis_hash;
    next.activation = trust.rosters[1].body.activation.clone();
    trust.committed_roster_hashes =
        BTreeMap::from([(0, genesis_hash), (1, roster_hash(&next).unwrap())]);
    trust.rosters = vec![sign_roster(genesis), sign_roster(next)];
    trust.validate(NOW).unwrap();
    trust
}

fn config(trust: &WitnessTrust, index: u8) -> Config {
    Config {
        roster: trust.rosters[1].clone(),
        admins: trust.admins.clone(),
        previous: Some(trust.rosters[0].clone()),
        institution_id: trust.institution_id.clone(),
        environment_id: trust.environment_id.clone(),
        genesis_hash: trust.committed_roster_hashes[&0],
        committed_roster_hash: trust.committed_roster_hashes[&1],
        now: NOW,
        node_id: node_id(index),
        transport_key: key(10 + index),
        generation: oic_node::unmeasured_identity(&trust.rosters[1], &node_id(index)).unwrap().0,
        build_hash: oic_node::unmeasured_identity(&trust.rosters[1], &node_id(index)).unwrap().1,
        journal: None,
    }
}

fn frame(sequence: u64, state: u8) -> Vec<u8> {
    PeerFrameV1::encode_public(
        &WitnessMessage::AuthorityCheckpoint(checkpoint(sequence, state)),
        1,
        FrameKind::Audit,
        FRAME_CAP,
    )
    .unwrap()
}

async fn floor_after(
    progress: &mut watch::Receiver<WitnessProgress>,
    records: u64,
) -> WitnessProgress {
    timeout(Duration::from_secs(10), async {
        loop {
            let value = progress.borrow_and_update().clone();
            assert!(
                value.floor.records <= records,
                "unexpected durable witness record"
            );
            if value.floor.records == records {
                return value;
            }
            progress.changed().await.expect("witness follower stopped");
        }
    })
    .await
    .expect("synced witness progress deadline")
}

#[test]
fn real_socket_witness_rejects_bad_frames_retains_equivocation_and_reopens_at_independent_floor() {
    let runtime_config = runtime::Config::default();
    let storage = runtime_config.storage_directory().to_owned();
    // Keep cleanup owned outside Runner so it happens after supervised I/O stops.
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(storage);
    runtime::Runner::new(runtime_config).start(|context| async move {
        let trust = socket_trust();
        let address = trust.rosters[1].node(&node_id(3)).unwrap().address;
        assert_eq!(
            trust.rosters[1].node(&node_id(3)).unwrap().peer_class,
            PeerClass::Secondary
        );
        let authority =
            Transport::start(context.child("authority_transport"), config(&trust, 0)).unwrap();
        let transport =
            Transport::start(context.child("witness_transport"), config(&trust, 3)).unwrap();
        let witness = Witness::open(
            context.child("journal"),
            "socket_witness".into(),
            trust.clone(),
            JournalFloor::EMPTY,
            NOW,
        )
        .await
        .unwrap();
        let (stop, stopped) = oneshot::channel();
        let (publish, mut progress) = watch::channel(WitnessProgress {
            floor: JournalFloor::EMPTY,
            quarantined: false,
            authority_checkpoint: None,
        });
        let follower = tokio::spawn(follow_witness(
            transport,
            witness,
            Arc::new(ManualClock::new(NOW.0)),
            stopped,
            publish,
        ));

        // Checkpoint exchange is read-only. Retry ONLY this initial convergence
        // probe; never change production lookup handshake quotas/cooldowns.
        timeout(Duration::from_secs(300), async {
            loop {
                if progress.borrow().floor.records != 0 {
                    break;
                }
                match authority
                    .send(&node_id(3), WITNESS_CHANNEL, frame(4, 4))
                    .await
                {
                    Ok(()) => {}
                    Err(error)
                        if matches!(
                            error.code,
                            ErrorCode::RosterMismatch | ErrorCode::Conflict
                        ) => {}
                    Err(error) => panic!("unexpected convergence rejection: {error}"),
                }
                sleep(Duration::from_millis(250)).await;
            }
        })
        .await
        .expect("production socket convergence deadline");
        let initial = floor_after(&mut progress, 1).await;
        assert!(!initial.quarantined);
        assert_ne!(initial.floor.head_hash, Hash32::ZERO);

        // Each otherwise genuine checkpoint disagrees at the retained sequence.
        // Skipping any header check would create durable false equivocation.
        let mut malformed = frame(4, 91);
        let announced = u32::from_be_bytes(malformed[12..16].try_into().unwrap());
        malformed[12..16].copy_from_slice(&(announced + 1).to_be_bytes());
        let mut wrong_epoch = frame(4, 92);
        wrong_epoch[2..10].copy_from_slice(&0u64.to_be_bytes());
        let mut wrong_kind = frame(4, 93);
        wrong_kind[10..12].copy_from_slice(&(FrameKind::Control as u16).to_be_bytes());
        for bytes in [malformed, wrong_epoch, wrong_kind] {
            authority
                .send(&node_id(3), WITNESS_CHANNEL, bytes)
                .await
                .unwrap();
        }
        // Same authenticated connection/channel: the honest extension is the
        // processing barrier after the rejected frames, not a timing-only sleep.
        authority
            .send(&node_id(3), WITNESS_CHANNEL, frame(5, 5))
            .await
            .unwrap();
        let extended = floor_after(&mut progress, 2).await;
        assert!(
            !extended.quarantined,
            "invalid frames manufactured equivocation"
        );

        // A LATE conflict with cp4 must remain detectable after cp5 raised the
        // head. Testing only a conflict with the current head misses this case.
        authority
            .send(&node_id(3), WITNESS_CHANNEL, frame(4, 99))
            .await
            .unwrap();
        let retained = floor_after(&mut progress, 3).await;
        assert!(retained.quarantined);
        stop.send(()).unwrap();
        let witness = timeout(Duration::from_secs(10), follower)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(witness.floor(), retained.floor);
        assert_eq!(witness.authority_checkpoint(), Some(&checkpoint(5, 5)));
        assert_eq!(witness.records().len(), 3);
        assert!(
            witness
                .records()
                .iter()
                .all(|r| r.from == node_id(0) && r.roster_epoch == 1)
        );
        assert_eq!(witness.evidence().len(), 1);
        assert_eq!(
            witness.evidence()[0].kind,
            EvidenceKind::AuthorityEquivocation
        );
        assert_eq!(
            (
                witness.evidence()[0].first_record,
                witness.evidence()[0].second_record
            ),
            (1, 3)
        );
        let evidence = witness.evidence().to_vec();
        drop(witness);

        // The recovery anchor comes from the independently retained watch value,
        // never from the peer, export bundle, or reopened journal's own head.
        let reopened = Witness::open(
            context.child("reopen"),
            "socket_witness".into(),
            trust,
            retained.floor,
            NOW,
        )
        .await
        .unwrap();
        assert_eq!(reopened.floor(), retained.floor);
        assert!(reopened.quarantined());
        assert_eq!(reopened.evidence(), evidence);
        assert_eq!(reopened.authority_checkpoint(), Some(&checkpoint(5, 5)));
        drop(reopened);
        authority.shutdown().await.unwrap();
        // follow_witness owns shutdown; a clean stop must release its listener.
        let _released =
            TcpListener::bind(address).expect("witness listener leaked after clean stop");
    });
}

/// Audit 0003-05 (RFC 0003 §6.2, §9, §10, T08): a real D1 `Authority`
/// publishes its signed checkpoints over production sockets with
/// `publish_checkpoints`; the witness records each new one and exposes the
/// newest in `WitnessProgress::authority_checkpoint`. Restoring the
/// authority's whole store directory (snapshot and high-water mark) to before
/// the last commit passes the local-only open, but `open_with_witness`
/// against the witness's retained checkpoint refuses it.
#[test]
fn authority_publishes_checkpoints_the_witness_retains_for_rollback_detection() {
    use ed25519_dalek::Signer as _;
    use oic_authorization_state::{
        Authority, AuthorityConfig, AuthorityStore as _, FileAuthorityStore, FreezeProposal, FreezeScope,
    };
    use oic_service_signer_net::witness::publish_checkpoints;

    let runtime_config = runtime::Config::default();
    let storage = runtime_config.storage_directory().to_owned();
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(storage);
    let disk = tempfile::tempdir().unwrap();
    let live = disk.path().join("authority");
    std::fs::create_dir(&live).unwrap();
    let store_path = live.join("authority.json");
    runtime::Runner::new(runtime_config).start(|context| async move {
        let trust = socket_trust();
        let clock = Arc::new(ManualClock::new(NOW.0));
        let responder = (CredentialId::unchecked("responder"), key(5));
        let open_authority = || {
            let store = Arc::new(FileAuthorityStore::open(&store_path, None).unwrap());
            let fence = store.read(|s| s.fence_token).unwrap();
            Arc::new(
                Authority::open(
                    store,
                    fence,
                    AuthorityConfig {
                        institution_id: trust.institution_id.clone(),
                        environment_id: trust.environment_id.clone(),
                        authority_key_id: trust.authority.key_id.clone(),
                        admin_keys: trust.policy_admin_keys.clone(),
                        admin_quorum: 1,
                        freeze_responders: vec![(responder.0.clone(), responder.1.verifying_key())],
                        release_receipt_ttl_seconds: 60,
                        max_clock_skew_seconds: 30,
                    },
                    key(60),
                    clock.clone(),
                )
                .unwrap(),
            )
        };
        let authority = open_authority();
        assert_eq!(authority.verifying_key(), trust.authority.key);

        let authority_transport = Transport::start(context.child("authority_transport"), config(&trust, 0)).unwrap();
        let witness_transport = Transport::start(context.child("witness_transport"), config(&trust, 3)).unwrap();
        let witness = Witness::open(context.child("journal"), "publish_witness".into(), trust.clone(), JournalFloor::EMPTY, NOW).await.unwrap();
        let (stop_witness, witness_stopped) = oneshot::channel();
        let (publish, mut progress) =
            watch::channel(WitnessProgress { floor: JournalFloor::EMPTY, quarantined: false, authority_checkpoint: None });
        let follower = tokio::spawn(follow_witness(witness_transport, witness, clock.clone(), witness_stopped, publish));
        let (stop_publisher, publisher_stopped) = oneshot::channel();
        let publisher = tokio::spawn(publish_checkpoints(
            authority_transport.sender(),
            trust.rosters[1].clone(),
            node_id(0),
            {
                let authority = authority.clone();
                move || authority.checkpoint()
            },
            Duration::from_millis(200),
            publisher_stopped,
        ));
        let retained = |progress: &mut watch::Receiver<WitnessProgress>, sequence: u64| {
            let mut progress = progress.clone();
            async move {
                timeout(Duration::from_secs(300), async {
                    loop {
                        let current = progress.borrow_and_update().authority_checkpoint.clone();
                        if let Some(checkpoint) = current.filter(|c| c.body.commit_sequence == sequence) {
                            return checkpoint;
                        }
                        progress.changed().await.expect("witness follower stopped");
                    }
                })
                .await
                .expect("witness never retained the published checkpoint")
            }
        };
        // Authority::open itself commits (fence and epoch), so its first
        // checkpoint is already past commit 0.
        let opened = authority.checkpoint().unwrap();
        assert_eq!(retained(&mut progress, opened.body.commit_sequence).await, opened);

        // Snapshot the authority's whole store directory, then commit a freeze.
        let snapshot = disk.path().join("snapshot");
        std::fs::create_dir(&snapshot).unwrap();
        for entry in std::fs::read_dir(&live).unwrap() {
            let entry = entry.unwrap();
            std::fs::copy(entry.path(), snapshot.join(entry.file_name())).unwrap();
        }
        let proposal = FreezeProposal::new(trust.institution_id.clone(), trust.environment_id.clone(), FreezeScope::Global, responder.0.clone(), "incident");
        let signature = SignatureBytes {
            scheme: SchemeId::Ed25519Pure,
            bytes: responder.1.sign(proposal.hash().unwrap().as_ref()).to_bytes().to_vec().into(),
        };
        let frozen = authority.freeze(FreezeScope::Global, responder.0.clone(), "incident", &signature).unwrap();
        assert!(frozen > opened.body.commit_sequence);
        let latest = retained(&mut progress, frozen).await;
        assert_eq!(latest, authority.checkpoint().unwrap());

        stop_publisher.send(()).unwrap();
        timeout(Duration::from_secs(10), publisher).await.unwrap().unwrap().unwrap();
        stop_witness.send(()).unwrap();
        let witness = timeout(Duration::from_secs(10), follower).await.unwrap().unwrap().unwrap();
        assert_eq!(witness.authority_checkpoint(), Some(&latest));
        assert!(!witness.quarantined());
        drop(witness);
        drop(authority);
        authority_transport.shutdown().await.unwrap();

        // Control: the live store reopens against the retained checkpoint.
        FileAuthorityStore::open_with_witness(&store_path, &latest, &trust.authority.key).unwrap();
        // Whole-directory rollback: snapshot and high-water mark restored together.
        for entry in std::fs::read_dir(&snapshot).unwrap() {
            let entry = entry.unwrap();
            std::fs::copy(entry.path(), live.join(entry.file_name())).unwrap();
        }
        FileAuthorityStore::open(&store_path, None).expect("a local-only open cannot see a whole-disk rollback");
        let refused = FileAuthorityStore::open_with_witness(&store_path, &latest, &trust.authority.key).err().unwrap();
        assert_eq!(refused.code, ErrorCode::RecoveryRequired);
    });
}
