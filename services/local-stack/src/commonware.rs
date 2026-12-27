//! DEVELOPMENT-ONLY Commonware transport between the signers of one FROST key.
//!
//! With `OIC_SIGNER_NETWORK=commonware`, the three signers of the Solana (or
//! Singularity) key no longer hand their signing rounds to the coordinator.
//! Each becomes a signer core behind its own authenticated Commonware node,
//! they exchange rounds with each other over TCP, and a gateway node opens
//! and releases sessions. The keys, addresses, ledgers and policy checks are
//! the install's own, so the setting can change between starts.
//!
//! What this is not: every node runs in this one process on 127.0.0.1, so
//! there are still no independent trust domains. The D1 authority stays in
//! process too; the roster names its node, but none is started. Super wallet
//! users cannot sign in this mode. Not audited; never use with real funds.
//!
//! Verify: `cargo test -p oic-service-local-stack --test money_loop commonware`.

use crate::storage::{private_directory, read, write_new};
use commonware_runtime::{tokio as runtime, Runner as _, Supervisor as _};
use ed25519_dalek::SigningKey;
use oic_audit::{AuditLogConfig, FileAuditLog};
use oic_authorization_state::Clock;
use oic_domain_types::*;
use oic_membership::*;
use oic_node::{Config, PaddingProfile, Transport};
use oic_peer_wire::{FrameKind, PeerFrameV1, SessionControl, MAX_BODY_LEN};
use oic_service_coordinator::SignerEndpoint;
use oic_service_signer_core::{ipc, remote::RemoteSigner, CoreConfig, SignerCore};
use oic_service_signer_net::{content::ContentStore, Bridge, Gateway};
use oic_signer::Signer;
use serde::{Deserialize, Serialize};
use std::{
    net::TcpListener,
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc,
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};
use tokio::sync::oneshot;

/// Every loopback node shares one address, and Commonware admits one
/// handshake per address every five seconds, so a cold start takes a while.
const READY_BUDGET: Duration = Duration::from_secs(300);
const PREPARE_TIMEOUT: Duration = Duration::from_secs(30);
const KEYS_FILE: &str = "keys.json";

/// Whether `OIC_SIGNER_NETWORK` asks for this transport. Refuses
/// (`InvalidRequest`) any value but `commonware` and `in-process`.
pub(crate) fn enabled() -> OicResult<bool> {
    match std::env::var("OIC_SIGNER_NETWORK").as_deref() {
        Err(_) | Ok("" | "in-process") => Ok(false),
        Ok("commonware") => Ok(true),
        Ok(_) => Err(OicError::invalid_request("OIC_SIGNER_NETWORK must be commonware or in-process")),
    }
}

/// One signer node's own keys; none is a chain share or derived from one.
#[derive(Serialize, Deserialize)]
struct SignerKeys {
    transport: [u8; 32],
    participant: [u8; 32],
    attestation: [u8; 32],
    audit: [u8; 32],
}

#[derive(Serialize, Deserialize)]
struct Keys {
    signers: Vec<SignerKeys>,
    gateway: [u8; 32],
    gateway_audit: [u8; 32],
    content: [u8; 32],
    /// The authority node is only named in the roster, never started.
    authority: [u8; 32],
}

impl Keys {
    fn load(dir: &Path, signers: usize) -> OicResult<Self> {
        let path = dir.join(KEYS_FILE);
        if path.exists() {
            return read(&path);
        }
        let seed = crate::provision::seed;
        let keys = Keys {
            signers: (0..signers).map(|_| SignerKeys { transport: seed(), participant: seed(), attestation: seed(), audit: seed() }).collect(),
            gateway: seed(),
            gateway_audit: seed(),
            content: seed(),
            authority: seed(),
        };
        write_new(&path, &keys)?;
        Ok(keys)
    }
}

fn failed(what: &str) -> impl Fn(std::io::Error) -> OicError + '_ {
    move |e| OicError::internal(format!("commonware signer network: {what}: {e}"))
}

fn public(seed: &[u8; 32]) -> PublicKey {
    PublicKey { scheme: SchemeId::Ed25519Pure, bytes: Bytes(SigningKey::from_bytes(seed).verifying_key().to_bytes().to_vec()) }
}

fn node_id(index: usize) -> NodeId {
    NodeId::unchecked(format!("local-node-{index}"))
}

/// What the network needs from the opened install.
pub(crate) struct Setup<'a> {
    pub(crate) state: &'a Path,
    pub(crate) key: &'a KeyDescriptor,
    /// The key's signers, in participant order, already opened.
    pub(crate) signers: &'a [Arc<Signer>],
    pub(crate) admins: AdminTrust,
    pub(crate) sign: &'a dyn Fn(&Hash32) -> OicResult<Vec<CredentialSignature>>,
    pub(crate) clock: Arc<dyn Clock>,
}

/// The running nodes; dropping it stops them.
pub(crate) struct SignerNetwork {
    stop: Option<oneshot::Sender<()>>,
    cores_stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
}

impl Drop for SignerNetwork {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        self.cores_stop.store(true, Ordering::Release);
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

/// The signed genesis roster: one node per signer, the gateway, then the
/// authority. A signer's generation advances on every open and the roster
/// pins it, so each start signs a new one with the development admin keys.
fn roster(setup: &Setup<'_>, keys: &Keys, listeners: &[TcpListener]) -> OicResult<SignedRoster> {
    let gateway = setup.signers.len();
    let nodes = listeners
        .iter()
        .enumerate()
        .map(|(i, listener)| {
            let signer = setup.signers.get(i).zip(keys.signers.get(i));
            Ok(Node {
                node_id: node_id(i),
                domain_id: TrustDomainId::unchecked(format!("local-domain-{i}")),
                roles: vec![if signer.is_some() {
                    Role::Signer
                } else if i == gateway {
                    Role::Gateway
                } else {
                    Role::Authority
                }],
                transport_key: public(signer.map_or(if i == gateway { &keys.gateway } else { &keys.authority }, |(_, k)| &k.transport)),
                consensus_key: None,
                attestation_key: signer.map(|(_, k)| public(&k.attestation)),
                address: listener.local_addr().map_err(failed("reading a port"))?,
                peer_class: PeerClass::Primary,
                participant_keys: signer.map(|(s, k)| (s.identity().participant_id.clone(), public(&k.participant))).into_iter().collect(),
                required_attestation: None,
                approved_build_hashes: signer.map(|(s, _)| s.verifier_builds().into_iter().map(|(_, hash)| hash).collect()).unwrap_or_default(),
                signer_instance_generation: signer.map_or(Epoch(1), |(s, _)| s.generation()),
            })
        })
        .collect::<OicResult<Vec<_>>>()?;
    let all = vec![Role::Gateway, Role::Signer, Role::Authority];
    let acl = |channel, sender_roles, receiver_roles| ChannelSpec { channel, sender_roles, receiver_roles, max_message_size: 65536, quota: 100 };
    let identity = setup.signers[0].identity();
    let body = RosterBody {
        institution_id: identity.institution_id.clone(),
        environment_id: identity.environment_id.clone(),
        roster_epoch: 0,
        previous_roster_hash: Hash32::ZERO,
        genesis_hash: Hash32::ZERO,
        commonware_release: COMMONWARE_RELEASE.into(),
        wire_version: WIRE_VERSION,
        trust_domains: nodes
            .iter()
            .map(|n| TrustDomain {
                domain_id: n.domain_id.clone(),
                administrators: setup.admins.credentials.keys().take(1).cloned().collect(),
                failure_domain_notes: "DEVELOPMENT ONLY: one process, no independent domains".into(),
            })
            .collect(),
        nodes,
        committees: vec![
            Committee {
                committee_id: CommitteeId::unchecked("local-chain-key"),
                kind: CommitteeKind::Key {
                    key_id: setup.key.key_id.clone(),
                    key_epoch: setup.key.key_epoch,
                    participants: setup.key.participants.clone(),
                    backend: setup.signers[0].backend().clone(),
                },
                members: (0..gateway).map(node_id).collect(),
                threshold: setup.key.threshold,
            },
            Committee {
                committee_id: CommitteeId::unchecked("local-authority"),
                kind: CommitteeKind::AuthorityD1,
                members: vec![node_id(gateway + 1)],
                threshold: 1,
            },
        ],
        channel_acl: vec![
            acl(0, all.clone(), all),
            acl(10, vec![Role::Gateway, Role::Signer], vec![Role::Gateway, Role::Signer]),
            acl(11, vec![Role::Signer], vec![Role::Gateway]),
            acl(12, vec![Role::Gateway, Role::Authority], vec![Role::Gateway, Role::Authority]),
            acl(20, vec![Role::Signer], vec![Role::Signer]),
        ],
        tolerated_domain_compromises: 1,
        activation: Activation { not_before: setup.clock.now(), authority_commit_reference: None },
    };
    let signatures = (setup.sign)(&roster_hash(&body)?)?;
    Ok(SignedRoster { body, signatures })
}

/// Start the nodes, wait until every link the signers need is up, and return
/// one endpoint per signer for the coordinator. Blocks up to
/// [`READY_BUDGET`], then refuses with `AuthorityUnavailable`.
pub(crate) fn start(setup: Setup<'_>) -> OicResult<(SignerNetwork, Vec<Arc<dyn SignerEndpoint>>)> {
    let dir = setup.state.join("commonware");
    private_directory(&dir)?;
    let count = setup.signers.len();
    let keys = Keys::load(&dir, count)?;
    if keys.signers.len() != count {
        return Err(OicError::invalid_request("commonware/keys.json does not match this install's signers"));
    }
    // Reserve a port per node until just before its transport binds.
    let mut listeners = (0..count + 2).map(|_| TcpListener::bind("127.0.0.1:0")).collect::<Result<Vec<_>, _>>().map_err(failed("reserving a port"))?;
    let roster = roster(&setup, &keys, &listeners)?;
    let hash = roster_hash(&roster.body)?;
    let audit = |name: String, seed: &[u8; 32]| -> OicResult<Arc<FileAuditLog>> {
        let config = AuditLogConfig::new(KeyId::unchecked(name.clone()), SigningKey::from_bytes(seed), setup.clock.clone());
        Ok(Arc::new(FileAuditLog::open(dir.join(name), Some(0), config)?))
    };

    let mut network = SignerNetwork { stop: None, cores_stop: Arc::new(AtomicBool::new(false)), threads: vec![] };
    let mut configs = Vec::new();
    let node_config = |index: usize, seed: &[u8; 32], generation: Epoch, build_hash: Hash32| Config {
        roster: roster.clone(),
        admins: setup.admins.clone(),
        previous: None,
        institution_id: roster.body.institution_id.clone(),
        environment_id: roster.body.environment_id.clone(),
        genesis_hash: hash,
        committed_roster_hash: hash,
        now: setup.clock.now(),
        node_id: node_id(index),
        transport_key: SigningKey::from_bytes(seed),
        generation,
        build_hash,
        journal: None,
    };
    for (i, (signer, k)) in setup.signers.iter().zip(&keys.signers).enumerate() {
        let core = Arc::new(SignerCore::open(
            CoreConfig {
                node_id: node_id(i),
                roster: roster.clone(),
                previous_roster: None,
                admins: setup.admins.clone(),
                committed_roster_hash: hash,
                halt_state_path: dir.join(format!("halt-{i}")),
                minimum_halt_sequence: 0,
                audit: audit(format!("core-audit-{i}"), &k.audit)?,
            },
            signer.clone(),
            SigningKey::from_bytes(&k.participant),
            setup.clock.clone(),
        )?);
        let socket = dir.join(format!("core-{i}.sock"));
        // The install's process lock is held, so a socket here is left over
        // from a process that was killed.
        match std::fs::remove_file(&socket) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(failed("removing an old socket")(e)),
            _ => {}
        }
        let server = ipc::Server::bind(&socket, core)?;
        let stop = network.cores_stop.clone();
        network.threads.push(std::thread::spawn(move || {
            if let Err(e) = server.serve(&stop) {
                eprintln!("oic-local-stack: signer core {i} stopped: {e}");
            }
        }));
        let client = ipc::Client::new(socket);
        let status = client.status()?;
        configs.push((node_config(i, &k.transport, status.generation, status.build_hash), Some(client)));
    }
    let (generation, build_hash) = oic_node::unmeasured_identity(&roster, &node_id(count)).ok_or_else(|| OicError::internal("the gateway is not in the roster"))?;
    configs.push((node_config(count, &keys.gateway, generation, build_hash), None));
    let content = Arc::new(ContentStore::open(
        dir.join("content"),
        oic_at_rest::AtRestKey::from_bytes(keys.content),
        roster.clone(),
        node_id(count),
        audit("gateway-audit".into(), &keys.gateway_audit)?,
    )?);

    let (ready, receive) = mpsc::sync_channel(1);
    let (stop, stopped) = oneshot::channel();
    network.stop = Some(stop);
    let storage = dir.join("runtime");
    network.threads.push(std::thread::spawn(move || {
        runtime::Runner::new(runtime::Config::default().with_storage_directory(storage)).start(move |context| async move {
            let nodes = async {
                let (mut stops, mut senders, mut gateway) = (Vec::new(), Vec::new(), None);
                for (index, (config, core)) in configs.into_iter().enumerate() {
                    drop(listeners.remove(0));
                    let transport = Transport::start_loopback(context.child("node").with_attribute("index", index), config, PaddingProfile::Disabled)?;
                    senders.push(transport.sender());
                    let is_gateway = core.is_none();
                    let (bridge, handle) = Bridge::new(transport, 0, core, None);
                    let bridge = if is_gateway { bridge.with_content(content.clone())? } else { bridge };
                    let (stop, stopped) = oneshot::channel();
                    stops.push(stop);
                    tokio::spawn(async move {
                        if let Err(e) = bridge.run(stopped).await {
                            eprintln!("oic-local-stack: commonware node {index} stopped: {e}");
                        }
                    });
                    if is_gateway {
                        senders.pop();
                        gateway = Some(handle);
                    }
                }
                let gateway = gateway.ok_or_else(|| OicError::internal("no gateway node"))?;
                converge(&gateway, &senders).await?;
                Ok((gateway, stops))
            };
            match nodes.await {
                Err(e) => {
                    let _ = ready.send(Err(e));
                }
                Ok((gateway, stops)) => {
                    let _ = ready.send(Ok(gateway));
                    let _ = stopped.await;
                    drop(stops);
                }
            }
        });
    }));
    let started = Instant::now();
    let gateway = receive.recv().map_err(|_| OicError::internal("the commonware runtime stopped while starting"))??;
    println!("Commonware signer network ready: {count} signer nodes and a gateway on 127.0.0.1, {} s.", started.elapsed().as_secs());
    let endpoints = setup
        .signers
        .iter()
        .enumerate()
        .map(|(i, s)| Arc::new(RemoteSigner::new(s.identity().participant_id.clone(), s.generation(), gateway.signer(node_id(i)), PREPARE_TIMEOUT)) as Arc<dyn SignerEndpoint>)
        .collect();
    Ok((network, endpoints))
}

/// Wait until the gateway reaches every signer and every signer reaches every
/// other one. The probes ask for a session that does not exist, so they
/// change nothing.
async fn converge(gateway: &Gateway, signers: &[oic_node::SendHandle]) -> OicResult<()> {
    let deadline = Instant::now() + READY_BUDGET;
    let probe = |request_id| SessionControl::Status { request_id, session_id: SigningSessionId::unchecked("startup-no-session") };
    let retry = |e: OicError, link: String| {
        let waiting = matches!(e.code, ErrorCode::RosterMismatch | ErrorCode::AuthorityUnavailable | ErrorCode::Conflict);
        if waiting && Instant::now() < deadline {
            Ok(())
        } else {
            Err(OicError::new(ErrorCode::AuthorityUnavailable, format!("commonware link {link} did not come up: {e}")))
        }
    };
    for i in 0..signers.len() {
        loop {
            let client = gateway.signer(node_id(i));
            let control = probe(i as u64 + 1);
            let reply = tokio::task::spawn_blocking(move || client.request(control, None)).await.map_err(|e| OicError::internal(e.to_string()))?;
            match reply {
                Ok(_) => break,
                Err(e) => retry(e, format!("gateway to signer {i}"))?,
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    let frame = PeerFrameV1::encode_confidential(&probe(99), 0, FrameKind::Content, MAX_BODY_LEN).map_err(|_| OicError::internal("probe frame"))?;
    for (from, sender) in signers.iter().enumerate() {
        for to in (0..signers.len()).filter(|to| *to != from) {
            while let Err(e) = sender.send(&node_id(to), 20, frame.clone()).await {
                retry(e, format!("signer {from} to signer {to}"))?;
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
    Ok(())
}
