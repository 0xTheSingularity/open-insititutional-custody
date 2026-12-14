//! Real Commonware TCP -> private Unix IPC -> separate FROST core processes.
//! Fixture DKG is offline provisioning; its in-process signers are dropped
//! before any network reactor starts. No live signer/share is held by a bridge.
#[path = "../../coordinator/tests/common/mod.rs"]
mod common;

use common::*;
use commonware_runtime::{Runner as _, Supervisor as _, tokio as runtime};
use ed25519_dalek::{Signer as _, SigningKey, VerifyingKey};
use oic_adapter_api::ChainAdapter;
use oic_audit::{AuditLog, AuditLogConfig, FileAuditLog, verify_chain};
use oic_authorization_state::{IdempotencyKey, ManualClock, ReservationState};
use oic_policy_kernel::intent_hash;
use oic_canonical_encoding::{canonical_bytes, from_canonical_bytes, sha256};
use oic_crypto_provider::{
    CryptoProvider, KeygenCeremony, OneTimeStateRecord, PeerMessage, ProtocolStep, RootId, ShareSecret, UserKeyId, user_key_descriptor,
    user_participant_id,
};
use oic_crypto_provider_frost_ed25519::user_share::UserRegistration;
use oic_crypto_provider_frost_ed25519::{FrostEd25519Provider, PROTOCOL_VERSION, build_signing_package};
use oic_domain_types::*;
use oic_membership::{
    Activation, AdminTrust, AttestationRequirement, ChannelSpec, Committee, CommitteeKind, Node,
    PeerClass, Role, RosterBody, SignedRoster, TrustDomain, VerificationDecision, roster_hash,
    sign_attestation,
};
use oic_node::{Config, PaddingProfile, Transport};
use oic_one_time_state_ledger::{FileLedger, InMemoryLedger};
use oic_peer_wire::{AuthorityRequest, CeremonyOpen, CeremonyProcedure, FrameKind, MAX_BODY_LEN, MaterialRefs, PeerFrameV1, SessionControl, VerificationReply};
use oic_service_authority_rpc::{
    AuthorityEndpoint, AuthorityRpcClient, AuthorityRpcServer, LifecycleEndpoint,
};
use oic_service_coordinator::{
    InMemoryOperationStore, OperationStore, SignerEndpoint, SigningCoordinator,
};
use oic_service_signer_core::{
    CeremonyStatus, CoreConfig, SignerCore, ceremony_key_paths, ipc, remote::RemoteSigner,
};
use oic_service_signer_net::{
    AuthorityHandler, Bridge, Gateway, VerifierHandler,
    content::ContentStore,
    attest::{Attestor, NetworkAttestationGate, QuarantineStore},
};
use oic_signer::{
    FileGenerationStore, GenerationStore, PolicyVerifier, Signer, SignerEvent, SignerIdentity, SigningMaterials,
    TrustRoots,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::Write,
    net::TcpListener,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};
use tokio::sync::oneshot;

const GATEWAY: usize = 3;
const AUTHORITY: usize = 4;
const CORE_DIR: &str = "OIC_E2E_CORE_DIRECTORY";
/// The key the roster's `dkg-key` committee generates over the network.
const DKG_KEY: &str = "networked-dkg-key";

/// Node index of signer core `core`. Cores 0 to 2 are nodes 0 to 2, the
/// gateway and the authority stay nodes 3 and 4, and any further core runs
/// from node 5 on, so the three-core layout every other test uses is
/// unchanged when a test runs more cores.
fn signer_node(core: usize) -> usize {
    if core < GATEWAY { core } else { core + 2 }
}
/// The core a node index runs, or `None` for the gateway and the authority.
fn signer_core(node: usize) -> Option<usize> {
    match node {
        GATEWAY | AUTHORITY => None,
        n if n < GATEWAY => Some(n),
        n => Some(n - 2),
    }
}

fn node_id(index: usize) -> NodeId {
    NodeId::unchecked(format!("node-{index}"))
}
fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}
fn public(seed: u8) -> PublicKey {
    PublicKey {
        scheme: SchemeId::Ed25519Pure,
        bytes: key(seed).verifying_key().to_bytes().to_vec().into(),
    }
}
fn private_write(path: &Path, bytes: &[u8]) {
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
}

// Public, out-of-band trust configuration. It contains no signing key; the
// admin keys and quorum travel in the admin-signed `roster`, the D1
// authority key and approvers in the admin-signed `trust` configuration.
#[derive(Clone, Serialize, Deserialize)]
struct PublicRoots {
    roster: oic_signer::AdminRoster,
    trust: oic_signer::SignerTrustConfig,
    /// Enrolled asset, wallet, and vault hashes, in that order.
    materials: Option<MaterialEnrollment>,
    skew: u64,
}
impl From<TrustRoots> for PublicRoots {
    fn from(roots: TrustRoots) -> Self {
        Self { roster: roots.admin_roster, trust: roots.trust_config, materials: roots.enrolled_materials, skew: roots.max_clock_skew_seconds }
    }
}
impl PublicRoots {
    fn into_roots(self) -> TrustRoots {
        TrustRoots { admin_roster: self.roster, trust_config: self.trust, enrolled_materials: self.materials, max_clock_skew_seconds: self.skew }
    }
}

#[derive(Serialize, Deserialize)]
struct ChildFixture {
    index: usize,
    roster: SignedRoster,
    admins: (u16, BTreeMap<CredentialId, PublicKey>),
    /// The key whose share `sealed` holds (for a user-share run, the network key).
    key: KeyDescriptor,
    sealed: Bytes,
    roots: PublicRoots,
    /// A super wallet user registered under `key`: the core seals its
    /// per-user state, sets its identity key and loads the user key.
    user: Option<UserRegistration>,
    /// A threshold ECDSA (cggmp24) super wallet user enrolled under `key`:
    /// the core runs the cggmp24 provider and the EVM adapter instead.
    ecdsa_user: Option<EcdsaCoreUser>,
    /// The chain adapter the core's signer verifies envelopes with
    /// ([`core_adapter`]); its provider follows `key`'s backend and scheme.
    adapter: AdapterId,
}

/// The adapter a child core runs for `id`: Solana, EVM, Bitcoin or XRPL.
fn core_adapter(id: &AdapterId) -> Arc<dyn ChainAdapter> {
    let adapters: [Arc<dyn ChainAdapter>; 4] = [
        Arc::new(oic_adapter_solana::SolanaAdapter),
        Arc::new(oic_adapter_evm::EvmAdapter),
        Arc::new(oic_adapter_bitcoin::BitcoinAdapter),
        Arc::new(oic_adapter_xrpl::XrplAdapter),
    ];
    adapters.into_iter().find(|a| a.manifest().adapter_id == *id).unwrap_or_else(|| panic!("no child core adapter {id}"))
}

/// One core's enrolled cggmp24 super wallet user: the user's root, the
/// user's identity public key, and this core's sealed per-user state file
/// (view, addend and aux info) written by the offline enrollment.
#[derive(Clone, Serialize, Deserialize)]
struct EcdsaCoreUser {
    root_id: RootId,
    user_identity: Bytes,
    state: Bytes,
}

/// Seed of signer `index`'s identity key (co-sign attestations).
fn identity_seed(index: usize) -> [u8; 32] {
    [0x70 + index as u8; 32]
}

#[derive(Serialize, Deserialize)]
struct Report {
    pid: u32,
    events: Vec<SignerEvent>,
    audit: Vec<AuditEvent>,
    ledger_sequence: u64,
    records: Vec<OneTimeStateRecord>,
}

/// This test is the private child entrypoint, not an alternative signer stub.
#[test]
#[ignore = "spawned by the real-process integration tests with a private fixture directory"]
fn signer_core_process() {
    let dir = PathBuf::from(std::env::var_os(CORE_DIR).expect("private core directory"));
    assert_eq!(fs::metadata(&dir).unwrap().permissions().mode() & 0o077, 0);
    assert_eq!(
        fs::metadata(dir.join("fixture"))
            .unwrap()
            .permissions()
            .mode()
            & 0o077,
        0
    );
    let fixture: ChildFixture =
        from_canonical_bytes(&fs::read(dir.join("fixture")).unwrap()).unwrap();
    let clock = Arc::new(ManualClock::new(NOW)); // Local core clock, never gateway time.
    if let Some(user) = fixture.ecdsa_user.clone() {
        return ecdsa_core_process(dir, user, fixture, clock);
    }
    match fixture.key.backend_id.as_str() {
        oic_crypto_provider_cggmp24_secp256k1::BACKEND_ID => return cggmp24_core_process(dir, fixture, clock),
        oic_crypto_provider_frost_secp256k1_tr::BACKEND_ID => return taproot_core_process(dir, fixture, clock),
        _ => {}
    }
    let mut provider = FrostEd25519Provider::with_os_rng(
        pid(fixture.index as u8 + 1),
        [0x50 + fixture.index as u8; 32],
    )
    .unwrap();
    if fixture.user.is_some() {
        let marks = dir.join("marks");
        fs::create_dir_all(&marks).unwrap();
        provider = provider
            .with_user_state(
                dir.join("user-state"),
                oic_at_rest::AtRestKey::from_bytes([0x33; 32]),
                Arc::new(oic_one_time_state_ledger::FileHighWater::new(marks.join("user-state.hwm"))),
            )
            .unwrap();
    }
    let provider = Arc::new(provider);
    let keys = dir.join("keys");
    fs::create_dir(&keys).unwrap();
    fs::set_permissions(&keys, fs::Permissions::from_mode(0o700)).unwrap();
    let ledger = Arc::new(FileLedger::open(dir.join("ledger"), Some(0)).unwrap());
    let events = Arc::new(Mutex::new(Vec::new()));
    let sink = events.clone();
    let adapter = core_adapter(&fixture.adapter);
    let signer = Arc::new(
        Signer::open(
            SignerIdentity {
                participant_id: pid(fixture.index as u8 + 1),
                institution_id: inst(),
                environment_id: env_id(),
            },
            fixture.roots.clone().into_roots(),
            BTreeMap::from([(adapter.manifest().adapter_id, adapter)]),
            provider.clone(),
            ledger.clone(),
            Arc::new(FileGenerationStore::new(dir.join("generation"))),
        )
        .unwrap()
        .with_event_sink(Arc::new(move |event| sink.lock().unwrap().push(event))),
    );
    signer.load_key(&fixture.key, &fixture.sealed).unwrap();
    // Every core signs its signature share with its identity key and checks
    // its peers' (gap 0001-15, item 4b), as the user-share cores always did.
    provider.set_identity_key(identity_seed(fixture.index));
    for peer in 0..fixture.key.participants.len() {
        if peer != fixture.index {
            let public = SigningKey::from_bytes(&identity_seed(peer)).verifying_key().to_bytes();
            provider.set_peer_identity(&pid(peer as u8 + 1), public).unwrap();
        }
    }
    if let Some(registration) = &fixture.user {
        // Per-user state sealed at rest and fenced by a mark kept apart
        // from it; the registration is applied once and reloaded after.
        if provider.user_view(&fixture.key.key_id, &registration.root_id).is_err() {
            provider.register_user(&fixture.key.key_id, registration).unwrap();
        }
        signer.load_user_key(&fixture.key.key_id, &UserKeyId::new(registration.root_id, SchemeId::Ed25519Pure)).unwrap();
    }
    serve_core(&dir, fixture, signer, clock, ledger, events, |core| core.with_ceremonies(provider, keys).unwrap());
}

/// The rest of a child core: its audit journal, `SignerCore`, IPC server,
/// stop watcher and exit report. `extend` adds backend-specific capabilities.
fn serve_core(
    dir: &Path,
    fixture: ChildFixture,
    signer: Arc<Signer>,
    clock: Arc<ManualClock>,
    ledger: Arc<FileLedger>,
    events: Arc<Mutex<Vec<SignerEvent>>>,
    extend: impl FnOnce(SignerCore) -> SignerCore,
) {
    let audit = Arc::new(
        FileAuditLog::open(
            dir.join("audit"),
            Some(0),
            AuditLogConfig::new(
                KeyId::unchecked(format!("core-audit-{}", fixture.index)),
                key(200 + fixture.index as u8),
                clock.clone(),
            ),
        )
        .unwrap(),
    );
    let core = Arc::new(extend(
        SignerCore::open(
            CoreConfig {
                node_id: node_id(signer_node(fixture.index)),
                committed_roster_hash: roster_hash(&fixture.roster.body).unwrap(),
                roster: fixture.roster,
                previous_roster: None,
                admins: AdminTrust {
                    threshold: fixture.admins.0,
                    credentials: fixture.admins.1,
                },
                halt_state_path: dir.join("halt"),
                minimum_halt_sequence: 0,
                audit: audit.clone(),
            },
            signer,
            key(80 + fixture.index as u8),
            clock,
        )
        .unwrap(),
    ));
    for name in ["ledger", "generation", "audit"] {
        fs::set_permissions(dir.join(name), fs::Permissions::from_mode(0o600)).unwrap();
    }
    let server = ipc::Server::bind(dir.join("core.sock"), core).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    let stop_path = dir.join("stop");
    let watcher = thread::spawn(move || {
        while !stop_path.exists() {
            thread::sleep(Duration::from_millis(10));
        }
        flag.store(true, Ordering::Release);
    });
    // The parent reads `ready` as soon as it exists, so it must appear with
    // its content: write a temporary file, then rename it into place.
    private_write(&dir.join("ready.tmp"), &std::process::id().to_be_bytes());
    fs::rename(dir.join("ready.tmp"), dir.join("ready")).unwrap();
    server.serve(&stop).unwrap();
    watcher.join().unwrap();
    private_write(
        &dir.join("report"),
        &canonical_bytes(&Report {
            pid: std::process::id(),
            events: events.lock().unwrap().clone(),
            audit: audit.events_since(0, 1024).unwrap(),
            ledger_sequence: ledger.sequence(),
            records: ledger.snapshot(),
        })
        .unwrap(),
    );
}

/// A child core for a cggmp24 super wallet user: its per-user state sealed
/// at rest from the enrollment's file, its identity key, every other party's
/// identity pinned, the network key share and the user key loaded.
fn ecdsa_core_process(dir: PathBuf, user: EcdsaCoreUser, fixture: ChildFixture, clock: Arc<ManualClock>) {
    use oic_crypto_provider_cggmp24_secp256k1::Cggmp24Secp256k1Provider;
    let index = fixture.index;
    let marks = dir.join("marks");
    fs::create_dir_all(&marks).unwrap();
    private_write(&dir.join("user-state"), user.state.as_slice());
    let provider = Cggmp24Secp256k1Provider::with_os_rng(pid(index as u8 + 1), ecdsa_provider_seed(index))
        .with_user_state(
            dir.join("user-state"),
            oic_at_rest::AtRestKey::from_bytes([0x33; 32]),
            Arc::new(oic_one_time_state_ledger::FileHighWater::new(marks.join("user-state.hwm"))),
        )
        .unwrap();
    provider.set_identity_key(identity_seed(index));
    for peer in (0..fixture.key.participants.len()).filter(|peer| *peer != index) {
        provider.set_peer_identity(&pid(peer as u8 + 1), SigningKey::from_bytes(&identity_seed(peer)).verifying_key().to_bytes()).unwrap();
    }
    provider.set_peer_identity(&user_participant_id(&user.root_id), user.user_identity.as_slice().try_into().unwrap()).unwrap();
    let ledger = Arc::new(FileLedger::open(dir.join("ledger"), Some(0)).unwrap());
    let events = Arc::new(Mutex::new(Vec::new()));
    let sink = events.clone();
    let adapter: Arc<dyn ChainAdapter> = Arc::new(oic_adapter_evm::EvmAdapter);
    let signer = Arc::new(
        Signer::open(
            SignerIdentity { participant_id: pid(index as u8 + 1), institution_id: inst(), environment_id: env_id() },
            fixture.roots.clone().into_roots(),
            BTreeMap::from([(adapter.manifest().adapter_id, adapter)]),
            Arc::new(provider),
            ledger.clone(),
            Arc::new(FileGenerationStore::new(dir.join("generation"))),
        )
        .unwrap()
        .with_event_sink(Arc::new(move |event| sink.lock().unwrap().push(event))),
    );
    signer.load_key(&fixture.key, &fixture.sealed).unwrap();
    signer.load_user_key(&fixture.key.key_id, &UserKeyId::new(user.root_id.clone(), SchemeId::EcdsaSecp256k1Keccak256Prehashed)).unwrap();
    serve_core(&dir, fixture, signer, clock, ledger, events, |core| core);
}

/// A child core for a validator-only cggmp24 network key of any of the
/// backend's schemes (`EcdsaSecp256k1Sha256dPrehashed` for Bitcoin P2WPKH):
/// identity keys set and pinned, the share loaded. Its rounds travel
/// core-to-core on `mpc.sign`.
fn cggmp24_core_process(dir: PathBuf, fixture: ChildFixture, clock: Arc<ManualClock>) {
    use oic_crypto_provider_cggmp24_secp256k1::Cggmp24Secp256k1Provider;
    let index = fixture.index;
    let provider = Cggmp24Secp256k1Provider::for_scheme(fixture.key.scheme, pid(index as u8 + 1), ecdsa_provider_seed(index), Box::new(rand::rngs::OsRng)).unwrap();
    provider.set_identity_key(identity_seed(index));
    for peer in (0..fixture.key.participants.len()).filter(|peer| *peer != index) {
        provider.set_peer_identity(&pid(peer as u8 + 1), SigningKey::from_bytes(&identity_seed(peer)).verifying_key().to_bytes()).unwrap();
    }
    serve_signer(dir, fixture, clock, Arc::new(provider));
}

/// A child core for a FROST BIP-340 Taproot network key
/// (`frost-secp256k1-tr`): identity keys set and pinned, the share loaded.
fn taproot_core_process(dir: PathBuf, fixture: ChildFixture, clock: Arc<ManualClock>) {
    let index = fixture.index;
    let provider = oic_crypto_provider_frost_secp256k1_tr::FrostTaprootProvider::new(pid(index as u8 + 1), taproot_provider_seed(index), Box::new(rand::rngs::OsRng)).unwrap();
    provider.set_identity_key(identity_seed(index));
    for peer in (0..fixture.key.participants.len()).filter(|peer| *peer != index) {
        provider.set_peer_identity(&pid(peer as u8 + 1), SigningKey::from_bytes(&identity_seed(peer)).verifying_key().to_bytes()).unwrap();
    }
    serve_signer(dir, fixture, clock, Arc::new(provider));
}

/// Open the signer of a validator-only child core over `provider`, with
/// the fixture's adapter, load its share and serve it.
fn serve_signer(dir: PathBuf, fixture: ChildFixture, clock: Arc<ManualClock>, provider: Arc<dyn CryptoProvider>) {
    let ledger = Arc::new(FileLedger::open(dir.join("ledger"), Some(0)).unwrap());
    let events = Arc::new(Mutex::new(Vec::new()));
    let sink = events.clone();
    let adapter = core_adapter(&fixture.adapter);
    let signer = Arc::new(
        Signer::open(
            SignerIdentity { participant_id: pid(fixture.index as u8 + 1), institution_id: inst(), environment_id: env_id() },
            fixture.roots.clone().into_roots(),
            BTreeMap::from([(adapter.manifest().adapter_id, adapter)]),
            provider,
            ledger.clone(),
            Arc::new(FileGenerationStore::new(dir.join("generation"))),
        )
        .unwrap()
        .with_event_sink(Arc::new(move |event| sink.lock().unwrap().push(event))),
    );
    signer.load_key(&fixture.key, &fixture.sealed).unwrap();
    serve_core(&dir, fixture, signer, clock, ledger, events, |core| core);
}

/// Seed of Taproot validator `index`'s provider (it derives the key that
/// seals the validator's network key share).
fn taproot_provider_seed(index: usize) -> [u8; 32] {
    [0x90 + index as u8; 32]
}

/// Seed of cggmp24 validator `index`'s provider (it derives the key that
/// seals the validator's network key share).
fn ecdsa_provider_seed(index: usize) -> [u8; 32] {
    [0x61 + index as u8; 32]
}

struct CoreProcess {
    dir: PathBuf,
    child: Option<Child>,
    pid: u32,
}
impl CoreProcess {
    fn start(dir: PathBuf, fixture: ChildFixture) -> Self {
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        private_write(&dir.join("fixture"), &canonical_bytes(&fixture).unwrap());
        let output = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(dir.join("child.log"))
            .unwrap();
        let child = Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "signer_core_process", "--nocapture"])
            .env(CORE_DIR, &dir)
            .stdout(Stdio::from(output.try_clone().unwrap()))
            .stderr(Stdio::from(output))
            .spawn()
            .unwrap();
        let pid = child.id();
        let mut process = Self {
            dir,
            child: Some(child),
            pid,
        };
        let start = Instant::now();
        while !process.dir.join("ready").exists() {
            if let Some(status) = process.child.as_mut().unwrap().try_wait().unwrap() {
                panic!("core exited {status}: {}", process.log());
            }
            assert!(
                start.elapsed() < Duration::from_secs(20),
                "core startup deadline: {}",
                process.log()
            );
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            fs::read(process.dir.join("ready")).unwrap(),
            pid.to_be_bytes()
        );
        assert_ne!(pid, std::process::id());
        process
    }
    fn log(&self) -> String {
        fs::read_to_string(self.dir.join("child.log")).unwrap_or_default()
    }
    fn client(&self) -> ipc::Client {
        ipc::Client::new(self.dir.join("core.sock"))
    }
    fn finish(&mut self) -> Report {
        let _ = fs::write(self.dir.join("stop"), []);
        let start = Instant::now();
        loop {
            if let Some(status) = self.child.as_mut().unwrap().try_wait().unwrap() {
                assert!(status.success(), "core failed {status}: {}", self.log());
                break;
            }
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "core shutdown deadline: {}",
                self.log()
            );
            thread::sleep(Duration::from_millis(10));
        }
        self.child.take();
        let report: Report =
            from_canonical_bytes(&fs::read(self.dir.join("report")).unwrap()).unwrap();
        assert_eq!(report.pid, self.pid);
        report
    }
}
impl Drop for CoreProcess {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = fs::write(self.dir.join("stop"), []);
            for _ in 0..300 {
                if child.try_wait().ok().flatten().is_some() {
                    return;
                }
                thread::sleep(Duration::from_millis(10));
            }
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Fault {
    None,
    DropSignerControl,
    DropReleaseReply,
    /// Verifier node-2 signs `Deny` for inputs its kernel allows (N22).
    LyingVerifier,
}

/// The roster of `signers` signer cores (see [`signer_node`]), the gateway
/// and the authority.
fn roster(world: &World, chain: &Chain, signers: usize) -> (SignedRoster, AdminTrust, Vec<TcpListener>) {
    let listeners: Vec<_> = (0..signers + 2)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let nodes = (0..signers + 2)
        .map(|i| Node {
            node_id: node_id(i),
            domain_id: TrustDomainId::unchecked(format!("domain-{i}")),
            roles: vec![if signer_core(i).is_some() {
                Role::Signer
            } else if i == GATEWAY {
                Role::Gateway
            } else {
                Role::Authority
            }],
            transport_key: public(120 + i as u8),
            consensus_key: None,
            attestation_key: signer_core(i).is_some().then(|| public(140 + i as u8)),
            address: listeners[i].local_addr().unwrap(),
            peer_class: PeerClass::Primary,
            participant_keys: match signer_core(i) {
                Some(core) => BTreeMap::from([(pid(core as u8 + 1), public(80 + core as u8))]),
                None => BTreeMap::new(),
            },
            required_attestation: None,
            approved_build_hashes: if signer_core(i).is_some() {
                vec![chain.adapter.manifest().verifier_build_hash]
            } else {
                vec![]
            },
            signer_instance_generation: Epoch(1),
        })
        .collect::<Vec<_>>();
    let all = vec![Role::Gateway, Role::Signer, Role::Authority];
    let acl = |channel, sender_roles, receiver_roles| ChannelSpec {
        channel,
        sender_roles,
        receiver_roles,
        max_message_size: 65536,
        quota: 100,
    };
    let body = RosterBody {
        institution_id: inst(),
        environment_id: env_id(),
        roster_epoch: 0,
        previous_roster_hash: Hash32::ZERO,
        genesis_hash: Hash32::ZERO,
        commonware_release: oic_membership::COMMONWARE_RELEASE.into(),
        wire_version: oic_membership::WIRE_VERSION,
        trust_domains: nodes
            .iter()
            .map(|n| TrustDomain {
                domain_id: n.domain_id.clone(),
                administrators: vec![world.admins[0].0.clone()],
                failure_domain_notes: "Independent IAM, hardware, operators, recovery".into(),
            })
            .collect(),
        nodes,
        committees: vec![
            Committee {
                committee_id: CommitteeId::unchecked("chain-key"),
                kind: CommitteeKind::Key {
                    key_id: oic_crypto_provider::user_key_network(&chain.key).unwrap_or_else(|| chain.key.key_id.clone()),
                    key_epoch: chain.key.key_epoch,
                    participants: chain.key.participants.clone(),
                    backend: chain.nodes[0].signer.backend().clone(),
                },
                members: (0..signers).map(|core| node_id(signer_node(core))).collect(),
                threshold: chain.key.threshold,
            },
            Committee {
                committee_id: CommitteeId::unchecked("verifiers"),
                kind: CommitteeKind::Verification,
                members: (0..3).map(node_id).collect(),
                threshold: 2,
            },
            Committee {
                committee_id: CommitteeId::unchecked("dkg-key"),
                kind: CommitteeKind::Key {
                    key_id: KeyId::unchecked(DKG_KEY),
                    key_epoch: Epoch(1),
                    participants: (1..=3).map(pid).collect(),
                    backend: chain.nodes[0].signer.backend().clone(),
                },
                members: (0..3).map(node_id).collect(),
                threshold: 2,
            },
            Committee {
                committee_id: CommitteeId::unchecked("authority"),
                kind: CommitteeKind::AuthorityD1,
                members: vec![node_id(AUTHORITY)],
                threshold: 1,
            },
        ],
        channel_acl: vec![
            acl(0, all.clone(), all),
            acl(
                10,
                vec![Role::Gateway, Role::Signer],
                vec![Role::Gateway, Role::Signer],
            ),
            acl(11, vec![Role::Signer], vec![Role::Gateway]),
            acl(
                12,
                vec![Role::Gateway, Role::Authority],
                vec![Role::Gateway, Role::Authority],
            ),
            acl(20, vec![Role::Signer], vec![Role::Signer]),
            acl(21, vec![Role::Signer], vec![Role::Signer]),
        ],
        tolerated_domain_compromises: 1,
        activation: Activation {
            not_before: now(),
            authority_commit_reference: None,
        },
    };
    let hash = roster_hash(&body).unwrap();
    let signatures = world.admins[..2]
        .iter()
        .map(|(id, key)| CredentialSignature {
            credential_id: id.clone(),
            signature: SignatureBytes {
                scheme: SchemeId::Ed25519Pure,
                bytes: key.sign(hash.as_ref()).to_bytes().to_vec().into(),
            },
        })
        .collect();
    let admins = AdminTrust {
        threshold: 2,
        credentials: world
            .admins
            .iter()
            .map(|(id, key)| {
                (
                    id.clone(),
                    PublicKey {
                        scheme: SchemeId::Ed25519Pure,
                        bytes: key.verifying_key().to_bytes().to_vec().into(),
                    },
                )
            })
            .collect(),
    };
    (SignedRoster { body, signatures }, admins, listeners)
}

/// The verifier on signer node `index`: the signer's own checks under its
/// roster attestation key, run in the node's network process.
fn verifier(
    world: &World,
    roster: &SignedRoster,
    roots: &TrustRoots,
    chain: &Chain,
    index: usize,
    fault: Fault,
) -> VerifierHandler {
    let adapters = BTreeMap::from([(chain.adapter.manifest().adapter_id, chain.adapter.clone())]);
    let policy = PolicyVerifier::new(inst(), env_id(), roots.clone(), adapters).unwrap();
    let attestor = Attestor::new(
        roster.clone(),
        node_id(index),
        policy,
        key(140 + index as u8),
        world.clock.clone(),
        600,
    )
    .unwrap()
    .handler();
    if !(index == 2 && fault == Fault::LyingVerifier) {
        return attestor;
    }
    // A compromised or buggy build: a genuine, roster-keyed attestation whose
    // decision differs from what the kernel decided for the same inputs.
    Arc::new(move |from: &NodeId, frame: &[u8]| {
        let mut reply = VerificationReply::decode(&attestor(from, frame)?, 0, MAX_BODY_LEN).unwrap();
        if let Ok(attestation) = &mut reply.result {
            let mut body = attestation.body.clone();
            body.decision = VerificationDecision::Deny;
            *attestation = sign_attestation(&key(142), body).unwrap();
        }
        Ok(reply.encode(0, MAX_BODY_LEN).unwrap())
    })
}

struct Network {
    gateway: Gateway,
    sender: oic_node::SendHandle,
    authority_sender: oic_node::SendHandle,
    signer_senders: Vec<oic_node::SendHandle>,
    stats: Vec<oic_node::StatsReader>,
    runtime: tokio::runtime::Handle,
    /// Node indices of the signer cores, in core order.
    signer_nodes: Vec<usize>,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<thread::JoinHandle<()>>,
}
impl Network {
    #[allow(clippy::too_many_arguments)]
    fn start(
        world: &World,
        roster: SignedRoster,
        admins: AdminTrust,
        placeholders: Vec<TcpListener>,
        clients: BTreeMap<usize, ipc::Client>,
        content: Arc<ContentStore>,
        verifiers: Vec<VerifierHandler>,
        fault: Fault,
        calls: Arc<Mutex<Vec<&'static str>>>,
    ) -> Self {
        let authority = world.authority.clone();
        let signer_nodes: Vec<usize> = clients.keys().copied().collect();
        let (ready, receive) = mpsc::sync_channel(1);
        let (stop, stopped) = oneshot::channel();
        let thread = thread::spawn(move || {
            let config = runtime::Config::default();
            let storage = config.storage_directory().to_owned();
            runtime::Runner::new(config).start(move |context| async move {
                let mut tasks = Vec::new();
                let mut stops = Vec::new();
                let mut signer_senders = Vec::new();
                let mut gateway_parts = None;
                let measured: Vec<(Epoch, Hash32)> = (0..placeholders.len())
                    .map(|index| match clients.get(&index) {
                        Some(core) => {
                            let status = core.status().unwrap();
                            (status.generation, status.build_hash)
                        }
                        None => oic_node::unmeasured_identity(&roster, &node_id(index)).unwrap(),
                    })
                    .collect();
                let mut stats = Vec::new();
                for (index, placeholder) in placeholders.into_iter().enumerate() {
                    let hash = roster_hash(&roster.body).unwrap();
                    // `roster` reserved this port. Hold it until just before
                    // this transport binds, so the remaining window is the
                    // listener actor's spawn latency, not the seconds the
                    // signer children take to start. Commonware owns the bind
                    // and does not set SO_REUSEPORT, so the test cannot close
                    // that window completely.
                    drop(placeholder);
                    let transport = Transport::start_loopback(
                        context.child("node").with_attribute("index", index),
                        Config {
                            roster: roster.clone(),
                            admins: admins.clone(),
                            previous: None,
                            institution_id: inst(),
                            environment_id: env_id(),
                            genesis_hash: hash,
                            committed_roster_hash: hash,
                            now: now(),
                            node_id: node_id(index),
                            transport_key: key(120 + index as u8),
                            // Signer net processes advertise what their own
                            // signer-core measured (RFC 0003 §7, §13.3 Hello).
                            generation: measured[index].0,
                            build_hash: measured[index].1,
                            journal: None,
                        },
                        PaddingProfile::Disabled,
                    )
                    .unwrap();
                    let send = transport.sender();
                    stats.push(transport.stats_reader());
                    if signer_core(index).is_some() {
                        signer_senders.push(send.clone());
                    }
                    let handler = if index == AUTHORITY {
                        let authority = authority.clone();
                        let roster = roster.clone();
                        let calls = calls.clone();
                        Some(Arc::new(move |from: &NodeId, frame: &[u8]| {
                            let request = AuthorityRequest::decode(frame, 0, MAX_BODY_LEN).ok();
                            let kind = match request {
                                Some(AuthorityRequest::Reserve { .. }) => Some("reserve"),
                                Some(AuthorityRequest::Release { .. }) => Some("release"),
                                Some(AuthorityRequest::AbortBeforeIssuance { .. }) => Some("abort"),
                                Some(AuthorityRequest::RecordSignature { .. }) => Some("record_signature"),
                                Some(AuthorityRequest::RegisterIntent { .. }) => Some("register"),
                                Some(AuthorityRequest::Observe { .. }) => Some("observe"),
                                Some(_) | None => None,
                            };
                            if let Some(kind) = kind {
                                calls.lock().unwrap().push(kind);
                            }
                            let result = AuthorityRpcServer::new(
                                authority.as_ref(),
                                &roster,
                                &node_id(AUTHORITY),
                            )?
                            .handle(from, frame)?;
                            // The real authority has committed. Suppress only its
                            // response, so Gateway must exercise its RPC timeout.
                            if kind == Some("release") && fault == Fault::DropReleaseReply {
                                return Err(OicError::new(
                                    ErrorCode::AuthorityUnavailable,
                                    "injected lost release reply",
                                ));
                            }
                            Ok(result)
                        }) as AuthorityHandler)
                    } else {
                        None
                    };
                    // Deliberately discard this node's controls in one case.
                    // Its socket/roster remain live; its child still owns the key.
                    let core = clients
                        .get(&index)
                        .filter(|_| !(index == 1 && fault == Fault::DropSignerControl))
                        .cloned();
                    let (bridge, gateway) = Bridge::new(transport, 0, core, handler);
                    // The gateway serves signing materials by hash from its sealed store.
                    let bridge = if index == GATEWAY { bridge.with_content(content.clone()).unwrap() } else { bridge };
                    let bridge = match verifiers.get(index) {
                        Some(verifier) => bridge.with_verifier(verifier.clone()),
                        None => bridge,
                    };
                    let (stop, stopped) = oneshot::channel();
                    stops.push(stop);
                    tasks.push(tokio::spawn(bridge.run(stopped)));
                    if index == GATEWAY {
                        gateway_parts = Some((gateway, send));
                    } else if index == AUTHORITY {
                        let (gateway, gateway_sender) = gateway_parts.take().unwrap();
                        ready
                            .send((
                                gateway,
                                gateway_sender,
                                send,
                                std::mem::take(&mut signer_senders),
                                std::mem::take(&mut stats),
                                tokio::runtime::Handle::current(),
                            ))
                            .unwrap();
                    }
                }
                let _ = stopped.await;
                for stop in stops {
                    let _ = stop.send(());
                }
                for task in tasks {
                    task.await.unwrap().unwrap();
                }
            });
            fs::remove_dir_all(storage).unwrap();
        });
        let (gateway, sender, authority_sender, signer_senders, stats, runtime) =
            receive.recv_timeout(Duration::from_secs(20)).unwrap();
        Self {
            gateway,
            sender,
            authority_sender,
            signer_senders,
            stats,
            runtime,
            signer_nodes,
            stop: Some(stop),
            thread: Some(thread),
        }
    }
    fn ready(&self, fault: Fault) {
        // The all-loopback startup profile shortens only connection cooldown;
        // the one-handshake-per-IP/five-seconds quota remains. Allow multiple
        // attempts without changing admission checks or the mutation RPC deadline.
        let started = Instant::now();
        let deadline = started + Duration::from_secs(300);
        for &index in &self.signer_nodes {
            let client = self.gateway.signer(node_id(index));
            loop {
                let result = client.request(SessionControl::Status {
                    request_id: 90_000 + index as u64,
                    session_id: SigningSessionId::unchecked("startup-no-session"),
                }, None);
                match result {
                    Ok(reply) => {
                        assert_eq!(reply.result.unwrap_err().code, ErrorCode::NotFound);
                        break;
                    }
                    Err(e)
                        if index == 1
                            && fault == Fault::DropSignerControl
                            && e.code == ErrorCode::AuthorityUnavailable =>
                    {
                        break;
                    }
                    Err(e)
                        if matches!(
                            e.code,
                            ErrorCode::RosterMismatch
                                | ErrorCode::AuthorityUnavailable
                                | ErrorCode::Conflict
                        ) =>
                    {
                        assert!(
                            Instant::now() < deadline,
                            "signer {index} convergence deadline; last error: {e}"
                        );
                    }
                    Err(e) => panic!("read-only startup probe: {e}"),
                }
                thread::sleep(Duration::from_millis(100));
            }
        }
        // Authority RPC and signer peer links have no read-only query. Status
        // cannot decode as AuthorityRequest or SignedPeerMessage, and the
        // gateway has no pending reply or authority handler for it, so these
        // probes cannot mutate any boundary. A probe proves only its sender's
        // view, and a receiver drops data from a peer it has not converged, so
        // check the authority link and the selected signer pair from both ends.
        let probe = PeerFrameV1::encode_confidential(
            &SessionControl::Status {
                request_id: 99_000,
                session_id: SigningSessionId::unchecked("startup-no-session"),
            },
            0,
            FrameKind::Content,
            MAX_BODY_LEN,
        )
        .unwrap();
        for (sender, recipient, channel) in [
            (&self.sender, AUTHORITY, 12),
            (&self.authority_sender, GATEWAY, 12),
            (&self.signer_senders[0], 1, 20),
            (&self.signer_senders[1], 0, 20),
        ] {
            loop {
                match self.runtime.block_on(sender.send(
                    &node_id(recipient),
                    channel,
                    probe.clone(),
                )) {
                    Ok(()) => break,
                    Err(e) if matches!(e.code, ErrorCode::RosterMismatch | ErrorCode::Conflict) => {
                        assert!(
                            Instant::now() < deadline,
                            "node {recipient}, channel {channel} convergence deadline; last error: {e}"
                        );
                    }
                    Err(e) => panic!("nonmutating convergence probe: {e}"),
                }
                thread::sleep(Duration::from_millis(100));
            }
        }
        println!("network readiness: {}ms", started.elapsed().as_millis());
    }
    fn shutdown(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(thread) = self.thread.take() {
            thread.join().unwrap();
        }
    }
}
impl Drop for Network {
    fn drop(&mut self) {
        self.shutdown();
    }
}

struct Harness {
    network: Network,
    cores: Vec<CoreProcess>,
    calls: Arc<Mutex<Vec<&'static str>>>,
    roster: SignedRoster,
    _dir: tempfile::TempDir,
}
impl Harness {
    fn start(
        world: &World,
        sol: &mut SolChain,
        sealed: Vec<(ParticipantId, Bytes)>,
        fault: Fault,
    ) -> Self {
        let network = sol.chain.key.clone();
        Self::start_with(world, &mut sol.chain, sealed, fault, network, None, None)
    }
    /// `network` is the key the cores hold shares of; for a user-share run
    /// `chain.key` is the user key under it and `user` its FROST
    /// registration, or `ecdsa` each core's enrolled cggmp24 user (in core
    /// order).
    fn start_with(
        world: &World,
        chain: &mut Chain,
        sealed: Vec<(ParticipantId, Bytes)>,
        fault: Fault,
        network: KeyDescriptor,
        user: Option<UserRegistration>,
        ecdsa: Option<Vec<EcdsaCoreUser>>,
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let (roster, admins, placeholders) = roster(world, chain, sealed.len());
        let mut roots = world.trust_roots(vec![chain.profile.clone()]);
        // The genesis trust accepts the EVM and Solana verifier builds; a
        // Bitcoin or XRPL chain adds its own, as its local signers did.
        let build = chain.adapter.manifest().verifier_build_hash;
        if !roots.trust_config.accepted_verifier_builds.get(&chain.profile.adapter_id).is_some_and(|b| b.contains(&build)) {
            world.resign_trust(&mut roots, |t| {
                t.accepted_verifier_builds.insert(chain.profile.adapter_id.clone(), [build].into());
            });
        }
        roots.enrolled_materials = Some(world.enroll(&chain.asset, &chain.wallet, &chain.key, &chain.destination));
        chain.nodes.clear(); // No live participant provider in the network process.
        let cores = sealed
            .into_iter()
            .enumerate()
            .map(|(index, (participant, sealed))| {
                assert_eq!(participant, pid(index as u8 + 1));
                CoreProcess::start(
                    dir.path().join(format!("core-{index}")),
                    ChildFixture {
                        index,
                        roster: roster.clone(),
                        admins: (admins.threshold, admins.credentials.clone()),
                        key: network.clone(),
                        sealed,
                        roots: PublicRoots::from(roots.clone()),
                        user: user.clone(),
                        ecdsa_user: ecdsa.as_ref().map(|users| users[index].clone()),
                        adapter: chain.adapter.manifest().adapter_id,
                    },
                )
            })
            .collect::<Vec<_>>();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let gateway_journal = Arc::new(
            FileAuditLog::open(
                dir.path().join("gateway-audit"),
                Some(0),
                AuditLogConfig::new(KeyId::unchecked("gateway-audit"), key(241), Arc::new(ManualClock::new(NOW))),
            )
            .unwrap(),
        );
        let content = Arc::new(
            ContentStore::open(dir.path().join("gateway-content"), oic_at_rest::AtRestKey::from_bytes([5; 32]), roster.clone(), node_id(GATEWAY), gateway_journal)
                .unwrap(),
        );
        let verifiers = (0..3)
            .map(|index| verifier(world, &roster, &roots, chain, index, fault))
            .collect();
        let network = Network::start(
            world,
            roster.clone(),
            admins,
            placeholders,
            cores.iter().enumerate().map(|(core, process)| (signer_node(core), process.client())).collect(),
            content,
            verifiers,
            fault,
            calls.clone(),
        );
        network.ready(fault);
        Self {
            network,
            cores,
            calls,
            roster,
            _dir: dir,
        }
    }
    fn coordinator(
        &self,
        world: &World,
        chain: &Chain,
        store: Arc<InMemoryOperationStore>,
    ) -> SigningCoordinator<dyn AuthorityEndpoint> {
        self.coordinator_with(world, chain, store, None)
    }
    /// [`Self::coordinator`] with each signer endpoint passed through `wrap`
    /// (given the core's index), for tests that make one signer misbehave.
    fn coordinator_wrapping(
        &self,
        world: &World,
        chain: &Chain,
        store: Arc<InMemoryOperationStore>,
        wrap: impl Fn(usize, Arc<dyn SignerEndpoint>) -> Arc<dyn SignerEndpoint>,
    ) -> SigningCoordinator<dyn AuthorityEndpoint> {
        let authority: Arc<dyn AuthorityEndpoint> = Arc::new(
            AuthorityRpcClient::new(self.network.gateway.clone(), &self.roster, &node_id(GATEWAY), &node_id(AUTHORITY)).unwrap(),
        );
        let signers = (0..self.cores.len())
            .map(|i| {
                let remote = Arc::new(RemoteSigner::new(
                    pid(i as u8 + 1),
                    Epoch(1),
                    self.network.gateway.signer(node_id(signer_node(i))),
                    Duration::from_secs(30),
                )) as Arc<dyn SignerEndpoint>;
                wrap(i, remote)
            })
            .collect();
        SigningCoordinator::new(authority, signers, vec![chain.adapter.clone()], world.clock.clone(), store).unwrap()
    }
    /// [`Self::coordinator`] with an extra local endpoint (the user party).
    fn coordinator_with(
        &self,
        world: &World,
        chain: &Chain,
        store: Arc<InMemoryOperationStore>,
        user: Option<Arc<dyn SignerEndpoint>>,
    ) -> SigningCoordinator<dyn AuthorityEndpoint> {
        let authority: Arc<dyn AuthorityEndpoint> = Arc::new(
            AuthorityRpcClient::new(
                self.network.gateway.clone(),
                &self.roster,
                &node_id(GATEWAY),
                &node_id(AUTHORITY),
            )
            .unwrap(),
        );
        let signers = (0..self.cores.len())
            .map(|i| {
                Arc::new(RemoteSigner::new(
                    pid(i as u8 + 1),
                    Epoch(1),
                    self.network.gateway.signer(node_id(signer_node(i))),
                    Duration::from_secs(30),
                )) as Arc<dyn SignerEndpoint>
            })
            .chain(user)
            .collect();
        SigningCoordinator::new(
            authority,
            signers,
            vec![chain.adapter.clone()],
            world.clock.clone(),
            store,
        )
        .unwrap()
    }
    /// A gate requiring a 2-of-3 `Allow` quorum from the signers' verifiers
    /// for the test vault, quarantining into `store`.
    fn attestation_gate(&self, world: &World, store: Arc<QuarantineStore>) -> Arc<NetworkAttestationGate> {
        let requirement = AttestationRequirement {
            committee_id: CommitteeId::unchecked("verifiers"),
            threshold: 2,
            require_distinct_domains: true,
        };
        Arc::new(
            NetworkAttestationGate::new(
                self.network.gateway.clone(),
                self.roster.clone(),
                BTreeMap::from([(vault_id(), requirement)]),
                store,
                world.clock.clone(),
            )
            .unwrap(),
        )
    }
    /// The gateway's channel-12 client for registration, family reads and
    /// chain observations; nothing here calls the authority in-process.
    fn lifecycle(&self) -> Arc<AuthorityRpcClient<Gateway>> {
        Arc::new(
            AuthorityRpcClient::new(
                self.network.gateway.clone(),
                &self.roster,
                &node_id(GATEWAY),
                &node_id(AUTHORITY),
            )
            .unwrap(),
        )
    }
    fn finish(mut self) -> Vec<Report> {
        self.network.shutdown();
        self.cores
            .iter_mut()
            .enumerate()
            .map(|(index, core)| {
                let report = core.finish();
                let ledger =
                    FileLedger::open(core.dir.join("ledger"), Some(report.ledger_sequence))
                        .unwrap();
                assert_eq!(ledger.snapshot(), report.records);
                assert_eq!(
                    FileGenerationStore::new(core.dir.join("generation"))
                        .load()
                        .unwrap(),
                    Some(Epoch(1))
                );
                let public: [u8; 32] = public(200 + index as u8)
                    .bytes
                    .as_slice()
                    .try_into()
                    .unwrap();
                verify_chain(
                    &report.audit,
                    &VerifyingKey::from_bytes(&public).unwrap(),
                    None,
                )
                .unwrap();
                assert_eq!(report.audit[0].body.action, "node.roster_applied");
                // Details never carry Class C content: only the fixed
                // session-abort reasons (RFC 0003 §9), a refused open's
                // sender, code and count, and the participant ids an
                // identifiable abort names may appear.
                assert!(
                    report.audit.iter().all(|event| event.body.detail.is_empty()
                        || (event.body.action == "signer.session_aborted"
                            && (matches!(event.body.detail.as_str(), "reason=halt" | "reason=deadline" | "reason=requested" | "reason=equivocation")
                                || event.body.detail.starts_with("reason=deadline silent=[\"signer-")))
                        || (event.body.action == "signer.session_rejected" && event.body.detail.starts_with("from=node-"))
                        || (event.body.action == "signer.misbehaving_participant" && event.body.detail.starts_with("culprits=[\"signer-"))),
                    "{:?}",
                    report.audit.iter().map(|event| (&event.body.action, &event.body.detail)).collect::<Vec<_>>()
                );
                report
            })
            .collect()
    }
}

fn signing_job(world: &World, chain: &Chain, name: &str) -> oic_service_coordinator::SigningJob {
    let intent = chain.intent(name, (SOL / 3).into(), 10_000, ApprovalMode::ExactCandidate);
    let policy = world.sign_policy(policy(
        1,
        vec![rule(&chain.asset.asset_id, 1, 100 * SOL as u128)],
    ));
    world.register(&policy, &intent);
    job(
        world,
        chain,
        &policy,
        &intent,
        &format!("candidate-{name}"),
        1,
        vec![pid(1), pid(2)],
    )
}
fn shares(report: &Report) -> usize {
    report
        .events
        .iter()
        .filter(|event| matches!(event, SignerEvent::ShareProduced { .. }))
        .count()
}

#[test]
fn real_process_frost_2_of_3_native_solana_transfer() {
    let world = World::new();
    let (mut sol, sealed) = sol_chain_with_sealed_shares(&world, false);
    let harness = Harness::start(&world, &mut sol, sealed, Fault::None);
    let store = Arc::new(InMemoryOperationStore::new());
    let job = signing_job(&world, &sol.chain, "real-network-success");
    let family = job.built.candidate.operation_family_id.clone();
    assert_eq!(sol.sim.lamports(&sol_dest_owner()), 0);
    let issued = harness
        .coordinator(&world, &sol.chain, store.clone())
        .execute(job)
        .unwrap();
    let txid = sol
        .sim
        .submit(issued.signed.signed.signed_bytes.as_slice())
        .unwrap();
    sol.sim.advance_slot().unwrap();
    assert_eq!(sol.sim.lamports(&sol_dest_owner()), SOL / 3);
    assert_eq!(txid, issued.signed.signed.chain_tx_id);
    assert_eq!(store.lifecycle(&family), LifecycleState::SignatureObserved);
    assert_eq!(*harness.calls.lock().unwrap(), ["reserve", "release", "record_signature"]);
    let expected_hash = sha256(
        issued.envelope.body.native_signing_payloads[0]
            .message_or_digest
            .as_slice(),
    );
    materials_are_fetched_by_hash(&harness, &issued.envelope);
    operator_api_reads_and_halts_the_idle_signer(&world, &harness, &issued.envelope.body.signer_session_id);
    let reports = harness.finish();
    // The halt over the node API reached signer-core's own journal.
    assert!(reports[2].audit.iter().any(|event| event.body.action == "node.halted"));
    assert_eq!(reports.iter().map(shares).collect::<Vec<_>>(), [1, 1, 0]);
    for report in &reports[..2] {
        let release = report
            .events
            .iter()
            .position(|e| matches!(e, SignerEvent::Released { .. }))
            .unwrap();
        let share = report
            .events
            .iter()
            .position(|e| matches!(e, SignerEvent::ShareProduced { .. }))
            .unwrap();
        assert!(release < share);
        assert!(
            report
                .records
                .iter()
                .any(|record| record.session_id.as_ref()
                    == Some(&issued.envelope.body.signer_session_id)
                    && record.consumed
                    && record.bound_message_hash == Some(expected_hash))
        );
        assert_eq!(
            report
                .audit
                .iter()
                .filter(|event| event.body.action == "signer.share_released")
                .count(),
            1
        );
    }
    assert!(
        !reports[2]
            .events
            .iter()
            .any(|event| matches!(event, SignerEvent::SessionOpened { .. }))
    );
    // The non-participant's ledger holds only the signer's own rollback floors.
    assert!(reports[2].records.iter().all(|record| record.key_id.as_str().starts_with("oic-floor/")));
    println!(
        "native Solana: beneficiary={} lamports, txid={txid}, child_pids={:?}, shares={:?}; durable ledger/generation/audit verified",
        sol.sim.lamports(&sol_dest_owner()),
        reports.iter().map(|report| report.pid).collect::<Vec<_>>(),
        reports.iter().map(shares).collect::<Vec<_>>()
    );
}

/// Forwards to a real `RemoteSigner` but replaces the share it released.
/// `signed_by: Some((identity seed, key id, key epoch))` makes it the
/// validator itself cheating (its own identity key signs the bad share);
/// `None` makes it a relayer that swaps in bytes carrying no signature.
struct BadShare(Arc<dyn SignerEndpoint>, Option<([u8; 32], KeyId, Epoch)>);
impl SignerEndpoint for BadShare {
    fn participant_id(&self) -> ParticipantId {
        self.0.participant_id()
    }
    fn generation(&self) -> Epoch {
        self.0.generation()
    }
    fn exchanges_peer_messages(&self) -> bool {
        self.0.exchanges_peer_messages()
    }
    fn open_session(&self, e: &AuthorizationEnvelope, m: &SigningMaterials, now: UnixSeconds) -> OicResult<ProtocolStep> {
        self.0.open_session(e, m, now)
    }
    fn await_prepared(&self, s: &SigningSessionId) -> OicResult<()> {
        self.0.await_prepared(s)
    }
    fn receive(&self, s: &SigningSessionId, m: &PeerMessage) -> OicResult<ProtocolStep> {
        self.0.receive(s, m)
    }
    fn release(&self, s: &SigningSessionId, r: &AuthorityReceipt, now: UnixSeconds) -> OicResult<Vec<ProtocolStep>> {
        let steps = self.0.release(s, r, now)?;
        let from = self.0.participant_id();
        let bad = |s: &SigningSessionId| match &self.1 {
            Some((seed, key_id, key_epoch)) => oic_crypto_provider_frost_ed25519::signed_share::sign_share(
                &SigningKey::from_bytes(seed),
                &oic_crypto_provider_frost_ed25519::signed_share::ShareHeader { session_id: s, key_id, key_epoch: *key_epoch, from: &from },
                &[0; 32],
            )
            .unwrap(),
            None => Bytes(vec![0; 32]),
        };
        Ok(steps.into_iter().map(|step| if matches!(step, ProtocolStep::Share(_)) { ProtocolStep::Share(bad(s)) } else { step }).collect())
    }
    fn aggregate(&self, s: &SigningSessionId, shares: &[(ParticipantId, Bytes)]) -> OicResult<SignatureBytes> {
        self.0.aggregate(s, shares)
    }
    fn abort(&self, s: &SigningSessionId) -> OicResult<()> {
        self.0.abort(s)
    }
}

#[test]
fn a05_a_bad_share_over_real_processes_names_its_sender_and_is_journaled() {
    let world = World::new();
    let (mut sol, sealed) = sol_chain_with_sealed_shares(&world, false);
    let harness = Harness::start(&world, &mut sol, sealed, Fault::None);
    let store = Arc::new(InMemoryOperationStore::new());
    let job = signing_job(&world, &sol.chain, "real-network-bad-share");
    let family = job.built.candidate.operation_family_id.clone();
    let (key_id, key_epoch) = (sol.chain.key.key_id.clone(), sol.chain.key.key_epoch);
    // Core 2 (signer-2, not the aggregator) signs, with its own identity key, a share it did not compute.
    let coordinator = harness.coordinator_wrapping(&world, &sol.chain, store.clone(), |index, endpoint| {
        if index == 1 { Arc::new(BadShare(endpoint, Some((identity_seed(1), key_id.clone(), key_epoch)))) } else { endpoint }
    });
    let error = coordinator.execute(job).unwrap_err();
    assert_eq!(error.code, ErrorCode::IssuanceUncertain, "{}", error.detail);
    assert_eq!(error.culprits, vec![pid(2)], "{}", error.detail);
    let record = store.operation(&family).unwrap();
    assert_eq!(record.lifecycle, LifecycleState::IssuanceUnknown);
    let recorded = record.last_error.unwrap();
    assert_eq!(recorded.code, ErrorCode::MisbehavingParticipant);
    assert_eq!(recorded.culprits, vec![pid(2)], "the lifecycle log names the culprit");
    let session = record.session_id.unwrap();
    let reports = harness.finish();
    // The aggregating core (signer-1) journaled who it blamed, and no other core did.
    let blamed = |report: &Report| {
        report.audit.iter().filter(|event| event.body.action == "signer.misbehaving_participant").map(|event| event.body.clone()).collect::<Vec<_>>()
    };
    let events = blamed(&reports[0]);
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].detail, format!("culprits=[\"{}\"] relayed_by={}", pid(2), node_id(GATEWAY)));
    assert_eq!(events[0].object_commitments["session"], sha256(session.as_str().as_bytes()));
    assert!(blamed(&reports[1]).is_empty() && blamed(&reports[2]).is_empty());
}

/// Gap 0001-15 item 4b over real processes: a relayer that replaces
/// signer-2's share with bytes carrying no identity signature gets nobody
/// named and nothing journaled as a blame.
#[test]
fn a05_a_relayer_swapping_in_an_unsigned_share_names_nobody() {
    let world = World::new();
    let (mut sol, sealed) = sol_chain_with_sealed_shares(&world, false);
    let harness = Harness::start(&world, &mut sol, sealed, Fault::None);
    let store = Arc::new(InMemoryOperationStore::new());
    let job = signing_job(&world, &sol.chain, "real-network-forged-share");
    let family = job.built.candidate.operation_family_id.clone();
    let coordinator = harness.coordinator_wrapping(&world, &sol.chain, store.clone(), |index, endpoint| {
        if index == 1 { Arc::new(BadShare(endpoint, None)) } else { endpoint }
    });
    let error = coordinator.execute(job).unwrap_err();
    assert_eq!(error.code, ErrorCode::IssuanceUncertain, "{}", error.detail);
    assert!(error.culprits.is_empty(), "{error:?}");
    let record = store.operation(&family).unwrap();
    assert_eq!(record.lifecycle, LifecycleState::IssuanceUnknown);
    assert!(record.last_error.unwrap().culprits.is_empty());
    let reports = harness.finish();
    assert!(reports.iter().all(|r| r.audit.iter().all(|e| e.body.action != "signer.misbehaving_participant")));
}

#[test]
fn dropped_signer_control_times_out_before_release_and_aborts_reservation() {
    let world = World::new();
    let (mut sol, sealed) = sol_chain_with_sealed_shares(&world, false);
    let harness = Harness::start(&world, &mut sol, sealed, Fault::DropSignerControl);
    let store = Arc::new(InMemoryOperationStore::new());
    let job = signing_job(&world, &sol.chain, "lost-signer-open");
    let family = job.built.candidate.operation_family_id.clone();
    let started = Instant::now();
    let error = harness
        .coordinator(&world, &sol.chain, store.clone())
        .execute(job)
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::AuthorityUnavailable);
    assert!(started.elapsed() >= Duration::from_secs(9));
    assert_eq!(
        store.lifecycle(&family),
        LifecycleState::AbortedBeforeIssuance
    );
    assert_eq!(*harness.calls.lock().unwrap(), ["reserve", "abort"]);
    assert_eq!(outstanding(&world, &sol.chain.asset.asset_id), Amount(0));
    assert_eq!(sol.sim.lamports(&sol_dest_owner()), 0);
    let reports = harness.finish();
    assert!(reports.iter().all(|report| shares(report) == 0));
    assert!(
        reports[0]
            .events
            .iter()
            .any(|event| matches!(event, SignerEvent::Aborted { .. }))
    );
    assert!(!reports.iter().any(|report| {
        report
            .events
            .iter()
            .any(|event| matches!(event, SignerEvent::Released { .. }))
    }));
    println!(
        "lost signer control: code={:?}, lifecycle={:?}, elapsed_ms={}, outstanding={}, shares={:?}; reserve=1 abort=1 release=0",
        error.code,
        store.lifecycle(&family),
        started.elapsed().as_millis(),
        outstanding(&world, &sol.chain.asset.asset_id).0,
        reports.iter().map(shares).collect::<Vec<_>>()
    );
}

#[test]
fn lost_committed_release_reply_times_out_without_retry_abort_or_signer_output() {
    let world = World::new();
    let (mut sol, sealed) = sol_chain_with_sealed_shares(&world, false);
    let harness = Harness::start(&world, &mut sol, sealed, Fault::DropReleaseReply);
    let store = Arc::new(InMemoryOperationStore::new());
    let job = signing_job(&world, &sol.chain, "lost-release-reply");
    let family = job.built.candidate.operation_family_id.clone();
    let started = Instant::now();
    let error = harness
        .coordinator(&world, &sol.chain, store.clone())
        .execute(job)
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::IssuanceUncertain);
    assert!(started.elapsed() >= Duration::from_secs(9));
    assert_eq!(store.lifecycle(&family), LifecycleState::IssuanceUnknown);
    assert_eq!(*harness.calls.lock().unwrap(), ["reserve", "release"]);
    let reservation = store.operation(&family).unwrap().reservation_id.unwrap();
    assert!(matches!(
        world.authority.reservation(&reservation).unwrap().state,
        ReservationState::Released { .. }
    ));
    assert!(outstanding(&world, &sol.chain.asset.asset_id).0 > 0);
    assert_eq!(sol.sim.lamports(&sol_dest_owner()), 0);
    let reports = harness.finish();
    assert!(reports.iter().all(|report| shares(report) == 0));
    assert!(reports[..2].iter().all(|report| {
        report
            .events
            .iter()
            .any(|event| matches!(event, SignerEvent::SessionOpened { .. }))
    }));
    assert!(
        !reports
            .iter()
            .any(|report| report.events.iter().any(|event| matches!(
                event,
                SignerEvent::Released { .. } | SignerEvent::Aborted { .. }
            )))
    );
    println!(
        "lost committed release reply: code={:?}, lifecycle={:?}, elapsed_ms={}, outstanding={}, shares={:?}; reserve=1 release=1 abort=0",
        error.code,
        store.lifecycle(&family),
        started.elapsed().as_millis(),
        outstanding(&world, &sol.chain.asset.asset_id).0,
        reports.iter().map(shares).collect::<Vec<_>>()
    );
}

/// RFC 0003 §8.3, §13.3 (gap 0003-13): three separate signer-core processes
/// run the FROST DKG over production Commonware sockets on `mpc.ceremony`.
/// Every frame is a participant-signed `SignedPeerMessage` to one named
/// participant, and round-2 dealings are encrypted to the recipient's roster
/// participant key. All three cores agree on one descriptor and store their
/// own sealed share, and a 2-of-3 subset of the stored shares signs a message
/// that ed25519-dalek verifies under the group key.
#[test]
fn networked_dkg_over_real_sockets_yields_one_key_that_signs() {
    let world = World::new();
    let (mut sol, sealed) = sol_chain_with_sealed_shares(&world, false);
    let chain_key = sol.chain.key.clone();
    let harness = Harness::start(&world, &mut sol, sealed, Fault::None);
    let clients: Vec<ipc::Client> = harness.cores.iter().map(CoreProcess::client).collect();
    let open = CeremonyOpen {
        ceremony_id: SigningSessionId::unchecked("dkg-run-1"),
        ceremony: KeygenCeremony {
            key_id: KeyId::unchecked(DKG_KEY),
            key_epoch: Epoch(1),
            institution_id: inst(),
            environment_id: env_id(),
            participants: chain_key.participants.clone(),
            threshold: 2,
            networks: chain_key.networks.clone(),
            recovery_profile: chain_key.recovery_profile.clone(),
        },
        procedure: CeremonyProcedure::Dkg,
        deadline: UnixSeconds(NOW + 300),
    };
    // Only a key committee the roster lists, exactly as listed, can be generated.
    let mut unlisted = open.clone();
    unlisted.ceremony.key_id = KeyId::unchecked("not-in-the-roster");
    assert_eq!(clients[0].open_ceremony(unlisted).unwrap_err().code, ErrorCode::PeerNotAdmitted);
    let mut lower = open.clone();
    lower.ceremony.threshold = 3;
    assert_eq!(clients[0].open_ceremony(lower).unwrap_err().code, ErrorCode::ScopeMismatch);

    let started = Instant::now();
    clients[0].open_ceremony(open.clone()).unwrap();
    let deadline = started + Duration::from_secs(120);
    let descriptors: Vec<KeyDescriptor> = clients
        .iter()
        .map(|client| loop {
            match client.ceremony_status(&open.ceremony_id) {
                Ok(CeremonyStatus::Complete(descriptor)) => break *descriptor,
                Ok(CeremonyStatus::Aborted) => panic!("ceremony aborted"),
                Ok(CeremonyStatus::Running) | Err(_) => {
                    assert!(Instant::now() < deadline, "networked DKG deadline");
                    thread::sleep(Duration::from_millis(50));
                }
            }
        })
        .collect();
    println!("networked DKG over real sockets: {}ms", started.elapsed().as_millis());
    let descriptor = descriptors[0].clone();
    assert!(descriptors.iter().all(|d| *d == descriptor));
    assert_eq!(descriptor.key_id.as_str(), DKG_KEY);
    assert_eq!((descriptor.threshold, &descriptor.participants), (2, &chain_key.participants));
    assert_ne!(descriptor.public_key, chain_key.public_key);
    // A generated key is never generated again.
    let mut again = open.clone();
    again.ceremony_id = SigningSessionId::unchecked("dkg-run-2");
    assert_eq!(clients[1].open_ceremony(again).unwrap_err().code, ErrorCode::Conflict);

    // Each core stored its own sealed share; fresh providers with the same
    // participant and sealing key reload them (load_share checks the share
    // against the descriptor's group key).
    let providers: Vec<FrostEd25519Provider> = harness
        .cores
        .iter()
        .enumerate()
        .map(|(index, core)| {
            let (descriptor_path, share_path) = ceremony_key_paths(&core.dir.join("keys"), &descriptor.key_id, descriptor.key_epoch);
            let stored: KeyDescriptor = from_canonical_bytes(&fs::read(descriptor_path).unwrap()).unwrap();
            assert_eq!(stored, descriptor);
            let provider = FrostEd25519Provider::with_os_rng(pid(index as u8 + 1), [0x50 + index as u8; 32]).unwrap();
            provider.load_share(&descriptor, &pid(index as u8 + 1), &Bytes(fs::read(share_path).unwrap())).unwrap();
            provider
        })
        .collect();
    let reports = harness.finish();
    for report in &reports {
        let actions: Vec<&str> = report.audit.iter().map(|e| e.body.action.as_str()).collect();
        assert_eq!(actions.iter().filter(|a| **a == "signer.ceremony_opened").count(), 1);
        assert_eq!(actions.iter().filter(|a| **a == "signer.ceremony_completed").count(), 1);
    }

    // Participants 1 and 3 (not the opener pair) sign with the stored shares.
    let message = b"signed by a key generated over the network";
    let session = SigningSessionId::unchecked("dkg-key-signs");
    let signers = [&providers[0], &providers[2]];
    let set: Vec<ParticipantId> = signers.iter().map(|p| p.participant().clone()).collect();
    let ledgers = [InMemoryLedger::new(), InMemoryLedger::new()];
    let payload = NativeSigningPayload {
        payload_index: 0,
        scheme_id: SchemeId::Ed25519Pure,
        message_or_digest: Bytes(message.to_vec()),
        required_key_id: descriptor.key_id.clone(),
        native_signing_context: "solana-message-v0".into(),
    };
    let mut commitments = Vec::new();
    for (signer, ledger) in signers.iter().zip(&ledgers) {
        match signer.start_signing_session(&session, &descriptor.key_id, &payload, &set, ledger, Epoch(1)).unwrap() {
            ProtocolStep::Send(messages) => commitments.extend(messages),
            other => panic!("unexpected {other:?}"),
        }
    }
    for commitment in &commitments {
        for (signer, ledger) in signers.iter().zip(&ledgers) {
            if signer.participant() != &commitment.from {
                signer.advance_protocol(&session, commitment, ledger).unwrap();
            }
        }
    }
    let pairs: Vec<(ParticipantId, Bytes)> = commitments.iter().map(|m| (m.from.clone(), m.payload.clone())).collect();
    let package = build_signing_package(&pairs, message).unwrap();
    let shares: Vec<(ParticipantId, Bytes)> = signers
        .iter()
        .zip(&ledgers)
        .map(|(signer, ledger)| {
            let round2 = PeerMessage {
                session_id: session.clone(),
                key_id: descriptor.key_id.clone(),
                key_epoch: descriptor.key_epoch,
                from: ParticipantId::unchecked("coordinator"),
                from_generation: Epoch(1),
                to: Some(signer.participant().clone()),
                round: 2,
                sequence: 2,
                protocol_version: PROTOCOL_VERSION.into(),
                payload: package.clone(),
            };
            match signer.advance_protocol(&session, &round2, ledger).unwrap() {
                ProtocolStep::Share(share) => (signer.participant().clone(), share),
                other => panic!("unexpected {other:?}"),
            }
        })
        .collect();
    let signature = signers[0].aggregate(&session, &shares).unwrap();
    let group: [u8; 32] = descriptor.public_key.bytes.as_slice().try_into().unwrap();
    VerifyingKey::from_bytes(&group)
        .unwrap()
        .verify_strict(message, &ed25519_dalek::Signature::from_slice(signature.bytes.as_slice()).unwrap())
        .unwrap();
}

/// RFC 0003 §2, §7: the opens above carried only `MaterialRefs`; each
/// signer fetched the materials from the gateway's sealed store by hash. Here
/// the idle signer 2 is sent opens whose content the gateway does not hold,
/// or holds tampered: both are refused before signer-core sees them.
fn materials_are_fetched_by_hash(harness: &Harness, envelope: &AuthorizationEnvelope) {
    let content = harness._dir.path().join("gateway-content");
    let mut stored = BTreeMap::new();
    for entry in fs::read_dir(&content).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            continue;
        }
        let bytes = fs::read(&path).unwrap();
        assert!(oic_at_rest::is_sealed(&bytes), "{path:?} is not sealed");
        let name = path.file_name().unwrap().to_str().unwrap().to_owned();
        let (kind, hash) = name.rsplit_once('-').unwrap();
        stored.insert(kind.to_owned(), Hash32::from_hex(hash).unwrap());
    }
    assert_eq!(stored.len(), 9, "{stored:?}");
    let refs = MaterialRefs {
        intent: stored["intent"],
        candidate: stored["candidate"],
        vault: stored["vault"],
        wallet: stored["wallet"],
        key: stored["key"],
        asset: stored["asset"],
        destination: stored["destination"],
        policy: stored["policy"],
        evidence: stored["evidence"],
    };
    let client = harness.network.gateway.signer(node_id(2));
    let open = |request_id, materials| SessionControl::Open { request_id, envelope: envelope.clone(), materials };
    let missing = MaterialRefs { candidate: Hash32([9; 32]), ..refs.clone() };
    assert_eq!(client.request(open(77_001, missing), None).unwrap().result.unwrap_err().code, ErrorCode::NotFound);
    fs::write(content.join(format!("policy-{}", refs.policy)), b"tampered").unwrap();
    assert_eq!(client.request(open(77_002, refs), None).unwrap().result.unwrap_err().code, ErrorCode::RecoveryRequired);
}

/// RFC 0003 §13.2 over the D1 operator API of signer node 2, which did not
/// take part in the signing: health and metrics show what its real
/// signer-core process measured, the halt is applied by that process, and
/// every route refuses a request without the operator token.
fn operator_api_reads_and_halts_the_idle_signer(world: &World, harness: &Harness, other_session: &SigningSessionId) {
    use oic_service_signer_core::HaltBody;
    use oic_service_signer_net::operator::OperatorApi;
    use tower::ServiceExt as _;
    const TOKEN: &str = "operator-token-for-the-network-test-0123456789";
    let journal = Arc::new(
        FileAuditLog::open(
            harness._dir.path().join("net-audit-2"),
            Some(0),
            AuditLogConfig::new(KeyId::unchecked("net-audit-2"), key(240), Arc::new(ManualClock::new(NOW))),
        )
        .unwrap(),
    );
    journal.append("node-2", "node.roster_applied", BTreeMap::new(), Epoch(0), "").unwrap();
    let router = OperatorApi::new(harness.network.stats[2].clone(), journal, vec![sha256(TOKEN.as_bytes())])
        .unwrap()
        .with_signer_core(harness.cores[2].client())
        .router();
    let call = |method: &str, path: &str, token: Option<&str>, body: Option<String>| {
        let mut request = axum::http::Request::builder().method(method).uri(path);
        if let Some(token) = token {
            request = request.header("authorization", format!("Bearer {token}"));
        }
        let response = harness
            .network
            .runtime
            .block_on(router.clone().oneshot(request.body(axum::body::Body::from(body.unwrap_or_default())).unwrap()))
            .unwrap();
        let status = response.status();
        let bytes = harness.network.runtime.block_on(axum::body::to_bytes(response.into_body(), 1 << 22)).unwrap();
        (status, bytes)
    };
    let json = |bytes: &[u8]| serde_json::from_slice::<serde_json::Value>(bytes).unwrap();
    for path in ["/v1/node/health", "/v1/node/metrics", "/v1/node/roster", "/v1/node/audit/export"] {
        assert_eq!(call("GET", path, None, None).0, axum::http::StatusCode::UNAUTHORIZED, "{path}");
        assert_eq!(call("GET", path, Some("wrong-token-that-is-long-enough-0123456789"), None).0, axum::http::StatusCode::UNAUTHORIZED);
    }
    let (status, body) = call("GET", "/v1/node/health", Some(TOKEN), None);
    assert_eq!(status, axum::http::StatusCode::OK);
    let health = json(&body);
    assert_eq!(health["node_id"], "node-2");
    assert_eq!(health["signer_core"]["halted"], false);
    // The build the core measured from its linked adapter, not a roster value it was told.
    assert_eq!(health["signer_core"]["build_hash"], oic_adapter_solana::verifier_build_hash().to_hex());
    assert!(health["transport"]["converged_peers"].as_array().unwrap().iter().any(|peer| peer == "node-3"));
    let (_, roster) = call("GET", "/v1/node/roster", Some(TOKEN), None);
    assert_eq!(json(&roster)["roster_hash"], roster_hash(&harness.roster.body).unwrap().to_hex());
    let (_, export) = call("GET", "/v1/node/audit/export?after=0&limit=10", Some(TOKEN), None);
    assert_eq!(json(&export)["events"][0]["body"]["action"], "node.roster_applied");
    // Node 2 never opened the session the other two signed.
    assert_eq!(call("GET", &format!("/v1/node/sessions/{other_session}"), Some(TOKEN), None).0, axum::http::StatusCode::NOT_FOUND);
    let body = HaltBody {
        institution_id: inst(),
        environment_id: env_id(),
        node_id: node_id(2),
        roster_epoch: 0,
        sequence: 1,
        halted: true,
        issued_at: UnixSeconds(NOW),
        expires_at: UnixSeconds(NOW + 30),
    };
    // The roster names world.admins[0] as the administrator of every domain.
    let signed = |signing: &SigningKey| {
        serde_json::to_string(&oic_service_signer_core::sign_halt(body.clone(), world.admins[0].0.clone(), signing).unwrap()).unwrap()
    };
    let admin = &world.admins[0].1;
    assert_eq!(call("POST", "/v1/node/halt", None, Some(signed(admin))).0, axum::http::StatusCode::UNAUTHORIZED);
    assert_eq!(call("POST", "/v1/node/halt", Some(TOKEN), Some(signed(&key(221)))).0, axum::http::StatusCode::FORBIDDEN, "not the domain administrator's key");
    let (status, halted) = call("POST", "/v1/node/halt", Some(TOKEN), Some(signed(admin)));
    assert_eq!(status, axum::http::StatusCode::OK);
    assert_eq!(json(&halted)["halted"], true);
    assert_eq!(json(&call("GET", "/v1/node/health", Some(TOKEN), None).1)["signer_core"]["halted"], true);
    let (_, metrics) = call("GET", "/v1/node/metrics", Some(TOKEN), None);
    let metrics = String::from_utf8(metrics.to_vec()).unwrap();
    assert!(metrics.contains("oic_signer_halted 1"), "{metrics}");
    assert!(metrics.contains("oic_transport_malformed_frames_total"));
    // A gateway-only route on a signer answers 404, not a fabricated store.
    assert_eq!(call("POST", "/v1/node/requests", Some(TOKEN), Some("{}".into())).0, axum::http::StatusCode::NOT_FOUND);
}

/// Simulator time for the broadcaster's evidence-freshness checks.
struct SimTime(oic_chain_simulator::SimClock);
impl oic_authorization_state::Clock for SimTime {
    fn now(&self) -> UnixSeconds {
        self.0.now()
    }
}

/// RFC 0003 §5 end to end over real TCP and separate signer-core processes:
/// the gateway registers the intent, a 2-of-3 verifier quorum attests `Allow`
/// over channels 10 and 11, the coordinator reserves, signs and
/// records SIGNATURE_OBSERVED, and the broadcaster orders chain observations
/// to FINALIZED_SUCCESS, all through channel 12. Only the admin `SetPolicy`
/// step runs on the authority host.
#[test]
fn networked_lifecycle_reaches_chain_finality() {
    let world = World::new();
    let (mut sol, sealed) = sol_chain_with_sealed_shares(&world, false);
    let harness = Harness::start(&world, &mut sol, sealed, Fault::None);
    let lifecycle = harness.lifecycle();
    let chain = &sol.chain;
    let intent = chain.intent("networked-lifecycle", (SOL / 3).into(), 10_000, ApprovalMode::ExactCandidate);
    let policy = world.sign_policy(policy(1, vec![rule(&chain.asset.asset_id, 1, 100 * SOL as u128)]));
    world.authority.set_policy(&policy).unwrap();

    let key = IdempotencyKey { institution_id: inst(), route: "transfers".into(), key: intent.intent_id.to_string() };
    let registered = lifecycle.register_intent(&intent, intent_hash(&intent).unwrap(), key.clone()).unwrap();
    assert!(registered.created);
    assert!(!lifecycle.register_intent(&intent, intent_hash(&intent).unwrap(), key).unwrap().created);
    let family = registered.operation_family_id;
    assert_eq!(lifecycle.family(&family).unwrap().lifecycle, LifecycleState::Draft);

    let job = job(&world, chain, &policy, &intent, "candidate-networked-lifecycle", 1, vec![pid(1), pid(2)]);
    let candidate = job.built.candidate.clone();
    let store = Arc::new(InMemoryOperationStore::new());
    let quarantine_dir = tempfile::tempdir().unwrap();
    let quarantine = Arc::new(QuarantineStore::open(quarantine_dir.path().join("quarantine")).unwrap());
    let issued = harness
        .coordinator(&world, chain, store.clone())
        .with_attestation_gate(harness.attestation_gate(&world, quarantine.clone()))
        .execute(job)
        .unwrap();
    assert!(quarantine.records().is_empty(), "honest verifiers agree");
    assert_eq!(store.lifecycle(&family), LifecycleState::SignatureObserved);
    assert_eq!(lifecycle.family(&family).unwrap().lifecycle, LifecycleState::SignatureObserved);
    let reservation = world.authority.reservation(&issued.envelope.body.budget_reservation_id).unwrap();
    assert_eq!(reservation.observed_signature.unwrap().signed_tx_id, issued.signed.signed.chain_tx_id);

    let mut broadcaster = oic_service_broadcaster::ChainBroadcaster::new(
        lifecycle.clone(),
        Arc::new(oic_service_broadcaster::MemorySubmissionStore::new()),
        Arc::new(SimTime(sol.sim.clock().clone())),
    );
    broadcaster
        .register_network(
            chain.profile.clone(),
            chain.adapter.clone(),
            Arc::new(oic_service_broadcaster::SolanaSimulatorClient::new(sol.sim.clone())),
        )
        .unwrap();
    let profile = &chain.profile.chain_profile_id;
    assert_eq!(broadcaster.submit(&family, &candidate, &issued.signed, profile).unwrap().lifecycle, LifecycleState::Submitted);
    sol.sim.advance_slot().unwrap();
    assert_eq!(broadcaster.poll(&family).unwrap(), LifecycleState::Included);
    assert!(outstanding(&world, &chain.asset.asset_id).0 > 0, "inclusion keeps exposure");
    sol.sim.advance_slots(4).unwrap();
    assert_eq!(broadcaster.poll(&family).unwrap(), LifecycleState::FinalizedSuccess);
    assert_eq!(lifecycle.family(&family).unwrap().lifecycle, LifecycleState::FinalizedSuccess);
    assert!(matches!(
        world.authority.reservation(&issued.envelope.body.budget_reservation_id).unwrap().state,
        ReservationState::Settled { success: true, .. }
    ));
    assert_eq!(outstanding(&world, &chain.asset.asset_id), Amount(0));
    assert_eq!(sol.sim.lamports(&sol_dest_owner()), SOL / 3);

    let calls = harness.calls.lock().unwrap().clone();
    assert_eq!(calls[..4], ["register", "register", "reserve", "release"]);
    assert_eq!(calls[4], "record_signature");
    assert!(calls[5..].len() >= 3 && calls[5..].iter().all(|call| *call == "observe"), "{calls:?}");
    let reports = harness.finish();
    assert_eq!(reports.iter().map(shares).collect::<Vec<_>>(), [1, 1, 0]);
    println!("networked lifecycle: authority calls {calls:?}; final lifecycle FinalizedSuccess; beneficiary={} lamports", sol.sim.lamports(&sol_dest_owner()));
}

/// N22 over real TCP: one roster verifier signs `Deny` where the others'
/// kernels allow the same inputs. The gateway quarantines the inputs durably
/// and refuses the job before the authority sees a reservation; a reopened
/// store still refuses them.
#[test]
fn verifier_disagreement_quarantines_before_reservation() {
    let world = World::new();
    let (mut sol, sealed) = sol_chain_with_sealed_shares(&world, false);
    let harness = Harness::start(&world, &mut sol, sealed, Fault::LyingVerifier);
    let job = signing_job(&world, &sol.chain, "verifier-disagreement");
    let family = job.built.candidate.operation_family_id.clone();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("quarantine");
    let quarantine = Arc::new(QuarantineStore::open(&path).unwrap());
    let store = Arc::new(InMemoryOperationStore::new());
    let coordinator = harness
        .coordinator(&world, &sol.chain, store.clone())
        .with_attestation_gate(harness.attestation_gate(&world, quarantine.clone()));
    let error = coordinator.execute(job.clone()).unwrap_err();
    assert_eq!(error.code, ErrorCode::AttestationDisagreement);
    assert_eq!(store.lifecycle(&family), LifecycleState::Rejected);
    let records = quarantine.records();
    assert_eq!(records.len(), 1);
    let decisions = [records[0].first.body.decision, records[0].second.body.decision];
    assert!(decisions.contains(&VerificationDecision::Allow) && decisions.contains(&VerificationDecision::Deny), "{decisions:?}");
    assert_eq!(records[0].second.body.node_id, node_id(2));

    // The record survives a restart and refuses the same inputs without
    // asking the verifiers again.
    let reopened = Arc::new(QuarantineStore::open(&path).unwrap());
    assert_eq!(reopened.records(), records);
    let error = harness
        .coordinator(&world, &sol.chain, store)
        .with_attestation_gate(harness.attestation_gate(&world, reopened))
        .execute(job)
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::AttestationDisagreement);
    assert!(harness.calls.lock().unwrap().is_empty(), "nothing reached the authority");
    let reports = harness.finish();
    assert_eq!(reports.iter().map(shares).collect::<Vec<_>>(), [0, 0, 0]);
}


/// The user's passkey in the networked test: answers each prompt with an
/// assertion over exactly the statement it is shown.
struct TestPasskey(p256::ecdsa::SigningKey);

const PASSKEY_RP: &str = "wallet.singularity.example";
const PASSKEY_ORIGIN: &str = "https://wallet.singularity.example";

impl oic_service_coordinator::PasskeyPrompt for TestPasskey {
    fn approve(&self, request: &oic_service_coordinator::UserApprovalRequest) -> OicResult<Bytes> {
        use base64::Engine as _;
        use p256::ecdsa::signature::Signer as _;
        use sha2::Digest as _;
        let mut auth = sha2::Sha256::digest(PASSKEY_RP.as_bytes()).to_vec();
        auth.push(0x05); // UP + UV
        auth.extend_from_slice(&1u32.to_be_bytes());
        let client = serde_json::to_vec(&serde_json::json!({
            "type": "webauthn.get",
            "challenge": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(request.statement.0),
            "origin": PASSKEY_ORIGIN,
            "crossOrigin": false,
        }))
        .unwrap();
        let mut signed = auth.clone();
        signed.extend_from_slice(&sha2::Sha256::digest(&client));
        let signature: p256::ecdsa::Signature = self.0.sign(&signed);
        let der = signature.to_der();
        let assertion = oic_webauthn::Assertion { authenticator_data: &auth, client_data_json: &client, signature: der.as_bytes() };
        Ok(Bytes(oic_webauthn::encode_assertion(assertion).unwrap()))
    }
}

/// AC4 (networked) and AC5 (signer-core route), not audited; never use
/// with real funds: a super wallet user plus two of three separate
/// signer-core processes, over real sockets and private IPC, sign a native
/// Solana transfer from the user's address `X_u`. The cores seal their
/// per-user state at rest, the user approves the session with a passkey,
/// the Solana adapter verifies the signed transaction, `verify_strict`
/// accepts it under `X_u`, the simulator executes it, and the co-sign
/// record names the two cores. A plain `Open` for the user key, which
/// carries no user commitment, is refused by signer-core. The user + 5-of-7
/// run over seven core processes is
/// `ac04_user_plus_five_of_seven_signer_core_processes_sign_for_the_user_address`.
///
/// Verify: `cargo test -p oic-service-signer-net --test network ac04`
#[test]
fn ac04_user_plus_two_signer_core_processes_sign_for_the_user_address() {
    user_plus_signer_core_processes_sign(3, 2);
}

/// AC4 at ETO's committee size over real processes, not audited; never use
/// with real funds: a super wallet user plus five of seven separate
/// signer-core processes (a FROST 5-of-7 network key) sign a native Solana
/// transfer from `X_u`, with the same checks as the 2-of-3 run: passkey
/// approval, `verify_strict` under `X_u` and not `X_net`, the simulator
/// executes it, the co-sign record names exactly the five cores, the two
/// idle cores produce no share, and signer-core refuses a plain `Open` for
/// the user key. Nine processes share 127.0.0.1, so the transport's per-IP
/// handshake quota slows startup (about 70 s on two cores); CI runs it in
/// the "Topology qualification" job.
///
/// Verify: `cargo test -p oic-service-signer-net --test network ac04_user_plus_five_of_seven -- --ignored`
#[test]
#[ignore = "about a minute: nine processes on one address; CI runs it in the topology qualification job (-- --ignored)"]
fn ac04_user_plus_five_of_seven_signer_core_processes_sign_for_the_user_address() {
    user_plus_signer_core_processes_sign(7, 5);
}

/// The user plus the first `threshold` of `signers` core processes sign for
/// the user's address; see the two `ac04_*` tests.
fn user_plus_signer_core_processes_sign(signers: u8, threshold: u16) {
    use oic_crypto_provider_frost_ed25519::user_share::{FrostEd25519UserSigner, PasskeyApprover, UserShareKey};
    let world = World::new();
    let (mut sol, sealed) = sol_chain_with_committee(&world, false, signers, threshold);
    let network = sol.chain.key.clone();

    // Offline enrollment: the user registers A_u; one validator's view
    // gives X_u, the address of the user's Solana wallet.
    let root = RootId::from_canonical_address("0x1111111111111111111111111111111111111111").unwrap();
    let share = || UserShareKey::derive(&root, &ShareSecret::from_prf_output([9; 32])).unwrap();
    let registration = share().register(&root, &mut <rand::rngs::StdRng as rand::SeedableRng>::seed_from_u64(7)).unwrap();
    let view = {
        let offline = FrostEd25519Provider::with_os_rng(pid(1), [0x50; 32]).unwrap();
        offline.load_share(&network, &pid(1), &sealed[0].1).unwrap();
        offline.register_user(&network.key_id, &registration).unwrap()
    };
    let user = UserKeyId::new(root, SchemeId::Ed25519Pure);
    let key = user_key_descriptor(&network, &user, view.address_public_key()).unwrap();
    let wallet = wallet_for(sol.chain.adapter.as_ref(), &sol.chain.profile, &key, "wallet-sol-user");
    let wallet_pk: [u8; 32] = wallet.address.as_slice().try_into().unwrap();
    assert_eq!(wallet_pk.as_slice(), view.address_key.as_slice());
    sol.sim.airdrop(&wallet_pk, 10 * SOL).unwrap();
    sol.sim.advance_slot().unwrap();
    sol.chain.key = key;
    sol.chain.wallet = wallet;

    let harness = Harness::start_with(&world, &mut sol.chain, sealed, Fault::None, network.clone(), Some(registration), None);
    let mut roots = world.trust_roots(vec![sol.chain.profile.clone()]);
    roots.enrolled_materials = Some(world.enroll(&sol.chain.asset, &sol.chain.wallet, &sol.chain.key, &sol.chain.destination));
    let adapters = BTreeMap::from([(sol.chain.adapter.manifest().adapter_id, sol.chain.adapter.clone())]);
    let passkey = p256::ecdsa::SigningKey::from_slice(&[7; 32]).unwrap();
    let approver = PasskeyApprover::new(passkey.verifying_key().to_encoded_point(true).as_bytes().to_vec(), PASSKEY_RP, vec![PASSKEY_ORIGIN.into()]).unwrap();
    let user_signer = FrostEd25519UserSigner::new(share(), view.clone(), Box::new(<rand::rngs::StdRng as rand::SeedableRng>::seed_from_u64(11)))
        .unwrap()
        .with_passkey(approver);
    let endpoint: Arc<dyn SignerEndpoint> = Arc::new(oic_service_coordinator::UserSignerEndpoint::new(
        user_signer,
        PolicyVerifier::new(inst(), env_id(), roots, adapters).unwrap(),
        Arc::new(InMemoryLedger::new()),
        Some(Arc::new(TestPasskey(passkey))),
    ));

    let store = Arc::new(InMemoryOperationStore::new());
    let mut job = signing_job(&world, &sol.chain, "user-share-network");
    let validators: Vec<ParticipantId> = (1..=threshold as u8).map(pid).collect();
    job.participant_set = validators.iter().cloned().chain([user_participant_id(&root)]).collect();
    let family = job.built.candidate.operation_family_id.clone();
    let materials = oic_service_builder::signing_materials(&job.built.package);
    let issued = harness.coordinator_with(&world, &sol.chain, store.clone(), Some(endpoint)).execute(job).unwrap();

    let message = issued.envelope.body.native_signing_payloads[0].message_or_digest.clone();
    let signature = ed25519_dalek::Signature::from_slice(&issued.signed.signed.signed_bytes.as_slice()[1..65]).unwrap();
    let x_u = VerifyingKey::from_bytes(&wallet_pk).unwrap();
    x_u.verify_strict(message.as_slice(), &signature).unwrap();
    let x_net = VerifyingKey::from_bytes(network.public_key.bytes.as_slice().try_into().unwrap()).unwrap();
    assert!(x_net.verify_strict(message.as_slice(), &signature).is_err());
    sol.sim.submit(issued.signed.signed.signed_bytes.as_slice()).unwrap();
    sol.sim.advance_slot().unwrap();
    assert_eq!(sol.sim.lamports(&sol_dest_owner()), SOL / 3);
    assert_eq!(store.lifecycle(&family), LifecycleState::SignatureObserved);
    assert_eq!(*harness.calls.lock().unwrap(), ["reserve", "release", "record_signature"]);
    let co_sign = issued.co_sign.clone().expect("co-sign record");
    let identities: BTreeMap<ParticipantId, [u8; 32]> =
        (0..signers as usize).map(|i| (pid(i as u8 + 1), SigningKey::from_bytes(&identity_seed(i)).verifying_key().to_bytes())).collect();
    assert_eq!(co_sign.verify(&identities).unwrap(), validators);

    // AC5: an Open (no user commitment) for the user key is refused by the core.
    let reply = harness
        .network
        .gateway
        .signer(node_id(signer_node(signers as usize - 1)))
        .request(SessionControl::Open { request_id: 77, envelope: issued.envelope.clone(), materials: MaterialRefs::of(&materials).unwrap() }, Some(&materials))
        .unwrap();
    assert_eq!(reply.result.unwrap_err().code, ErrorCode::ScopeMismatch);

    let reports = harness.finish();
    let expected: Vec<usize> = (0..signers as usize).map(|core| usize::from(core < threshold as usize)).collect();
    assert_eq!(reports.iter().map(shares).collect::<Vec<_>>(), expected);
}

/// AC4 and AC28 (networked, threshold ECDSA) and AC5 (signer-core route),
/// not audited; never use with real funds: a super wallet user plus two of
/// three separate signer-core processes, over real sockets and private IPC,
/// sign an ERC-20 transfer from the user's EVM address, the address of
/// `X_u = A_u + X_net + tau_u*G`. The cores load their cggmp24 per-user
/// state (view, addend, aux info) from the sealed files of an offline
/// enrollment, exchange their own rounds over the network, and get every
/// user message through the coordinator (`OpenUserRelay`, `UserRelay`).
/// The EVM adapter verifies the signed transaction, the simulator executes
/// it from `X_u`'s address (recomputed here with `k256` and `sha3`), and
/// only the two chosen cores produced a share. A plain `Open` and a FROST
/// `OpenUser` for the ECDSA user key are both refused by signer-core.
///
/// Verify: `cargo test --release --locked -p oic-service-signer-net --test network -- --ignored ac04_ecdsa`
#[test]
#[ignore = "cggmp24 key generation, per-user aux generation and three core processes take minutes; CI runs it in the ECDSA user-share acceptance job"]
fn ac04_ecdsa_user_plus_two_signer_core_processes_sign_for_the_user_evm_address() {
    use k256::elliptic_curve::sec1::ToEncodedPoint as _;
    use oic_chain_simulator::{SimClock, evm::{EvmSimConfig, EvmSimulator}};
    use oic_crypto_provider_cggmp24_secp256k1::{Cggmp24Secp256k1Provider, Primes, run_dkg, user_share::{Cggmp24UserSigner, UserShareKey, run_user_aux}};
    use rand::SeedableRng as _;
    use sha3::Digest as _;
    const EVM: SchemeId = SchemeId::EcdsaSecp256k1Keccak256Prehashed;
    const AMOUNT: u128 = 1_000_000;
    const DEST: [u8; 20] = [0xde; 20];
    let identity_public = |seed: [u8; 32]| SigningKey::from_bytes(&seed).verifying_key().to_bytes();
    let evm_address = |key: &[u8]| {
        let pk = k256::PublicKey::from_sec1_bytes(key).unwrap();
        sha3::Keccak256::digest(&pk.to_encoded_point(false).as_bytes()[1..])[12..].to_vec()
    };
    let user_identity = [0x77; 32];
    let world = World::new();
    let sim = Arc::new(EvmSimulator::new(EvmSimConfig::with_seed([7; 32]), SimClock::new(UnixSeconds(T0))).unwrap());
    let profile = sim.profile();

    // Offline enrollment: a cggmp24 2-of-3 network key, the user registered
    // under it, and the per-user aux generation, each validator's per-user
    // state sealed at rest in its own file.
    let enrollment = tempfile::tempdir().unwrap();
    let root = RootId::from_canonical_address("0x2222222222222222222222222222222222222222").unwrap();
    let user_pid = user_participant_id(&root);
    let providers: Vec<Arc<Cggmp24Secp256k1Provider>> = (0..3)
        .map(|i| {
            let provider = Cggmp24Secp256k1Provider::with_os_rng(pid(i as u8 + 1), ecdsa_provider_seed(i))
                .with_user_state(
                    enrollment.path().join(format!("{i}.state")),
                    oic_at_rest::AtRestKey::from_bytes([0x33; 32]),
                    Arc::new(oic_one_time_state_ledger::FileHighWater::new(enrollment.path().join(format!("{i}.hwm")))),
                )
                .unwrap();
            provider.set_identity_key(identity_seed(i));
            for j in (0..3).filter(|j| *j != i) {
                provider.set_peer_identity(&pid(j as u8 + 1), identity_public(identity_seed(j))).unwrap();
            }
            provider.set_peer_identity(&user_pid, identity_public(user_identity)).unwrap();
            Arc::new(provider)
        })
        .collect();
    let refs: Vec<&Cggmp24Secp256k1Provider> = providers.iter().map(|p| p.as_ref()).collect();
    let primes: Vec<Primes> = serde_json::from_str(include_str!("../../../crates/crypto-provider-cggmp24-secp256k1/tests/fixtures/primes-128.json")).unwrap();
    let mut user_primes: Vec<Primes> = serde_json::from_str(include_str!("../../../crates/crypto-provider-cggmp24-secp256k1/tests/fixtures/primes-user-128.json")).unwrap();
    let dkg = run_dkg(
        &refs,
        &KeygenCeremony {
            key_id: KeyId::unchecked("key-evm-net"),
            key_epoch: Epoch(1),
            institution_id: inst(),
            environment_id: env_id(),
            participants: (1..=3).map(pid).collect(),
            threshold: 2,
            networks: vec![profile.network_id.clone()],
            recovery_profile: "dkg".into(),
        },
        primes.clone(),
    )
    .unwrap();
    let network = dkg.descriptor.clone();
    let share = || UserShareKey::derive(EVM, &root, &ShareSecret::from_prf_output([9; 32])).unwrap();
    let registration = share().register(&root, &mut rand::rngs::StdRng::seed_from_u64(7)).unwrap();
    let views: Vec<_> = refs.iter().map(|p| p.register_user(&network.key_id, &registration).unwrap()).collect();
    assert!(views.windows(2).all(|w| w[0] == w[1]), "every validator returns the same view");
    let view = views[0].clone();
    let user = Cggmp24UserSigner::new(share(), view.clone(), Box::new(rand::rngs::StdRng::seed_from_u64(8))).unwrap();
    user.set_identity_key(user_identity);
    for i in 0..3 {
        user.set_peer_identity(&pid(i as u8 + 1), identity_public(identity_seed(i))).unwrap();
    }
    run_user_aux(&refs, &user, 1, primes, user_primes.swap_remove(21)).unwrap();
    let ecdsa: Vec<EcdsaCoreUser> = (0..3)
        .map(|i| EcdsaCoreUser {
            root_id: root.clone(),
            user_identity: Bytes(identity_public(user_identity).to_vec()),
            state: Bytes(fs::read(enrollment.path().join(format!("{i}.state"))).unwrap()),
        })
        .collect();

    // The user's EVM wallet at X_u's address, funded and holding the token.
    let key = user_key_descriptor(&network, &UserKeyId::new(root.clone(), EVM), view.address_public_key()).unwrap();
    let adapter: Arc<dyn ChainAdapter> = Arc::new(oic_adapter_evm::EvmAdapter);
    let wallet = wallet_for(adapter.as_ref(), &profile, &key, "wallet-evm-user");
    assert_eq!(wallet.address.as_slice(), evm_address(view.address_key.as_slice()), "the wallet address is X_u's");
    assert_ne!(evm_address(view.address_key.as_slice()), evm_address(network.public_key.bytes.as_slice()));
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
    let dest = world.sign_destination(destination(&profile, "dest-evm", DEST.to_vec(), oic_adapter_evm::address::eip55(&DEST)));
    let mut roots = world.trust_roots(vec![profile.clone()]);
    roots.enrolled_materials = Some(world.enroll(&asset, &wallet, &key, &dest));
    // The roster names the backend of this in-process signer; the harness
    // drops it before any network reactor starts.
    let backend = open_node(&pid(1), roots.clone(), adapter.clone(), providers[0].clone());
    drop(refs);
    drop(providers);
    let mut chain = Chain {
        profile,
        adapter: adapter.clone(),
        source: Arc::new(oic_service_builder::EvmSimulatorEvidence(sim.clone())),
        key,
        wallet,
        asset,
        destination: dest,
        nodes: vec![backend],
    };

    let harness = Harness::start_with(&world, &mut chain, dkg.sealed_shares.clone(), Fault::None, network.clone(), None, Some(ecdsa));
    let adapters = BTreeMap::from([(adapter.manifest().adapter_id, adapter.clone())]);
    let endpoint: Arc<dyn SignerEndpoint> = Arc::new(oic_service_coordinator::Cggmp24UserSignerEndpoint::new(
        user,
        PolicyVerifier::new(inst(), env_id(), roots, adapters).unwrap(),
        Arc::new(InMemoryLedger::new()),
    ));

    let intent = chain.intent("ecdsa-user-network", AMOUNT, 10u128.pow(16), ApprovalMode::ExactCandidate);
    let pol = world.sign_policy(policy(1, vec![rule(&chain.asset.asset_id, 1, 100 * AMOUNT)]));
    world.register(&pol, &intent);
    let job = job(&world, &chain, &pol, &intent, "candidate-ecdsa-user-network", 1, vec![pid(1), pid(2), user_pid.clone()]);
    let family = job.built.candidate.operation_family_id.clone();
    let materials = oic_service_builder::signing_materials(&job.built.package);
    let store = Arc::new(InMemoryOperationStore::new());
    let issued = harness.coordinator_with(&world, &chain, store.clone(), Some(endpoint)).execute(job).unwrap();
    assert!(issued.co_sign.is_none(), "cggmp24 user sessions carry no FROST co-sign record");

    let id = sim.submit(issued.signed.signed.signed_bytes.as_slice()).unwrap();
    sim.mine().unwrap();
    assert!(sim.receipt(&id).unwrap().expect("mined").success);
    assert_eq!(sim.erc20_balance(&token, &DEST).unwrap(), AMOUNT);
    assert_eq!(sim.nonce(&sender), 1, "the transfer was sent from X_u's address");
    assert_eq!(store.lifecycle(&family), LifecycleState::SignatureObserved);
    assert_eq!(*harness.calls.lock().unwrap(), ["reserve", "release", "record_signature"]);

    // AC5: no other open control reaches signing for the ECDSA user key.
    let client = harness.network.gateway.signer(node_id(2));
    let refs = MaterialRefs::of(&materials).unwrap();
    let open = client.request(SessionControl::Open { request_id: 77, envelope: issued.envelope.clone(), materials: refs.clone() }, Some(&materials)).unwrap();
    assert_eq!(open.result.unwrap_err().code, ErrorCode::ScopeMismatch);
    let frost = SessionControl::OpenUser { request_id: 78, envelope: issued.envelope.clone(), materials: refs, user_commitment: Bytes(vec![1]) };
    assert_eq!(client.request(frost, Some(&materials)).unwrap().result.unwrap_err().code, ErrorCode::UnsupportedCapability);

    let reports = harness.finish();
    assert_eq!(reports.iter().map(shares).collect::<Vec<_>>(), [1, 1, 0]);
}

// ---------------------------------------------------------------------------
// Bitcoin and XRPL over signer-core processes (gap 0001-14). Not audited;
// never use with real funds.
// ---------------------------------------------------------------------------

/// One cggmp24 2-of-3 Bitcoin P2WPKH key (`EcdsaSecp256k1Sha256dPrehashed`)
/// per test binary; each validator's provider is seeded as its child core
/// seeds it ([`ecdsa_provider_seed`]), so the core unseals its share.
fn bitcoin_cggmp24_key(network: &NetworkId) -> &'static oic_crypto_provider::DistributedKeyResult {
    use oic_crypto_provider_cggmp24_secp256k1::{Cggmp24Secp256k1Provider, Primes, run_dkg};
    static KEY: std::sync::OnceLock<oic_crypto_provider::DistributedKeyResult> = std::sync::OnceLock::new();
    KEY.get_or_init(|| {
        let primes: Vec<Primes> = serde_json::from_str(include_str!("../../../crates/crypto-provider-cggmp24-secp256k1/tests/fixtures/primes-128.json")).unwrap();
        let providers: Vec<Cggmp24Secp256k1Provider> = (0..3)
            .map(|i| Cggmp24Secp256k1Provider::for_scheme(SchemeId::EcdsaSecp256k1Sha256dPrehashed, pid(i as u8 + 1), ecdsa_provider_seed(i), Box::new(rand::rngs::OsRng)).unwrap())
            .collect();
        let refs: Vec<&Cggmp24Secp256k1Provider> = providers.iter().collect();
        run_dkg(&refs, &ceremony("key-btc-net", network), primes).unwrap()
    })
}

/// A 2-of-3 key ceremony of participants `pid(1)..pid(3)` for `network`.
fn ceremony(key_id: &str, network: &NetworkId) -> KeygenCeremony {
    KeygenCeremony {
        key_id: KeyId::unchecked(key_id),
        key_epoch: Epoch(1),
        institution_id: inst(),
        environment_id: env_id(),
        participants: (1..=3).map(pid).collect(),
        threshold: 2,
        networks: vec![network.clone()],
        recovery_profile: "dkg".into(),
    }
}

fn btc_dest_script() -> Vec<u8> {
    oic_chain_simulator::bitcoin::script_of(&k256::ecdsa::SigningKey::from_bytes(&[0x44u8; 32].into()).unwrap())
}

/// A Bitcoin wallet of `key` on `sim` holding one UTXO per entry of
/// `utxos`. `backend` is an in-process provider of the key's backend whose
/// descriptor the roster names; the harness drops it before any network
/// reactor starts.
fn bitcoin_chain(world: &World, sim: &Arc<oic_chain_simulator::bitcoin::BitcoinSimulator>, key: KeyDescriptor, backend: Arc<dyn CryptoProvider>, utxos: &[u64]) -> Chain {
    let profile = sim.profile();
    let adapter: Arc<dyn ChainAdapter> = Arc::new(oic_adapter_bitcoin::BitcoinAdapter);
    let wallet = wallet_for(adapter.as_ref(), &profile, &key, "wallet-btc-net");
    for (i, value) in utxos.iter().enumerate() {
        if i > 0 && i % oic_chain_simulator::bitcoin::FAUCET_OUTPUTS as usize == 0 {
            sim.mine().unwrap();
        }
        sim.fund(wallet.address.as_slice(), *value).unwrap();
    }
    sim.mine().unwrap();
    let asset = Asset {
        asset_id: AssetId::unchecked("devsim-btc"),
        network_id: profile.network_id.clone(),
        asset: AssetKind::Native,
        decimals: 8,
        symbol: "BTC".into(),
        behavior: AssetBehaviorProfile::Standard,
    };
    let dest = btc_dest_script();
    let display = oic_adapter_bitcoin::address::script_to_address(&dest, oic_adapter_bitcoin::address::AddressNetwork::Regtest).unwrap();
    let destination = world.sign_destination(destination(&profile, "dest-btc", dest, display));
    let node = open_node(&pid(1), world.trust_roots(vec![profile.clone()]), adapter.clone(), backend);
    Chain { profile, adapter, source: Arc::new(oic_service_builder::BitcoinSimulatorEvidence(sim.clone())), key, wallet, asset, destination, nodes: vec![node] }
}

/// Run one 150 000-sat Bitcoin spend of `chain` over the harness's cores
/// with signers 1 and 2; return the signed transaction, after checking the
/// lifecycle, the authority calls, and that every payload session's
/// one-time record at both signers is consumed and bound to its sighash.
fn spend_over_cores(world: &World, harness: Harness, chain: &Chain, name: &str) -> (Vec<u8>, AuthorizationEnvelope) {
    let pol = world.sign_policy(policy(1, vec![rule(&chain.asset.asset_id, 1, 10_000_000)]));
    let intent = chain.intent(name, 150_000, 10_000, ApprovalMode::ExactCandidate);
    world.register(&pol, &intent);
    let job = job(world, chain, &pol, &intent, &format!("candidate-{name}"), 1, vec![pid(1), pid(2)]);
    let family = job.built.candidate.operation_family_id.clone();
    let store = Arc::new(InMemoryOperationStore::new());
    let issued = harness.coordinator(world, chain, store.clone()).execute(job).unwrap_or_else(|e| panic!("{name}: {e}"));
    assert_eq!(store.lifecycle(&family), LifecycleState::SignatureObserved);
    assert_eq!(*harness.calls.lock().unwrap(), ["reserve", "release", "record_signature"]);
    let reports = harness.finish();
    let payloads = &issued.envelope.body.native_signing_payloads;
    assert_eq!(reports.iter().map(shares).collect::<Vec<_>>(), [payloads.len(), payloads.len(), 0], "{name}: one share per payload at each signer");
    for report in &reports[..2] {
        for payload in payloads {
            let session = oic_signer::payload_session_id(&issued.envelope.body.signer_session_id, payload.payload_index, payloads.len()).unwrap();
            let expected = sha256(payload.message_or_digest.as_slice());
            assert!(
                report.records.iter().any(|r| r.session_id.as_ref() == Some(&session) && r.consumed && r.bound_message_hash == Some(expected)),
                "{name}: no consumed record for {session}"
            );
        }
    }
    (issued.signed.signed.signed_bytes.0.clone(), issued.envelope)
}

/// Bitcoin P2WPKH over three signer-core processes: cggmp24 2-of-3 under
/// `EcdsaSecp256k1Sha256dPrehashed`, its rounds exchanged core-to-core on
/// `mpc.sign`. A one-input spend, and a two-input spend whose envelope
/// carries one BIP-143 payload per input (RFC 0001 §3.3): each core opens
/// one session per input from the one `Open`, and the coordinator waits on
/// and releases each. libbitcoinconsensus accepts every input and the
/// simulator mines the payment.
#[test]
fn real_process_cggmp24_bitcoin_p2wpkh_spends_one_and_two_inputs() {
    use oic_chain_simulator::bitcoin::{BitcoinSimConfig, BitcoinSimulator};
    for utxos in [&[400_000u64][..], &[100_000, 100_000]] {
        let world = World::new();
        let sim = Arc::new(BitcoinSimulator::new(BitcoinSimConfig::with_seed([6; 32]), oic_chain_simulator::SimClock::new(UnixSeconds(T0))).unwrap());
        let dkg = bitcoin_cggmp24_key(&sim.profile().network_id);
        assert_eq!(dkg.descriptor.scheme, SchemeId::EcdsaSecp256k1Sha256dPrehashed);
        let backend = Arc::new(
            oic_crypto_provider_cggmp24_secp256k1::Cggmp24Secp256k1Provider::for_scheme(SchemeId::EcdsaSecp256k1Sha256dPrehashed, pid(1), [0x5f; 32], Box::new(rand::rngs::OsRng)).unwrap(),
        );
        let mut chain = bitcoin_chain(&world, &sim, dkg.descriptor.clone(), backend, utxos);
        let harness = Harness::start_with(&world, &mut chain, dkg.sealed_shares.clone(), Fault::None, dkg.descriptor.clone(), None, None);
        let name = format!("btc-net-{}-inputs", utxos.len());
        let (signed, envelope) = spend_over_cores(&world, harness, &chain, &name);
        assert_eq!(envelope.body.native_signing_payloads.len(), utxos.len(), "the spend needs every UTXO");
        for (input, value) in utxos.iter().enumerate() {
            bitcoinconsensus::verify(chain.wallet.address.as_slice(), *value, &signed, None, input).unwrap_or_else(|e| panic!("{name} input {input}: libbitcoinconsensus {e:?}"));
        }
        sim.submit(&signed).unwrap();
        sim.mine().unwrap();
        assert_eq!(sim.balance_at(&sim.head(), &btc_dest_script(), &AssetKind::Native).unwrap(), Amount(150_000), "{name}");
    }
}

/// Bitcoin Taproot (P2TR key path) over three signer-core processes: FROST
/// BIP-340 2-of-3 (`frost-secp256k1-tr`), round 1 and the signing package
/// exchanged core-to-core, for a one-input and a two-input spend.
/// libbitcoinconsensus with the taproot flags accepts every input.
#[test]
fn real_process_frost_taproot_p2tr_spends_one_and_two_inputs() {
    use oic_chain_simulator::bitcoin::{BitcoinSimConfig, BitcoinSimulator};
    use oic_crypto_provider_frost_secp256k1_tr::{FrostTaprootProvider, run_dkg};
    for utxos in [&[400_000u64][..], &[100_000, 100_000]] {
        let world = World::new();
        let config = BitcoinSimConfig { accept_taproot: true, ..BitcoinSimConfig::with_seed([7; 32]) };
        let sim = Arc::new(BitcoinSimulator::new(config, oic_chain_simulator::SimClock::new(UnixSeconds(T0))).unwrap());
        let providers: Vec<FrostTaprootProvider> =
            (0..3).map(|i| FrostTaprootProvider::new(pid(i as u8 + 1), taproot_provider_seed(i), Box::new(rand::rngs::OsRng)).unwrap()).collect();
        let refs: Vec<&FrostTaprootProvider> = providers.iter().collect();
        let dkg = run_dkg(&refs, &ceremony("key-btc-tr-net", &sim.profile().network_id)).unwrap();
        drop(refs);
        assert_eq!(dkg.descriptor.scheme, SchemeId::SchnorrBip340);
        let backend = Arc::new(FrostTaprootProvider::new(pid(1), [0x5e; 32], Box::new(rand::rngs::OsRng)).unwrap());
        let mut chain = bitcoin_chain(&world, &sim, dkg.descriptor.clone(), backend, utxos);
        let harness = Harness::start_with(&world, &mut chain, dkg.sealed_shares.clone(), Fault::None, dkg.descriptor.clone(), None, None);
        let name = format!("btc-tr-net-{}-inputs", utxos.len());
        let (signed, envelope) = spend_over_cores(&world, harness, &chain, &name);
        assert_eq!(envelope.body.native_signing_payloads.len(), utxos.len(), "the spend needs every UTXO");
        let script = chain.wallet.address.as_slice();
        let spent: Vec<bitcoinconsensus::Utxo> =
            utxos.iter().map(|v| bitcoinconsensus::Utxo { script_pubkey: script.as_ptr(), script_pubkey_len: script.len() as u32, value: *v as i64 }).collect();
        for (input, value) in utxos.iter().enumerate() {
            bitcoinconsensus::verify_with_flags(script, *value, &signed, Some(&spent), input, bitcoinconsensus::VERIFY_ALL_PRE_TAPROOT | bitcoinconsensus::VERIFY_TAPROOT)
                .unwrap_or_else(|e| panic!("{name} input {input}: libbitcoinconsensus {e:?}"));
        }
        sim.submit(&signed).unwrap();
        sim.mine().unwrap();
        assert_eq!(sim.balance_at(&sim.head(), &btc_dest_script(), &AssetKind::Native).unwrap(), Amount(150_000), "{name}");
    }
}

/// XRPL over three signer-core processes: FROST Ed25519 2-of-3 signs the
/// Payment's signing blob core-to-core, the adapter inserts `TxnSignature`,
/// and the simulated ledger validates and applies it.
#[test]
fn real_process_frost_2_of_3_xrpl_payment() {
    use oic_adapter_xrpl::address::{destination_bytes, destination_display};
    use oic_chain_simulator::xrpl::{XrplSimConfig, XrplSimulator, account_of};
    let world = World::new();
    let sim = Arc::new(XrplSimulator::new(XrplSimConfig::with_seed([8; 32]), oic_chain_simulator::SimClock::new(UnixSeconds(T0))).unwrap());
    let profile = sim.profile();
    // Seeded as `signer_core_process` seeds each core's provider.
    let providers: Vec<Arc<FrostEd25519Provider>> = (0..3).map(|i| Arc::new(FrostEd25519Provider::with_os_rng(pid(i as u8 + 1), [0x50 + i as u8; 32]).unwrap())).collect();
    let refs: Vec<&FrostEd25519Provider> = providers.iter().map(|p| p.as_ref()).collect();
    let dkg = oic_crypto_provider_frost_ed25519::run_dkg(&refs, &ceremony("key-xrpl-net", &profile.network_id)).unwrap();
    drop(refs);
    let key = dkg.descriptor.clone();
    let adapter: Arc<dyn ChainAdapter> = Arc::new(oic_adapter_xrpl::XrplAdapter);
    let wallet = wallet_for(adapter.as_ref(), &profile, &key, "wallet-xrpl-net");
    let account: [u8; 20] = wallet.address.as_slice()[..20].try_into().unwrap();
    sim.fund(account, 50_000_000).unwrap();
    sim.close_ledgers(2).unwrap();
    let asset = Asset {
        asset_id: AssetId::unchecked("devsim-xrp"),
        network_id: profile.network_id.clone(),
        asset: AssetKind::Native,
        decimals: 6,
        symbol: "XRP".into(),
        behavior: AssetBehaviorProfile::Standard,
    };
    let dest_account = account_of(&SigningKey::from_bytes(&[0x77; 32]));
    let dest = destination_bytes(&dest_account, Some(12));
    let destination = world.sign_destination(destination(&profile, "dest-xrpl", dest.clone(), destination_display(&dest).unwrap()));
    let node = open_node(&pid(1), world.trust_roots(vec![profile.clone()]), adapter.clone(), providers[0].clone());
    drop(providers);
    let mut chain = Chain { profile, adapter, source: Arc::new(oic_service_builder::XrplSimulatorEvidence(sim.clone())), key: key.clone(), wallet, asset, destination, nodes: vec![node] };
    let harness = Harness::start_with(&world, &mut chain, dkg.sealed_shares.clone(), Fault::None, key, None, None);
    let pol = world.sign_policy(policy(1, vec![rule(&chain.asset.asset_id, 1, 100_000_000)]));
    let intent = chain.intent("xrpl-net", 2_000_000, 100, ApprovalMode::ExactCandidate);
    world.register(&pol, &intent);
    let job = job(&world, &chain, &pol, &intent, "candidate-xrpl-net", 1, vec![pid(2), pid(3)]);
    let family = job.built.candidate.operation_family_id.clone();
    let store = Arc::new(InMemoryOperationStore::new());
    let issued = harness.coordinator(&world, &chain, store.clone()).execute(job).unwrap();
    assert_eq!(sim.submit(issued.signed.signed.signed_bytes.as_slice()).unwrap(), issued.signed.signed.chain_tx_id);
    let ledger = sim.close_ledger().unwrap();
    assert_eq!(ledger.transactions.len(), 1);
    assert_eq!(ledger.transactions[0].result, "tesSUCCESS");
    assert_eq!(sim.account(&dest_account).balance, 2_000_000);
    assert_eq!(store.lifecycle(&family), LifecycleState::SignatureObserved);
    assert_eq!(*harness.calls.lock().unwrap(), ["reserve", "release", "record_signature"]);
    let reports = harness.finish();
    assert_eq!(reports.iter().map(shares).collect::<Vec<_>>(), [0, 1, 1]);
}
