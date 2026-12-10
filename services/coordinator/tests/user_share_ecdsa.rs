//! How to sign for a super wallet user key on threshold ECDSA (cggmp24)
//! through the coordinator and the `Signer` boundary. Not audited; never
//! use with real funds.
//!
//! A cggmp24 2-of-3 EVM network key, a user registered under it with its
//! per-user aux info, and an EVM wallet at the user's address key
//! `X_u = A_u + X_net + tau_u*G`. The coordinator drives the user party
//! (`Cggmp24UserSignerEndpoint`) and the validators' in-process `Signer`s
//! with `Cggmp24Secp256k1UserDriver`; the EVM adapter assembles and verifies
//! the signed transaction, and the simulator executes it.
//!
//! The key ceremony and the per-user aux generation run once per test
//! binary ([`enrolled`]), with the validators' per-user state sealed at rest
//! (`Cggmp24Secp256k1Provider::with_user_state`). Every test then starts
//! its validators from a copy of those sealed files, so every test also
//! reloads the per-user state (aux info included) from disk. Expected
//! addresses are recomputed with `k256` and `sha3`, not with the code under
//! test.
//!
//! Verify: `cargo test --locked -p oic-service-coordinator --test user_share_ecdsa`
#[allow(dead_code)]
mod common;

use common::*;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use oic_authorization_state::InMemoryAuthorityStore;
use oic_chain_simulator::evm::{EvmSimConfig, EvmSimulator};
use oic_chain_simulator::SimClock;
use oic_crypto_provider::*;
use oic_crypto_provider_cggmp24_secp256k1::user_share::{run_user_aux, Cggmp24UserSigner, UserKeyView, UserShareKey};
use oic_crypto_provider_cggmp24_secp256k1::{run_dkg, Cggmp24Secp256k1Provider, Primes};
use oic_domain_types::*;
use oic_one_time_state_ledger::{ExternalHighWater, FileHighWater, FileLedger, InMemoryLedger};
use oic_service_builder::EvmSimulatorEvidence;
use oic_service_coordinator::*;
use oic_signer::*;
use rand::{rngs::StdRng, SeedableRng};
use sha3::{Digest, Keccak256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

const EVM: SchemeId = SchemeId::EcdsaSecp256k1Keccak256Prehashed;
const WALLET: &str = "0x2222222222222222222222222222222222222222";
const AT_REST: [u8; 32] = [0x33; 32];
const USER_IDENTITY: [u8; 32] = [0x77; 32];
const AMOUNT: u128 = 1_000_000;
const DEST: [u8; 20] = [0xde; 20];

fn root() -> RootId {
    RootId::from_canonical_address(WALLET).unwrap()
}
fn user_key() -> UserShareKey {
    UserShareKey::derive(EVM, &root(), &ShareSecret::from_prf_output([9; 32])).unwrap()
}
fn user_pid() -> ParticipantId {
    user_participant_id(&root())
}
fn network_key_id() -> KeyId {
    KeyId::unchecked("key-evm-net")
}
fn validator_primes() -> Vec<Primes> {
    serde_json::from_str(include_str!("../../../crates/crypto-provider-cggmp24-secp256k1/tests/fixtures/primes-128.json")).unwrap()
}
fn user_primes() -> Primes {
    let mut all: Vec<Primes> = serde_json::from_str(include_str!("../../../crates/crypto-provider-cggmp24-secp256k1/tests/fixtures/primes-user-128.json")).unwrap();
    all.swap_remove(20)
}
fn identity_seed(i: usize) -> [u8; 32] {
    [0x90 + i as u8; 32]
}
fn identity_public(seed: [u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key().to_bytes()
}
fn evm_network() -> NetworkId {
    EvmSimulator::new(EvmSimConfig::with_seed([7; 32]), SimClock::new(UnixSeconds(T0))).unwrap().profile().network_id
}

/// The EVM address of a compressed secp256k1 key, recomputed with `k256` and `sha3`.
fn evm_address(key: &[u8]) -> Vec<u8> {
    let pk = k256::PublicKey::from_sec1_bytes(key).unwrap();
    Keccak256::digest(&pk.to_encoded_point(false).as_bytes()[1..])[12..].to_vec()
}

/// The once-per-binary enrollment: the network key, every validator's
/// sealed per-user state file (bytes), and the user signer with its aux info.
struct Enrolled {
    network: KeyDescriptor,
    sealed: Vec<(ParticipantId, Bytes)>,
    state_files: Vec<Vec<u8>>,
    view: UserKeyView,
    user: Cggmp24UserSigner,
}

fn enrolled() -> &'static Enrolled {
    static ENROLLED: OnceLock<Enrolled> = OnceLock::new();
    ENROLLED.get_or_init(|| {
        let dir = tempfile::tempdir().unwrap();
        let disk = Disk { dir: dir.path().to_path_buf() };
        let providers: Vec<Arc<Cggmp24Secp256k1Provider>> = (0..3).map(|i| provider(i, &disk)).collect();
        let refs: Vec<&Cggmp24Secp256k1Provider> = providers.iter().map(|p| p.as_ref()).collect();
        let dkg = run_dkg(
            &refs,
            &KeygenCeremony {
                key_id: network_key_id(),
                key_epoch: Epoch(1),
                institution_id: inst(),
                environment_id: env_id(),
                participants: (1..=3).map(pid).collect(),
                threshold: 2,
                networks: vec![evm_network()],
                recovery_profile: "dkg".into(),
            },
            validator_primes(),
        )
        .unwrap();
        let registration = user_key().register(&root(), &mut StdRng::seed_from_u64(7)).unwrap();
        let views: Vec<UserKeyView> = refs.iter().map(|p| p.register_user(&network_key_id(), &registration).unwrap()).collect();
        assert!(views.windows(2).all(|w| w[0] == w[1]), "every validator returns the same view");
        let user = Cggmp24UserSigner::new(user_key(), views[0].clone(), Box::new(StdRng::seed_from_u64(8))).unwrap();
        user.set_identity_key(USER_IDENTITY);
        for (i, p) in providers.iter().enumerate() {
            user.set_peer_identity(p.participant(), identity_public(identity_seed(i))).unwrap();
        }
        run_user_aux(&refs, &user, 1, validator_primes(), user_primes()).unwrap();
        let state_files = (0..3).map(|i| std::fs::read(disk.file(&pid(i as u8 + 1), "user-state")).unwrap()).collect();
        Enrolled { network: dkg.descriptor, sealed: dkg.sealed_shares, state_files, view: views[0].clone(), user }
    })
}

/// Where a party keeps its durable state when the test restarts it.
struct Disk {
    dir: PathBuf,
}

impl Disk {
    fn file(&self, p: &ParticipantId, name: &str) -> PathBuf {
        self.dir.join(format!("{}-{name}", p.as_str().replace(':', "_")))
    }
    /// High-water marks live in their own directory: "separate storage".
    fn mark(&self, p: &ParticipantId, name: &str) -> Arc<dyn ExternalHighWater> {
        let marks = self.dir.join("marks");
        std::fs::create_dir_all(&marks).unwrap();
        Arc::new(FileHighWater::new(marks.join(format!("{}-{name}.hwm", p.as_str().replace(':', "_")))))
    }
    fn ledger(&self, p: &ParticipantId) -> OicResult<Arc<FileLedger>> {
        FileLedger::open_fenced(self.file(p, "ledger"), self.mark(p, "ledger")).map(Arc::new)
    }
    /// A fresh test disk holding a copy of the enrolled validators' sealed per-user state.
    fn enrolled(dir: &Path) -> Disk {
        let disk = Disk { dir: dir.to_path_buf() };
        for (i, bytes) in enrolled().state_files.iter().enumerate() {
            std::fs::write(disk.file(&pid(i as u8 + 1), "user-state"), bytes).unwrap();
        }
        disk
    }
}

/// Validator `i` (0-based) with its per-user state sealed on `disk`, its
/// identity key, and every other party's identity pinned.
fn open_provider(i: usize, disk: &Disk) -> OicResult<Cggmp24Secp256k1Provider> {
    let p = pid(i as u8 + 1);
    let provider = Cggmp24Secp256k1Provider::with_os_rng(p.clone(), [0x61 + i as u8; 32]).with_user_state(disk.file(&p, "user-state"), oic_at_rest::AtRestKey::from_bytes(AT_REST), disk.mark(&p, "user-state"))?;
    provider.set_identity_key(identity_seed(i));
    for j in (0..3).filter(|j| *j != i) {
        provider.set_peer_identity(&pid(j as u8 + 1), identity_public(identity_seed(j)))?;
    }
    provider.set_peer_identity(&user_pid(), identity_public(USER_IDENTITY))?;
    Ok(provider)
}

fn provider(i: usize, disk: &Disk) -> Arc<Cggmp24Secp256k1Provider> {
    Arc::new(open_provider(i, disk).unwrap())
}

/// An EVM chain whose wallet is the super wallet user key `X_u` over the
/// enrolled cggmp24 network key, with three validator signers.
struct UserChain {
    chain: Chain,
    sim: Arc<EvmSimulator>,
    token: [u8; 20],
    providers: Vec<Arc<Cggmp24Secp256k1Provider>>,
    view: UserKeyView,
    roots: TrustRoots,
}

fn user_chain(world: &World, disk: &Disk) -> UserChain {
    let e = enrolled();
    let sim = Arc::new(EvmSimulator::new(EvmSimConfig::with_seed([7; 32]), SimClock::new(UnixSeconds(T0))).unwrap());
    let profile = sim.profile();
    let providers: Vec<Arc<Cggmp24Secp256k1Provider>> = (0..3).map(|i| provider(i, disk)).collect();
    let key = user_key_descriptor(&e.network, &UserKeyId::new(root(), EVM), e.view.address_public_key()).unwrap();
    let adapter: Arc<dyn oic_adapter_api::ChainAdapter> = Arc::new(oic_adapter_evm::EvmAdapter);
    let wallet = wallet_for(adapter.as_ref(), &profile, &key, "wallet-evm-user");
    assert_eq!(wallet.address.as_slice(), evm_address(e.view.address_key.as_slice()), "the wallet address is X_u's");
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
    let destination = world.sign_destination(destination(&profile, "dest-evm", DEST.to_vec(), oic_adapter_evm::address::eip55(&DEST)));
    let mut roots = world.trust_roots(vec![profile.clone()]);
    roots.enrolled_materials = Some(world.enroll(&asset, &wallet, &key, &destination));
    let mut chain = Chain { profile, adapter, source: Arc::new(EvmSimulatorEvidence(sim.clone())), key, wallet, asset, destination, nodes: vec![] };
    chain.nodes = open_nodes(&chain, &roots, &providers, disk).unwrap();
    UserChain { chain, sim, token, providers, view: e.view.clone(), roots }
}

/// One `Signer` per provider with a fenced file ledger on `disk`; each
/// loads the network key, then the user key.
fn open_nodes(chain: &Chain, roots: &TrustRoots, providers: &[Arc<Cggmp24Secp256k1Provider>], disk: &Disk) -> OicResult<Vec<Node>> {
    let e = enrolled();
    let mut nodes = Vec::new();
    for p in providers {
        let id = p.participant().clone();
        let mut node = open_node(&id, roots.clone(), chain.adapter.clone(), p.clone());
        let adapters = BTreeMap::from([(chain.adapter.manifest().adapter_id, chain.adapter.clone())]);
        let identity = SignerIdentity { participant_id: id.clone(), institution_id: inst(), environment_id: env_id() };
        let events = node.events.clone();
        let signer = Signer::open(identity, roots.clone(), adapters, p.clone(), disk.ledger(&id)?, Arc::new(FileGenerationStore::new(disk.file(&id, "generation"))))?
            .with_event_sink(Arc::new(move |ev| events.lock().unwrap().push(ev)));
        node.signer = Arc::new(signer);
        node.signer.load_key(&e.network, &e.sealed.iter().find(|(q, _)| *q == id).unwrap().1)?;
        let loaded = node.signer.load_user_key(&e.network.key_id, &UserKeyId::new(root(), EVM))?;
        assert_eq!(loaded, chain.key, "every validator derives the enrolled user key descriptor");
        nodes.push(node);
    }
    for a in &nodes {
        for b in &nodes {
            if a.id != b.id {
                a.signer.set_peer_generation(&b.id, b.signer.generation())?;
            }
        }
    }
    Ok(nodes)
}

/// The user party: a fresh signer instance that keeps the enrolled aux info
/// and identities (`rotated` to the same share and view copies them).
fn user_signer(view: &UserKeyView) -> Cggmp24UserSigner {
    enrolled().user.rotated(user_key(), view.clone(), Box::new(StdRng::seed_from_u64(11))).unwrap()
}

fn user_endpoint(uc: &UserChain, signer: Cggmp24UserSigner, roots: TrustRoots, ledger: Arc<dyn OneTimeStateLedger>) -> Arc<dyn SignerEndpoint> {
    let adapters = BTreeMap::from([(uc.chain.adapter.manifest().adapter_id, uc.chain.adapter.clone())]);
    let verifier = PolicyVerifier::new(inst(), env_id(), roots, adapters).unwrap();
    Arc::new(Cggmp24UserSignerEndpoint::new(signer, verifier, ledger))
}

fn coordinator_with(world: &World, uc: &UserChain, user: Arc<dyn SignerEndpoint>, store: Arc<InMemoryOperationStore>) -> Coordinator<InMemoryAuthorityStore> {
    let mut endpoints = in_process(&uc.chain.nodes);
    endpoints.push(user);
    coordinator(world, &uc.chain, endpoints, store)
}

fn user_job(world: &World, chain: &Chain, name: &str, participants: Vec<ParticipantId>) -> SigningJob {
    let intent = chain.intent(name, AMOUNT, 10u128.pow(16), ApprovalMode::ExactCandidate);
    let pol = world.sign_policy(policy(1, vec![rule(&chain.asset.asset_id, 1, 100 * AMOUNT)]));
    world.register(&pol, &intent);
    job(world, chain, &pol, &intent, &format!("cand-{name}"), 1, participants)
}

/// Validators `chosen` (1-based) plus the user party, validators first.
fn with_user(chosen: &[u8]) -> Vec<ParticipantId> {
    chosen.iter().map(|n| pid(*n)).chain([user_pid()]).collect()
}

fn mem_store() -> Arc<InMemoryOperationStore> {
    Arc::new(InMemoryOperationStore::new())
}

fn mined(uc: &UserChain, issuance: &Issuance) {
    let id = uc.sim.submit(issuance.signed.signed.signed_bytes.as_slice()).unwrap();
    uc.sim.mine().unwrap();
    assert!(uc.sim.receipt(&id).unwrap().expect("mined").success);
}

/// AC28 through the coordinator (user plus 2-of-3 here; 5-of-7 runs in the
/// crate's `user_share_ac`): the user plus validators 1 and 3 sign an ERC-20
/// transfer from the user's EVM address. The simulator executes it from
/// the address of `X_u`, which is not the address of the network key, and
/// only the two chosen validators produced a share.
#[test]
fn ac28_coordinator_signs_an_evm_transfer_from_the_user_address_with_two_of_three() {
    let world = World::new();
    let tmp = tempfile::tempdir().unwrap();
    let uc = user_chain(&world, &Disk::enrolled(tmp.path()));
    let store = mem_store();
    let coord = coordinator_with(&world, &uc, user_endpoint(&uc, user_signer(&uc.view), uc.roots.clone(), Arc::new(InMemoryLedger::new())), store.clone());
    let job = user_job(&world, &uc.chain, "ac28", with_user(&[1, 3]));
    let family = job.built.candidate.operation_family_id.clone();
    let issuance = coord.execute(job).unwrap();
    assert!(issuance.co_sign.is_none(), "cggmp24 user sessions carry no FROST co-sign record");

    let sender: [u8; 20] = uc.chain.wallet.address.as_slice().try_into().unwrap();
    assert_ne!(evm_address(uc.view.address_key.as_slice()), evm_address(enrolled().network.public_key.bytes.as_slice()));
    mined(&uc, &issuance);
    assert_eq!(uc.sim.erc20_balance(&uc.token, &DEST).unwrap(), AMOUNT);
    assert_eq!(uc.sim.nonce(&sender), 1, "the transfer was sent from X_u's address");
    assert_eq!(store.lifecycle(&family), LifecycleState::SignatureObserved);
    for n in &uc.chain.nodes {
        assert_eq!(n.shares_produced(), usize::from(n.id == pid(1) || n.id == pid(3)), "{}", n.id);
    }
}

/// AC5 (coordinator route, ECDSA): a user-key job whose participant set
/// lacks the user party is refused before anything is reserved, with the
/// threshold of validators or all of them; so is a set with the user and
/// fewer than `t` validators.
#[test]
fn ac05_coordinator_refuses_an_ecdsa_user_key_job_without_the_user_party() {
    let world = World::new();
    let tmp = tempfile::tempdir().unwrap();
    let uc = user_chain(&world, &Disk::enrolled(tmp.path()));
    let cases = [("no-user-t", vec![pid(1), pid(2)], ErrorCode::ScopeMismatch), ("no-user-n", vec![pid(1), pid(2), pid(3)], ErrorCode::ScopeMismatch), ("one-validator", with_user(&[1]), ErrorCode::InvalidRequest)];
    for (name, set, code) in cases {
        let store = mem_store();
        let coord = coordinator_with(&world, &uc, user_endpoint(&uc, user_signer(&uc.view), uc.roots.clone(), Arc::new(InMemoryLedger::new())), store.clone());
        let job = user_job(&world, &uc.chain, name, set);
        let family = job.built.candidate.operation_family_id.clone();
        let err = coord.execute(job).unwrap_err();
        assert_eq!(err.code, code, "{name}: {}", err.detail);
        assert_eq!(store.lifecycle(&family), LifecycleState::Rejected, "{name}");
        assert_eq!(outstanding(&world, &uc.chain.asset.asset_id), Amount::ZERO, "{name}: nothing was reserved");
    }
    assert!(uc.chain.nodes.iter().all(|n| n.events().iter().all(|e| !matches!(e, SignerEvent::SessionOpened { .. }))));
}

/// AC5 (signer route, ECDSA): even a coordinator that skips its own checks
/// cannot get a validator to start a user-key session without the user
/// party: the `Signer` refuses an authority-reserved envelope whose
/// participant set holds only validators.
#[test]
fn ac05_signer_refuses_a_reserved_ecdsa_user_key_envelope_without_the_user_party() {
    let world = World::new();
    let tmp = tempfile::tempdir().unwrap();
    let uc = user_chain(&world, &Disk::enrolled(tmp.path()));
    let job = user_job(&world, &uc.chain, "forged", vec![pid(1), pid(2)]);
    let rule = job.policy.rules[0].clone();
    let body = oic_service_builder::envelope_body(&job.built, uc.chain.adapter.as_ref(), &job.profile, job.grants.clone(), SigningSessionId::unchecked("sess-forged"), vec![pid(1), pid(2)], job.issuance_deadline)
        .unwrap();
    let envelope = world.reserve(&job.built, &rule, body);
    let materials = oic_service_builder::signing_materials(&job.built.package);
    for node in &uc.chain.nodes[..2] {
        let err = node.signer.open_session(&envelope, &materials, now()).unwrap_err();
        assert_eq!(err.code, ErrorCode::ScopeMismatch, "{}", err.detail);
        assert!(err.detail.contains("user party"), "{}", err.detail);
    }
}

/// AC5 (user side, ECDSA): when the user side does not take part (its
/// signer has no per-user aux info, or its own policy check refuses the
/// envelope), the job is aborted before issuance, its exposure is released,
/// and no validator produces a share.
#[test]
fn ac05_ecdsa_job_the_user_side_refuses_aborts_before_issuance() {
    let world = World::new();
    let tmp = tempfile::tempdir().unwrap();
    let uc = user_chain(&world, &Disk::enrolled(tmp.path()));
    let no_aux = Cggmp24UserSigner::new(user_key(), uc.view.clone(), Box::new(StdRng::seed_from_u64(12))).unwrap();
    no_aux.set_identity_key(USER_IDENTITY);
    for i in 0..3 {
        no_aux.set_peer_identity(&pid(i as u8 + 1), identity_public(identity_seed(i))).unwrap();
    }
    // The user side has not enrolled this wallet's materials, so its own check refuses the envelope.
    let mut unenrolled = uc.roots.clone();
    unenrolled.enrolled_materials = None;
    let cases: Vec<(&str, Cggmp24UserSigner, TrustRoots)> = vec![("no-aux", no_aux, uc.roots.clone()), ("user-policy", user_signer(&uc.view), unenrolled)];
    for (name, signer, roots) in cases {
        let store = mem_store();
        let coord = coordinator_with(&world, &uc, user_endpoint(&uc, signer, roots, Arc::new(InMemoryLedger::new())), store.clone());
        let job = user_job(&world, &uc.chain, name, with_user(&[1, 2]));
        let family = job.built.candidate.operation_family_id.clone();
        let err = coord.execute(job).unwrap_err();
        assert_ne!(err.code, ErrorCode::IssuanceUncertain, "{name}: {}", err.detail);
        assert_eq!(store.lifecycle(&family), LifecycleState::AbortedBeforeIssuance, "{name}: {}", err.detail);
        assert_eq!(outstanding(&world, &uc.chain.asset.asset_id), Amount::ZERO, "{name}");
    }
    assert!(uc.chain.nodes.iter().all(|n| n.shares_produced() == 0));
}

/// AC20 (ECDSA) and the restart requirement: validators keep their per-user
/// state sealed (`with_user_state`) and their one-time ledgers fenced; the
/// user keeps a fenced ledger too. After every validator restarts, it
/// reloads the user's view, addend and aux info, and the user key signs
/// again with no new aux run; the replay slot the first operation claimed
/// stays claimed, so a forked authority gets no share for another operation
/// at it. Restoring a ledger snapshot taken before the signature, or the
/// per-user state from before a later rotation, is refused at open, so no
/// signing-nonce record, slot claim or retired user share comes back.
#[test]
fn ac20_ecdsa_restart_keeps_user_state_and_slot_claims_and_refuses_snapshot_rollback() {
    let world = World::new();
    let tmp = tempfile::tempdir().unwrap();
    let disk = Disk::enrolled(tmp.path());
    let user = user_pid();
    let snapshot = tmp.path().join("snapshot");
    std::fs::create_dir(&snapshot).unwrap();
    let mut uc = user_chain(&world, &disk);
    drop(disk.ledger(&user).unwrap()); // the user's device creates its ledger at enrollment
    for p in [pid(1), user.clone()] {
        for name in ["ledger", "user-state"] {
            let from = disk.file(&p, name);
            if from.exists() {
                std::fs::copy(&from, snapshot.join(from.file_name().unwrap())).unwrap();
            }
        }
    }
    let before = {
        let coord = coordinator_with(&world, &uc, user_endpoint(&uc, user_signer(&uc.view), uc.roots.clone(), disk.ledger(&user).unwrap()), mem_store());
        // Not mined yet: the forked job below is built at the same account nonce.
        coord.execute(user_job(&world, &uc.chain, "before", with_user(&[1, 2]))).unwrap()
    };

    // Restart: drop every signer and provider; reopen from disk only.
    uc.chain.nodes.clear();
    uc.providers.clear();
    let providers: Vec<Arc<Cggmp24Secp256k1Provider>> = (0..3).map(|i| provider(i, &disk)).collect();
    for p in &providers {
        assert_eq!(p.user_view(&network_key_id(), &root()).unwrap(), uc.view, "per-user state reloaded from the sealed file");
    }
    uc.chain.nodes = open_nodes(&uc.chain, &uc.roots, &providers, &disk).unwrap();
    uc.providers = providers;

    // The claimed slot survived the restart at the validators: a forked
    // authority that reserves another operation at it gets no share.
    let forked = World::new();
    let fork = coordinator_with(&forked, &uc, user_endpoint(&uc, user_signer(&uc.view), uc.roots.clone(), Arc::new(InMemoryLedger::new())), mem_store());
    let err = fork.execute(user_job(&forked, &uc.chain, "replay-slot", with_user(&[1, 2]))).unwrap_err();
    assert_eq!(err.code, ErrorCode::IssuanceUncertain, "{}", err.detail);
    assert!(uc.chain.nodes[..2].iter().all(|n| n.shares_produced() == 0));
    drop(fork);
    mined(&uc, &before);

    // The next nonce signs with the reloaded state (validators 2 and 3).
    let coord = coordinator_with(&world, &uc, user_endpoint(&uc, user_signer(&uc.view), uc.roots.clone(), disk.ledger(&user).unwrap()), mem_store());
    let after = coord.execute(user_job(&world, &uc.chain, "after", with_user(&[2, 3]))).unwrap();
    mined(&uc, &after);
    assert_eq!(uc.sim.erc20_balance(&uc.token, &DEST).unwrap(), 2 * AMOUNT);
    drop(coord);

    // The user rotates its share: the snapshot's user point is now retired.
    let deal = user_key().rotation_deal(&UserShareKey::derive(EVM, &root(), &ShareSecret::from_prf_output([10; 32])).unwrap(), &uc.view, &mut StdRng::seed_from_u64(13)).unwrap();
    for p in &uc.providers {
        p.accept_user_deal(&network_key_id(), &deal.public, &deal.shares[p.participant()]).unwrap();
    }
    uc.chain.nodes.clear();
    uc.providers.clear();

    // Rollback: put back the snapshots (their marks stay).
    for entry in std::fs::read_dir(&snapshot).unwrap() {
        let entry = entry.unwrap();
        std::fs::copy(entry.path(), tmp.path().join(entry.file_name())).unwrap();
    }
    // The validator's and the user's ledgers refuse to open...
    for p in [pid(1), user.clone()] {
        let err = disk.ledger(&p).err().unwrap();
        assert_eq!(err.code, ErrorCode::RecoveryRequired, "{p}: {}", err.detail);
    }
    // ...and so does the validator's restored per-user state.
    assert_eq!(open_provider(0, &disk).err().unwrap().code, ErrorCode::RecoveryRequired);
}
