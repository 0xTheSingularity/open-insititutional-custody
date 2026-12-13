//! Super wallet user keys through the coordinator and the `Signer` boundary
//! (not audited; never use with real funds).
//!
//! A FROST Ed25519 network key, a user registered under it, and a Solana
//! wallet at the user's address key `X_u`. The coordinator drives the user
//! party (`UserSignerEndpoint` with a passkey) and the validators'
//! in-process `Signer`s; the Solana adapter assembles and verifies the
//! signed transaction, and the simulator executes it.
#[allow(dead_code)]
mod common;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use common::*;
use oic_chain_simulator::solana::{SolanaSimConfig, SolanaSimulator, SolanaTxStatus};
use oic_chain_simulator::SimClock;
use oic_crypto_provider::*;
use oic_crypto_provider_frost_ed25519::user_share::{FrostEd25519UserSigner, PasskeyApprover, UserKeyView, UserShareKey};
use oic_crypto_provider_frost_ed25519::{run_dkg, FrostEd25519Provider};
use oic_domain_types::*;
use oic_one_time_state_ledger::{ExternalHighWater, FileHighWater, FileLedger};
use oic_service_coordinator::*;
use oic_signer::*;
use p256::ecdsa::signature::Signer as _;
use rand::{rngs::StdRng, SeedableRng};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::PathBuf;
use oic_authorization_state::InMemoryAuthorityStore;
use oic_service_builder::SolanaSimulatorEvidence;
use std::sync::Arc;

const RP: &str = "wallet.singularity.example";
const ORIGIN: &str = "https://wallet.singularity.example";
const WALLET: &str = "0x1111111111111111111111111111111111111111";

fn root() -> RootId {
    RootId::from_canonical_address(WALLET).unwrap()
}
fn user_key() -> UserShareKey {
    UserShareKey::derive(&root(), &ShareSecret::from_prf_output([9; 32])).unwrap()
}
fn user_pid() -> ParticipantId {
    user_participant_id(&root())
}
fn network_key_id() -> KeyId {
    KeyId::unchecked("key-sol-net")
}

/// The user's passkey: answers every prompt with an assertion over the
/// statement it is shown, or refuses when `decline` is set.
struct Passkey {
    key: p256::ecdsa::SigningKey,
    decline: bool,
    /// Sign this statement instead of the one requested (a replayed approval).
    replay: Option<Hash32>,
}

impl Passkey {
    fn approver(&self) -> PasskeyApprover {
        let sec1 = self.key.verifying_key().to_encoded_point(true).as_bytes().to_vec();
        PasskeyApprover::new(sec1, RP, vec![ORIGIN.into()]).unwrap()
    }
}

impl PasskeyPrompt for Passkey {
    fn approve(&self, request: &UserApprovalRequest) -> OicResult<Bytes> {
        if self.decline {
            return Err(OicError::new(ErrorCode::ApprovalRequired, "the user declined"));
        }
        let challenge = self.replay.unwrap_or(request.statement);
        let mut auth = Sha256::digest(RP.as_bytes()).to_vec();
        auth.push(0x05); // UP + UV
        auth.extend_from_slice(&1u32.to_be_bytes());
        let client = serde_json::to_vec(&serde_json::json!({
            "type": "webauthn.get", "challenge": URL_SAFE_NO_PAD.encode(challenge.0), "origin": ORIGIN, "crossOrigin": false,
        }))
        .unwrap();
        let mut signed = auth.clone();
        signed.extend_from_slice(&Sha256::digest(&client));
        let sig: p256::ecdsa::Signature = self.key.sign(&signed);
        let der = sig.to_der();
        let assertion = oic_webauthn::Assertion { authenticator_data: &auth, client_data_json: &client, signature: der.as_bytes() };
        Ok(Bytes(oic_webauthn::encode_assertion(assertion).unwrap()))
    }
}

fn passkey() -> Passkey {
    Passkey { key: p256::ecdsa::SigningKey::from_slice(&[7; 32]).unwrap(), decline: false, replay: None }
}

/// Where a validator keeps its durable state when the test restarts it.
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
}

/// A Solana chain whose wallet is a super wallet user key over a FROST
/// `t`-of-`n` network key.
struct UserChain {
    chain: Chain,
    sim: Arc<SolanaSimulator>,
    providers: Vec<Arc<FrostEd25519Provider>>,
    sealed: Vec<(ParticipantId, Bytes)>,
    network: KeyDescriptor,
    view: UserKeyView,
    roots: TrustRoots,
}

fn provider(i: usize, disk: Option<&Disk>) -> Arc<FrostEd25519Provider> {
    let p = pid(i as u8 + 1);
    let mut provider = FrostEd25519Provider::with_os_rng(p.clone(), [0x50 + i as u8; 32]).unwrap();
    if let Some(d) = disk {
        provider = provider.with_user_state(d.file(&p, "user-state"), oic_at_rest::AtRestKey::from_bytes([0x33; 32]), d.mark(&p, "user-state")).unwrap();
    }
    provider.set_identity_key([0x70 + i as u8; 32]);
    Arc::new(provider)
}

fn introduce(providers: &[Arc<FrostEd25519Provider>]) {
    for a in providers {
        for b in providers {
            if a.participant() != b.participant() {
                a.set_peer_identity(b.participant(), b.identity_public_key().unwrap()).unwrap();
            }
        }
    }
}

fn user_chain(world: &World, n: usize, t: u16, disk: Option<&Disk>) -> UserChain {
    let sim = Arc::new(SolanaSimulator::new(SolanaSimConfig::with_seed([3; 32]), SimClock::new(UnixSeconds(T0))).unwrap());
    let profile = sim.profile();
    let ids: Vec<ParticipantId> = (1..=n).map(|i| pid(i as u8)).collect();
    let providers: Vec<Arc<FrostEd25519Provider>> = (0..n).map(|i| provider(i, disk)).collect();
    let refs: Vec<&FrostEd25519Provider> = providers.iter().map(|p| p.as_ref()).collect();
    let dkg = run_dkg(
        &refs,
        &KeygenCeremony {
            key_id: network_key_id(),
            key_epoch: Epoch(1),
            institution_id: inst(),
            environment_id: env_id(),
            participants: ids.clone(),
            threshold: t,
            networks: vec![profile.network_id.clone()],
            recovery_profile: "dkg".into(),
        },
    )
    .unwrap();
    introduce(&providers);
    let registration = user_key().register(&root(), &mut StdRng::seed_from_u64(7)).unwrap();
    for p in &providers {
        p.register_user(&network_key_id(), &registration).unwrap();
    }
    let view = providers[0].user_view(&network_key_id(), &root()).unwrap();
    let user = UserKeyId::new(root(), SchemeId::Ed25519Pure);
    let key = user_key_descriptor(&dkg.descriptor, &user, view.address_public_key()).unwrap();
    let adapter: Arc<dyn oic_adapter_api::ChainAdapter> = Arc::new(oic_adapter_solana::SolanaAdapter);
    let wallet = wallet_for(adapter.as_ref(), &profile, &key, "wallet-sol-user");
    assert_eq!(wallet.address.as_slice(), view.address_key.as_slice(), "the wallet address is X_u");
    let wallet_pk: [u8; 32] = wallet.address.as_slice().try_into().unwrap();
    sim.airdrop(&wallet_pk, 10 * SOL).unwrap();
    let asset = Asset {
        asset_id: AssetId::unchecked("devsim-sol"),
        network_id: profile.network_id.clone(),
        asset: AssetKind::Native,
        decimals: 9,
        symbol: "SOL".into(),
        behavior: AssetBehaviorProfile::Standard,
    };
    sim.advance_slot().unwrap();
    let owner = sol_dest_owner();
    let destination = world.sign_destination(destination(&profile, "dest-sol", owner.to_vec(), oic_adapter_solana::address::to_base58(&owner)));
    let mut roots = world.trust_roots(vec![profile.clone()]);
    roots.enrolled_materials = Some(world.enroll(&asset, &wallet, &key, &destination));
    let mut chain = Chain { profile, adapter, source: Arc::new(SolanaSimulatorEvidence(sim.clone())), key, wallet, asset, destination, nodes: vec![] };
    let network = dkg.descriptor.clone();
    let sealed = dkg.sealed_shares.clone();
    chain.nodes = open_nodes(&chain, &roots, &providers, &network, &sealed, disk).unwrap();
    UserChain { chain, sim, providers, sealed, network, view, roots }
}

/// Open one `Signer` per provider, load the network key and the user key.
fn open_nodes(
    chain: &Chain,
    roots: &TrustRoots,
    providers: &[Arc<FrostEd25519Provider>],
    network: &KeyDescriptor,
    sealed: &[(ParticipantId, Bytes)],
    disk: Option<&Disk>,
) -> OicResult<Vec<Node>> {
    let mut nodes = Vec::new();
    for p in providers {
        let id = p.participant().clone();
        let mut node = open_node(&id, roots.clone(), chain.adapter.clone(), p.clone());
        if let Some(d) = disk {
            let ledger = d.ledger(&id)?;
            let mut adapters: BTreeMap<AdapterId, Arc<dyn oic_adapter_api::ChainAdapter>> = BTreeMap::new();
            adapters.insert(chain.adapter.manifest().adapter_id, chain.adapter.clone());
            let identity = SignerIdentity { participant_id: id.clone(), institution_id: inst(), environment_id: env_id() };
            let events = node.events.clone();
            let signer = Signer::open(identity, roots.clone(), adapters, p.clone(), ledger, Arc::new(FileGenerationStore::new(d.file(&id, "generation"))))?
                .with_event_sink(Arc::new(move |e| events.lock().unwrap().push(e)));
            node.signer = Arc::new(signer);
        }
        node.signer.load_key(network, &sealed.iter().find(|(q, _)| *q == id).unwrap().1)?;
        let loaded = node.signer.load_user_key(&network.key_id, &UserKeyId::new(root(), SchemeId::Ed25519Pure))?;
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

fn user_endpoint(uc: &UserChain, key: &Passkey, ledger: Arc<dyn OneTimeStateLedger>, prompt: Option<Arc<dyn PasskeyPrompt>>) -> Arc<dyn SignerEndpoint> {
    let signer = FrostEd25519UserSigner::new(user_key(), uc.view.clone(), Box::new(StdRng::seed_from_u64(11))).unwrap().with_passkey(key.approver());
    let adapters = BTreeMap::from([(uc.chain.adapter.manifest().adapter_id, uc.chain.adapter.clone())]);
    let verifier = PolicyVerifier::new(inst(), env_id(), uc.roots.clone(), adapters).unwrap();
    Arc::new(UserSignerEndpoint::new(signer, verifier, ledger, prompt))
}

fn coordinator_with(world: &World, uc: &UserChain, user: Arc<dyn SignerEndpoint>, store: Arc<InMemoryOperationStore>) -> Coordinator<InMemoryAuthorityStore> {
    let mut endpoints = in_process(&uc.chain.nodes);
    endpoints.push(user);
    coordinator(world, &uc.chain, endpoints, store)
}

fn user_job(world: &World, chain: &Chain, name: &str, participants: Vec<ParticipantId>) -> SigningJob {
    let intent = chain.intent(name, (SOL / 10).into(), 10_000, ApprovalMode::ExactCandidate);
    let pol = world.sign_policy(policy(1, vec![rule(&chain.asset.asset_id, 1, 100 * SOL as u128)]));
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

fn identities(providers: &[Arc<FrostEd25519Provider>]) -> BTreeMap<ParticipantId, [u8; 32]> {
    providers.iter().map(|p| (p.participant().clone(), p.identity_public_key().unwrap())).collect()
}

fn included(sim: &SolanaSimulator, issuance: &Issuance) {
    let id = sim.submit(issuance.signed.signed.signed_bytes.as_slice()).unwrap();
    sim.advance_slots(2).unwrap();
    assert!(matches!(sim.tx_status(&id).unwrap(), Some(SolanaTxStatus::Included { success: true, .. })), "{:?}", sim.tx_status(&id));
}

fn ed25519_verify_strict(key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let key = ed25519_dalek::VerifyingKey::from_bytes(key.try_into().unwrap()).unwrap();
    let sig = ed25519_dalek::Signature::from_slice(signature).unwrap();
    key.verify_strict(message, &sig).is_ok()
}

/// AC4 (in process): the user plus five of seven validators sign a native
/// Solana transfer from `X_u`; the adapter verifies it, `verify_strict`
/// accepts it under `X_u` (not under the network key), the simulator
/// executes it, and the co-sign record names exactly the five validators.
#[test]
fn ac04_user_plus_five_of_seven_validators_sign_a_solana_transfer_in_process() {
    let world = World::new();
    let uc = user_chain(&world, 7, 5, None);
    let store = mem_store();
    let user_ledger = Arc::new(oic_one_time_state_ledger::InMemoryLedger::new());
    let coord = coordinator_with(&world, &uc, user_endpoint(&uc, &passkey(), user_ledger, Some(Arc::new(passkey()))), store.clone());
    let chosen = [2u8, 3, 5, 6, 7];
    let job = user_job(&world, &uc.chain, "ac04", with_user(&chosen));
    let family = job.built.candidate.operation_family_id.clone();
    let issuance = coord.execute(job).unwrap();

    let payload = &issuance.envelope.body.native_signing_payloads[0];
    let signature = issuance.signed.signed.signed_bytes.as_slice()[1..65].to_vec();
    assert!(ed25519_verify_strict(uc.view.address_key.as_slice(), payload.message_or_digest.as_slice(), &signature));
    assert!(!ed25519_verify_strict(uc.network.public_key.bytes.as_slice(), payload.message_or_digest.as_slice(), &signature));
    included(&uc.sim, &issuance);
    assert_eq!(uc.sim.lamports(&sol_dest_owner()), SOL / 10);
    assert_eq!(store.lifecycle(&family), LifecycleState::SignatureObserved);

    let co_sign = issuance.co_sign.expect("a user session carries its co-sign record");
    let named = co_sign.verify(&identities(&uc.providers)).unwrap();
    // A record stored before co-sign records were tagged by suite still decodes.
    let tagged = serde_json::to_value(&co_sign).unwrap();
    assert_eq!(serde_json::from_value::<UserCoSign>(tagged.clone()).unwrap(), co_sign);
    assert_eq!(serde_json::from_value::<UserCoSign>(tagged["Ed25519"].clone()).unwrap(), co_sign, "legacy untagged record");
    assert_eq!(named, chosen.iter().map(|n| pid(*n)).collect::<Vec<_>>());
    for n in &uc.chain.nodes {
        assert_eq!(n.shares_produced(), usize::from(chosen.iter().any(|c| pid(*c) == n.id)), "{}", n.id);
    }
}

/// AC5 (coordinator route): a user-key job whose participant set lacks the
/// user party is refused before anything is reserved, even with every
/// validator in the set.
/// A retry set for a user key keeps validators first: the first participant
/// aggregates, and the user party (a device endpoint) cannot.
#[test]
fn retry_participants_put_the_user_party_after_the_validators() {
    let world = World::new();
    let uc = user_chain(&world, 5, 3, None);
    let coord = coordinator_with(&world, &uc, user_endpoint(&uc, &passkey(), Arc::new(oic_one_time_state_ledger::InMemoryLedger::new()), None), mem_store());
    let family = OperationFamilyId::unchecked("retry-order");
    let candidates = [user_pid(), pid(5), pid(4), pid(3), pid(2), pid(1)];
    let set = coord.retry_participants(&family, &uc.chain.key, &candidates).unwrap();
    assert_eq!(set, vec![pid(5), pid(4), pid(3), user_pid()]);
}

#[test]
fn ac05_coordinator_refuses_a_user_key_job_without_the_user_party() {
    let world = World::new();
    let uc = user_chain(&world, 3, 2, None);
    let store = mem_store();
    let coord = coordinator_with(&world, &uc, user_endpoint(&uc, &passkey(), Arc::new(oic_one_time_state_ledger::InMemoryLedger::new()), Some(Arc::new(passkey()))), store.clone());
    let job = user_job(&world, &uc.chain, "no-user", vec![pid(1), pid(2), pid(3)]);
    let family = job.built.candidate.operation_family_id.clone();
    let err = coord.execute(job).unwrap_err();
    assert_eq!(err.code, ErrorCode::ScopeMismatch, "{}", err.detail);
    assert_eq!(store.lifecycle(&family), LifecycleState::Rejected);
    assert_eq!(outstanding(&world, &uc.chain.asset.asset_id), Amount::ZERO, "nothing was reserved");
    assert!(uc.chain.nodes.iter().all(|n| n.events().iter().all(|e| !matches!(e, SignerEvent::SessionOpened { .. }))));
}

/// AC5 (signer route): even a coordinator that skips its own checks cannot
/// get a validator to start a user-key session without the user party: the
/// `Signer` refuses an authority-reserved envelope whose participant set
/// holds only validators.
#[test]
fn ac05_signer_refuses_a_reserved_user_key_envelope_without_the_user_party() {
    let world = World::new();
    let uc = user_chain(&world, 3, 2, None);
    let job = user_job(&world, &uc.chain, "forged", vec![pid(1), pid(2)]);
    let rule = job.policy.rules[0].clone();
    let body = oic_service_builder::envelope_body(
        &job.built,
        uc.chain.adapter.as_ref(),
        &job.profile,
        job.grants.clone(),
        SigningSessionId::unchecked("sess-forged"),
        vec![pid(1), pid(2)],
        job.issuance_deadline,
    )
    .unwrap();
    let envelope = world.reserve(&job.built, &rule, body);
    let materials = oic_service_builder::signing_materials(&job.built.package);
    for node in &uc.chain.nodes[..2] {
        let err = node.signer.open_session(&envelope, &materials, now()).unwrap_err();
        assert_eq!(err.code, ErrorCode::ScopeMismatch, "{}", err.detail);
        assert!(err.detail.contains("user party"), "{}", err.detail);
    }
}

/// ECDSA findings section 5.2 (signer route): once a user key is loaded under
/// a network key, the `Signer` refuses an envelope for the network key
/// itself, so validators alone never sign under `X_net`. Network-owned funds
/// use a separate key. The check is in the backend-free `Signer`, so it holds
/// for every backend, FROST included.
#[test]
fn signer_refuses_a_network_key_envelope_once_a_user_key_is_loaded() {
    let world = World::new();
    let uc = user_chain(&world, 3, 2, None);
    let job = user_job(&world, &uc.chain, "net-only", vec![pid(1), pid(2)]);
    let rule = job.policy.rules[0].clone();
    let mut body = oic_service_builder::envelope_body(
        &job.built,
        uc.chain.adapter.as_ref(),
        &job.profile,
        job.grants.clone(),
        SigningSessionId::unchecked("sess-net-only"),
        vec![pid(1), pid(2)],
        job.issuance_deadline,
    )
    .unwrap();
    body.key_id = uc.network.key_id.clone();
    body.key_epoch = uc.network.key_epoch;
    let envelope = world.reserve(&job.built, &rule, body);
    let mut materials = oic_service_builder::signing_materials(&job.built.package);
    materials.key = uc.network.clone();
    for node in &uc.chain.nodes[..2] {
        let err = node.signer.open_session(&envelope, &materials, now()).unwrap_err();
        assert_eq!(err.code, ErrorCode::ScopeMismatch, "{}", err.detail);
        assert!(err.detail.contains("network key of a loaded user key"), "{}", err.detail);
        assert!(node.events().iter().all(|e| !matches!(e, SignerEvent::SessionOpened { .. })));
    }
}

/// AC5 (passkey): without the user's passkey approval of exactly this
/// session (declined, missing, or an approval of another session), the user
/// party never opens, the job is aborted before issuance and its exposure is
/// released; no validator produces a share.
#[test]
fn ac05_user_key_job_without_the_passkey_approval_aborts_before_issuance() {
    let world = World::new();
    let uc = user_chain(&world, 3, 2, None);
    let other = Hash32([0x42; 32]);
    let cases: Vec<(&str, Option<Arc<dyn PasskeyPrompt>>, ErrorCode)> = vec![
        ("declined", Some(Arc::new(Passkey { decline: true, ..passkey() })), ErrorCode::ApprovalRequired),
        ("missing", None, ErrorCode::InvalidSignature),
        ("replayed", Some(Arc::new(Passkey { replay: Some(other), ..passkey() })), ErrorCode::InvalidSignature),
    ];
    for (name, prompt, code) in cases {
        let store = mem_store();
        let coord = coordinator_with(&world, &uc, user_endpoint(&uc, &passkey(), Arc::new(oic_one_time_state_ledger::InMemoryLedger::new()), prompt), store.clone());
        let job = user_job(&world, &uc.chain, name, with_user(&[1, 2]));
        let family = job.built.candidate.operation_family_id.clone();
        let err = coord.execute(job).unwrap_err();
        assert_eq!(err.code, code, "{name}: {}", err.detail);
        assert_eq!(store.lifecycle(&family), LifecycleState::AbortedBeforeIssuance, "{name}");
        assert_eq!(outstanding(&world, &uc.chain.asset.asset_id), Amount::ZERO, "{name}");
    }
    assert!(uc.chain.nodes.iter().all(|n| n.shares_produced() == 0));
}

/// The operation-level binding: once a user session signed one operation at
/// a replay slot (Solana: fee payer and blockhash), a second operation at
/// that slot gets no signature. The authority refuses it at reservation;
/// and when the authority is forked or restored (a second authority with
/// the same enrolled key but none of the first one's state), every
/// validator still refuses at its share round, because the slot claim is in
/// its own ledger.
#[test]
fn second_operation_at_a_claimed_replay_slot_gets_no_signature() {
    let world = World::new();
    let uc = user_chain(&world, 3, 2, None);
    let user_ledger: Arc<dyn OneTimeStateLedger> = Arc::new(oic_one_time_state_ledger::InMemoryLedger::new());
    let coord = coordinator_with(&world, &uc, user_endpoint(&uc, &passkey(), user_ledger.clone(), Some(Arc::new(passkey()))), mem_store());
    // Both jobs are built from the same evidence slot, so the same blockhash.
    let first = user_job(&world, &uc.chain, "op-a", with_user(&[1, 2]));
    let second = user_job(&world, &uc.chain, "op-b", with_user(&[1, 2]));
    coord.execute(first).unwrap();
    assert_eq!(coord.execute(second).unwrap_err().code, ErrorCode::ResourceConflict, "the authority holds the slot");

    let forked = World::new();
    let coord = coordinator_with(&forked, &uc, user_endpoint(&uc, &passkey(), user_ledger, Some(Arc::new(passkey()))), mem_store());
    let err = coord.execute(user_job(&forked, &uc.chain, "op-b", with_user(&[1, 2]))).unwrap_err();
    assert_eq!(err.code, ErrorCode::IssuanceUncertain, "{}", err.detail);
    for n in &uc.chain.nodes[..2] {
        assert_eq!(n.shares_produced(), 1, "{} signed only the first operation", n.id);
    }
}

/// AC20 and the restart requirement: validators keep their per-user state
/// sealed (`with_user_state`) and their one-time ledgers fenced; the user
/// keeps a fenced ledger too. After every party restarts, the reloaded user
/// key signs again, and the slot the first operation claimed stays claimed.
/// Restoring a ledger or the per-user state from a snapshot taken before
/// the signature is refused at open, so no signing-nonce record or slot
/// claim comes back.
#[test]
fn ac20_restart_keeps_user_state_and_slot_claims_and_refuses_snapshot_rollback() {
    let world = World::new();
    let tmp = tempfile::tempdir().unwrap();
    let disk = Disk { dir: tmp.path().to_path_buf() };
    let user = user_pid();
    let snapshot = tmp.path().join("snapshot");
    std::fs::create_dir(&snapshot).unwrap();
    let mut uc = user_chain(&world, 3, 2, Some(&disk));
    drop(disk.ledger(&user).unwrap()); // the user's device creates its ledger at enrollment
    // Snapshot every party's state before anything is signed.
    let snap = |p: &ParticipantId, name: &str| {
        let from = disk.file(p, name);
        if from.exists() {
            std::fs::copy(&from, snapshot.join(from.file_name().unwrap())).unwrap();
        }
    };
    for p in [pid(1), user.clone()] {
        snap(&p, "ledger");
        snap(&p, "user-state");
    }
    let before = {
        let user_ledger = disk.ledger(&user).unwrap();
        let coord = coordinator_with(&world, &uc, user_endpoint(&uc, &passkey(), user_ledger, Some(Arc::new(passkey()))), mem_store());
        let before = coord.execute(user_job(&world, &uc.chain, "before", with_user(&[1, 2]))).unwrap();
        // The chain stays at `before`'s slot until it is included: the
        // forked job below is built at the same blockhash.
        before
    };

    // Restart: drop every signer and provider; reopen from disk only.
    uc.chain.nodes.clear();
    uc.providers.clear();
    let providers: Vec<Arc<FrostEd25519Provider>> = (0..3).map(|i| provider(i, Some(&disk))).collect();
    introduce(&providers);
    for p in &providers {
        assert_eq!(p.user_view(&network_key_id(), &root()).unwrap(), uc.view, "per-user state reloaded from the sealed file");
    }
    uc.chain.nodes = open_nodes(&uc.chain, &uc.roots, &providers, &uc.network, &uc.sealed, Some(&disk)).unwrap();
    uc.providers = providers;
    let user_ledger = disk.ledger(&user).unwrap();
    let coord = coordinator_with(&world, &uc, user_endpoint(&uc, &passkey(), user_ledger, Some(Arc::new(passkey()))), mem_store());

    // The claimed slot survived the restart at the validators: even a
    // forked authority that reserves another operation at it gets no share.
    let forked = World::new();
    let fork = coordinator_with(&forked, &uc, user_endpoint(&uc, &passkey(), disk.ledger(&user).unwrap(), Some(Arc::new(passkey()))), mem_store());
    let replay = user_job(&forked, &uc.chain, "replay-slot", with_user(&[1, 2]));
    let err = fork.execute(replay).unwrap_err();
    assert_eq!(err.code, ErrorCode::IssuanceUncertain, "{}", err.detail);
    assert!(uc.chain.nodes[..2].iter().all(|n| n.shares_produced() == 0));
    drop(fork);
    included(&uc.sim, &before);
    // A new slot signs with the reloaded state.
    uc.sim.advance_slot().unwrap();
    let after = coord.execute(user_job(&world, &uc.chain, "after", with_user(&[2, 3]))).unwrap();
    included(&uc.sim, &after);
    drop(coord);
    uc.chain.nodes.clear();
    uc.providers.clear();

    // Rollback: put back the pre-signature snapshots (their marks stay).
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
    let p1 = pid(1);
    let restored = FrostEd25519Provider::with_os_rng(p1.clone(), [0x50; 32])
        .unwrap()
        .with_user_state(disk.file(&p1, "user-state"), oic_at_rest::AtRestKey::from_bytes([0x33; 32]), disk.mark(&p1, "user-state"));
    assert_eq!(restored.err().unwrap().code, ErrorCode::RecoveryRequired);
}
