//! Coordinator end to end against the real authority, real signers, real
//! backends, and the chain simulators, plus adversarial cases.

mod common;

use common::*;
use ed25519_dalek::{Signer as _, SigningKey};
use oic_authorization_state::{receipt_hash, reservation_id_for, AbortReason, InMemoryAuthorityStore, ReservationState};
use oic_chain_simulator::solana::SolanaTxStatus;
use oic_adapter_api::{ChainAdapter, ChainProfile};
use oic_chain_simulator::evm::{EvmSimConfig, EvmSimulator};
use oic_chain_simulator::SimClock;
use oic_crypto_provider::{DistributedKeyResult, KeygenCeremony, PeerMessage, ProtocolStep};
use oic_crypto_provider_cggmp24_secp256k1::Cggmp24Secp256k1Provider;
use oic_chain_simulator::cosmos::{CosmosSimConfig, CosmosSimulator};
use oic_chain_simulator::bitcoin::{BitcoinSimConfig, BitcoinSimulator};
use oic_service_builder::{BitcoinSimulatorEvidence, CosmosSimulatorEvidence, EvmSimulatorEvidence};
use oic_domain_types::*;
use oic_policy_kernel::Decision;
use oic_service_coordinator::*;
use oic_signer::{envelope_body_hash, SigningMaterials};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, OnceLock};

fn code<T: std::fmt::Debug>(r: OicResult<T>) -> ErrorCode {
    r.expect_err("expected an error").code
}

fn signed_policy(world: &World, asset: &Asset, required: u8, limit: u128) -> PolicyBundle {
    world.sign_policy(policy(1, vec![rule(&asset.asset_id, required, limit)]))
}

fn states(store: &dyn OperationStore, family: &OperationFamilyId) -> Vec<LifecycleState> {
    store.transitions(family).iter().map(|t| t.state).collect()
}

fn mem_store() -> Arc<InMemoryOperationStore> {
    Arc::new(InMemoryOperationStore::new())
}

/// Endpoint wrapper that forwards everything to `inner`, with optional
/// misbehaviour injected at `open_session` and `release`.
struct Wrapped {
    inner: Arc<dyn SignerEndpoint>,
    tamper_open: bool,
    fail_release: bool,
    /// Receipts tried (and expected to be refused) before the real one.
    foreign: Vec<AuthorityReceipt>,
    /// Authority key used to forge a receipt for another session.
    forger: Option<SigningKey>,
    log: Mutex<Vec<(String, Result<Vec<ProtocolStep>, ErrorCode>)>>,
    passed: Mutex<Vec<AuthorityReceipt>>,
}

impl Wrapped {
    fn new(inner: Arc<dyn SignerEndpoint>) -> Wrapped {
        Wrapped { inner, tamper_open: false, fail_release: false, foreign: vec![], forger: None, log: Mutex::new(vec![]), passed: Mutex::new(vec![]) }
    }
}

impl SignerEndpoint for Wrapped {
    fn participant_id(&self) -> ParticipantId {
        self.inner.participant_id()
    }
    fn generation(&self) -> Epoch {
        self.inner.generation()
    }
    fn open_session(&self, envelope: &AuthorizationEnvelope, materials: &SigningMaterials, now: UnixSeconds) -> OicResult<ProtocolStep> {
        if self.tamper_open {
            // A compromised coordinator alters the approved native bytes on the
            // way to this signer (candidate and envelope consistently).
            let mut env = envelope.clone();
            let mut m = materials.clone();
            let last = env.body.native_unsigned_bytes.0.len() - 1;
            env.body.native_unsigned_bytes.0[last] ^= 1;
            m.candidate.native_unsigned_bytes = env.body.native_unsigned_bytes.clone();
            return self.inner.open_session(&env, &m, now);
        }
        self.inner.open_session(envelope, materials, now)
    }
    fn receive(&self, session_id: &SigningSessionId, message: &PeerMessage) -> OicResult<ProtocolStep> {
        self.inner.receive(session_id, message)
    }
    fn release(&self, session_id: &SigningSessionId, release_receipt: &AuthorityReceipt, now: UnixSeconds) -> OicResult<Vec<ProtocolStep>> {
        self.passed.lock().unwrap().push(release_receipt.clone());
        let mut tries: Vec<(String, AuthorityReceipt)> = self.foreign.iter().map(|r| ("foreign".to_string(), r.clone())).collect();
        if let Some(sk) = &self.forger {
            let mut body = release_receipt.body.clone();
            body.signer_session_id = SigningSessionId::unchecked("sess-other");
            let h = receipt_hash(&body).unwrap();
            let forged = AuthorityReceipt {
                body,
                authority_key_id: release_receipt.authority_key_id.clone(),
                signature: SignatureBytes { scheme: SchemeId::Ed25519Pure, bytes: Bytes(sk.sign(&h.0).to_bytes().to_vec()) },
            };
            tries.push(("other-session".to_string(), forged));
        }
        for (what, r) in tries {
            let res = self.inner.release(session_id, &r, now).map_err(|e| e.code);
            self.log.lock().unwrap().push((what, res));
        }
        if self.fail_release {
            return Err(OicError::new(ErrorCode::AuthorityUnavailable, "signer unreachable after release"));
        }
        self.inner.release(session_id, release_receipt, now)
    }
    fn aggregate(&self, session_id: &SigningSessionId, shares: &[(ParticipantId, Bytes)]) -> OicResult<SignatureBytes> {
        self.inner.aggregate(session_id, shares)
    }
    fn abort(&self, session_id: &SigningSessionId) -> OicResult<()> {
        self.inner.abort(session_id)
    }
}

#[test]
fn evm_erc20_end_to_end_signs_and_mines_in_the_simulator() {
    let world = World::new();
    let evm = evm_chain(&world);
    let c = &evm.chain;
    let pol = signed_policy(&world, &c.asset, 1, 10_000_000);
    let intent = c.intent("intent-1", 1_000_000, 10u128.pow(16), ApprovalMode::ExactCandidate);
    world.register(&pol, &intent);
    let store = mem_store();
    let coord = coordinator(&world, c, in_process(&c.nodes), store.clone());
    let j = job(&world, c, &pol, &intent, "cand-1", 1, vec![pid(1)]);
    let family = j.built.candidate.operation_family_id.clone();
    let iss = coord.execute(j).unwrap();

    assert_eq!(iss.envelope.authorization_state_receipt.body.kind, ReceiptKind::Reserved);
    assert_eq!(iss.release_receipt.body.kind, ReceiptKind::Release);
    let ebh = envelope_body_hash(&iss.envelope.body).unwrap();
    assert_eq!(iss.issuance_record.envelope_hash, ebh);
    assert_eq!(iss.release_receipt.body.envelope_body_hash, ebh);
    assert!(iss.envelope.body.signer_session_id.as_str().starts_with("sess-"));

    let id = evm.sim.submit(iss.signed.signed.signed_bytes.as_slice()).unwrap();
    assert_eq!(id, iss.signed.signed.chain_tx_id);
    evm.sim.mine().unwrap();
    let receipt = evm.sim.receipt(&id).unwrap().expect("mined");
    assert!(receipt.success);
    assert_eq!(evm.sim.erc20_balance(&evm.token, &[0xde; 20]).unwrap(), 1_000_000);

    assert_eq!(
        states(store.as_ref(), &family),
        vec![LifecycleState::Reserved, LifecycleState::Authorized, LifecycleState::IssuanceCommitted, LifecycleState::SignatureObserved]
    );
    let rec = store.operation(&family).unwrap();
    assert_eq!(rec.lifecycle, LifecycleState::SignatureObserved);
    assert_eq!(rec.signed_tx_id, Some(id));
    assert_eq!(rec.issuance_id, Some(iss.issuance_record.issuance_id.clone()));
    assert_eq!(rec.session_id, Some(iss.envelope.body.signer_session_id.clone()));
    assert_eq!(rec.envelope_body_hash, Some(ebh));
    let rid = iss.envelope.body.budget_reservation_id.clone();
    assert_eq!(rec.reservation_id, Some(rid.clone()));
    assert!(matches!(world.authority.reservation(&rid).unwrap().state, ReservationState::Released { .. }));
    // SIGNATURE_OBSERVED is ordered at the authority, not only in this log.
    let reservation = world.authority.reservation(&rid).unwrap();
    assert_eq!(reservation.candidate_lifecycle, LifecycleState::SignatureObserved);
    let observed = reservation.observed_signature.unwrap();
    assert_eq!(observed.signed_tx_id, iss.signed.signed.chain_tx_id);
    assert_eq!(observed.signed_transaction_hash, oic_canonical_encoding::sha256(iss.signed.signed.signed_bytes.as_slice()));
    assert_eq!(world.authority.family(&family).unwrap().lifecycle, LifecycleState::SignatureObserved);
    assert_eq!(outstanding(&world, &c.asset.asset_id), Amount(1_000_000), "exposure stays outstanding until finality");
    assert_eq!(c.nodes[0].shares_produced(), 1);
}

#[test]
fn solana_frost_2_of_3_end_to_end_for_every_signing_pair() {
    for set in [[1u8, 2], [2, 3], [1, 3]] {
        let world = World::new();
        let sol = sol_chain(&world, false);
        let c = &sol.chain;
        let pol = signed_policy(&world, &c.asset, 1, 10_000_000);
        let intent = c.intent("intent-1", 1_000_000, 10_000_000, ApprovalMode::ExactCandidate);
        world.register(&pol, &intent);
        let store = mem_store();
        let coord = coordinator(&world, c, in_process(&c.nodes), store.clone());
        let participants: Vec<ParticipantId> = set.iter().map(|n| pid(*n)).collect();
        let j = job(&world, c, &pol, &intent, "cand-1", 1, participants.clone());
        let family = j.built.candidate.operation_family_id.clone();
        let iss = coord.execute(j).unwrap_or_else(|e| panic!("{set:?}: {e}"));
        assert_eq!(iss.envelope.body.participant_set, participants);

        let id = sol.sim.submit(iss.signed.signed.signed_bytes.as_slice()).unwrap();
        sol.sim.advance_slots(2).unwrap();
        match sol.sim.tx_status(&id).unwrap() {
            Some(SolanaTxStatus::Included { success: true, .. }) => {}
            other => panic!("{set:?}: {other:?}"),
        }
        assert_eq!(sol.sim.lamports(&sol_dest_owner()), 1_000_000);
        for n in &c.nodes {
            let expected = usize::from(participants.contains(&n.id));
            assert_eq!(n.shares_produced(), expected, "{set:?} {}", n.id);
        }
        assert_eq!(store.lifecycle(&family), LifecycleState::SignatureObserved);
    }
}

// cggmp24 2-of-3 EVM fixture. It lives here, not in `common`, because other
// crates include `common/mod.rs` without depending on the cggmp24 provider.

/// One cggmp24 2-of-3 key ceremony per test binary (it takes tens of
/// seconds), enrolled for `network`, the EVM simulator's network.
fn cggmp_key(network: &NetworkId) -> &'static DistributedKeyResult {
    static KEY: OnceLock<DistributedKeyResult> = OnceLock::new();
    KEY.get_or_init(|| {
        let primes: Vec<oic_crypto_provider_cggmp24_secp256k1::Primes> =
            serde_json::from_str(include_str!("../../../crates/crypto-provider-cggmp24-secp256k1/tests/fixtures/primes-128.json")).unwrap();
        let providers: Vec<Cggmp24Secp256k1Provider> = (1..=3).map(|i| Cggmp24Secp256k1Provider::with_os_rng(pid(i), [0x60 + i; 32])).collect();
        let refs: Vec<&Cggmp24Secp256k1Provider> = providers.iter().collect();
        oic_crypto_provider_cggmp24_secp256k1::run_dkg(
            &refs,
            &KeygenCeremony {
                key_id: KeyId::unchecked("key-evm-cggmp"),
                key_epoch: Epoch(1),
                institution_id: inst(),
                environment_id: env_id(),
                participants: (1..=3).map(pid).collect(),
                threshold: 2,
                networks: vec![network.clone()],
                recovery_profile: "dkg".into(),
            },
            primes,
        )
        .unwrap()
    })
}

/// Seed of a cggmp24 signer's Ed25519 identity key (signs its round messages).
fn cggmp_identity_seed(p: &ParticipantId) -> [u8; 32] {
    let mut seed = [0x90; 32];
    seed[..p.as_str().len().min(32)].copy_from_slice(&p.as_str().as_bytes()[..p.as_str().len().min(32)]);
    seed
}

fn cggmp_identities() -> BTreeMap<ParticipantId, [u8; 32]> {
    (1..=3).map(pid).map(|p| (p.clone(), SigningKey::from_bytes(&cggmp_identity_seed(&p)).verifying_key().to_bytes())).collect()
}

/// Three signer nodes for a cggmp24 2-of-3 key: each with a fresh provider
/// instance of `scheme` that loaded its sealed share, identities pinned.
fn cggmp_nodes(world: &World, dkg: &DistributedKeyResult, scheme: SchemeId, profile: &ChainProfile, adapter: &Arc<dyn ChainAdapter>, asset: &Asset, wallet: &ChainWallet, destination: &CounterpartyDestination) -> Vec<Node> {
    let key = &dkg.descriptor;
    let providers: Vec<Arc<Cggmp24Secp256k1Provider>> = dkg
        .sealed_shares
        .iter()
        .enumerate()
        .map(|(i, (p, _))| {
            let provider = Arc::new(Cggmp24Secp256k1Provider::for_scheme(scheme, p.clone(), [0x61 + i as u8; 32], Box::new(rand::rngs::OsRng)).unwrap());
            provider.set_identity_key(cggmp_identity_seed(p));
            provider
        })
        .collect();
    for a in &providers {
        for b in &providers {
            if a.participant() != b.participant() {
                a.set_peer_identity(b.participant(), b.identity_public_key().unwrap()).unwrap();
            }
        }
    }
    let mut nodes = Vec::new();
    for ((p, sealed), provider) in dkg.sealed_shares.iter().zip(providers) {
        let mut roots = world.trust_roots(vec![profile.clone()]);
        world.resign_trust(&mut roots, |t| {
            t.accepted_verifier_builds.insert(profile.adapter_id.clone(), [adapter.manifest().verifier_build_hash].into());
        });
        roots.enrolled_materials = Some(world.enroll(asset, wallet, key, destination));
        let node = open_node(p, roots, adapter.clone(), provider);
        node.signer.load_key(key, sealed).unwrap();
        nodes.push(node);
    }
    for a in &nodes {
        for b in &nodes {
            if a.id != b.id {
                a.signer.set_peer_generation(&b.id, b.signer.generation()).unwrap();
            }
        }
    }
    nodes
}

/// EVM simulator with a cggmp24 2-of-3 threshold wallet holding ETH and an
/// ERC-20; three signer nodes, each with a fresh provider instance that
/// loaded its sealed share.
fn evm_cggmp_chain(world: &World) -> EvmChain {
    let sim = Arc::new(EvmSimulator::new(EvmSimConfig::with_seed([7; 32]), SimClock::new(UnixSeconds(T0))).unwrap());
    let profile = sim.profile();
    let dkg = cggmp_key(&profile.network_id);
    let key = dkg.descriptor.clone();
    let adapter: Arc<dyn ChainAdapter> = Arc::new(oic_adapter_evm::EvmAdapter);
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
    let dest_addr = [0xde; 20];
    let destination = world.sign_destination(destination(&profile, "dest-evm", dest_addr.to_vec(), oic_adapter_evm::address::eip55(&dest_addr)));
    let nodes = cggmp_nodes(world, dkg, SchemeId::EcdsaSecp256k1Keccak256Prehashed, &profile, &adapter, &asset, &wallet, &destination);
    let chain = Chain { profile, adapter, source: Arc::new(EvmSimulatorEvidence(sim.clone())), key, wallet, asset, destination, nodes };
    EvmChain { chain, sim, token }
}

/// One cggmp24 2-of-3 key ceremony for the Cosmos scheme
/// (`EcdsaSecp256k1Sha256Prehashed`), enrolled for `network`.
fn cosmos_cggmp_key(network: &NetworkId) -> &'static DistributedKeyResult {
    static KEY: OnceLock<DistributedKeyResult> = OnceLock::new();
    KEY.get_or_init(|| {
        let primes: Vec<oic_crypto_provider_cggmp24_secp256k1::Primes> =
            serde_json::from_str(include_str!("../../../crates/crypto-provider-cggmp24-secp256k1/tests/fixtures/primes-128.json")).unwrap();
        let providers: Vec<Cggmp24Secp256k1Provider> = (1..=3)
            .map(|i| Cggmp24Secp256k1Provider::for_scheme(SchemeId::EcdsaSecp256k1Sha256Prehashed, pid(i), [0x60 + i; 32], Box::new(rand::rngs::OsRng)).unwrap())
            .collect();
        let refs: Vec<&Cggmp24Secp256k1Provider> = providers.iter().collect();
        oic_crypto_provider_cggmp24_secp256k1::run_dkg(
            &refs,
            &KeygenCeremony {
                key_id: KeyId::unchecked("key-cosmos-cggmp"),
                key_epoch: Epoch(1),
                institution_id: inst(),
                environment_id: env_id(),
                participants: (1..=3).map(pid).collect(),
                threshold: 2,
                networks: vec![network.clone()],
                recovery_profile: "dkg".into(),
            },
            primes,
        )
        .unwrap()
    })
}

/// Cosmos SDK simulator with a cggmp24 2-of-3 wallet holding the native
/// denom, and three signer nodes.
fn cosmos_cggmp_chain(world: &World) -> (Chain, Arc<CosmosSimulator>) {
    let sim = Arc::new(CosmosSimulator::new(CosmosSimConfig::with_seed([5; 32]), SimClock::new(UnixSeconds(T0))).unwrap());
    let profile = sim.profile();
    let dkg = cosmos_cggmp_key(&profile.network_id);
    let key = dkg.descriptor.clone();
    let adapter: Arc<dyn ChainAdapter> = Arc::new(oic_adapter_cosmos::CosmosAdapter);
    let wallet = wallet_for(adapter.as_ref(), &profile, &key, "wallet-cosmos-cggmp");
    let sender: [u8; 20] = wallet.address.as_slice().try_into().unwrap();
    sim.fund(&sender, 10_000_000).unwrap();
    sim.produce_block().unwrap();
    let asset = Asset {
        asset_id: AssetId::unchecked("devsim-stake"),
        network_id: profile.network_id.clone(),
        asset: AssetKind::Native,
        decimals: 6,
        symbol: "STAKE".into(),
        behavior: AssetBehaviorProfile::Standard,
    };
    let dest_addr = [0x77; 20];
    let destination = world.sign_destination(destination(&profile, "dest-cosmos", dest_addr.to_vec(), sim.bech32(&dest_addr)));
    let nodes = cggmp_nodes(world, dkg, SchemeId::EcdsaSecp256k1Sha256Prehashed, &profile, &adapter, &asset, &wallet, &destination);
    (Chain { profile, adapter, source: Arc::new(CosmosSimulatorEvidence(sim.clone())), key, wallet, asset, destination, nodes }, sim)
}

/// Cosmos threshold signing: for every signing pair, the coordinator runs
/// cggmp24 over `SHA-256(SignDoc)`, the adapter assembles a `TxRaw` with the
/// 64-byte low-s signature, and the simulator's ante handler accepts it.
#[test]
fn cosmos_cggmp24_2_of_3_end_to_end_for_every_signing_pair() {
    for (n, set) in [[1u8, 2], [2, 3], [3, 1]].into_iter().enumerate() {
        let world = World::new();
        let (c, sim) = cosmos_cggmp_chain(&world);
        assert_eq!(c.key.scheme, SchemeId::EcdsaSecp256k1Sha256Prehashed);
        let pol = signed_policy(&world, &c.asset, 1, 10_000_000);
        let intent = c.intent("intent-1", 1_000_000, 100_000, ApprovalMode::ExactCandidate);
        world.register(&pol, &intent);
        let store = mem_store();
        let coord = coordinator(&world, &c, in_process(&c.nodes), store.clone());
        let participants: Vec<ParticipantId> = set.iter().map(|n| pid(*n)).collect();
        let j = job(&world, &c, &pol, &intent, "cand-1", 1, participants.clone());
        let family = j.built.candidate.operation_family_id.clone();
        let iss = coord.execute(j).unwrap_or_else(|e| panic!("{set:?}: {e}"));
        let raw = oic_adapter_cosmos::tx::TxRaw::decode(iss.signed.signed.signed_bytes.as_slice()).unwrap();
        assert_eq!(raw.signatures.len(), 1);
        assert_eq!(raw.signatures[0].len(), 64, "{set:?}: r || s, no recovery id");

        let before = sim.balance(&[0x77; 20]);
        let id = sim.submit(iss.signed.signed.signed_bytes.as_slice()).unwrap();
        assert_eq!(id, iss.signed.signed.chain_tx_id);
        sim.produce_block().unwrap();
        assert_eq!(sim.tx_result(&id).unwrap().expect("committed").code, 0, "{set:?}");
        assert_eq!(sim.balance(&[0x77; 20]) - before, 1_000_000, "{set:?} run {n}");
        for node in &c.nodes {
            assert_eq!(node.shares_produced(), usize::from(participants.contains(&node.id)), "{set:?} {}", node.id);
        }
        assert_eq!(store.lifecycle(&family), LifecycleState::SignatureObserved);
    }
}

/// One cggmp24 2-of-3 key ceremony for Bitcoin P2WPKH
/// (`EcdsaSecp256k1Sha256dPrehashed`), enrolled for `network`.
fn bitcoin_cggmp_key(network: &NetworkId) -> &'static DistributedKeyResult {
    static KEY: OnceLock<DistributedKeyResult> = OnceLock::new();
    KEY.get_or_init(|| {
        let primes: Vec<oic_crypto_provider_cggmp24_secp256k1::Primes> =
            serde_json::from_str(include_str!("../../../crates/crypto-provider-cggmp24-secp256k1/tests/fixtures/primes-128.json")).unwrap();
        let providers: Vec<Cggmp24Secp256k1Provider> = (1..=3)
            .map(|i| Cggmp24Secp256k1Provider::for_scheme(SchemeId::EcdsaSecp256k1Sha256dPrehashed, pid(i), [0x60 + i; 32], Box::new(rand::rngs::OsRng)).unwrap())
            .collect();
        let refs: Vec<&Cggmp24Secp256k1Provider> = providers.iter().collect();
        oic_crypto_provider_cggmp24_secp256k1::run_dkg(
            &refs,
            &KeygenCeremony {
                key_id: KeyId::unchecked("key-btc-cggmp"),
                key_epoch: Epoch(1),
                institution_id: inst(),
                environment_id: env_id(),
                participants: (1..=3).map(pid).collect(),
                threshold: 2,
                networks: vec![network.clone()],
                recovery_profile: "dkg".into(),
            },
            primes,
        )
        .unwrap()
    })
}

/// Bitcoin simulator with a cggmp24 2-of-3 P2WPKH wallet holding one
/// 400 000-sat UTXO, and three signer nodes.
fn bitcoin_cggmp_chain(world: &World) -> (Chain, Arc<BitcoinSimulator>) {
    bitcoin_cggmp_chain_funded(world, &[400_000])
}

/// The cggmp24 Bitcoin chain with one wallet UTXO per entry of `utxos`.
fn bitcoin_cggmp_chain_funded(world: &World, utxos: &[u64]) -> (Chain, Arc<BitcoinSimulator>) {
    let sim = Arc::new(BitcoinSimulator::new(BitcoinSimConfig::with_seed([6; 32]), SimClock::new(UnixSeconds(T0))).unwrap());
    let profile = sim.profile();
    let dkg = bitcoin_cggmp_key(&profile.network_id);
    let key = dkg.descriptor.clone();
    let adapter: Arc<dyn ChainAdapter> = Arc::new(oic_adapter_bitcoin::BitcoinAdapter);
    let wallet = wallet_for(adapter.as_ref(), &profile, &key, "wallet-btc-cggmp");
    for (i, value) in utxos.iter().enumerate() {
        // Each fund spends one confirmed faucet output; mine before they run out.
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
    let nodes = cggmp_nodes(world, dkg, SchemeId::EcdsaSecp256k1Sha256dPrehashed, &profile, &adapter, &asset, &wallet, &destination);
    (Chain { profile, adapter, source: Arc::new(BitcoinSimulatorEvidence(sim.clone())), key, wallet, asset, destination, nodes }, sim)
}

fn btc_dest_script() -> Vec<u8> {
    oic_chain_simulator::bitcoin::script_of(&k256::ecdsa::SigningKey::from_bytes(&[0x44u8; 32].into()).unwrap())
}

/// Bitcoin P2WPKH threshold signing: for every signing pair, the coordinator
/// runs cggmp24 over the BIP-143 SIGHASH_ALL digest the signers derived
/// from the PSBT, the adapter assembles the witness, and both the
/// simulator and libbitcoinconsensus accept the spend.
#[test]
fn bitcoin_p2wpkh_cggmp24_2_of_3_end_to_end_for_every_signing_pair() {
    for set in [[1u8, 2], [2, 3], [3, 1]] {
        let world = World::new();
        let (c, sim) = bitcoin_cggmp_chain(&world);
        assert_eq!(c.key.scheme, SchemeId::EcdsaSecp256k1Sha256dPrehashed);
        let pol = signed_policy(&world, &c.asset, 1, 10_000_000);
        let intent = c.intent("intent-1", 150_000, 10_000, ApprovalMode::ExactCandidate);
        world.register(&pol, &intent);
        let store = mem_store();
        let coord = coordinator(&world, &c, in_process(&c.nodes), store.clone());
        let participants: Vec<ParticipantId> = set.iter().map(|n| pid(*n)).collect();
        let j = job(&world, &c, &pol, &intent, "cand-1", 1, participants.clone());
        let family = j.built.candidate.operation_family_id.clone();
        let iss = coord.execute(j).unwrap_or_else(|e| panic!("{set:?}: {e}"));
        let signed = iss.signed.signed.signed_bytes.as_slice();

        // Independent check: Bitcoin Core's script interpreter.
        let spent = sim.utxos(c.wallet.address.as_slice());
        assert_eq!(spent.len(), 1);
        bitcoinconsensus::verify(c.wallet.address.as_slice(), spent[0].1.value, signed, None, 0).unwrap_or_else(|e| panic!("{set:?}: libbitcoinconsensus {e:?}"));

        let id = sim.submit(signed).unwrap();
        assert_eq!(id, iss.signed.signed.chain_tx_id);
        sim.mine().unwrap();
        let received = sim.balance_at(&sim.head(), &btc_dest_script(), &AssetKind::Native).unwrap();
        assert_eq!(received, Amount(150_000), "{set:?}");
        for node in &c.nodes {
            assert_eq!(node.shares_produced(), usize::from(participants.contains(&node.id)), "{set:?} {}", node.id);
        }
        assert_eq!(store.lifecycle(&family), LifecycleState::SignatureObserved);
    }
}

/// RFC 0001 §3.3 multi-input Bitcoin: a spend that needs two wallet UTXOs
/// carries two BIP-143 payloads under one envelope. Every signer verifies
/// the envelope once and runs one cggmp24 session per input
/// (`<session>#p0`, `<session>#p1`), each with its own one-time record and
/// released by the authority's one receipt; the adapter assembles both
/// witnesses and libbitcoinconsensus accepts each input. The envelope can
/// be opened neither again nor through the single-payload path.
#[test]
fn bitcoin_p2wpkh_two_inputs_sign_one_cggmp24_session_per_input_under_one_envelope() {
    let world = World::new();
    let (c, sim) = bitcoin_cggmp_chain_funded(&world, &[100_000, 100_000]);
    let pol = signed_policy(&world, &c.asset, 1, 10_000_000);
    let intent = c.intent("intent-2in", 150_000, 10_000, ApprovalMode::ExactCandidate);
    world.register(&pol, &intent);
    let store = mem_store();
    let coord = coordinator(&world, &c, in_process(&c.nodes), store.clone());
    let participants = vec![pid(1), pid(2)];
    let j = job(&world, &c, &pol, &intent, "cand-2in", 1, participants.clone());
    let materials = oic_service_builder::signing_materials(&j.built.package);
    let family = j.built.candidate.operation_family_id.clone();
    let iss = coord.execute(j).unwrap();
    let payloads = &iss.envelope.body.native_signing_payloads;
    assert_eq!(payloads.iter().map(|p| p.payload_index).collect::<Vec<_>>(), vec![0, 1]);
    assert_ne!(payloads[0].message_or_digest, payloads[1].message_or_digest, "each input has its own sighash");

    // Both inputs spend 100,000-sat outputs of the wallet script.
    let signed = iss.signed.signed.signed_bytes.as_slice();
    for input in 0..2 {
        bitcoinconsensus::verify(c.wallet.address.as_slice(), 100_000, signed, None, input).unwrap_or_else(|e| panic!("input {input}: libbitcoinconsensus {e:?}"));
    }
    sim.submit(signed).unwrap();
    sim.mine().unwrap();
    assert_eq!(sim.balance_at(&sim.head(), &btc_dest_script(), &AssetKind::Native).unwrap(), Amount(150_000));
    assert!(sim.utxos(c.wallet.address.as_slice()).iter().all(|(_, out)| out.value < 100_000), "both funding outputs are spent");
    for node in &c.nodes {
        assert_eq!(node.shares_produced(), if participants.contains(&node.id) { 2 } else { 0 }, "{}", node.id);
    }
    assert_eq!(store.lifecycle(&family), LifecycleState::SignatureObserved);

    let signer = &c.nodes[0].signer;
    assert_eq!(code(signer.open_session(&iss.envelope, &materials, now())), ErrorCode::UnsupportedCapability, "the single-payload path refuses two payloads");
    assert_eq!(code(signer.open_payload_sessions(&iss.envelope, &materials, now())), ErrorCode::Conflict, "an envelope's payload sessions open once");
}

/// A spend needing more inputs than a cggmp24 signer runs live sessions at
/// once (`MAX_LIVE_SESSIONS`) is refused before reservation: opening every
/// payload session would evict the first ones, so it could never sign.
#[test]
fn bitcoin_spend_beyond_the_cggmp24_live_session_limit_is_refused_before_reservation() {
    let world = World::new();
    let inputs = oic_crypto_provider_cggmp24_secp256k1::MAX_LIVE_SESSIONS + 1;
    let (c, _sim) = bitcoin_cggmp_chain_funded(&world, &vec![10_000; inputs]);
    let pol = signed_policy(&world, &c.asset, 1, 10_000_000);
    let intent = c.intent("intent-many-in", 10_000 * (inputs as u128 - 1), 10_000, ApprovalMode::ExactCandidate);
    world.register(&pol, &intent);
    let store = mem_store();
    let coord = coordinator(&world, &c, in_process(&c.nodes), store.clone());
    let j = job(&world, &c, &pol, &intent, "cand-many-in", 1, vec![pid(1), pid(2)]);
    assert_eq!(j.built.candidate.signing_payloads.len(), inputs, "the spend needs every UTXO");
    let family = j.built.candidate.operation_family_id.clone();
    let err = coord.execute(j).unwrap_err();
    assert_eq!(err.code, ErrorCode::UnsupportedCapability, "{}", err.detail);
    assert!(err.detail.contains("live cggmp24 sessions"), "{}", err.detail);
    assert_eq!(store.lifecycle(&family), LifecycleState::Rejected);
    assert_eq!(outstanding(&world, &c.asset.asset_id), Amount::ZERO, "nothing was reserved");
    for node in &c.nodes {
        assert_eq!(node.shares_produced(), 0, "{}", node.id);
    }
}

/// A coordinator that stops before release with a two-input Bitcoin job:
/// recovery aborts the envelope's session, which aborts both payload
/// sessions at every signer that opened them, and frees the exposure.
#[test]
fn coordinator_restart_aborts_every_payload_session_of_a_stranded_two_input_spend() {
    let world = World::new();
    let (c, _sim) = bitcoin_cggmp_chain_funded(&world, &[100_000, 100_000]);
    let pol = signed_policy(&world, &c.asset, 1, 10_000_000);
    let intent = c.intent("intent-2in-crash", 150_000, 10_000, ApprovalMode::ExactCandidate);
    world.register(&pol, &intent);
    let j = job(&world, &c, &pol, &intent, "cand-2in-crash", 1, vec![pid(1), pid(2)]);
    let (store, family) = crash_at_release(&world, &c, j, false);
    let restarted = coordinator(&world, &c, in_process(&c.nodes), store.clone());
    let recovered = restarted.recover();
    assert_eq!((recovered[0].from, recovered[0].to), (LifecycleState::Authorized, LifecycleState::AbortedBeforeIssuance));
    assert_eq!(outstanding(&world, &c.asset.asset_id), Amount::ZERO);
    let session = store.operation(&family).unwrap().session_id.unwrap();
    for node in &c.nodes[..2] {
        for index in 0..2 {
            let payload_session = oic_signer::payload_session_id(&session, index, 2).unwrap();
            assert!(node.aborted(&payload_session), "{} {payload_session}", node.id);
        }
        assert_eq!(node.shares_produced(), 0);
    }
}

/// XRPL threshold signing through the coordinator: FROST Ed25519 2-of-3
/// signs the Payment's signing blob, the adapter inserts `TxnSignature`,
/// and the simulated ledger validates it with strict Ed25519 and applies it.
#[test]
fn xrpl_frost_2_of_3_end_to_end_through_the_coordinator() {
    use oic_adapter_xrpl::address::{destination_bytes, destination_display};
    use oic_chain_simulator::xrpl::{account_of, XrplSimConfig, XrplSimulator};
    let world = World::new();
    let sim = Arc::new(XrplSimulator::new(XrplSimConfig::with_seed([8; 32]), SimClock::new(UnixSeconds(T0))).unwrap());
    let profile = sim.profile();
    let ids: Vec<ParticipantId> = (1..=3).map(pid).collect();
    let providers: Vec<Arc<oic_crypto_provider_frost_ed25519::FrostEd25519Provider>> =
        ids.iter().enumerate().map(|(i, p)| Arc::new(oic_crypto_provider_frost_ed25519::FrostEd25519Provider::with_os_rng(p.clone(), [0x70 + i as u8; 32]).unwrap())).collect();
    let refs: Vec<_> = providers.iter().map(|p| p.as_ref()).collect();
    let dkg = oic_crypto_provider_frost_ed25519::run_dkg(
        &refs,
        &KeygenCeremony {
            key_id: KeyId::unchecked("key-xrpl"),
            key_epoch: Epoch(1),
            institution_id: inst(),
            environment_id: env_id(),
            participants: ids.clone(),
            threshold: 2,
            networks: vec![profile.network_id.clone()],
            recovery_profile: "dkg".into(),
        },
    )
    .unwrap();
    let key = dkg.descriptor.clone();
    let adapter: Arc<dyn ChainAdapter> = Arc::new(oic_adapter_xrpl::XrplAdapter);
    let wallet = wallet_for(adapter.as_ref(), &profile, &key, "wallet-xrpl");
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
    let mut nodes = Vec::new();
    for (p, provider) in ids.iter().zip(&providers) {
        let mut roots = world.trust_roots(vec![profile.clone()]);
        world.resign_trust(&mut roots, |t| {
            t.accepted_verifier_builds.insert(profile.adapter_id.clone(), [adapter.manifest().verifier_build_hash].into());
        });
        roots.enrolled_materials = Some(world.enroll(&asset, &wallet, &key, &destination));
        let node = open_node(p, roots, adapter.clone(), provider.clone());
        node.signer.load_key(&key, &dkg.sealed_shares.iter().find(|(q, _)| q == p).unwrap().1).unwrap();
        nodes.push(node);
    }
    for a in &nodes {
        for b in &nodes {
            if a.id != b.id {
                a.signer.set_peer_generation(&b.id, b.signer.generation()).unwrap();
            }
        }
    }
    let c = Chain { profile, adapter, source: Arc::new(oic_service_builder::XrplSimulatorEvidence(sim.clone())), key, wallet, asset, destination, nodes };
    let pol = signed_policy(&world, &c.asset, 1, 100_000_000);
    let intent = c.intent("intent-1", 2_000_000, 100, ApprovalMode::ExactCandidate);
    world.register(&pol, &intent);
    let store = mem_store();
    let coord = coordinator(&world, &c, in_process(&c.nodes), store.clone());
    let j = job(&world, &c, &pol, &intent, "cand-1", 1, vec![pid(2), pid(3)]);
    let family = j.built.candidate.operation_family_id.clone();
    let iss = coord.execute(j).unwrap();
    assert_eq!(sim.submit(iss.signed.signed.signed_bytes.as_slice()).unwrap(), iss.signed.signed.chain_tx_id);
    let ledger = sim.close_ledger().unwrap();
    assert_eq!(ledger.transactions.len(), 1);
    assert_eq!(ledger.transactions[0].result, "tesSUCCESS");
    assert_eq!(sim.account(&dest_account).balance, 2_000_000);
    assert_eq!(c.nodes[0].shares_produced(), 0, "the signer outside the set produced nothing");
    assert_eq!(store.lifecycle(&family), LifecycleState::SignatureObserved);
}

#[test]
fn evm_cggmp24_2_of_3_end_to_end_for_every_signing_pair() {
    for set in [[1u8, 2], [2, 3], [3, 1]] {
        let world = World::new();
        let evm = evm_cggmp_chain(&world);
        let c = &evm.chain;
        let pol = signed_policy(&world, &c.asset, 1, 10_000_000);
        let intent = c.intent("intent-1", 1_000_000, 10u128.pow(16), ApprovalMode::ExactCandidate);
        world.register(&pol, &intent);
        let store = mem_store();
        let coord = coordinator(&world, c, in_process(&c.nodes), store.clone());
        let participants: Vec<ParticipantId> = set.iter().map(|n| pid(*n)).collect();
        let j = job(&world, c, &pol, &intent, "cand-1", 1, participants.clone());
        let family = j.built.candidate.operation_family_id.clone();
        let iss = coord.execute(j).unwrap_or_else(|e| panic!("{set:?}: {e}"));
        assert_eq!(iss.envelope.body.participant_set, participants);

        let id = evm.sim.submit(iss.signed.signed.signed_bytes.as_slice()).unwrap();
        evm.sim.mine().unwrap();
        assert!(evm.sim.receipt(&id).unwrap().expect("mined").success, "{set:?}");
        assert_eq!(evm.sim.erc20_balance(&evm.token, &[0xde; 20]).unwrap(), 1_000_000);
        for n in &c.nodes {
            let expected = usize::from(participants.contains(&n.id));
            assert_eq!(n.shares_produced(), expected, "{set:?} {}", n.id);
        }
        assert_eq!(store.lifecycle(&family), LifecycleState::SignatureObserved);
    }
}

#[test]
fn evm_cggmp24_refuses_a_signing_set_other_than_the_threshold() {
    let world = World::new();
    let evm = evm_cggmp_chain(&world);
    let c = &evm.chain;
    let pol = signed_policy(&world, &c.asset, 1, 10_000_000);
    let intent = c.intent("intent-1", 1_000_000, 10u128.pow(16), ApprovalMode::ExactCandidate);
    world.register(&pol, &intent);
    let store = mem_store();
    let coord = coordinator(&world, c, in_process(&c.nodes), store.clone());
    let j = job(&world, c, &pol, &intent, "cand-1", 1, vec![pid(1), pid(2), pid(3)]);
    let family = j.built.candidate.operation_family_id.clone();
    assert_eq!(code(coord.execute(j)), ErrorCode::InvalidRequest);
    assert_eq!(states(store.as_ref(), &family), vec![LifecycleState::Rejected], "refused before anything was reserved");
    assert_eq!(outstanding(&world, &c.asset.asset_id), Amount(0));
}

#[test]
fn solana_bounded_template_end_to_end() {
    let world = World::new();
    let sol = sol_chain(&world, false);
    let c = &sol.chain;
    let pol = signed_policy(&world, &c.asset, 1, 10_000_000);
    let intent = c.intent("intent-1", 2_500_000, 10_000_000, ApprovalMode::BoundedDirectTransfer);
    world.register(&pol, &intent);
    let coord = coordinator(&world, c, in_process(&c.nodes), mem_store());
    let j = job(&world, c, &pol, &intent, "cand-1", 1, vec![pid(1), pid(3)]);
    let template = j.built.template.clone().expect("template");
    assert!(j.evaluation.decision.is_allow(), "{:?}", j.evaluation.decision);
    let iss = coord.execute(j).unwrap();
    assert!(matches!(&iss.envelope.body.approval_grants[0].body.scope, GrantScope::BoundedDirectTransfer { template: t } if *t == template));
    let id = sol.sim.submit(iss.signed.signed.signed_bytes.as_slice()).unwrap();
    sol.sim.advance_slot().unwrap();
    assert!(matches!(sol.sim.tx_status(&id).unwrap(), Some(SolanaTxStatus::Included { success: true, .. })));
    assert_eq!(sol.sim.lamports(&sol_dest_owner()), 2_500_000);
}

#[test]
fn a_native_bytes_altered_after_approval_abort_before_issuance_and_release_exposure() {
    let world = World::new();
    let sol = sol_chain(&world, false);
    let c = &sol.chain;
    let pol = signed_policy(&world, &c.asset, 1, 10_000_000);
    let intent = c.intent("intent-1", 1_000_000, 10_000_000, ApprovalMode::ExactCandidate);
    world.register(&pol, &intent);
    let mut eps = in_process(&c.nodes);
    let mut tamper = Wrapped::new(eps[1].clone());
    tamper.tamper_open = true;
    eps[1] = Arc::new(tamper);
    let store = mem_store();
    let coord = coordinator(&world, c, eps, store.clone());
    let j = job(&world, c, &pol, &intent, "cand-1", 1, vec![pid(1), pid(2)]);
    let family = j.built.candidate.operation_family_id.clone();
    let rid = reservation_id_for(&family, &j.built.candidate.candidate_id, 1).unwrap();

    assert_eq!(code(coord.execute(j)), ErrorCode::UnverifiableTransaction);
    assert_eq!(store.lifecycle(&family), LifecycleState::AbortedBeforeIssuance);
    assert_eq!(states(store.as_ref(), &family), vec![LifecycleState::Reserved, LifecycleState::AbortedBeforeIssuance]);
    let rec = store.operation(&family).unwrap();
    assert_eq!(rec.last_error.unwrap().code, ErrorCode::UnverifiableTransaction);
    assert_eq!(world.authority.reservation(&rid).unwrap().state, ReservationState::Aborted { reason: AbortReason::BeforeIssuance });
    assert_eq!(outstanding(&world, &c.asset.asset_id), Amount::ZERO, "exposure released");
    let session = rec.session_id.unwrap();
    assert!(c.nodes[0].aborted(&session), "the honest signer's opened session was aborted");
    assert!(c.nodes.iter().all(|n| n.shares_produced() == 0), "no share anywhere");
}

#[test]
fn b_signer_failing_after_release_leaves_issuance_unknown_and_exposure_retained() {
    let world = World::new();
    let sol = sol_chain(&world, false);
    let c = &sol.chain;
    let pol = signed_policy(&world, &c.asset, 1, 10_000_000);
    let intent = c.intent("intent-1", 1_000_000, 10_000_000, ApprovalMode::ExactCandidate);
    world.register(&pol, &intent);
    let mut eps = in_process(&c.nodes);
    let mut failing = Wrapped::new(eps[1].clone());
    failing.fail_release = true;
    eps[1] = Arc::new(failing);
    let store = mem_store();
    let coord = coordinator(&world, c, eps, store.clone());
    let j = job(&world, c, &pol, &intent, "cand-1", 1, vec![pid(1), pid(2)]);
    let family = j.built.candidate.operation_family_id.clone();
    let rid = reservation_id_for(&family, &j.built.candidate.candidate_id, 1).unwrap();

    let err = coord.execute(j).unwrap_err();
    assert_eq!(err.code, ErrorCode::IssuanceUncertain);
    let rec = store.operation(&family).unwrap();
    let session = rec.session_id.clone().unwrap();
    assert!(err.detail.contains(rid.as_str()) && err.detail.contains(session.as_str()), "{}", err.detail);
    assert_eq!(rec.lifecycle, LifecycleState::IssuanceUnknown);
    assert_eq!(
        states(store.as_ref(), &family),
        vec![LifecycleState::Reserved, LifecycleState::Authorized, LifecycleState::IssuanceCommitted, LifecycleState::IssuanceUnknown]
    );
    assert_eq!(rec.last_error.unwrap().code, ErrorCode::AuthorityUnavailable);
    // Not aborted: the reservation is still the released (possibly issued) one.
    let state = world.authority.reservation(&rid).unwrap().state;
    assert!(matches!(state, ReservationState::Released { .. }), "{state:?}");
    assert_eq!(outstanding(&world, &c.asset.asset_id), Amount(1_000_000), "exposure retained");
    assert_eq!(c.nodes[0].shares_produced(), 1, "the honest signer did release its share");
}

#[test]
fn lost_authority_release_reply_never_aborts_or_releases_exposure() {
    use oic_authorization_state::{Authority, ReleaseRequest, ReserveRequest};
    use oic_service_authority_rpc::AuthorityEndpoint;

    struct LoseReleaseReply(Arc<Authority<InMemoryAuthorityStore>>);
    impl AuthorityEndpoint for LoseReleaseReply {
        fn reserve(&self, request: ReserveRequest) -> OicResult<(Reservation, AuthorityReceipt)> {
            self.0.reserve(request)
        }
        fn release(&self, request: ReleaseRequest) -> OicResult<(AuthorityReceipt, IssuanceRecord)> {
            self.0.release(request)?;
            Err(OicError::new(ErrorCode::IssuanceUncertain, "release reply lost after commit"))
        }
        fn abort_before_issuance(&self, id: &ReservationId) -> OicResult<u64> {
            self.0.abort_before_issuance(id)
        }
        fn record_signature(&self, id: &ReservationId, observation: oic_authorization_state::SignatureObservation) -> OicResult<LifecycleState> {
            self.0.record_signature(id, observation)
        }
    }

    let world = World::new();
    let sol = sol_chain(&world, false);
    let c = &sol.chain;
    let pol = signed_policy(&world, &c.asset, 1, 10_000_000);
    let intent = c.intent("intent-lost-release", 1_000_000, 10_000_000, ApprovalMode::ExactCandidate);
    world.register(&pol, &intent);
    let store = mem_store();
    let coord = SigningCoordinator::new(
        Arc::new(LoseReleaseReply(world.authority.clone())),
        in_process(&c.nodes),
        vec![c.adapter.clone()],
        world.clock.clone(),
        store.clone(),
    )
    .unwrap();
    let j = job(&world, c, &pol, &intent, "cand-lost-release", 1, vec![pid(1), pid(2)]);
    let family = j.built.candidate.operation_family_id.clone();
    assert_eq!(coord.execute(j).unwrap_err().code, ErrorCode::IssuanceUncertain);
    let record = store.operation(&family).unwrap();
    assert_eq!(record.lifecycle, LifecycleState::IssuanceUnknown);
    assert!(matches!(world.authority.reservation(record.reservation_id.as_ref().unwrap()).unwrap().state, ReservationState::Released { .. }));
    assert_eq!(outstanding(&world, &c.asset.asset_id), Amount(1_000_000));
    for node in &c.nodes[..2] {
        assert!(!node.aborted(record.session_id.as_ref().unwrap()), "a lost reply does not prove a release failed");
        assert_eq!(node.shares_produced(), 0, "the coordinator did not receive a receipt to forward");
    }
}

#[test]
fn c_two_jobs_within_limit_alone_exceed_it_together_and_the_second_fails_at_reserve() {
    let world = World::new();
    let sol = sol_chain(&world, false);
    let c = &sol.chain;
    let pol = signed_policy(&world, &c.asset, 1, 1_500_000);
    let i1 = c.intent("intent-1", 1_000_000, 10_000_000, ApprovalMode::ExactCandidate);
    let i2 = c.intent("intent-2", 1_000_000, 10_000_000, ApprovalMode::ExactCandidate);
    world.register(&pol, &i1);
    world.register(&pol, &i2);
    let store = mem_store();
    let coord = coordinator(&world, c, in_process(&c.nodes), store.clone());
    // Both evaluated against the same (empty) exposure: each fits alone.
    let j1 = job(&world, c, &pol, &i1, "cand-1", 1, vec![pid(1), pid(2)]);
    sol.sim.advance_slot().unwrap();
    let j2 = job(&world, c, &pol, &i2, "cand-2", 1, vec![pid(1), pid(2)]);
    assert!(j1.evaluation.decision.is_allow() && j2.evaluation.decision.is_allow());
    let f2 = j2.built.candidate.operation_family_id.clone();
    let rid2 = reservation_id_for(&f2, &j2.built.candidate.candidate_id, 1).unwrap();

    coord.execute(j1).unwrap();
    let err = coord.execute(j2).unwrap_err();
    assert_eq!(err.code, ErrorCode::BudgetExceeded, "{err}");
    assert_eq!(store.lifecycle(&f2), LifecycleState::Rejected);
    assert_eq!(code(world.authority.reservation(&rid2)), ErrorCode::NotFound);
    assert_eq!(outstanding(&world, &c.asset.asset_id), Amount(1_000_000));
    assert_eq!(c.nodes[0].shares_produced() + c.nodes[1].shares_produced(), 2, "only the first job produced shares");
}

#[test]
fn d_job_without_required_grants_never_reaches_the_authority() {
    let world = World::new();
    let sol = sol_chain(&world, false);
    let c = &sol.chain;
    let pol = signed_policy(&world, &c.asset, 1, 10_000_000);
    let intent = c.intent("intent-1", 1_000_000, 10_000_000, ApprovalMode::ExactCandidate);
    world.register(&pol, &intent);
    let store = mem_store();
    let coord = coordinator(&world, c, in_process(&c.nodes), store.clone());
    let j = job(&world, c, &pol, &intent, "cand-1", 0, vec![pid(1), pid(2)]);
    assert!(matches!(j.evaluation.decision, Decision::RequireApprovals { .. }));
    let family = j.built.candidate.operation_family_id.clone();
    let rid = reservation_id_for(&family, &j.built.candidate.candidate_id, 1).unwrap();
    assert_eq!(code(coord.execute(j.clone())), ErrorCode::ApprovalRequired);
    assert_eq!(store.lifecycle(&family), LifecycleState::AwaitingApproval);
    assert_eq!(code(world.authority.reservation(&rid)), ErrorCode::NotFound);

    let mut denied = j.clone();
    denied.evaluation.decision = Decision::Deny { reasons: vec![oic_policy_kernel::ReasonCode::DeniedDestination] };
    assert_eq!(code(coord.execute(denied)), ErrorCode::PolicyDenied);
    assert_eq!(store.lifecycle(&family), LifecycleState::Rejected);

    // A caller that lies about the decision (Allow without grants) is stopped
    // by the authority's own approver count; nothing is reserved.
    let mut lying = j;
    lying.evaluation.decision = Decision::Allow { rule_id: "r-1".into() };
    lying.evaluation.matched_rule = Some(pol.rules[0].clone());
    assert_eq!(code(coord.execute(lying)), ErrorCode::ApprovalRequired);
    assert_eq!(code(world.authority.reservation(&rid)), ErrorCode::NotFound);
    assert_eq!(outstanding(&world, &c.asset.asset_id), Amount::ZERO);
    assert!(c.nodes.iter().all(|n| !n.events().iter().any(|e| matches!(e, oic_signer::SignerEvent::SessionOpened { .. }))), "no signer session opened");
}

#[test]
fn e_receipts_other_than_the_authoritys_are_never_accepted_by_signers() {
    let world = World::new();
    let sol = sol_chain(&world, false);
    let c = &sol.chain;
    let pol = signed_policy(&world, &c.asset, 1, 10_000_000);
    let i1 = c.intent("intent-1", 1_000_000, 10_000_000, ApprovalMode::ExactCandidate);
    let i2 = c.intent("intent-2", 1_000_000, 10_000_000, ApprovalMode::ExactCandidate);
    world.register(&pol, &i1);
    world.register(&pol, &i2);
    let first = coordinator(&world, c, in_process(&c.nodes), mem_store()).execute(job(&world, c, &pol, &i1, "cand-1", 1, vec![pid(1), pid(2)])).unwrap();
    sol.sim.advance_slot().unwrap();

    let probes: Vec<Arc<Wrapped>> = in_process(&c.nodes)
        .into_iter()
        .map(|inner| {
            let mut w = Wrapped::new(inner);
            w.foreign = vec![first.release_receipt.clone(), first.envelope.authorization_state_receipt.clone()];
            w.forger = Some(world.authority_sk.clone());
            Arc::new(w)
        })
        .collect();
    let eps: Vec<Arc<dyn SignerEndpoint>> = probes.iter().map(|p| p.clone() as Arc<dyn SignerEndpoint>).collect();
    let second = coordinator(&world, c, eps, mem_store()).execute(job(&world, c, &pol, &i2, "cand-2", 1, vec![pid(1), pid(2)])).unwrap();

    for p in &probes[..2] {
        assert_eq!(*p.passed.lock().unwrap(), vec![second.release_receipt.clone()], "the coordinator passed exactly the authority's receipt");
        let log = p.log.lock().unwrap().clone();
        assert_eq!(
            log,
            vec![
                ("foreign".to_string(), Err(ErrorCode::InvalidSignature)),
                ("foreign".to_string(), Err(ErrorCode::InvalidSignature)),
                ("other-session".to_string(), Err(ErrorCode::ScopeMismatch)),
            ]
        );
    }
    assert!(probes[2].passed.lock().unwrap().is_empty(), "the non-participant was never contacted");
    // One share per job per participant: the refused receipts produced none.
    assert_eq!(c.nodes[0].shares_produced(), 2);
    assert_eq!(c.nodes[1].shares_produced(), 2);
    assert_eq!(c.nodes[2].shares_produced(), 0);
}

#[test]
fn misconfigured_jobs_fail_before_anything_is_reserved() {
    let world = World::new();
    let sol = sol_chain(&world, false);
    let c = &sol.chain;
    let pol = signed_policy(&world, &c.asset, 1, 10_000_000);
    let intent = c.intent("intent-1", 1_000_000, 10_000_000, ApprovalMode::ExactCandidate);
    world.register(&pol, &intent);
    let store = mem_store();
    // Only signer-1 is reachable.
    let coord = coordinator(&world, c, in_process(&c.nodes[..1]), store.clone());
    let j = job(&world, c, &pol, &intent, "cand-1", 1, vec![pid(1), pid(2)]);
    let family = j.built.candidate.operation_family_id.clone();
    let rid = reservation_id_for(&family, &j.built.candidate.candidate_id, 1).unwrap();
    assert_eq!(code(coord.execute(j.clone())), ErrorCode::NotFound);
    let mut single = j.clone();
    single.participant_set = vec![pid(1)];
    assert_eq!(code(coord.execute(single)), ErrorCode::InvalidRequest, "FROST cannot sign with one participant");
    let mut stranger = j.clone();
    stranger.participant_set = vec![pid(1), pid(9)];
    assert_eq!(code(coord.execute(stranger)), ErrorCode::ScopeMismatch);
    let mut other_policy = j.clone();
    other_policy.policy = signed_policy(&world, &c.asset, 0, 10_000_000);
    assert_eq!(code(coord.execute(other_policy)), ErrorCode::StalePolicy);
    let mut wrong_rule = j.clone();
    wrong_rule.evaluation.matched_rule = None;
    assert_eq!(code(coord.execute(wrong_rule)), ErrorCode::InvalidRequest);
    let no_adapter = Coordinator::<InMemoryAuthorityStore>::new(world.authority.clone(), in_process(&c.nodes), vec![], world.clock.clone(), store.clone()).unwrap();
    assert_eq!(code(no_adapter.execute(j)), ErrorCode::UnsupportedCapability);
    assert_eq!(code(world.authority.reservation(&rid)), ErrorCode::NotFound);
    assert!(store.transitions(&family).iter().all(|t| t.state == LifecycleState::Rejected));
    // Duplicate endpoints or adapters are configuration errors.
    let mut dup = in_process(&c.nodes);
    dup.push(dup[0].clone());
    assert!(Coordinator::<InMemoryAuthorityStore>::new(world.authority.clone(), dup, vec![], world.clock.clone(), store.clone()).is_err());
    assert!(Coordinator::<InMemoryAuthorityStore>::new(world.authority.clone(), vec![], vec![c.adapter.clone(), c.adapter.clone()], world.clock.clone(), store).is_err());
}

/// Authority seam whose `release` stops the coordinator process (a panic
/// unwinding out of `execute`) before or after the authority commits.
struct CrashAtRelease {
    inner: Arc<oic_authorization_state::Authority<InMemoryAuthorityStore>>,
    commit_first: bool,
}

impl oic_service_authority_rpc::AuthorityEndpoint for CrashAtRelease {
    fn reserve(&self, request: oic_authorization_state::ReserveRequest) -> OicResult<(Reservation, AuthorityReceipt)> {
        self.inner.reserve(request)
    }
    fn release(&self, request: oic_authorization_state::ReleaseRequest) -> OicResult<(AuthorityReceipt, IssuanceRecord)> {
        if self.commit_first {
            self.inner.release(request)?;
        }
        panic!("coordinator process crashed at release");
    }
    fn abort_before_issuance(&self, id: &ReservationId) -> OicResult<u64> {
        self.inner.abort_before_issuance(id)
    }
    fn record_signature(&self, reservation_id: &ReservationId, observation: oic_authorization_state::SignatureObservation) -> OicResult<LifecycleState> {
        self.inner.record_signature(reservation_id, observation)
    }
}

/// Run `job` on a coordinator that crashes at release, then return the
/// store it left behind and the family.
fn crash_at_release(world: &World, c: &Chain, job: SigningJob, commit_first: bool) -> (Arc<InMemoryOperationStore>, OperationFamilyId) {
    let store = mem_store();
    let family = job.built.candidate.operation_family_id.clone();
    let crashing = SigningCoordinator::new(
        Arc::new(CrashAtRelease { inner: world.authority.clone(), commit_first }),
        in_process(&c.nodes),
        vec![c.adapter.clone()],
        world.clock.clone(),
        store.clone(),
    )
    .unwrap();
    let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| crashing.execute(job)));
    assert!(crashed.is_err(), "the coordinator must stop at release");
    assert_eq!(states(store.as_ref(), &family), vec![LifecycleState::Reserved, LifecycleState::Authorized]);
    (store, family)
}

#[test]
fn coordinator_restart_aborts_a_candidate_stranded_before_release_and_frees_its_exposure() {
    let world = World::new();
    let sol = sol_chain(&world, false);
    let c = &sol.chain;
    let pol = signed_policy(&world, &c.asset, 1, 1_500_000);
    let intent = c.intent("intent-crash-pre", 1_000_000, 10_000_000, ApprovalMode::ExactCandidate);
    world.register(&pol, &intent);
    let j = job(&world, c, &pol, &intent, "cand-crash-pre", 1, vec![pid(1), pid(2)]);
    let (store, family) = crash_at_release(&world, c, j, false);
    let rid = store.operation(&family).unwrap().reservation_id.unwrap();
    assert_eq!(world.authority.reservation(&rid).unwrap().state, ReservationState::Reserved);
    assert_eq!(outstanding(&world, &c.asset.asset_id), Amount(1_000_000), "the crash stranded the exposure");

    // Restart: a new coordinator over the same durable log reconciles it.
    let restarted = coordinator(&world, c, in_process(&c.nodes), store.clone());
    let recovered = restarted.recover();
    assert_eq!(recovered.len(), 1);
    assert_eq!((recovered[0].from, recovered[0].to, recovered[0].error.clone()), (LifecycleState::Authorized, LifecycleState::AbortedBeforeIssuance, None));
    assert_eq!(store.lifecycle(&family), LifecycleState::AbortedBeforeIssuance);
    assert!(matches!(world.authority.reservation(&rid).unwrap().state, ReservationState::Aborted { reason: AbortReason::BeforeIssuance }));
    assert_eq!(outstanding(&world, &c.asset.asset_id), Amount::ZERO, "exposure released");
    let session = store.operation(&family).unwrap().session_id.unwrap();
    assert!(c.nodes[..2].iter().all(|n| n.aborted(&session)), "opened sessions were aborted");
    assert!(restarted.recover().is_empty(), "a second recovery finds nothing in flight");

    // The freed budget is usable: a second intent of the same size now fits
    // the 1.5M limit that the stranded reservation would have exceeded.
    let intent2 = c.intent("intent-crash-pre-2", 1_000_000, 10_000_000, ApprovalMode::ExactCandidate);
    world.register(&pol, &intent2);
    let j2 = job(&world, c, &pol, &intent2, "cand-crash-pre-2", 1, vec![pid(1), pid(2)]);
    restarted.execute(j2).expect("budget freed by recovery");
}

#[test]
fn coordinator_restart_after_a_committed_release_records_issuance_unknown_and_keeps_exposure() {
    let world = World::new();
    let sol = sol_chain(&world, false);
    let c = &sol.chain;
    let pol = signed_policy(&world, &c.asset, 1, 10_000_000);
    let intent = c.intent("intent-crash-post", 1_000_000, 10_000_000, ApprovalMode::ExactCandidate);
    world.register(&pol, &intent);
    let j = job(&world, c, &pol, &intent, "cand-crash-post", 1, vec![pid(1), pid(2)]);
    let (store, family) = crash_at_release(&world, c, j, true);
    let rid = store.operation(&family).unwrap().reservation_id.unwrap();

    let recovered = coordinator(&world, c, in_process(&c.nodes), store.clone()).recover();
    assert_eq!(recovered.len(), 1);
    assert_eq!((recovered[0].from, recovered[0].to), (LifecycleState::Authorized, LifecycleState::IssuanceUnknown));
    assert_eq!(recovered[0].error, None);
    assert_eq!(store.lifecycle(&family), LifecycleState::IssuanceUnknown);
    assert_eq!(store.operation(&family).unwrap().last_error.unwrap().code, ErrorCode::IssuanceUncertain);
    assert!(matches!(world.authority.reservation(&rid).unwrap().state, ReservationState::Released { .. }));
    assert_eq!(outstanding(&world, &c.asset.asset_id), Amount(1_000_000), "a possibly issued signature keeps its exposure");
}

#[test]
fn coordinator_restart_after_issuance_committed_records_issuance_unknown() {
    struct CrashAfterCommit(Arc<dyn SignerEndpoint>);
    impl SignerEndpoint for CrashAfterCommit {
        fn participant_id(&self) -> ParticipantId {
            self.0.participant_id()
        }
        fn generation(&self) -> Epoch {
            self.0.generation()
        }
        fn open_session(&self, e: &AuthorizationEnvelope, m: &SigningMaterials, now: UnixSeconds) -> OicResult<ProtocolStep> {
            self.0.open_session(e, m, now)
        }
        fn receive(&self, s: &SigningSessionId, m: &PeerMessage) -> OicResult<ProtocolStep> {
            self.0.receive(s, m)
        }
        fn release(&self, _: &SigningSessionId, _: &AuthorityReceipt, _: UnixSeconds) -> OicResult<Vec<ProtocolStep>> {
            panic!("coordinator process crashed while delivering the release receipt");
        }
        fn aggregate(&self, s: &SigningSessionId, shares: &[(ParticipantId, Bytes)]) -> OicResult<SignatureBytes> {
            self.0.aggregate(s, shares)
        }
        fn abort(&self, s: &SigningSessionId) -> OicResult<()> {
            self.0.abort(s)
        }
    }

    let world = World::new();
    let sol = sol_chain(&world, false);
    let c = &sol.chain;
    let pol = signed_policy(&world, &c.asset, 1, 10_000_000);
    let intent = c.intent("intent-crash-commit", 1_000_000, 10_000_000, ApprovalMode::ExactCandidate);
    world.register(&pol, &intent);
    let mut eps = in_process(&c.nodes);
    eps[0] = Arc::new(CrashAfterCommit(eps[0].clone()));
    let store = mem_store();
    let j = job(&world, c, &pol, &intent, "cand-crash-commit", 1, vec![pid(1), pid(2)]);
    let family = j.built.candidate.operation_family_id.clone();
    let crashing = coordinator(&world, c, eps, store.clone());
    assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| crashing.execute(j))).is_err());
    assert_eq!(store.lifecycle(&family), LifecycleState::IssuanceCommitted);

    let recovered = coordinator(&world, c, in_process(&c.nodes), store.clone()).recover();
    assert_eq!(recovered.len(), 1);
    assert_eq!((recovered[0].from, recovered[0].to), (LifecycleState::IssuanceCommitted, LifecycleState::IssuanceUnknown));
    assert_eq!(store.lifecycle(&family), LifecycleState::IssuanceUnknown);
    assert_eq!(outstanding(&world, &c.asset.asset_id), Amount(1_000_000));
}

#[test]
fn coordinator_restart_over_a_file_store_recovers_after_reopen() {
    let world = World::new();
    let sol = sol_chain(&world, false);
    let c = &sol.chain;
    let pol = signed_policy(&world, &c.asset, 1, 10_000_000);
    let intent = c.intent("intent-crash-file", 1_000_000, 10_000_000, ApprovalMode::ExactCandidate);
    world.register(&pol, &intent);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("coordinator.jsonl");
    let j = job(&world, c, &pol, &intent, "cand-crash-file", 1, vec![pid(1), pid(2)]);
    let family = j.built.candidate.operation_family_id.clone();
    {
        let crashing = SigningCoordinator::new(
            Arc::new(CrashAtRelease { inner: world.authority.clone(), commit_first: false }),
            in_process(&c.nodes),
            vec![c.adapter.clone()],
            world.clock.clone(),
            Arc::new(FileOperationStore::open(&path).unwrap()),
        )
        .unwrap();
        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| crashing.execute(j))).is_err());
    }
    let store = Arc::new(FileOperationStore::open(&path).unwrap());
    assert_eq!(store.families(), vec![family.clone()]);
    let recovered = coordinator(&world, c, in_process(&c.nodes), store.clone()).recover();
    assert_eq!(recovered.iter().map(|r| r.to).collect::<Vec<_>>(), vec![LifecycleState::AbortedBeforeIssuance]);
    assert_eq!(FileOperationStore::open(&path).unwrap().lifecycle(&family), LifecycleState::AbortedBeforeIssuance, "durable");
    assert_eq!(outstanding(&world, &c.asset.asset_id), Amount::ZERO);
}

/// The same crash over a sealed store (audit 0001-19): no line holds the
/// family id in clear (the plaintext store of the test above does), recovery
/// reads the sealed log, and the log needs its key and refuses plaintext.
#[test]
fn sealed_operation_store_needs_its_key_and_refuses_plaintext() {
    let world = World::new();
    let sol = sol_chain(&world, false);
    let c = &sol.chain;
    let pol = signed_policy(&world, &c.asset, 1, 10_000_000);
    let intent = c.intent("intent-crash-sealed", 1_000_000, 10_000_000, ApprovalMode::ExactCandidate);
    world.register(&pol, &intent);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("coordinator.jsonl");
    let key = || oic_at_rest::AtRestKey::from_bytes([0x43; 32]);
    let j = job(&world, c, &pol, &intent, "cand-crash-sealed", 1, vec![pid(1), pid(2)]);
    let family = j.built.candidate.operation_family_id.clone();
    {
        let crashing = SigningCoordinator::new(
            Arc::new(CrashAtRelease { inner: world.authority.clone(), commit_first: false }),
            in_process(&c.nodes),
            vec![c.adapter.clone()],
            world.clock.clone(),
            Arc::new(FileOperationStore::open_sealed(&path, key()).unwrap()),
        )
        .unwrap();
        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| crashing.execute(j))).is_err());
    }
    let text = String::from_utf8(std::fs::read(&path).unwrap()).unwrap();
    assert!(!text.is_empty() && !text.contains(family.as_str()), "the sealed log holds a transition in clear");
    let store = Arc::new(FileOperationStore::open_sealed(&path, key()).unwrap());
    let recovered = coordinator(&world, c, in_process(&c.nodes), store).recover();
    assert_eq!(recovered.iter().map(|r| r.to).collect::<Vec<_>>(), vec![LifecycleState::AbortedBeforeIssuance]);
    assert_eq!(FileOperationStore::open_sealed(&path, key()).unwrap().lifecycle(&family), LifecycleState::AbortedBeforeIssuance);
    assert_eq!(FileOperationStore::open_sealed(&path, oic_at_rest::AtRestKey::from_bytes([0x44; 32])).err().unwrap().code, ErrorCode::RecoveryRequired);
    assert_eq!(FileOperationStore::open(&path).err().unwrap().code, ErrorCode::RecoveryRequired);
    let plain = dir.path().join("plain.jsonl");
    std::fs::write(&plain, text.lines().map(|l| String::from_utf8(oic_at_rest::open_line(&key(), SEALED_OPERATIONS_PURPOSE, l.as_bytes()).unwrap()).unwrap() + "\n").collect::<String>()).unwrap();
    assert!(std::fs::read_to_string(&plain).unwrap().contains(family.as_str()), "control: the decrypted log names the family");
    assert_eq!(FileOperationStore::open_sealed(&plain, key()).err().unwrap().code, ErrorCode::RecoveryRequired);
}

/// Rewrites a released share: `(session, honest share) -> share to send`.
type ShareRewrite = Box<dyn Fn(&SigningSessionId, &Bytes) -> Bytes + Send + Sync>;

/// Endpoint that forwards to `inner` but rewrites its released share, or,
/// as the aggregator, blames `frame` instead of aggregating.
struct Cheating {
    inner: Arc<dyn SignerEndpoint>,
    share: Option<ShareRewrite>,
    frame: Option<ParticipantId>,
}

impl SignerEndpoint for Cheating {
    fn participant_id(&self) -> ParticipantId {
        self.inner.participant_id()
    }
    fn generation(&self) -> Epoch {
        self.inner.generation()
    }
    fn open_session(&self, e: &AuthorizationEnvelope, m: &SigningMaterials, now: UnixSeconds) -> OicResult<ProtocolStep> {
        self.inner.open_session(e, m, now)
    }
    fn receive(&self, s: &SigningSessionId, m: &PeerMessage) -> OicResult<ProtocolStep> {
        self.inner.receive(s, m)
    }
    fn release(&self, s: &SigningSessionId, r: &AuthorityReceipt, now: UnixSeconds) -> OicResult<Vec<ProtocolStep>> {
        let steps = self.inner.release(s, r, now)?;
        Ok(steps
            .into_iter()
            .map(|step| match (step, &self.share) {
                (ProtocolStep::Share(b), Some(f)) => ProtocolStep::Share(f(s, &b)),
                (step, _) => step,
            })
            .collect())
    }
    fn aggregate(&self, s: &SigningSessionId, shares: &[(ParticipantId, Bytes)]) -> OicResult<SignatureBytes> {
        match &self.frame {
            Some(victim) => Err(OicError::misbehaving(vec![victim.clone()], format!("invalid signature share from {victim}"))),
            None => self.inner.aggregate(s, shares),
        }
    }
    fn abort(&self, s: &SigningSessionId) -> OicResult<()> {
        self.inner.abort(s)
    }
}

/// What the lifecycle log recorded for a job that ended in identifiable abort.
fn recorded_abort(store: &InMemoryOperationStore, family: &OperationFamilyId) -> (LifecycleState, OicError, SigningSessionId) {
    let rec = store.operation(family).unwrap();
    (rec.lifecycle, rec.last_error.unwrap(), rec.session_id.unwrap())
}

#[test]
fn frost_bad_share_names_its_sender_aborts_every_session_and_keeps_exposure() {
    let world = World::new();
    let sol = sol_chain(&world, false);
    let c = &sol.chain;
    let pol = signed_policy(&world, &c.asset, 1, 10_000_000);
    let intent = c.intent("intent-cheat", 1_000_000, 10_000_000, ApprovalMode::ExactCandidate);
    world.register(&pol, &intent);
    // signer-2, in the middle of a three-signer set and not the aggregator,
    // releases a share that is not the one its commitment binds.
    let mut eps = in_process(&c.nodes);
    eps[1] = Arc::new(Cheating { inner: eps[1].clone(), share: Some(Box::new(|_, _| Bytes(vec![0; 32]))), frame: None });
    let store = mem_store();
    let coord = coordinator(&world, c, eps, store.clone());
    let j = job(&world, c, &pol, &intent, "cand-cheat", 1, vec![pid(1), pid(2), pid(3)]);
    let family = j.built.candidate.operation_family_id.clone();

    let e = coord.execute(j).unwrap_err();
    assert_eq!(e.code, ErrorCode::IssuanceUncertain, "{}", e.detail);
    assert_eq!(e.culprits, vec![pid(2)]);
    assert!(!e.culprits_confirmed, "the aggregator's report was not checked");
    let (state, recorded, session) = recorded_abort(&store, &family);
    assert_eq!(state, LifecycleState::IssuanceUnknown);
    assert_eq!(recorded.code, ErrorCode::MisbehavingParticipant);
    assert!(!recorded.culprits_confirmed);
    assert_eq!(recorded.culprits, vec![pid(2)], "the lifecycle log names the culprit");
    // An unchecked accusation ranks signer-2 last but never excludes it.
    assert_eq!(coord.retry_participants(&family, &c.key, &[pid(2), pid(1), pid(3)]).unwrap(), vec![pid(1), pid(3)]);
    assert_eq!(coord.retry_participants(&family, &c.key, &[pid(2), pid(1)]).unwrap(), vec![pid(1), pid(2)]);
    assert!(recorded.detail.contains("reported by aggregator signer-1"), "{}", recorded.detail);
    for n in &c.nodes {
        assert!(n.aborted(&session), "{} aborted the session", n.id);
    }
    assert_eq!(outstanding(&world, &c.asset.asset_id), Amount(1_000_000), "released: the exposure stays outstanding");
}

/// Aggregator whose own audit journal failed: it answers `RecoveryRequired`
/// but keeps the culprits it found.
struct JournalFails(Arc<dyn SignerEndpoint>, ParticipantId);

impl SignerEndpoint for JournalFails {
    fn participant_id(&self) -> ParticipantId {
        self.0.participant_id()
    }
    fn generation(&self) -> Epoch {
        self.0.generation()
    }
    fn open_session(&self, e: &AuthorizationEnvelope, m: &SigningMaterials, now: UnixSeconds) -> OicResult<ProtocolStep> {
        self.0.open_session(e, m, now)
    }
    fn receive(&self, s: &SigningSessionId, m: &PeerMessage) -> OicResult<ProtocolStep> {
        self.0.receive(s, m)
    }
    fn release(&self, s: &SigningSessionId, r: &AuthorityReceipt, now: UnixSeconds) -> OicResult<Vec<ProtocolStep>> {
        self.0.release(s, r, now)
    }
    fn aggregate(&self, _: &SigningSessionId, _: &[(ParticipantId, Bytes)]) -> OicResult<SignatureBytes> {
        Err(OicError::new(ErrorCode::RecoveryRequired, "journal failed").with_culprits([self.1.clone()]))
    }
    fn abort(&self, s: &SigningSessionId) -> OicResult<()> {
        self.0.abort(s)
    }
}

#[test]
fn an_aggregator_whose_journal_failed_still_has_every_session_aborted_and_the_culprits_recorded() {
    let world = World::new();
    let sol = sol_chain(&world, false);
    let c = &sol.chain;
    let pol = signed_policy(&world, &c.asset, 1, 10_000_000);
    let intent = c.intent("intent-journal", 1_000_000, 10_000_000, ApprovalMode::ExactCandidate);
    world.register(&pol, &intent);
    let mut eps = in_process(&c.nodes);
    eps[0] = Arc::new(JournalFails(eps[0].clone(), pid(2)));
    let store = mem_store();
    let coord = coordinator(&world, c, eps, store.clone());
    let j = job(&world, c, &pol, &intent, "cand-journal", 1, vec![pid(1), pid(2), pid(3)]);
    let family = j.built.candidate.operation_family_id.clone();

    let e = coord.execute(j).unwrap_err();
    assert_eq!(e.code, ErrorCode::IssuanceUncertain, "{}", e.detail);
    assert_eq!(e.culprits, vec![pid(2)]);
    let (state, recorded, session) = recorded_abort(&store, &family);
    assert_eq!(state, LifecycleState::IssuanceUnknown);
    assert_eq!(recorded.code, ErrorCode::MisbehavingParticipant);
    assert_eq!(recorded.culprits, vec![pid(2)]);
    for n in &c.nodes {
        assert!(n.aborted(&session), "{} aborted the session", n.id);
    }
    assert_eq!(outstanding(&world, &c.asset.asset_id), Amount(1_000_000), "released: the exposure stays outstanding");
}

/// A validator with an identity key signs a bad share with it, as a real
/// cheater would.
fn frost_signed_cheat(index: usize, from: ParticipantId, key: &KeyDescriptor) -> ShareRewrite {
    use oic_crypto_provider_frost_ed25519::signed_share::{sign_share, ShareHeader};
    let (key_id, key_epoch) = (key.key_id.clone(), key.key_epoch);
    Box::new(move |session, _| {
        let identity = SigningKey::from_bytes(&frost_identity_seed(index));
        sign_share(&identity, &ShareHeader { session_id: session, key_id: &key_id, key_epoch, from: &from }, &[0; 32]).unwrap()
    })
}

/// Gap 0001-15 (a): with the network key's public package and the identity
/// keys the coordinator checks the signed shares itself, so the culprit is
/// confirmed by the coordinator, not only reported; a framing aggregator is
/// cleared by the same check; and the retry set leaves the proven culprit out.
#[test]
fn frost_signed_shares_are_checked_by_the_coordinator_against_the_public_package() {
    for framed in [false, true] {
        let world = World::new();
        let (sol, _, package) = sol_chain_with_identities(&world, false, 3, 2, true);
        let c = &sol.chain;
        let pol = signed_policy(&world, &c.asset, 1, 10_000_000);
        let intent = c.intent("intent-signed", 1_000_000, 10_000_000, ApprovalMode::ExactCandidate);
        world.register(&pol, &intent);
        let mut eps = in_process(&c.nodes);
        if framed {
            // Every share is honest, but the aggregator blames signer-2.
            eps[0] = Arc::new(Cheating { inner: eps[0].clone(), share: None, frame: Some(pid(2)) });
        } else {
            eps[1] = Arc::new(Cheating { inner: eps[1].clone(), share: Some(frost_signed_cheat(1, pid(2), &c.key)), frame: None });
        }
        let store = mem_store();
        let coord = coordinator(&world, c, eps, store.clone()).with_participant_identities(frost_identities(3)).with_frost_public_package(c.key.key_id.clone(), c.key.key_epoch, package);
        let j = job(&world, c, &pol, &intent, "cand-signed", 1, vec![pid(1), pid(2), pid(3)]);
        let family = j.built.candidate.operation_family_id.clone();

        let e = coord.execute(j).unwrap_err();
        assert_eq!(e.code, ErrorCode::IssuanceUncertain, "{}", e.detail);
        let (state, recorded, session) = recorded_abort(&store, &family);
        assert_eq!(state, LifecycleState::IssuanceUnknown);
        assert_eq!(recorded.code, ErrorCode::MisbehavingParticipant);
        for n in &c.nodes {
            assert!(n.aborted(&session), "{} aborted the session", n.id);
        }
        if framed {
            assert_eq!(e.culprits, vec![pid(1)], "the framing aggregator is named, not its victim");
            assert!(recorded.detail.contains("every signed share is consistent"), "{}", recorded.detail);
            assert_eq!(coord.retry_participants(&family, &c.key, &[pid(1), pid(2), pid(3)]).unwrap(), vec![pid(2), pid(3)]);
        } else {
            assert_eq!(e.culprits, vec![pid(2)]);
            assert!(e.culprits_confirmed && recorded.culprits_confirmed, "the coordinator checked the signed shares itself");
            assert!(recorded.detail.contains("the coordinator confirmed signer-2 from the signed transcript"), "{}", recorded.detail);
            assert!(!recorded.detail.contains("not independently checked"), "{}", recorded.detail);
            assert_eq!(coord.retry_participants(&family, &c.key, &[pid(1), pid(2), pid(3)]).unwrap(), vec![pid(1), pid(3)]);
            let short = coord.retry_participants(&family, &c.key, &[pid(1), pid(2)]).unwrap_err();
            assert_eq!(short.code, ErrorCode::InvalidRequest, "{}", short.detail);
            assert!(short.detail.contains("signer-2"), "{}", short.detail);
        }
    }
}

/// A FROST 2-of-3 Solana chain refreshed from epoch 1 to 2 (every signer
/// loads its new share and the admins enroll the new epoch), with the
/// network public packages of epoch 1 and epoch 2.
fn refreshed_sol_chain_with_identities(world: &World) -> (SolChain, Bytes, Bytes) {
    use oic_crypto_provider::CryptoProvider as _;
    use oic_crypto_provider_frost_ed25519::FrostEd25519Provider;
    let (mut sol, sealed, before) = sol_chain_with_identities(world, false, 3, 2, true);
    // Refresh epoch 1 -> 2 with the participants' sealing keys; every
    // signer loads its new share, and the admins enroll the new epoch.
    let old = sol.chain.key.clone();
    let dealers: Vec<FrostEd25519Provider> = (0..3).map(|i| FrostEd25519Provider::with_os_rng(pid(i as u8 + 1), [0x50 + i as u8; 32]).unwrap()).collect();
    for (d, (p, share)) in dealers.iter().zip(&sealed) {
        d.load_share(&old, p, share).unwrap();
    }
    let ceremony = KeygenCeremony {
        key_id: old.key_id.clone(),
        key_epoch: Epoch(2),
        institution_id: inst(),
        environment_id: env_id(),
        participants: old.participants.clone(),
        threshold: old.threshold,
        networks: old.networks.clone(),
        recovery_profile: old.recovery_profile.clone(),
    };
    let refreshed = oic_crypto_provider_frost_ed25519::run_refresh(&dealers.iter().collect::<Vec<_>>(), &ceremony).unwrap();
    let key = refreshed.descriptor.clone();
    assert_eq!((key.key_epoch, &key.public_key), (Epoch(2), &old.public_key));
    let share = |p: &ParticipantId| refreshed.sealed_shares.iter().find(|(q, _)| q == p).unwrap().1.clone();
    let after = {
        let reader = FrostEd25519Provider::with_os_rng(pid(1), [0x50; 32]).unwrap();
        reader.load_share(&key, &pid(1), &share(&pid(1))).unwrap();
        reader.network_public_package(&key.key_id).unwrap()
    };
    assert_ne!(after, before, "the refresh changed the verifying shares");
    let c = &mut sol.chain;
    c.key = key.clone();
    c.wallet.key_epoch = Epoch(2);
    let enrollment = oic_policy_kernel::sign_material_enrollment(
        oic_policy_kernel::material_enrollment(inst(), env_id(), Epoch(2), [&c.asset], [&c.wallet], [&vault()], [&key], [&c.destination]).unwrap(),
        &world.admins[..2],
    )
    .unwrap();
    for n in &c.nodes {
        n.signer.load_key(&key, &share(&n.id)).unwrap();
        n.signer.propose_trust_change(oic_signer::TrustChange::MaterialEnrollment(enrollment.clone()), now()).unwrap();
    }
    (sol, before, after)
}

/// After a refresh of the FROST network key, the package of the retired
/// epoch cannot blame an honest signer: the coordinator binds each package
/// to its key epoch, so a session at the new epoch with only the old
/// package keeps the aggregator's report unchecked, and the retry set still
/// includes the honest signer. With the new epoch's package the framing
/// aggregator is confirmed instead. Not audited; never use with real funds.
#[test]
fn a_frost_package_from_before_a_refresh_cannot_blame_an_honest_signer() {
    for name in ["stale", "current"] {
        let world = World::new();
        let (sol, before, after) = refreshed_sol_chain_with_identities(&world);
        let packages = if name == "stale" { vec![(Epoch(1), before)] } else { vec![(Epoch(1), before), (Epoch(2), after)] };
        let c = &sol.chain;
        let pol = signed_policy(&world, &c.asset, 1, 10_000_000);
        let intent = c.intent(&format!("intent-{name}"), 1_000_000, 10_000_000, ApprovalMode::ExactCandidate);
        world.register(&pol, &intent);
        // Every share is honest, but the aggregator blames signer-2.
        let mut eps = in_process(&c.nodes);
        eps[0] = Arc::new(Cheating { inner: eps[0].clone(), share: None, frame: Some(pid(2)) });
        let store = mem_store();
        let mut coord = coordinator(&world, c, eps, store.clone()).with_participant_identities(frost_identities(3));
        for (epoch, package) in packages {
            coord = coord.with_frost_public_package(c.key.key_id.clone(), epoch, package);
        }
        let j = job(&world, c, &pol, &intent, &format!("cand-{name}"), 1, vec![pid(1), pid(2), pid(3)]);
        let family = j.built.candidate.operation_family_id.clone();
        let e = coord.execute(j).unwrap_err();
        assert_eq!(e.code, ErrorCode::IssuanceUncertain, "{name}: {}", e.detail);
        let (_, recorded, _) = recorded_abort(&store, &family);
        if name == "stale" {
            assert!(!e.culprits_confirmed && !recorded.culprits_confirmed, "{name}: the retired package confirmed {:?}: {}", e.culprits, recorded.detail);
            assert!(recorded.detail.contains("not independently checked") && recorded.detail.contains("at epoch 2"), "{}", recorded.detail);
            // An unchecked accusation only ranks signer-2 last; it is never
            // excluded, so a retry with it and signer-1 alone still forms.
            assert_eq!(coord.retry_participants(&family, &c.key, &[pid(1), pid(2)]).unwrap(), vec![pid(1), pid(2)], "the honest signer-2 stays eligible");
        } else {
            assert_eq!(e.culprits, vec![pid(1)], "the framing aggregator is named, not its victim");
            assert!(e.culprits_confirmed && recorded.detail.contains("every signed share is consistent"), "{}", recorded.detail);
            assert_eq!(coord.retry_participants(&family, &c.key, &[pid(1), pid(2), pid(3)]).unwrap(), vec![pid(2), pid(3)]);
        }
    }
}

/// A Bitcoin chain whose P2TR wallet is a FROST BIP-340 2-of-3 network key
/// (`frost-secp256k1-tr`), with identity-signed shares
/// ([`frost_identity_seed`]); also returns the key's public package.
fn bitcoin_taproot_chain_with_identities(world: &World) -> (Chain, Bytes) {
    use oic_crypto_provider_frost_secp256k1_tr::{run_dkg, FrostTaprootProvider};
    use rand::{rngs::StdRng, SeedableRng};
    let sim = Arc::new(BitcoinSimulator::new(BitcoinSimConfig { accept_taproot: true, ..BitcoinSimConfig::with_seed([7; 32]) }, SimClock::new(UnixSeconds(T0))).unwrap());
    let profile = sim.profile();
    let ids: Vec<ParticipantId> = (1..=3).map(pid).collect();
    let providers: Vec<Arc<FrostTaprootProvider>> = ids
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let provider = FrostTaprootProvider::new(p.clone(), [0x90 + i as u8; 32], Box::new(StdRng::seed_from_u64(70 + i as u64))).unwrap();
            provider.set_identity_key(frost_identity_seed(i));
            Arc::new(provider)
        })
        .collect();
    for a in &providers {
        for b in &providers {
            if a.participant() != b.participant() {
                a.set_peer_identity(b.participant(), b.identity_public_key().unwrap()).unwrap();
            }
        }
    }
    let refs: Vec<&FrostTaprootProvider> = providers.iter().map(|p| p.as_ref()).collect();
    let ceremony = KeygenCeremony {
        key_id: KeyId::unchecked("key-btc-tr"),
        key_epoch: Epoch(1),
        institution_id: inst(),
        environment_id: env_id(),
        participants: ids.clone(),
        threshold: 2,
        networks: vec![profile.network_id.clone()],
        recovery_profile: "dkg".into(),
    };
    let dkg = run_dkg(&refs, &ceremony).unwrap();
    let key = dkg.descriptor.clone();
    let adapter: Arc<dyn ChainAdapter> = Arc::new(oic_adapter_bitcoin::BitcoinAdapter);
    let wallet = wallet_for(adapter.as_ref(), &profile, &key, "wallet-btc-tr");
    sim.fund(wallet.address.as_slice(), 400_000).unwrap();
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
    let mut roots = world.trust_roots(vec![profile.clone()]);
    world.resign_trust(&mut roots, |t| {
        t.accepted_verifier_builds.insert(profile.adapter_id.clone(), [adapter.manifest().verifier_build_hash].into());
    });
    roots.enrolled_materials = Some(world.enroll(&asset, &wallet, &key, &destination));
    let mut nodes = Vec::new();
    for p in &providers {
        let node = open_node(p.participant(), roots.clone(), adapter.clone(), p.clone());
        node.signer.load_key(&key, &dkg.sealed_shares.iter().find(|(q, _)| q == p.participant()).unwrap().1).unwrap();
        nodes.push(node);
    }
    for a in &nodes {
        for b in &nodes {
            if a.id != b.id {
                a.signer.set_peer_generation(&b.id, b.signer.generation()).unwrap();
            }
        }
    }
    let package = providers[0].network_public_package(&key.key_id).unwrap();
    (Chain { profile, adapter, source: Arc::new(BitcoinSimulatorEvidence(sim)), key, wallet, asset, destination, nodes }, package)
}

/// Gap 0001-15 (a) on a Taproot network key: the coordinator checks the
/// identity-signed BIP-340 shares with the Taproot backend's own packages,
/// so a bad share is confirmed against its sender, not blamed on the
/// aggregator.
#[test]
fn taproot_signed_shares_are_checked_by_the_coordinator_against_the_public_package() {
    let world = World::new();
    let (c, package) = bitcoin_taproot_chain_with_identities(&world);
    assert_eq!(c.key.scheme, SchemeId::SchnorrBip340);
    let pol = signed_policy(&world, &c.asset, 1, 10_000_000);
    let intent = c.intent("intent-tr-signed", 150_000, 10_000, ApprovalMode::ExactCandidate);
    world.register(&pol, &intent);
    let mut eps = in_process(&c.nodes);
    let (key_id, key_epoch) = (c.key.key_id.clone(), c.key.key_epoch);
    let cheat: ShareRewrite = Box::new(move |session, _| {
        use oic_crypto_provider_frost_secp256k1_tr::signed_share::{sign_share, ShareHeader};
        let identity = SigningKey::from_bytes(&frost_identity_seed(1));
        sign_share(&identity, &ShareHeader { session_id: session, key_id: &key_id, key_epoch, from: &pid(2) }, &[1; 32]).unwrap()
    });
    eps[1] = Arc::new(Cheating { inner: eps[1].clone(), share: Some(cheat), frame: None });
    let store = mem_store();
    let coord = coordinator(&world, &c, eps, store.clone()).with_participant_identities(frost_identities(3)).with_frost_public_package(c.key.key_id.clone(), c.key.key_epoch, package);
    let j = job(&world, &c, &pol, &intent, "cand-tr-signed", 1, vec![pid(1), pid(2), pid(3)]);
    let family = j.built.candidate.operation_family_id.clone();

    let e = coord.execute(j).unwrap_err();
    assert_eq!(e.code, ErrorCode::IssuanceUncertain, "{}", e.detail);
    let (state, recorded, _) = recorded_abort(&store, &family);
    assert_eq!(state, LifecycleState::IssuanceUnknown);
    assert_eq!(e.culprits, vec![pid(2)], "{}", recorded.detail);
    assert!(e.culprits_confirmed && recorded.culprits_confirmed, "{}", recorded.detail);
    assert!(recorded.detail.contains("the coordinator confirmed signer-2 from the signed transcript"), "{}", recorded.detail);
    assert_eq!(coord.retry_participants(&family, &c.key, &[pid(1), pid(2), pid(3)]).unwrap(), vec![pid(1), pid(3)]);
}

/// An endpoint that answers `open_session` as the signer network does for a
/// peer it cannot reach.
struct Unreachable(Arc<dyn SignerEndpoint>);

impl SignerEndpoint for Unreachable {
    fn participant_id(&self) -> ParticipantId {
        self.0.participant_id()
    }
    fn generation(&self) -> Epoch {
        self.0.generation()
    }
    fn open_session(&self, _: &AuthorizationEnvelope, _: &SigningMaterials, _: UnixSeconds) -> OicResult<ProtocolStep> {
        Err(OicError::new(ErrorCode::AuthorityUnavailable, "network RPC unavailable"))
    }
    fn receive(&self, s: &SigningSessionId, m: &PeerMessage) -> OicResult<ProtocolStep> {
        self.0.receive(s, m)
    }
    fn release(&self, s: &SigningSessionId, r: &AuthorityReceipt, now: UnixSeconds) -> OicResult<Vec<ProtocolStep>> {
        self.0.release(s, r, now)
    }
    fn aggregate(&self, s: &SigningSessionId, sh: &[(ParticipantId, Bytes)]) -> OicResult<SignatureBytes> {
        self.0.aggregate(s, sh)
    }
    fn abort(&self, s: &SigningSessionId) -> OicResult<()> {
        self.0.abort(s)
    }
}

/// An endpoint that vouches for its own accusation: it refuses `open_session`
/// naming signer-3 and claiming it confirmed the culprit.
struct VouchesForItself(Arc<dyn SignerEndpoint>);

impl SignerEndpoint for VouchesForItself {
    fn participant_id(&self) -> ParticipantId {
        self.0.participant_id()
    }
    fn generation(&self) -> Epoch {
        self.0.generation()
    }
    fn open_session(&self, _: &AuthorizationEnvelope, _: &SigningMaterials, _: UnixSeconds) -> OicResult<ProtocolStep> {
        Err(OicError::misbehaving(vec![pid(3)], "signer-3 sent a bad round").with_confirmed_culprits())
    }
    fn receive(&self, s: &SigningSessionId, m: &PeerMessage) -> OicResult<ProtocolStep> {
        self.0.receive(s, m)
    }
    fn release(&self, s: &SigningSessionId, r: &AuthorityReceipt, now: UnixSeconds) -> OicResult<Vec<ProtocolStep>> {
        self.0.release(s, r, now)
    }
    fn aggregate(&self, s: &SigningSessionId, sh: &[(ParticipantId, Bytes)]) -> OicResult<SignatureBytes> {
        self.0.aggregate(s, sh)
    }
    fn abort(&self, s: &SigningSessionId) -> OicResult<()> {
        self.0.abort(s)
    }
}

/// A signer cannot mark its own accusation confirmed: the flag is cleared at
/// the endpoint boundary, so the named participant is ranked last on a retry
/// but never excluded.
#[test]
fn a_signer_cannot_vouch_for_its_own_accusation() {
    let world = World::new();
    let sol = sol_chain(&world, false);
    let c = &sol.chain;
    let pol = signed_policy(&world, &c.asset, 1, 10_000_000);
    let intent = c.intent("intent-vouch", 1_000_000, 10_000_000, ApprovalMode::ExactCandidate);
    world.register(&pol, &intent);
    let mut eps = in_process(&c.nodes);
    eps[0] = Arc::new(VouchesForItself(eps[0].clone()));
    let store = mem_store();
    let coord = coordinator(&world, c, eps, store.clone());
    let j = job(&world, c, &pol, &intent, "cand-vouch", 1, vec![pid(1), pid(2)]);
    let family = j.built.candidate.operation_family_id.clone();

    let e = coord.execute(j).unwrap_err();
    assert_eq!(e.culprits, vec![pid(3)], "the accusation is still reported");
    assert!(!e.culprits_confirmed, "{e:?}");
    assert!(!store.operation(&family).unwrap().last_error.unwrap().culprits_confirmed);
    // signer-3 is not excluded: with only signer-3 and signer-1 offered, both are picked.
    assert_eq!(coord.retry_participants(&family, &c.key, &[pid(3), pid(1)]).unwrap(), vec![pid(1), pid(3)]);
}

/// An endpoint whose `open_session` crosses the session's signed deadline:
/// the clock passes it before the inner call (the signer then refuses) or
/// after it (the answer is merely late).
struct CrossesDeadline(Arc<dyn SignerEndpoint>, Arc<oic_authorization_state::ManualClock>, bool);

impl SignerEndpoint for CrossesDeadline {
    fn participant_id(&self) -> ParticipantId {
        self.0.participant_id()
    }
    fn generation(&self) -> Epoch {
        self.0.generation()
    }
    fn open_session(&self, e: &AuthorizationEnvelope, m: &SigningMaterials, now: UnixSeconds) -> OicResult<ProtocolStep> {
        if !self.2 {
            self.1.set(DEADLINE + 1);
        }
        let step = self.0.open_session(e, m, now);
        if self.2 {
            self.1.set(DEADLINE + 1);
        }
        step
    }
    fn receive(&self, s: &SigningSessionId, m: &PeerMessage) -> OicResult<ProtocolStep> {
        self.0.receive(s, m)
    }
    fn release(&self, s: &SigningSessionId, r: &AuthorityReceipt, now: UnixSeconds) -> OicResult<Vec<ProtocolStep>> {
        self.0.release(s, r, now)
    }
    fn aggregate(&self, s: &SigningSessionId, sh: &[(ParticipantId, Bytes)]) -> OicResult<SignatureBytes> {
        self.0.aggregate(s, sh)
    }
    fn abort(&self, s: &SigningSessionId) -> OicResult<()> {
        self.0.abort(s)
    }
}

/// Gap 0001-15 (b) and (c): a signer the network cannot reach is named
/// unresponsive (not a culprit), the reservation is released, the retry set
/// puts it last, and the retry signs without it.
#[test]
fn an_unreachable_signer_is_named_unresponsive_and_the_retry_signs_without_it() {
    let world = World::new();
    let sol = sol_chain(&world, false);
    let c = &sol.chain;
    let pol = signed_policy(&world, &c.asset, 1, 10_000_000);
    let intent = c.intent("intent-silent", 1_000_000, 10_000_000, ApprovalMode::ExactCandidate);
    world.register(&pol, &intent);
    let mut eps = in_process(&c.nodes);
    eps[0] = Arc::new(Unreachable(eps[0].clone()));
    let store = mem_store();
    let coord = coordinator(&world, c, eps, store.clone());
    let j = job(&world, c, &pol, &intent, "cand-silent", 1, vec![pid(1), pid(2)]);
    let family = j.built.candidate.operation_family_id.clone();

    let e = coord.execute(j).unwrap_err();
    assert_eq!(e.code, ErrorCode::AuthorityUnavailable, "{}", e.detail);
    assert_eq!(e.unresponsive, vec![pid(1)]);
    assert!(e.culprits.is_empty(), "silence is not misbehaviour");
    let record = store.operation(&family).unwrap();
    assert_eq!(record.lifecycle, LifecycleState::AbortedBeforeIssuance);
    assert_eq!(record.last_error.unwrap().unresponsive, vec![pid(1)], "the lifecycle log records who was silent");
    assert_eq!(outstanding(&world, &c.asset.asset_id), Amount(0), "nothing was released: the reservation is freed");

    let next = coord.retry_participants(&family, &c.key, &[pid(1), pid(2), pid(3)]).unwrap();
    assert_eq!(next, vec![pid(2), pid(3)], "the silent signer goes last and the key's threshold decides the size");
    // A repeated candidate counts once.
    assert_eq!(coord.retry_participants(&family, &c.key, &[pid(1), pid(1), pid(2), pid(2), pid(3)]).unwrap(), next);
    assert_eq!(coord.retry_participants(&family, &c.key, &[pid(2), pid(2), pid(3)]).unwrap(), next);
    // Silence is not a ban: with no one else available it is still picked.
    assert_eq!(coord.retry_participants(&family, &c.key, &[pid(1), pid(2)]).unwrap(), vec![pid(2), pid(1)]);
    let retry = job(&world, c, &pol, &intent, "cand-retry", 1, next);
    assert_eq!(retry.built.candidate.operation_family_id, family);
    coord.execute(retry).unwrap();
    // The retry did not repeat the silence, so signer-1 is back in its place.
    assert_eq!(coord.retry_participants(&family, &c.key, &[pid(1), pid(2), pid(3)]).unwrap(), vec![pid(1), pid(2)]);
}

#[test]
fn a_signer_that_crosses_the_signed_session_deadline_is_named_unresponsive() {
    for answers_late in [false, true] {
        let world = World::new();
        let sol = sol_chain(&world, false);
        let c = &sol.chain;
        let pol = signed_policy(&world, &c.asset, 1, 10_000_000);
        let intent = c.intent("intent-late", 1_000_000, 10_000_000, ApprovalMode::ExactCandidate);
        world.register(&pol, &intent);
        let mut eps = in_process(&c.nodes);
        eps[1] = Arc::new(CrossesDeadline(eps[1].clone(), world.clock.clone(), answers_late));
        let store = mem_store();
        let coord = coordinator(&world, c, eps, store.clone());
        let j = job(&world, c, &pol, &intent, "cand-late", 1, vec![pid(1), pid(2)]);
        let family = j.built.candidate.operation_family_id.clone();

        let e = coord.execute(j).unwrap_err();
        assert_eq!(e.unresponsive, vec![pid(2)], "answers_late={answers_late}: {:?} {}", e.code, e.detail);
        assert!(e.culprits.is_empty());
        assert_eq!(store.lifecycle(&family), LifecycleState::AbortedBeforeIssuance, "answers_late={answers_late}");
        if answers_late {
            // The session that opened is aborted too, so its one-time record is burned.
            let session = store.operation(&family).unwrap().session_id.unwrap();
            assert!(c.nodes[1].aborted(&session), "the late signer's opened session was aborted");
        }
    }
}

/// signer-2 re-signs its own partial signature `sigma + 1` with its identity key.
fn cggmp_cheat(session: &SigningSessionId, share: &Bytes) -> Bytes {
    use oic_crypto_provider_cggmp24_secp256k1::wire;
    let me = pid(2);
    let key = SigningKey::from_bytes(&cggmp_identity_seed(&me));
    let header = wire::RoundHeader { session_id: session, key_id: &KeyId::unchecked("key-evm-cggmp"), key_epoch: Epoch(1), from: &me, to: None, round: wire::ROUND_4 };
    let mut sigma = wire::open_round(&key.verifying_key(), &header, share.as_slice()).unwrap().0;
    for b in sigma.iter_mut().rev() {
        let (v, carry) = b.overflowing_add(1);
        *b = v;
        if !carry {
            break;
        }
    }
    wire::seal_round(&key, &header, &sigma).unwrap()
}

#[test]
fn evm_cggmp24_bad_partial_is_confirmed_by_the_coordinator_and_cannot_be_framed() {
    // A: signer-2 sends a bad partial; the coordinator recomputes the culprit
    //    from the signed transcript it relayed.
    // B: every share is honest but aggregator signer-1 blames signer-2; the
    //    signed transcript clears signer-2 and names signer-1.
    for cheat_on_share in [true, false] {
        let world = World::new();
        let evm = evm_cggmp_chain(&world);
        let c = &evm.chain;
        let pol = signed_policy(&world, &c.asset, 1, 10_000_000);
        let intent = c.intent("intent-cheat", 1_000_000, 10u128.pow(16), ApprovalMode::ExactCandidate);
        world.register(&pol, &intent);
        let mut eps = in_process(&c.nodes);
        if cheat_on_share {
            eps[1] = Arc::new(Cheating { inner: eps[1].clone(), share: Some(Box::new(cggmp_cheat)), frame: None });
        } else {
            eps[0] = Arc::new(Cheating { inner: eps[0].clone(), share: None, frame: Some(pid(2)) });
        }
        let store = mem_store();
        let coord = coordinator(&world, c, eps, store.clone()).with_participant_identities(cggmp_identities());
        let j = job(&world, c, &pol, &intent, "cand-cheat", 1, vec![pid(1), pid(2)]);
        let family = j.built.candidate.operation_family_id.clone();

        let e = coord.execute(j).unwrap_err();
        let (expected, how) = if cheat_on_share {
            (pid(2), "the coordinator confirmed signer-2 from the signed transcript")
        } else {
            (pid(1), "aggregator signer-1 blamed signer-2 but every signed share is consistent")
        };
        assert_eq!(e.code, ErrorCode::IssuanceUncertain, "{}", e.detail);
        assert_eq!(e.culprits, vec![expected.clone()], "{}", e.detail);
        let (state, recorded, session) = recorded_abort(&store, &family);
        assert_eq!(state, LifecycleState::IssuanceUnknown);
        assert_eq!((recorded.code, recorded.culprits.clone()), (ErrorCode::MisbehavingParticipant, vec![expected]));
        assert!(recorded.detail.contains(how), "{}", recorded.detail);
        for n in c.nodes.iter().filter(|n| n.id != pid(3)) {
            assert!(n.aborted(&session), "{} aborted the session", n.id);
        }
        assert_eq!(evm.sim.erc20_balance(&evm.token, &[0xde; 20]).unwrap(), 0);
    }
}
