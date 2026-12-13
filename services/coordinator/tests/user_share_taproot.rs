//! Bitcoin Taproot super wallet user keys through the coordinator and the
//! `Signer` boundary (not audited; never use with real funds).
//!
//! A FROST BIP-340 (`frost-secp256k1-tr`) 2-of-3 network key, a user
//! registered under it, and a P2TR wallet at the user's output key
//! `Q = even(X_u) + hash_TapTweak(x(X_u))*G`. The coordinator drives the
//! user party (`UserSignerEndpoint` over a `FrostTaprootUserSigner` with a
//! passkey) and the validators' in-process `Signer`s with `FrostUserDriver`;
//! the Bitcoin adapter assembles the key-path witness, libbitcoinconsensus
//! (taproot flags on) accepts it, and the simulator mines it.
//!
//! Verify: `cargo test --locked -p oic-service-coordinator --test user_share_taproot`
#[allow(dead_code)]
mod common;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use common::*;
use oic_adapter_bitcoin::address::{script_to_address, AddressNetwork};
use oic_authorization_state::InMemoryAuthorityStore;
use oic_chain_simulator::bitcoin::{script_of, BitcoinSimConfig, BitcoinSimulator};
use oic_chain_simulator::SimClock;
use oic_crypto_provider::*;
use oic_crypto_provider_frost_secp256k1_tr::user_share::{FrostTaprootUserSigner, PasskeyApprover, UserKeyView, UserShareKey};
use oic_crypto_provider_frost_secp256k1_tr::{run_dkg, FrostTaprootProvider};
use oic_domain_types::*;
use oic_one_time_state_ledger::InMemoryLedger;
use oic_service_builder::BitcoinSimulatorEvidence;
use oic_service_coordinator::*;
use oic_signer::*;
use p256::ecdsa::signature::Signer as _;
use rand::{rngs::StdRng, SeedableRng};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::Arc;

const RP: &str = "wallet.singularity.example";
const ORIGIN: &str = "https://wallet.singularity.example";
const WALLET: &str = "bcrt1q-taproot-super-wallet-root";
const UTXO: u64 = 200_000;
const AMOUNT: u128 = 120_000;

fn root() -> RootId {
    RootId::from_canonical_address(WALLET).unwrap()
}
fn user_key() -> UserShareKey {
    UserShareKey::derive(&root(), &ShareSecret::from_prf_output([0x5a; 32])).unwrap()
}
fn user_pid() -> ParticipantId {
    user_participant_id(&root())
}
fn network_key_id() -> KeyId {
    KeyId::unchecked("key-btc-tr-net")
}
fn dest_script() -> Vec<u8> {
    script_of(&k256::ecdsa::SigningKey::from_bytes(&[0x46u8; 32].into()).unwrap())
}

/// The user's passkey: signs a WebAuthn assertion over the statement it is shown.
struct Passkey(p256::ecdsa::SigningKey);

impl Passkey {
    fn new() -> Self {
        Passkey(p256::ecdsa::SigningKey::from_slice(&[7; 32]).unwrap())
    }
    fn approver(&self) -> PasskeyApprover {
        PasskeyApprover::new(self.0.verifying_key().to_encoded_point(true).as_bytes().to_vec(), RP, vec![ORIGIN.into()]).unwrap()
    }
}

impl PasskeyPrompt for Passkey {
    fn approve(&self, request: &UserApprovalRequest) -> OicResult<Bytes> {
        let mut auth = Sha256::digest(RP.as_bytes()).to_vec();
        auth.push(0x05); // UP + UV
        auth.extend_from_slice(&1u32.to_be_bytes());
        let client = serde_json::to_vec(&serde_json::json!({
            "type": "webauthn.get", "challenge": URL_SAFE_NO_PAD.encode(request.statement.0), "origin": ORIGIN, "crossOrigin": false,
        }))
        .unwrap();
        let mut signed = auth.clone();
        signed.extend_from_slice(&Sha256::digest(&client));
        let sig: p256::ecdsa::Signature = self.0.sign(&signed);
        let der = sig.to_der();
        let assertion = oic_webauthn::Assertion { authenticator_data: &auth, client_data_json: &client, signature: der.as_bytes() };
        Ok(Bytes(oic_webauthn::encode_assertion(assertion).unwrap()))
    }
}

/// A Bitcoin chain whose P2TR wallet is the super wallet user key over a
/// FROST BIP-340 2-of-3 network key, funded with one UTXO per `utxos` entry.
struct UserChain {
    chain: Chain,
    sim: Arc<BitcoinSimulator>,
    network: KeyDescriptor,
    view: UserKeyView,
    roots: TrustRoots,
    /// Each validator's Ed25519 identity key, which attests its user-session commitments.
    identities: BTreeMap<ParticipantId, [u8; 32]>,
}

fn user_chain(world: &World, utxos: &[u64]) -> UserChain {
    let sim = Arc::new(BitcoinSimulator::new(BitcoinSimConfig { accept_taproot: true, ..BitcoinSimConfig::with_seed([0x0b; 32]) }, SimClock::new(UnixSeconds(T0))).unwrap());
    let profile = sim.profile();
    assert!(profile.accepted_versions.iter().any(|v| v == oic_adapter_bitcoin::VERSION_PSBT_P2TR));
    let ids: Vec<ParticipantId> = (1..=3).map(pid).collect();
    let providers: Vec<Arc<FrostTaprootProvider>> = ids
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let provider = FrostTaprootProvider::new(p.clone(), [0x60 + i as u8; 32], Box::new(StdRng::seed_from_u64(40 + i as u64))).unwrap();
            provider.set_identity_key([0x80 + i as u8; 32]);
            Arc::new(provider)
        })
        .collect();
    let refs: Vec<&FrostTaprootProvider> = providers.iter().map(|p| p.as_ref()).collect();
    let dkg = run_dkg(
        &refs,
        &KeygenCeremony {
            key_id: network_key_id(),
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
    for a in &providers {
        for b in &providers {
            if a.participant() != b.participant() {
                a.set_peer_identity(b.participant(), b.identity_public_key().unwrap()).unwrap();
            }
        }
    }
    let registration = user_key().register(&root(), &mut StdRng::seed_from_u64(7)).unwrap();
    let views: Vec<UserKeyView> = providers.iter().map(|p| p.register_user(&network_key_id(), &registration).unwrap()).collect();
    assert!(views.windows(2).all(|w| w[0] == w[1]), "every validator returns the same view");
    let view = views[0].clone();
    let key = user_key_descriptor(&dkg.descriptor, &UserKeyId::new(root(), SchemeId::SchnorrBip340), view.address_public_key()).unwrap();
    let adapter: Arc<dyn oic_adapter_api::ChainAdapter> = Arc::new(oic_adapter_bitcoin::BitcoinAdapter);
    let wallet = wallet_for(adapter.as_ref(), &profile, &key, "wallet-btc-tr-user");
    let mut p2tr = vec![0x51, 0x20];
    p2tr.extend_from_slice(view.address_public_key().bytes.as_slice());
    assert_eq!(wallet.address.as_slice(), p2tr, "the wallet is the P2TR output of the user's output key");
    for value in utxos {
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
    let dest = dest_script();
    let display = script_to_address(&dest, AddressNetwork::Regtest).unwrap();
    let destination = world.sign_destination(destination(&profile, "dest-btc", dest, display));
    let mut roots = world.trust_roots(vec![profile.clone()]);
    world.resign_trust(&mut roots, |t| {
        t.accepted_verifier_builds.insert(profile.adapter_id.clone(), [adapter.manifest().verifier_build_hash].into());
    });
    roots.enrolled_materials = Some(world.enroll(&asset, &wallet, &key, &destination));
    let mut chain = Chain { profile, adapter, source: Arc::new(BitcoinSimulatorEvidence(sim.clone())), key, wallet, asset, destination, nodes: vec![] };
    for p in &providers {
        let node = open_node(p.participant(), roots.clone(), chain.adapter.clone(), p.clone());
        node.signer.load_key(&dkg.descriptor, &dkg.sealed_shares.iter().find(|(q, _)| q == p.participant()).unwrap().1).unwrap();
        let loaded = node.signer.load_user_key(&network_key_id(), &UserKeyId::new(root(), SchemeId::SchnorrBip340)).unwrap();
        assert_eq!(loaded, chain.key, "every validator derives the enrolled user key descriptor");
        chain.nodes.push(node);
    }
    for a in &chain.nodes {
        for b in &chain.nodes {
            if a.id != b.id {
                a.signer.set_peer_generation(&b.id, b.signer.generation()).unwrap();
            }
        }
    }
    let identities = providers.iter().map(|p| (p.participant().clone(), p.identity_public_key().unwrap())).collect();
    UserChain { chain, sim, network: dkg.descriptor, view, roots, identities }
}

fn coordinator_with_user(world: &World, uc: &UserChain, store: Arc<InMemoryOperationStore>) -> Coordinator<InMemoryAuthorityStore> {
    let passkey = Passkey::new();
    let signer = FrostTaprootUserSigner::new(user_key(), uc.view.clone(), Box::new(StdRng::seed_from_u64(11))).unwrap().with_passkey(passkey.approver());
    let adapters = BTreeMap::from([(uc.chain.adapter.manifest().adapter_id, uc.chain.adapter.clone())]);
    let verifier = PolicyVerifier::new(inst(), env_id(), uc.roots.clone(), adapters).unwrap();
    let user: Arc<dyn SignerEndpoint> = Arc::new(UserSignerEndpoint::new(signer, verifier, Arc::new(InMemoryLedger::new()), Some(Arc::new(passkey))));
    let mut endpoints = in_process(&uc.chain.nodes);
    endpoints.push(user);
    coordinator(world, &uc.chain, endpoints, store)
}

fn user_job(world: &World, chain: &Chain, name: &str, participants: Vec<ParticipantId>) -> SigningJob {
    let intent = chain.intent(name, AMOUNT, 10_000, ApprovalMode::ExactCandidate);
    let pol = world.sign_policy(policy(1, vec![rule(&chain.asset.asset_id, 1, 10_000_000)]));
    world.register(&pol, &intent);
    job(world, chain, &pol, &intent, &format!("cand-{name}"), 1, participants)
}

/// libbitcoinconsensus 26.0 with every flag, taproot included, on input 0.
fn consensus(signed: &[u8], spent_script: &[u8], value: u64) -> Result<(), String> {
    let utxo = [bitcoinconsensus::Utxo { script_pubkey: spent_script.as_ptr(), script_pubkey_len: spent_script.len() as u32, value: value as i64 }];
    bitcoinconsensus::verify_with_flags(spent_script, value, signed, Some(&utxo), 0, bitcoinconsensus::VERIFY_ALL_PRE_TAPROOT | bitcoinconsensus::VERIFY_TAPROOT).map_err(|e| format!("{e:?}"))
}

/// The user plus each pair of the 2-of-3 validators spend the P2TR wallet
/// through the coordinator: the BIP-341 key-path witness verifies under the
/// user's output key (not under the network key), Bitcoin Core's
/// interpreter accepts it, and the simulator mines the payment.
#[test]
fn user_plus_two_of_three_validators_spend_a_p2tr_output_through_the_coordinator() {
    for chosen in [[1u8, 2], [2, 3], [3, 1]] {
        let world = World::new();
        let uc = user_chain(&world, &[UTXO]);
        let store = Arc::new(InMemoryOperationStore::new());
        let coord = coordinator_with_user(&world, &uc, store.clone());
        let participants: Vec<ParticipantId> = chosen.iter().map(|n| pid(*n)).chain([user_pid()]).collect();
        let j = user_job(&world, &uc.chain, "tr", participants);
        let family = j.built.candidate.operation_family_id.clone();
        let issuance = coord.execute(j).unwrap_or_else(|e| panic!("{chosen:?}: {e}"));

        let payload = &issuance.envelope.body.native_signing_payloads[0];
        assert_eq!(payload.scheme_id, SchemeId::SchnorrBip340);
        let signed = issuance.signed.signed.signed_bytes.as_slice();
        consensus(signed, uc.chain.wallet.address.as_slice(), UTXO).unwrap_or_else(|e| panic!("{chosen:?}: libbitcoinconsensus {e}"));
        let witness_sig = &oic_adapter_bitcoin::tx::Transaction::decode(signed).unwrap().inputs[0].witness[0];
        let sig = k256::schnorr::Signature::try_from(witness_sig.as_slice()).unwrap();
        let digest: [u8; 32] = payload.message_or_digest.as_slice().try_into().unwrap();
        let under = |x_only: &[u8]| k256::schnorr::VerifyingKey::from_bytes(x_only).unwrap().verify_raw(&digest, &sig).is_ok();
        assert!(under(uc.view.address_public_key().bytes.as_slice()), "signed under the user's output key");
        assert!(!under(uc.network.public_key.bytes.as_slice()), "not under the network key");
        let co_sign = issuance.co_sign.as_ref().expect("a Taproot user session carries its co-sign record");
        assert!(matches!(co_sign, UserCoSign::Taproot { .. }), "{co_sign:?}");
        assert_eq!(&serde_json::from_value::<UserCoSign>(serde_json::to_value(co_sign).unwrap()).unwrap(), co_sign);
        let mut expected: Vec<ParticipantId> = chosen.iter().map(|n| pid(*n)).collect();
        expected.sort();
        assert_eq!(co_sign.verify(&uc.identities).unwrap(), expected, "{chosen:?}");

        uc.sim.submit(signed).unwrap();
        uc.sim.mine().unwrap();
        assert_eq!(uc.sim.balance_at(&uc.sim.head(), &dest_script(), &AssetKind::Native).unwrap(), Amount(AMOUNT));
        assert_eq!(store.lifecycle(&family), LifecycleState::SignatureObserved);
        for n in &uc.chain.nodes {
            assert_eq!(n.shares_produced(), usize::from(chosen.iter().any(|c| pid(*c) == n.id)), "{chosen:?} {}", n.id);
        }
    }
}

/// A Taproot user-key job without the user party, and one whose spend
/// needs two inputs (the user co-signs one payload per operation), are
/// refused before anything is reserved.
#[test]
fn taproot_user_jobs_without_the_user_or_with_two_inputs_are_refused_before_reservation() {
    let world = World::new();
    let uc = user_chain(&world, &[UTXO]);
    let store = Arc::new(InMemoryOperationStore::new());
    let coord = coordinator_with_user(&world, &uc, store.clone());
    let j = user_job(&world, &uc.chain, "no-user", vec![pid(1), pid(2), pid(3)]);
    let family = j.built.candidate.operation_family_id.clone();
    assert_eq!(coord.execute(j).unwrap_err().code, ErrorCode::ScopeMismatch);
    assert_eq!(store.lifecycle(&family), LifecycleState::Rejected);

    let world = World::new();
    let uc = user_chain(&world, &[70_000, 70_000]);
    let coord = coordinator_with_user(&world, &uc, store.clone());
    let j = user_job(&world, &uc.chain, "two-inputs", vec![pid(1), pid(2), user_pid()]);
    assert_eq!(j.built.candidate.signing_payloads.len(), 2, "the spend needs both UTXOs");
    let family = j.built.candidate.operation_family_id.clone();
    let err = coord.execute(j).unwrap_err();
    assert_eq!(err.code, ErrorCode::UnsupportedCapability, "{}", err.detail);
    assert!(err.detail.contains("non-user key"), "{}", err.detail);
    assert_eq!(store.lifecycle(&family), LifecycleState::Rejected);
    assert_eq!(outstanding(&world, &uc.chain.asset.asset_id), Amount::ZERO, "nothing was reserved");
    assert!(uc.chain.nodes.iter().all(|n| n.events().iter().all(|e| !matches!(e, SignerEvent::SessionOpened { .. }))));
}
