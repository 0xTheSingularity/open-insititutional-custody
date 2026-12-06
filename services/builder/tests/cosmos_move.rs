//! Builder against the Cosmos, Sui and Aptos development simulators: each
//! simulator evidence source returns exactly the items its pinned adapter
//! reads, `build` constructs and re-verifies a candidate from them, the
//! policy kernel evaluates it, and the sources refuse foreign or
//! unsupported requests.
//!
//! Run with `cargo test -p oic-service-builder --test cosmos_move`.

mod common;

use common::*;
use oic_adapter_api::*;
use oic_chain_simulator::aptos::{AptosSimConfig, AptosSimulator};
use oic_chain_simulator::cosmos::{CosmosSimConfig, CosmosSimulator};
use oic_chain_simulator::sui::{SuiSimConfig, SuiSimulator};
use oic_chain_simulator::SimClock;
use oic_domain_types::*;
use oic_service_builder::*;
use std::sync::Arc;

fn key(scheme: SchemeId, public_key: Vec<u8>, profile: &ChainProfile) -> KeyDescriptor {
    KeyDescriptor {
        key_id: KeyId::unchecked(format!("key-{}", profile.network_id)),
        key_epoch: Epoch(1),
        scheme,
        public_key: PublicKey { scheme, bytes: Bytes(public_key) },
        backend_id: "dev".into(),
        backend_commit: "dev".into(),
        participants: vec![pid(1)],
        threshold: 1,
        institution_id: inst(),
        environment_id: env_id(),
        networks: vec![profile.network_id.clone()],
        recovery_profile: "none".into(),
    }
}

fn native(profile: &ChainProfile, decimals: u8, symbol: &str) -> Asset {
    Asset {
        asset_id: AssetId::unchecked(format!("{}-{symbol}", profile.network_id)),
        network_id: profile.network_id.clone(),
        asset: AssetKind::Native,
        decimals,
        symbol: symbol.into(),
        behavior: AssetBehaviorProfile::Standard,
    }
}

fn chain(adapter: Arc<dyn ChainAdapter>, source: Arc<dyn EvidenceSource>, profile: ChainProfile, key: KeyDescriptor, asset: Asset, dest: Vec<u8>) -> Chain {
    let wallet = wallet_for(adapter.as_ref(), &profile, &key, &format!("wallet-{}", profile.network_id));
    let destination = destination(&profile, "dest-1", dest.clone(), Bytes(dest).to_hex());
    Chain { profile, adapter, source, key, wallet, asset, destination, nodes: vec![] }
}

fn cosmos() -> (Chain, Arc<CosmosSimulator>) {
    let sim = Arc::new(CosmosSimulator::new(CosmosSimConfig::with_seed([1; 32]), SimClock::new(UnixSeconds(T0))).unwrap());
    let sk = k256::ecdsa::SigningKey::from_bytes((&[0x11u8; 32]).into()).unwrap();
    let pk = sk.verifying_key().to_encoded_point(true).as_bytes().to_vec();
    let p = sim.profile();
    let c = chain(Arc::new(oic_adapter_cosmos::CosmosAdapter), Arc::new(CosmosSimulatorEvidence(sim.clone())), p.clone(), key(SchemeId::EcdsaSecp256k1Sha256Prehashed, pk, &p), native(&p, 6, "STAKE"), vec![0x42; 20]);
    sim.fund(&c.wallet.address.as_slice().try_into().unwrap(), 10_000_000).unwrap();
    sim.produce_block().unwrap();
    (c, sim)
}

fn sui() -> (Chain, Arc<SuiSimulator>) {
    let sim = Arc::new(SuiSimulator::new(SuiSimConfig::with_seed([2; 32]), SimClock::new(UnixSeconds(T0))).unwrap());
    let pk = ed25519_dalek::SigningKey::from_bytes(&[0x22; 32]).verifying_key().to_bytes().to_vec();
    let p = sim.profile();
    let c = chain(Arc::new(oic_adapter_sui::SuiAdapter), Arc::new(SuiSimulatorEvidence(sim.clone())), p.clone(), key(SchemeId::Ed25519Pure, pk, &p), native(&p, 9, "SUI"), vec![0x42; 32]);
    let wallet: [u8; 32] = c.wallet.address.as_slice().try_into().unwrap();
    sim.fund(&wallet, 3_000_000_000).unwrap();
    sim.fund(&wallet, 4_000_000_000).unwrap();
    sim.produce_checkpoint().unwrap();
    (c, sim)
}

fn aptos() -> (Chain, Arc<AptosSimulator>) {
    let sim = Arc::new(AptosSimulator::new(AptosSimConfig::with_seed([3; 32]), SimClock::new(UnixSeconds(T0))).unwrap());
    let pk = ed25519_dalek::SigningKey::from_bytes(&[0x33; 32]).verifying_key().to_bytes().to_vec();
    let p = sim.profile();
    let c = chain(Arc::new(oic_adapter_aptos::AptosAdapter), Arc::new(AptosSimulatorEvidence(sim.clone())), p.clone(), key(SchemeId::Ed25519Pure, pk, &p), native(&p, 8, "APT"), vec![0x42; 32]);
    sim.fund(&c.wallet.address.as_slice().try_into().unwrap(), 300_000_000).unwrap();
    sim.produce_block().unwrap();
    (c, sim)
}

/// Build, re-verify and evaluate one transfer on `c`; returns the evidence keys the source served.
fn build_and_allow(world: &World, c: &Chain, amount: u128) -> Vec<String> {
    let pol = world.sign_policy(policy(1, vec![rule(&c.asset.asset_id, 1, 10u128.pow(20))]));
    let intent = c.intent(&format!("intent-{}", c.profile.network_id), amount, 10_000_000, ApprovalMode::ExactCandidate);
    world.register(&pol, &intent);
    let inputs = c.inputs(&intent, &pol, "cand-1");
    let built = build(c.adapter.as_ref(), &inputs).unwrap();
    assert_eq!(built.decoded.amount(), Amount(amount));
    assert_eq!(built.decoded.recipient(), &c.destination.address);
    let d = evaluate(&built, &pol, Epoch(1), &world.grants_for(&built, 1), &world.approver_credentials(), &world.exposure(&built, &pol), now()).unwrap();
    assert!(d.decision.is_allow(), "{:?}", d.decision);
    inputs.evidence.items.keys().cloned().collect()
}

#[test]
fn cosmos_sui_aptos_sources_feed_build_and_evaluate() {
    let world = World::new();
    let (c, _) = cosmos();
    let bech = oic_adapter_cosmos::address::encode("cosmos", c.wallet.address.as_slice());
    assert_eq!(build_and_allow(&world, &c, 1_000_000), vec![format!("account:{bech}"), "chain_id".into(), "fee_amount".into(), "gas_limit".into()]);

    let (c, sim) = sui();
    let keys = build_and_allow(&world, &c, 5_000_000_000);
    let wallet: [u8; 32] = c.wallet.address.as_slice().try_into().unwrap();
    let coins: Vec<String> = sim.coins(&wallet).iter().map(|(id, _)| oic_adapter_sui::evidence::object_key(id)).collect();
    assert_eq!(coins.len(), 2, "every SUI coin the wallet owns is served");
    assert!(coins.iter().all(|k| keys.contains(k)), "{keys:?}");
    assert_eq!(keys.len(), 4 + coins.len());

    let (c, _) = aptos();
    let wallet: [u8; 32] = c.wallet.address.as_slice().try_into().unwrap();
    assert_eq!(
        build_and_allow(&world, &c, 100_000_000),
        vec![oic_adapter_aptos::evidence::account_key(&wallet), "chain_id".into(), "gas_unit_price".into(), "ledger_timestamp".into(), "max_gas_amount".into()]
    );
}

#[test]
fn cosmos_sui_aptos_sources_refuse_foreign_and_unsupported_requests() {
    let (cos, _) = cosmos();
    let (sui, _) = sui();
    let (apt, _) = aptos();
    let code = |r: OicResult<EvidenceBundle>| r.expect_err("must refuse").code;
    for (c, other) in [(&cos, &sui), (&sui, &apt), (&apt, &cos)] {
        // Another network's request is a scope mismatch before the chain is read.
        assert_eq!(code(c.source.evidence(&other.request(EvidenceCommitment::Latest))), ErrorCode::ScopeMismatch);
        let mut tables = c.request(EvidenceCommitment::Latest);
        tables.lookup_tables = vec![Bytes(vec![1; 32])];
        assert_eq!(code(c.source.evidence(&tables)), ErrorCode::InvalidRequest);
        let mut token = c.request(EvidenceCommitment::Latest);
        token.asset.asset = AssetKind::Erc20 { contract: Bytes(vec![1; 20]) };
        assert_eq!(code(c.source.evidence(&token)), ErrorCode::UnsupportedCapability);
        let mut short = c.request(EvidenceCommitment::Latest);
        short.wallet.address = Bytes(vec![1; 19]);
        assert_eq!(code(c.source.evidence(&short)), ErrorCode::ScopeMismatch);
        // Finalized requests are anchored at the finalized view.
        assert_eq!(c.source.evidence(&c.request(EvidenceCommitment::Finalized)).unwrap().state.commitment, "finalized");
    }
}
