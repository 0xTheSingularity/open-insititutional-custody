//! Builder end to end for the Bitcoin and XRPL adapters: simulator evidence
//! source -> build -> evaluate, with the exact items each adapter reads,
//! and the sources' refusals. No signer nodes: no signing backend
//! implements Bitcoin's SHA-256d ECDSA scheme yet, and the XRPL path
//! reuses the Ed25519 backends the Solana tests already exercise.

mod common;

use common::*;
use oic_adapter_api::*;
use oic_adapter_bitcoin::BitcoinAdapter;
use oic_adapter_xrpl::address::{destination_bytes, destination_display};
use oic_adapter_xrpl::XrplAdapter;
use oic_chain_simulator::bitcoin::{script_of, BitcoinSimConfig, BitcoinSimulator};
use oic_chain_simulator::xrpl::{account_of, XrplSimConfig, XrplSimulator};
use oic_chain_simulator::SimClock;
use oic_domain_types::*;
use oic_service_builder::*;
use std::sync::Arc;

fn key(profile: &ChainProfile, scheme: SchemeId, public_key: Vec<u8>, id: &str) -> KeyDescriptor {
    KeyDescriptor {
        key_id: KeyId::unchecked(id),
        key_epoch: Epoch(1),
        scheme,
        public_key: PublicKey { scheme, bytes: Bytes(public_key) },
        backend_id: "external".into(),
        backend_commit: "external".into(),
        participants: vec![pid(1)],
        threshold: 1,
        institution_id: inst(),
        environment_id: env_id(),
        networks: vec![profile.network_id.clone()],
        recovery_profile: "none".into(),
    }
}

fn native(profile: &ChainProfile, id: &str, decimals: u8, symbol: &str) -> Asset {
    Asset { asset_id: AssetId::unchecked(id), network_id: profile.network_id.clone(), asset: AssetKind::Native, decimals, symbol: symbol.into(), behavior: AssetBehaviorProfile::Standard }
}

fn btc_chain(world: &World) -> Chain {
    let sim = Arc::new(BitcoinSimulator::new(BitcoinSimConfig::with_seed([7; 32]), SimClock::new(UnixSeconds(T0))).unwrap());
    let profile = sim.profile();
    let sk = k256::ecdsa::SigningKey::from_bytes(&[0x21u8; 32].into()).unwrap();
    let key = key(&profile, oic_adapter_bitcoin::SCHEME, sk.verifying_key().to_encoded_point(true).as_bytes().to_vec(), "key-btc");
    let adapter: Arc<dyn ChainAdapter> = Arc::new(BitcoinAdapter);
    let wallet = wallet_for(adapter.as_ref(), &profile, &key, "wallet-btc");
    sim.fund(wallet.address.as_slice(), 400_000).unwrap();
    sim.fund(wallet.address.as_slice(), 300_000).unwrap();
    sim.mine().unwrap();
    let dest = script_of(&k256::ecdsa::SigningKey::from_bytes(&[0x44u8; 32].into()).unwrap());
    let destination = world.sign_destination(destination(&profile, "dest-btc", dest, "bcrt1q-dest".into()));
    Chain { asset: native(&profile, "devsim-btc", 8, "BTC"), profile, adapter, source: Arc::new(BitcoinSimulatorEvidence(sim)), key, wallet, destination, nodes: vec![] }
}

fn xrpl_chain(world: &World) -> Chain {
    let sim = Arc::new(XrplSimulator::new(XrplSimConfig::with_seed([7; 32]), SimClock::new(UnixSeconds(T0))).unwrap());
    let profile = sim.profile();
    let sk = ed25519_dalek::SigningKey::from_bytes(&[0x31; 32]);
    let key = key(&profile, SchemeId::Ed25519Pure, sk.verifying_key().to_bytes().to_vec(), "key-xrpl");
    let adapter: Arc<dyn ChainAdapter> = Arc::new(XrplAdapter);
    let wallet = wallet_for(adapter.as_ref(), &profile, &key, "wallet-xrpl");
    sim.fund(account_of(&sk), 50_000_000).unwrap();
    sim.close_ledgers(2).unwrap();
    let dest = destination_bytes(&account_of(&ed25519_dalek::SigningKey::from_bytes(&[0x77; 32])), Some(12));
    let destination = world.sign_destination(destination(&profile, "dest-xrpl", dest.clone(), destination_display(&dest).unwrap()));
    Chain { asset: native(&profile, "devsim-xrp", 6, "XRP"), profile, adapter, source: Arc::new(XrplSimulatorEvidence(sim)), key, wallet, destination, nodes: vec![] }
}

fn build_and_allow(world: &World, c: &Chain, amount: u128, max_fee: u128) -> BuiltCandidate {
    let pol = world.sign_policy(policy(1, vec![rule(&c.asset.asset_id, 1, 100_000_000)]));
    let intent = c.intent("intent-1", amount, max_fee, ApprovalMode::ExactCandidate);
    world.register(&pol, &intent);
    let built = build(c.adapter.as_ref(), &c.inputs(&intent, &pol, "cand-1")).unwrap();
    assert_eq!(built.decoded.amount(), Amount(amount));
    assert_eq!(built.decoded.recipient(), &c.destination.address);
    let exposure = world.exposure(&built, &pol);
    let approvers = world.approver_credentials();
    let ok = evaluate(&built, &pol, Epoch(1), &world.grants_for(&built, 1), &approvers, &exposure, now()).unwrap();
    assert!(ok.decision.is_allow(), "{:?}", ok.decision);
    let none = evaluate(&built, &pol, Epoch(1), &[], &approvers, &exposure, now()).unwrap();
    assert!(!none.decision.is_allow());
    built
}

#[test]
fn bitcoin_builds_from_simulator_utxos_and_evaluates() {
    let world = World::new();
    let c = btc_chain(&world);
    let ev = c.source.evidence(&c.request(EvidenceCommitment::Latest)).unwrap();
    use oic_adapter_bitcoin::evidence::*;
    assert!(ev.items.contains_key(KEY_GENESIS_HASH) && ev.items.contains_key(KEY_FEE_RATE));
    assert_eq!(all_utxos(&ev).unwrap().len(), 2, "both wallet UTXOs, nothing else");
    // 500k needs both UTXOs: two inputs, two reserved resources.
    let built = build_and_allow(&world, &c, 500_000, 10_000);
    assert_eq!(built.verified.claims.resources.len(), 2);
    assert!(built.verified.claims.resources.iter().all(|r| matches!(r, NativeResource::BitcoinUtxo { .. })));
    assert_eq!(built.candidate.signing_payloads.len(), 2);
}

#[test]
fn xrpl_builds_from_validated_accounts_and_evaluates() {
    let world = World::new();
    let c = xrpl_chain(&world);
    let built = build_and_allow(&world, &c, 2_000_000, 100);
    assert!(matches!(built.verified.claims.resources.as_slice(), [NativeResource::XrplSequence { .. }]));
    let v = XrplAdapter.validity_constraints(&built.candidate, &built.package.evidence).unwrap();
    assert!(v.expires_at_height.is_some());
}

#[test]
fn bitcoin_and_xrpl_sources_refuse_foreign_or_unsupported_requests() {
    let world = World::new();
    for c in [btc_chain(&world), xrpl_chain(&world)] {
        let tables = EvidenceRequest { lookup_tables: vec![Bytes(vec![1; 32])], ..c.request(EvidenceCommitment::Latest) };
        assert_eq!(c.source.evidence(&tables).unwrap_err().code, ErrorCode::InvalidRequest);
        let token = EvidenceRequest { asset: Asset { asset: AssetKind::Erc20 { contract: Bytes(vec![1; 20]) }, ..c.asset.clone() }, ..c.request(EvidenceCommitment::Latest) };
        assert_eq!(c.source.evidence(&token).unwrap_err().code, ErrorCode::UnsupportedCapability);
        let mut other = c.request(EvidenceCommitment::Latest);
        other.profile.finality_depth += 1;
        assert_eq!(c.source.evidence(&other).unwrap_err().code, ErrorCode::ScopeMismatch);
        let fin = c.source.evidence(&c.request(EvidenceCommitment::Finalized)).unwrap();
        assert_eq!(fin.state.commitment, c.profile.finality_commitment);
    }
}
