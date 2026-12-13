//! Reads the live public testnets (Sepolia, Solana devnet, Bitcoin signet,
//! XRPL testnet)
//! through the testnet stack's chain layer: connect, refuse a wrong network,
//! and sync an anchored reconciler a few blocks forward through `Paced`
//! and `SolanaWatchedBlocks`. Needs network access, so it is ignored by
//! default.
//!
//! Verify: `cargo test -p oic-service-local-stack --test testnet_live -- --ignored --nocapture`
use oic_domain_types::*;
use oic_service_local_stack::live::*;
use oic_service_reconciler::{BlockSource, OperationsStore, Reconciler};
use std::sync::Arc;

fn reconciler() -> Reconciler {
    Reconciler::open(
        Arc::new(OperationsStore::memory()),
        InstitutionId::unchecked("local-institution"),
        EnvironmentId::unchecked("testnet"),
        KeyId::unchecked("events"),
        ed25519_dalek::SigningKey::from_bytes(&[3; 32]),
    )
    .unwrap()
}

#[test]
#[ignore = "reads live public testnets"]
fn live_testnets_connect_and_anchored_scans_advance() {
    let keys = oic_service_local_stack::testnet::EvidenceKeys { evm: [1; 32], solana: [2; 32], bitcoin: [3; 32], xrpl: Some([4; 32]) };
    let chains = LiveChains::connect(LiveConfig::from_env(oic_service_local_stack::NetworkKind::Testnet, false), &keys, true).unwrap();
    let xrpl = chains.xrpl.clone().unwrap();
    for source in [
        Arc::new(Paced::new(chains.evm.clone())) as Arc<dyn BlockSource>,
        Arc::new(Paced::new(chains.bitcoin.clone())),
        Arc::new(Paced::new(xrpl)),
        Arc::new(Paced::new(Arc::new(SolanaWatchedBlocks::new(
            chains.solana.clone(),
            oic_service_chain_rpc::jsonrpc::Endpoint::new(chains.config.solana_devnet_rpc.clone(), std::time::Duration::from_secs(20)).unwrap(),
            &solana_pubkey("6TSpcbR5ahWx4aqFG6oDNT1iMSb2Qz8dkiBSX2xmqL62").unwrap(),
            &[],
            {
                let f = chains.solana.finalized();
                (f.height, f.hash)
            },
        )
        .unwrap()))),
    ] {
        let paced = Paced::new(source.clone());
        paced.refresh(None).unwrap();
        let head = paced.head();
        let profile = source.profile();
        println!("{} {} head {}", profile.chain_profile_id, profile.network_id, head.height);
        let r = reconciler();
        let anchor = source.block(head.height.saturating_sub(2)).unwrap().state;
        r.anchor(&profile.chain_profile_id, anchor.height, anchor.hash).unwrap();
        let cursor = r.sync(&paced).unwrap();
        println!("  synced to {:?}", cursor);
    }
    let mut wrong = LiveConfig::from_env(oic_service_local_stack::NetworkKind::Testnet, false);
    wrong.sepolia_rpc = wrong.solana_devnet_rpc.clone();
    assert!(LiveChains::connect(wrong, &keys, false).is_err());
    // An XRPL endpoint serving another NetworkID is refused too.
    let mut wrong = LiveConfig::from_env(oic_service_local_stack::NetworkKind::Testnet, false);
    wrong.xrpl_testnet_rpc = oic_service_chain_rpc::xrpl::XrplNetwork::Devnet.public_url().into();
    assert!(LiveChains::connect(wrong.clone(), &keys, true).is_err());
    // ...but only an install with an XRPL key reads it.
    assert!(LiveChains::connect(wrong, &keys, false).unwrap().xrpl.is_none());
}
