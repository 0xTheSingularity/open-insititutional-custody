//! XRPL (native XRP Payment, FROST(Ed25519) 2-of-3 across three signers):
//! signer nodes re-derive an XRPL candidate built from development-simulator
//! evidence, sign it only after authority release, and the aggregated
//! signature is accepted by `XrplAdapter` and by the simulator ledger.

mod common;

use common::*;
use ed25519_dalek::SigningKey;
use oic_adapter_api::ChainAdapter;
use oic_adapter_xrpl::XrplAdapter;
use oic_chain_simulator::{xrpl::*, SimClock};
use oic_crypto_provider::*;
use oic_crypto_provider_frost_ed25519::{run_dkg, FrostEd25519Provider};
use oic_one_time_state_ledger::InMemoryLedger;
use oic_domain_types::*;
use oic_signer::*;
use std::sync::Arc;

const AMOUNT: u128 = 20_000_000;

fn dest_account() -> [u8; 20] {
    account_of(&SigningKey::from_bytes(&[0x77; 32]))
}

/// A 2-of-3 FROST XRPL case whose sender is funded and validated in `sim`.
fn xrpl_case(sim: &XrplSimulator) -> SolCase {
    let profile = sim.profile();
    let world = World::new();
    let ids: Vec<ParticipantId> = (1..=3).map(pid).collect();
    let providers: Vec<Arc<FrostEd25519Provider>> = ids
        .iter()
        .enumerate()
        .map(|(i, p)| Arc::new(FrostEd25519Provider::with_os_rng(p.clone(), sealing_key(i as u8 + 1)).unwrap()))
        .collect();
    let refs: Vec<&FrostEd25519Provider> = providers.iter().map(|p| p.as_ref()).collect();
    let dkg = run_dkg(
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
    .expect("FROST DKG");
    let key = dkg.descriptor.clone();
    let (address, address_display) = XrplAdapter.derive_address(&key.public_key).unwrap();
    let sender: [u8; 20] = address.as_slice().try_into().unwrap();
    sim.fund(sender, 100_000_000).unwrap();
    sim.close_ledgers(2).unwrap();
    let wallet = ChainWallet {
        chain_wallet_id: ChainWalletId::unchecked("wallet-xrpl"),
        vault_id: vault_id(),
        chain_profile_id: profile.chain_profile_id.clone(),
        network_id: profile.network_id.clone(),
        key_id: key.key_id.clone(),
        key_epoch: key.key_epoch,
        address,
        address_display,
        active: true,
    };
    let asset = Asset {
        asset_id: AssetId::unchecked("devsim-xrp"),
        network_id: profile.network_id.clone(),
        asset: AssetKind::Native,
        decimals: 6,
        symbol: "XRP".into(),
        behavior: AssetBehaviorProfile::Standard,
    };
    let destination = CounterpartyDestination {
        destination_id: DestinationId::unchecked("dest-xrpl"),
        version: 2,
        network_id: profile.network_id.clone(),
        address: Bytes(dest_account().to_vec()),
        address_display: oic_adapter_xrpl::address::encode_classic(&dest_account()),
        display_name: "Counterparty".into(),
        allowed_assets: vec![],
        verification_evidence: "test".into(),
        activation_epoch: Epoch(1),
        administrative_signatures: vec![],
    };
    let evidence = sim.evidence(&XrplEvidenceQuery::validated().account(sender).account(dest_account())).unwrap();
    let m = SigningMaterials {
        intent: intent_for(&wallet, &asset, &destination, AMOUNT, 1_000, ApprovalMode::ExactCandidate),
        candidate: unbuilt_candidate("xrpl"),
        vault: vault(),
        wallet,
        key: key.clone(),
        policy: world.sign_policy(policy(1, vec![rule(&asset.asset_id, 1)])),
        asset,
        destination,
        evidence,
    };
    let setup = Setup::new(&world, profile.clone(), Arc::new(XrplAdapter), m);
    let mut nodes = Vec::new();
    // The shared fixture trusts only the evm and solana builds; this signer
    // also pins the xrpl adapter's verifier build.
    let mut roots = world.trust_roots_for(vec![profile.clone()], &setup.m);
    world.resign_trust(&mut roots, |t| {
        t.accepted_verifier_builds.insert(AdapterId::unchecked("xrpl"), [oic_adapter_xrpl::verifier_build_hash()].into());
    });
    for (i, p) in ids.iter().enumerate() {
        let node = open_node(
            p,
            roots.clone(),
            setup.adapter.clone(),
            providers[i].clone(),
            Arc::new(InMemoryLedger::new()),
            Arc::new(InMemoryGenerationStore::new()),
        );
        let sealed = &dkg.sealed_shares.iter().find(|(q, _)| q == p).unwrap().1;
        node.signer.load_key(&key, sealed).expect("load FROST share");
        nodes.push(node);
    }
    for a in &nodes {
        for b in &nodes {
            if a.id != b.id {
                a.signer.set_peer_generation(&b.id, b.signer.generation()).unwrap();
            }
        }
    }
    SolCase { world, setup, nodes, providers, key, sealed: dkg.sealed_shares }
}

#[test]
fn frost_2_of_3_signs_an_xrpl_payment_the_ledger_accepts() {
    let sim = XrplSimulator::new(XrplSimConfig::with_seed([5; 32]), SimClock::new(UnixSeconds(T0))).unwrap();
    let c = xrpl_case(&sim);
    let (n1, n2, n3) = (&c.nodes[0], &c.nodes[1], &c.nodes[2]);
    let env = c.setup.authorize(&c.world, "xrpl-1", vec![pid(1), pid(2)]);
    let s = &env.body.signer_session_id;
    assert_eq!(
        n3.signer.open_session(&env, &c.setup.m, now()).unwrap_err().code,
        ErrorCode::ScopeMismatch,
        "a key holder outside the signing set refuses"
    );

    frost_until_release(&c, &env, &[n1, n2]);
    assert!(n1.nothing_consumed() && n2.nothing_consumed(), "no share before release");
    let rr = c.world.release(&env);
    let z1 = expect_share(n1.signer.release(s, &rr, now()).unwrap());
    let z2 = expect_share(n2.signer.release(s, &rr, now()).unwrap());
    let sig = n1.signer.aggregate(s, &[(pid(1), z1), (pid(2), z2)]).unwrap();
    assert_eq!(sig.scheme, SchemeId::Ed25519Pure);

    let candidate = &c.setup.m.candidate;
    let signed = XrplAdapter.assemble_signed_transaction(candidate, &c.key, std::slice::from_ref(&sig)).expect("XRPL adapter accepts");
    XrplAdapter.verify_signed_transaction(&signed, candidate, &c.key).unwrap();
    // The ledger verifies TxnSignature with strict Ed25519 and applies it.
    assert_eq!(sim.submit(signed.signed_bytes.as_slice()).unwrap(), signed.chain_tx_id);
    let ledger = sim.close_ledger().unwrap();
    assert_eq!(ledger.transactions.len(), 1);
    assert_eq!((ledger.transactions[0].result.as_str(), ledger.transactions[0].delivered as u128), ("tesSUCCESS", AMOUNT));
    assert_eq!(sim.account(&dest_account()).balance as u128, AMOUNT);
}
