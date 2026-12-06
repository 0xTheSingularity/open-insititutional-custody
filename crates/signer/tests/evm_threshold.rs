//! EVM (ERC-20) through the signer with the cggmp24 2-of-3 threshold-ECDSA
//! backend (not audited; never use with real funds): release gating of the
//! share-producing round and an EVM-accepted signature.

mod common;

use common::*;
use oic_adapter_api::ChainAdapter;
use oic_adapter_evm::EvmAdapter;
use oic_crypto_provider::*;
use oic_crypto_provider_cggmp24_secp256k1::{run_dkg, wire, Cggmp24Secp256k1Provider, Primes};
use oic_domain_types::*;
use oic_one_time_state_ledger::InMemoryLedger;
use oic_signer::*;
use std::collections::VecDeque;
use std::sync::Arc;

/// Three signer nodes holding a fresh cggmp24 2-of-3 EVM key.
fn threshold_case() -> (World, Setup, Vec<Node>, KeyDescriptor) {
    let primes: Vec<Primes> = serde_json::from_str(include_str!("../../crypto-provider-cggmp24-secp256k1/tests/fixtures/primes-128.json")).unwrap();
    let ids: Vec<ParticipantId> = (1..=3).map(pid).collect();
    let providers: Vec<Arc<Cggmp24Secp256k1Provider>> =
        ids.iter().enumerate().map(|(i, p)| Arc::new(Cggmp24Secp256k1Provider::with_os_rng(p.clone(), [0x70 + i as u8; 32]))).collect();
    let refs: Vec<&Cggmp24Secp256k1Provider> = providers.iter().map(|p| p.as_ref()).collect();
    // Every round message is signed with the signer's identity key; peers pin each other's.
    for (i, p) in refs.iter().enumerate() {
        p.set_identity_key([0x80 + i as u8; 32]);
    }
    for a in &refs {
        for b in &refs {
            if a.participant() != b.participant() {
                a.set_peer_identity(b.participant(), b.identity_public_key().unwrap()).unwrap();
            }
        }
    }
    let dkg = run_dkg(
        &refs,
        &KeygenCeremony {
            key_id: KeyId::unchecked("key-evm"),
            key_epoch: Epoch(1),
            institution_id: inst(),
            environment_id: env_id(),
            participants: ids.clone(),
            threshold: 2,
            networks: vec![NetworkId::unchecked("evm-11155111")],
            recovery_profile: "dkg".into(),
        },
        primes,
    )
    .unwrap();
    let world = World::new();
    let mut m = evm_materials(&dkg.descriptor, 1);
    m.policy = world.sign_policy(m.policy);
    let setup = Setup::new(&world, evm_profile(), Arc::new(EvmAdapter), m);
    let mut nodes = Vec::new();
    for (i, p) in ids.iter().enumerate() {
        let node = open_node(
            p,
            world.trust_roots_for(vec![evm_profile()], &setup.m),
            setup.adapter.clone(),
            providers[i].clone(),
            Arc::new(InMemoryLedger::new()),
            Arc::new(InMemoryGenerationStore::new()),
        );
        node.signer.load_key(&dkg.descriptor, &dkg.sealed_shares[i].1).unwrap();
        nodes.push(node);
    }
    (world, setup, nodes, dkg.descriptor)
}

#[test]
fn cggmp24_round_3_waits_for_release_and_the_evm_adapter_accepts_the_signature() {
    let (world, setup, nodes, key) = threshold_case();
    let (n1, n2, n3) = (&nodes[0], &nodes[1], &nodes[2]);
    let env = setup.authorize(&world, "evm-t-1", vec![pid(1), pid(2)]);
    let s = &env.body.signer_session_id;
    assert_eq!(n3.signer.open_session(&env, &setup.m, now()).unwrap_err().code, ErrorCode::ScopeMismatch);

    // Play the untrusted coordinator: route every message the two signers emit.
    let signing = [n1, n2];
    let mut queue = VecDeque::new();
    for n in signing {
        match n.signer.open_session(&env, &setup.m, now()).unwrap() {
            ProtocolStep::Send(m) => queue.extend(m),
            other => panic!("open_session: {other:?}"),
        }
    }
    let mut buffered_round_3 = 0;
    while let Some(m) = queue.pop_front() {
        for n in signing.iter().filter(|n| n.id != m.from && m.to.as_ref().is_none_or(|to| *to == n.id)) {
            match n.signer.receive(s, &m).unwrap() {
                ProtocolStep::Send(more) => queue.extend(more),
                ProtocolStep::Waiting if m.round == wire::ROUND_3 => buffered_round_3 += 1,
                ProtocolStep::Waiting => {}
                other => panic!("pre-release step {other:?} for round {}", m.round),
            }
        }
    }
    assert_eq!(buffered_round_3, 2, "each signer buffered its peer's round-3 message");
    assert!(n1.nothing_consumed() && n2.nothing_consumed(), "no one-time record consumed before release");
    assert!(!nodes.iter().any(|n| n.events().iter().any(|e| matches!(e, SignerEvent::ShareProduced { .. }))));

    let rr = world.release(&env);
    let z1 = expect_share(n1.signer.release(s, &rr, now()).unwrap());
    let z2 = expect_share(n2.signer.release(s, &rr, now()).unwrap());
    assert!(n3.nothing_consumed());
    let sig = n2.signer.aggregate(s, &[(pid(1), z1), (pid(2), z2)]).unwrap();
    assert_eq!((sig.scheme, sig.bytes.len()), (SchemeId::EcdsaSecp256k1Keccak256Prehashed, 65));
    let signed = EvmAdapter.assemble_signed_transaction(&setup.m.candidate, &key, std::slice::from_ref(&sig)).expect("EVM adapter accepts");
    EvmAdapter.verify_signed_transaction(&signed, &setup.m.candidate, &key).unwrap();
}
