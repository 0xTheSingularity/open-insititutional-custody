//! How a signer enforces a rule's automated co-signer (`PolicyRule::cosigner`):
//! it re-runs the policy kernel on the envelope's grants and refuses to open a
//! session unless a valid `Automated` grant from the named co-signer is
//! present, whatever the authority receipt says. The check is in the kernel,
//! so it is the same for every chain adapter; this file uses EVM.
//! Not audited; never use with real funds.
//!
//! Verify: `cargo test -p oic-signer --test cosigner`.

mod common;

use common::*;
use ed25519_dalek::SigningKey;
use oic_crypto_provider::*;
use oic_crypto_provider_dev::DevSingleKeyProvider;
use oic_domain_types::*;
use oic_one_time_state_ledger::InMemoryLedger;
use oic_signer::*;
use std::sync::Arc;

const COSIGNER: usize = 2;

/// An EVM case whose rule needs one human approver and the co-signer, with
/// an envelope the authority reserved with both grants.
fn cosigned_case() -> (EvmCase, AuthorizationEnvelope) {
    let mut world = World::new();
    world.approvers.push((CredentialId::unchecked("cosigner-1"), SigningKey::from_bytes(&[63; 32]), ApprovalRole::Automated));
    let p1 = pid(1);
    let dev = Arc::new(DevSingleKeyProvider::with_os_rng(SchemeId::EcdsaSecp256k1Keccak256Prehashed, [9; 32]).unwrap());
    let (key, sealed) = evm_key(&dev, &p1);
    let mut m = evm_materials(&key, 1);
    m.policy.rules[0].cosigner = Some(CredentialId::unchecked("cosigner-1"));
    m.policy = world.sign_policy(m.policy);
    let setup = Setup::new(&world, evm_profile(), Arc::new(oic_adapter_evm::EvmAdapter), m);
    let node = open_node(
        &p1,
        world.trust_roots_for(vec![evm_profile()], &setup.m),
        setup.adapter.clone(),
        dev.clone(),
        Arc::new(InMemoryLedger::new()),
        Arc::new(InMemoryGenerationStore::new()),
    );
    node.signer.load_key(&key, &sealed).expect("load key");
    let verified = setup.verify();
    let mut grants = setup.grants_for(&world, &setup.m, &verified);
    grants.push(setup.exact_grant(&world, &setup.m, &verified, COSIGNER, NOW + 3600));
    let body = setup.body_for(&setup.m, &verified, grants, "sess-cosigned", vec![p1], DEADLINE);
    let env = setup.reserve(&world, body, &verified);
    (EvmCase { world, setup, node, key, sealed, dev }, env)
}

/// With the co-signer's grant the signer verifies and opens a session;
/// without it the signer refuses with `ApprovalRequired` and opens nothing,
/// even though the envelope carries a genuine reserve receipt.
#[test]
fn missing_cosigner_signature_refuses() {
    let (c, env) = cosigned_case();
    let v = c.node.signer.verify_envelope(&env, &c.setup.m, now()).unwrap();
    assert!(v.decision.is_allow(), "{:?}", v.decision);
    assert_eq!(v.approvers.len(), 2, "both grants verify");

    let mut stripped = env.clone();
    stripped.body.approval_grants.retain(|g| g.body.approver_credential_id.as_str() != "cosigner-1");
    assert_eq!(c.node.signer.verify_envelope(&stripped, &c.setup.m, now()).unwrap_err().code, ErrorCode::ApprovalRequired);
    assert_eq!(c.node.signer.open_session(&stripped, &c.setup.m, now()).unwrap_err().code, ErrorCode::ApprovalRequired);
    assert!(c.node.nothing_consumed());

    // A co-signer grant signed by another key does not count either.
    let mut forged = env.clone();
    let i = forged.body.approval_grants.iter().position(|g| g.body.approver_credential_id.as_str() == "cosigner-1").unwrap();
    forged.body.approval_grants[i].signature.bytes = Bytes(vec![7; 64]);
    assert_eq!(c.node.signer.verify_envelope(&forged, &c.setup.m, now()).unwrap_err().code, ErrorCode::InvalidSignature);
    assert!(c.node.nothing_consumed());

    assert_eq!(c.node.signer.open_session(&env, &c.setup.m, now()).unwrap(), ProtocolStep::Waiting);
}
