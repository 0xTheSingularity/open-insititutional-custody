//! O03.01 (0xTheSingularity/uvm#2447) profile gating and O03.03
//! (0xTheSingularity/uvm#2449) outer executor transaction checks.
//!
//! Verify: `cargo test --locked -p oic-adapter-evm --test spot_profile_envelope`

mod spot_fixtures;

use alloy_consensus::{SignableTransaction, TxEip1559};
use alloy_primitives::{Address as AAddress, Bytes as ABytes, TxKind, U256};
use oic_adapter_evm::spot::envelope::{native_balance_key, verify_envelope, verify_signed_envelope};
use oic_adapter_evm::spot::profile::*;
use oic_adapter_evm::tx::{Eip1559Tx, EvmTx};
use oic_domain_types::*;
use spot_fixtures::*;

fn alloy(t: &Eip1559Tx) -> TxEip1559 {
    TxEip1559 {
        chain_id: t.chain_id,
        nonce: t.nonce,
        gas_limit: t.gas_limit,
        max_fee_per_gas: t.max_fee_per_gas,
        max_priority_fee_per_gas: t.max_priority_fee_per_gas,
        to: TxKind::Call(AAddress::from(t.to)),
        value: U256::from(t.value),
        access_list: Default::default(),
        input: ABytes::from(t.data.clone()),
    }
}

// ---------------------------------------------------------------- O03.01

#[test]
fn only_the_matching_enabled_profile_admits_a_spot_candidate() {
    let s = uniswap_scenario(Net::Ethereum);
    let action = SpotActionKind::UniswapV3ExactInputSingle;
    let good = s.enrolled[0].clone();
    let digest = good.digest().unwrap();
    // Recorded for W01: the reviewed profile digest is stable across runs.
    assert_eq!(digest, spot_profile(Net::Ethereum, action).digest().unwrap());

    // Absent reservation reference: transfer-only, unsupported.
    let mut absent = s.clone();
    absent.order.profile_ref = None;
    assert_eq!(absent.verify().unwrap_err().code, ErrorCode::UnsupportedCapability);

    // Unknown id.
    let mut unknown = s.clone();
    unknown.order.profile_ref = Some(SpotProfileRef { profile_id: "nope".into(), profile_digest: digest });
    assert_eq!(unknown.verify().unwrap_err().code, ErrorCode::UnsupportedCapability);

    // Disabled (the rollback switch).
    let mut disabled = s.clone();
    disabled.enrolled[0].enabled = false;
    disabled.order.profile_ref = Some(profile_ref(&disabled.enrolled[0]));
    assert_eq!(disabled.verify().unwrap_err().code, ErrorCode::UnsupportedCapability);

    // Incorrect: the sidecar's profile differs from what the reservation pinned.
    let mut stale = s.clone();
    stale.enrolled[0].max_gas_limit += 1;
    assert_eq!(stale.verify().unwrap_err().code, ErrorCode::ScopeMismatch);

    // Unknown schema version.
    let mut future = s.clone();
    future.enrolled[0].schema_version = 2;
    future.order.profile_ref = Some(profile_ref(&future.enrolled[0]));
    assert_eq!(future.verify().unwrap_err().code, ErrorCode::UnsupportedCapability);

    // Duplicate enrolment is ambiguous.
    let mut dup = s.clone();
    dup.enrolled.push(good.clone());
    assert_eq!(dup.verify().unwrap_err().code, ErrorCode::ScopeMismatch);

    // A profile that does not permit the action.
    let mut other = s.clone();
    other.enrolled[0].actions = vec![SpotActionKind::CctpV2DepositForBurn];
    other.order.profile_ref = Some(profile_ref(&other.enrolled[0]));
    assert_eq!(other.verify().unwrap_err().code, ErrorCode::UnsupportedCapability);

    // Matching reviewed fixture passes.
    let v = s.verify().expect("matching profile");
    assert_eq!(v.profile_digest, digest);
}

// ---------------------------------------------------------------- O03.03

fn envelope_ok(net: Net) -> (Scenario, Vec<u8>) {
    let s = if net == Net::Bnb { pancake_scenario() } else { uniswap_scenario(net) };
    let bytes = s.bytes();
    (s, bytes)
}

#[test]
fn positive_vectors_match_independent_signing_hashes_and_recover_the_executor() {
    for net in [Net::Ethereum, Net::Base, Net::Bnb] {
        let (s, bytes) = envelope_ok(net);
        let env = verify_envelope(&bytes, &s.chain, &s.enrolled[0], &s.key, &s.order.envelope, &s.evidence).unwrap();
        // alloy encodes the same transaction independently.
        let expected = alloy(&env.tx).signature_hash();
        assert_eq!(env.signing_digest, expected.0, "{net:?} signing hash");
        let sig = sign(&executor_sk(net), &env.signing_digest);
        let signed = EvmTx::Type2(env.tx.clone()).encode_signed(&sig);
        assert_eq!(verify_signed_envelope(&signed, &bytes, &s.enrolled[0]).unwrap(), executor(net), "{net:?}");
        // alloy recovers the same signer from the same signature.
        let asig = alloy_primitives::Signature::from_scalars_and_parity(sig.r.into(), sig.s.into(), sig.y_parity == 1);
        let who = asig.recover_address_from_prehash(&expected).unwrap();
        assert_eq!(who.0 .0, executor(net), "{net:?} alloy recovery");
        // Another key's signature is refused.
        let wrong = sign(&executor_sk(if net == Net::Bnb { Net::Base } else { Net::Bnb }), &env.signing_digest);
        let signed = EvmTx::Type2(env.tx.clone()).encode_signed(&wrong);
        assert_eq!(verify_signed_envelope(&signed, &bytes, &s.enrolled[0]).unwrap_err().code, ErrorCode::InvalidSignature);
    }
}

#[test]
fn each_envelope_field_mutation_is_refused() {
    for net in [Net::Ethereum, Net::Base, Net::Bnb] {
        let (s, _) = envelope_ok(net);
        let check = |what: &str, tx: Eip1559Tx, code: ErrorCode| {
            let bytes = EvmTx::Type2(tx).encode_unsigned();
            let e = verify_envelope(&bytes, &s.chain, &s.enrolled[0], &s.key, &s.order.envelope, &s.evidence).unwrap_err();
            assert_eq!(e.code, code, "{net:?} {what}: {e}");
        };
        let mut base = s.tx.clone();
        base.data = oic_adapter_evm::spot::action::encode_k02_action(&s.action);
        let m = |f: &dyn Fn(&mut Eip1559Tx)| {
            let mut t = base.clone();
            f(&mut t);
            t
        };
        check("chain id", m(&|t| t.chain_id += 1), ErrorCode::ScopeMismatch);
        check("nonce + 1", m(&|t| t.nonce += 1), ErrorCode::UnverifiableTransaction);
        check("value", m(&|t| t.value = 1), ErrorCode::UnverifiableTransaction);
        check("gas limit", m(&|t| t.gas_limit += 1), ErrorCode::UnverifiableTransaction);
        check("max fee one above cap", m(&|t| t.max_fee_per_gas = MAX_FEE + 1), ErrorCode::UnverifiableTransaction);
        check("priority one above cap", m(&|t| t.max_priority_fee_per_gas = PRIORITY_FEE + 1), ErrorCode::UnverifiableTransaction);
        check("destination", m(&|t| t.to = [0x99; 20]), ErrorCode::UnverifiableTransaction);
        check("access list", m(&|t| t.access_list = vec![oic_adapter_evm::tx::AccessListItem { address: [1; 20], storage_keys: vec![] }]), ErrorCode::UnsupportedCapability);
        // Legacy envelope.
        let legacy = oic_adapter_evm::tx::LegacyTx {
            chain_id: net.chain_id(),
            nonce: NONCE,
            gas_price: MAX_FEE,
            gas_limit: GAS_LIMIT,
            to: net.funded(),
            value: 0,
            data: base.data.clone(),
        };
        let e = verify_envelope(&EvmTx::Legacy(legacy).encode_unsigned(), &s.chain, &s.enrolled[0], &s.key, &s.order.envelope, &s.evidence).unwrap_err();
        assert_eq!(e.code, ErrorCode::UnsupportedCapability, "{net:?} legacy");

        let bytes = EvmTx::Type2(base.clone()).encode_unsigned();
        let run = |key: &KeyDescriptor, spot: &SpotProfile, exp: &oic_adapter_evm::spot::envelope::EnvelopeExpectation, ev: &EvidenceBundle| {
            verify_envelope(&bytes, &s.chain, spot, key, exp, ev).unwrap_err().code
        };
        // Fee budget one unit below the worst case.
        let worst = verify_envelope(&bytes, &s.chain, &s.enrolled[0], &s.key, &s.order.envelope, &s.evidence).unwrap().worst_case_fee;
        let mut exp = s.order.envelope.clone();
        exp.max_native_fee = worst - 1;
        assert_eq!(run(&s.key, &s.enrolled[0], &exp, &s.evidence), ErrorCode::BudgetExceeded, "{net:?} fee budget");
        // Executor epoch rotated.
        let mut key = s.key.clone();
        key.key_epoch = Epoch(EXECUTOR_EPOCH + 1);
        assert_eq!(run(&key, &s.enrolled[0], &s.order.envelope, &s.evidence), ErrorCode::ScopeMismatch, "{net:?} epoch");
        // Another executor key.
        let other = executor_key(if net == Net::Bnb { Net::Base } else { Net::Bnb });
        assert_eq!(run(&other, &s.enrolled[0], &s.order.envelope, &s.evidence), ErrorCode::ScopeMismatch, "{net:?} executor");
        // Funded contract code changed since review.
        let mut ev = s.evidence.clone();
        ev.items.insert(oic_adapter_evm::evidence::code_key(&net.funded()), Bytes(vec![0x42; 32]));
        assert_eq!(run(&s.key, &s.enrolled[0], &s.order.envelope, &ev), ErrorCode::UnverifiableTransaction, "{net:?} code");
        // Nonce already consumed at the evidence block.
        let mut ev = s.evidence.clone();
        ev.items.insert(oic_adapter_evm::evidence::nonce_key(&executor(net)), Bytes((NONCE + 1).to_be_bytes().to_vec()));
        assert_eq!(run(&s.key, &s.enrolled[0], &s.order.envelope, &ev), ErrorCode::ResourceConflict, "{net:?} consumed nonce");
        // Missing fee evidence: Base's L1 data-fee parameters.
        if net == Net::Base {
            let mut ev = s.evidence.clone();
            ev.items.remove(oic_adapter_evm::evidence::KEY_L1_FEE_PARAMS);
            assert_eq!(run(&s.key, &s.enrolled[0], &s.order.envelope, &ev), ErrorCode::StaleEvidence, "{net:?} l1 fee params missing");
        }
        let mut ev2 = s.evidence.clone();
        ev2.items.remove(&native_balance_key(&executor(net)));
        assert_eq!(run(&s.key, &s.enrolled[0], &s.order.envelope, &ev2), ErrorCode::StaleEvidence, "{net:?} balance missing");
        // Network evidence for another genesis.
        let mut ev = s.evidence.clone();
        ev.items.insert(oic_adapter_evm::evidence::KEY_GENESIS_HASH.into(), Bytes(vec![0xee; 32]));
        assert_eq!(run(&s.key, &s.enrolled[0], &s.order.envelope, &ev), ErrorCode::ScopeMismatch, "{net:?} genesis");
        // Profile for another network.
        let mut spot = s.enrolled[0].clone();
        spot.chain_id += 1;
        assert_eq!(run(&s.key, &spot, &s.order.envelope, &s.evidence), ErrorCode::ScopeMismatch, "{net:?} profile chain");
        // Gas limit above the profile bound even when the reservation agrees.
        let mut spot = s.enrolled[0].clone();
        spot.max_gas_limit = GAS_LIMIT - 1;
        assert_eq!(run(&s.key, &spot, &s.order.envelope, &s.evidence), ErrorCode::UnverifiableTransaction, "{net:?} profile gas bound");
    }
}

#[test]
fn wrapped_inventory_never_pays_gas() {
    // O03.07's invariant applies on every chain: only the executor's native
    // balance counts, and one wei short of fee plus value is refused.
    for net in [Net::Ethereum, Net::Base, Net::Bnb] {
        let (s, bytes) = envelope_ok(net);
        let worst = verify_envelope(&bytes, &s.chain, &s.enrolled[0], &s.key, &s.order.envelope, &s.evidence).unwrap().worst_case_fee;
        let mut ev = s.evidence.clone();
        ev.items.insert(native_balance_key(&executor(net)), Bytes(worst.to_be_bytes().to_vec()));
        assert!(verify_envelope(&bytes, &s.chain, &s.enrolled[0], &s.key, &s.order.envelope, &ev).is_ok(), "{net:?} exact balance");
        ev.items.insert(native_balance_key(&executor(net)), Bytes((worst - 1).to_be_bytes().to_vec()));
        let e = verify_envelope(&bytes, &s.chain, &s.enrolled[0], &s.key, &s.order.envelope, &ev).unwrap_err();
        assert_eq!(e.code, ErrorCode::UnverifiableTransaction, "{net:?}: {e}");
    }
}
