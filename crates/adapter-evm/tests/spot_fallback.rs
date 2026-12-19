//! O03.10 (0xTheSingularity/uvm#2456): Base fallback calls.
//!
//! Verify: `cargo test --locked -p oic-adapter-evm --test spot_fallback`

mod spot_fixtures;

use oic_adapter_evm::evidence::{nonce_key, tx_key, TxObservation};
use oic_adapter_evm::spot::action::{encode_k02_action, ExecutorCall, K02Action};
use oic_adapter_evm::spot::envelope::verify_envelope;
use oic_adapter_evm::spot::fallback::*;
use oic_adapter_evm::spot::profile::SpotActionKind;
use oic_adapter_evm::tx::{Eip1559Tx, EvmTx};
use oic_domain_types::*;
use spot_fixtures::*;

const PARENT: [u8; 32] = [0xaa; 32];
const DIRECT: [u8; 32] = [0xd1; 32];
const NOOP: [u8; 32] = [0xd2; 32];
const DEPOSIT: [u8; 32] = [0xd3; 32];
const DEPOSIT_GAS: u64 = 400_000;
const DIRECT_HASH: [u8; 32] = [0x01; 32];
const NOOP_HASH: [u8; 32] = [0x02; 32];

fn payload() -> Vec<u8> {
    // The Base direct action: the same bytes the direct transaction carries.
    let s = uniswap_scenario(Net::Base);
    encode_k02_action(&K02Action { reservation_id: DIRECT, ..s.action })
}

fn plan() -> FallbackPlan {
    let lane = |lane, id| LaneReservation { lane, reservation_id: Hash32(id), parent: Hash32(PARENT), fee_budget: Amount(FEE_BUDGET) };
    FallbackPlan {
        parent: Hash32(PARENT),
        principal_units: Amount(u128::from(SWAP_IN_UNITS)),
        lanes: vec![lane(Lane::Direct, DIRECT), lane(Lane::NonceBurn, NOOP), lane(Lane::OperationDeposit, DEPOSIT)],
        base_executor: Bytes(executor(Net::Base).to_vec()),
        base_chain_id: 8453,
        disputed_nonce: NONCE,
        base_funded_contract: Bytes(Net::Base.funded().to_vec()),
        l1_funded_contract: Bytes(Net::Ethereum.funded().to_vec()),
        authorized_payload: Bytes(payload()),
        deadline: DEADLINE,
        deposit_gas_limit: DEPOSIT_GAS,
    }
}

fn deposit() -> PortalDeposit {
    PortalDeposit { to: Net::Base.funded(), value: 0, gas_limit: DEPOSIT_GAS, is_creation: false, data: payload() }
}

fn l1_action(d: &PortalDeposit) -> K02Action {
    K02Action { reservation_id: DEPOSIT, deadline: DEADLINE, calls: vec![ExecutorCall { target: addr(BASE_PORTAL_ON_L1), value: 0, data: encode_deposit_transaction(d) }] }
}

fn portal_venue() -> oic_adapter_evm::spot::profile::VenueDeployment {
    venue(Net::Ethereum, SpotActionKind::OpPortalDeposit)
}

#[test]
fn alias_matches_independent_arithmetic() {
    assert_eq!(apply_l1_to_l2_alias(&[0; 20]), addr("0x1111000000000000000000000000000000001111"));
    assert_eq!(apply_l1_to_l2_alias(&[0xff; 20]), addr("0x1111000000000000000000000000000000001110"), "wraps mod 2^160");
    assert_eq!(apply_l1_to_l2_alias(&addr("0x000000000000000000000000000000000000eeef")), addr("0x1111000000000000000000000000000000010000"), "carry");
    assert_eq!(effective_base_caller(&plan()).unwrap(), apply_l1_to_l2_alias(&Net::Ethereum.funded()));
}

#[test]
fn the_authorized_deposit_verifies_including_its_l1_envelope() {
    let d = verify_portal_deposit(&l1_action(&deposit()), &portal_venue(), &plan()).unwrap();
    assert_eq!(d, deposit());
    // The L1 outer transaction: executor to the L1 funded contract, within the deposit lane's fee budget.
    let spot = spot_profile(Net::Ethereum, SpotActionKind::OpPortalDeposit);
    let tx = Eip1559Tx { data: encode_k02_action(&l1_action(&deposit())), ..outer_tx(Net::Ethereum, vec![]) };
    let mut exp = envelope_expectation();
    exp.max_native_fee = plan().lane(Lane::OperationDeposit).fee_budget.0;
    verify_envelope(&EvmTx::Type2(tx).encode_unsigned(), &chain_profile(Net::Ethereum), &spot, &executor_key(Net::Ethereum), &exp, &evidence(Net::Ethereum)).unwrap();
}

#[test]
fn altered_payloads_portals_recipients_and_deadlines_are_refused() {
    let p = plan();
    let v = portal_venue();
    let refuse = |what: &str, a: K02Action| {
        let e = verify_portal_deposit(&a, &v, &p).unwrap_err();
        assert_eq!(e.code, ErrorCode::UnverifiableTransaction, "{what}: {e}");
    };
    let d = deposit();
    refuse("nested recipient", l1_action(&PortalDeposit { to: [0x77; 20], ..d.clone() }));
    refuse("value", l1_action(&PortalDeposit { value: 1, ..d.clone() }));
    refuse("gas limit", l1_action(&PortalDeposit { gas_limit: DEPOSIT_GAS + 1, ..d.clone() }));
    refuse("creation", l1_action(&PortalDeposit { is_creation: true, ..d.clone() }));
    let mut altered = d.data.clone();
    let last = altered.len() - 1;
    altered[last] ^= 1;
    refuse("payload byte", l1_action(&PortalDeposit { data: altered, ..d.clone() }));
    let s = uniswap_scenario(Net::Base);
    let widened = encode_k02_action(&K02Action { reservation_id: DIRECT, deadline: DEADLINE + 1, ..s.action });
    refuse("payload deadline + 1", l1_action(&PortalDeposit { data: widened, ..d.clone() }));
    refuse("L1 deadline + 1", K02Action { deadline: DEADLINE + 1, ..l1_action(&d) });
    refuse("wrong lane reservation", K02Action { reservation_id: DIRECT, ..l1_action(&d) });
    let mut portal = l1_action(&d);
    portal.calls[0].target = [0x49; 20];
    refuse("changed portal", portal);
    let mut extra = l1_action(&d);
    extra.calls.push(extra.calls[0].clone());
    refuse("extra call", extra);

    // A plan whose payload itself widens the deadline is refused too.
    let mut bad = plan();
    bad.deadline = DEADLINE - 1;
    assert!(verify_portal_deposit(&K02Action { deadline: DEADLINE - 1, ..l1_action(&d) }, &v, &bad).is_err());
    // Another L2 than the plan's.
    let other = oic_adapter_evm::spot::profile::VenueDeployment::OpPortal { portal: Bytes(addr(BASE_PORTAL_ON_L1).to_vec()), l2_chain_id: 10 };
    assert_eq!(verify_portal_deposit(&l1_action(&d), &other, &p).unwrap_err().code, ErrorCode::ScopeMismatch);
}

fn noop_tx(nonce: u64) -> Vec<u8> {
    EvmTx::Type2(Eip1559Tx {
        chain_id: 8453,
        nonce,
        max_priority_fee_per_gas: PRIORITY_FEE,
        max_fee_per_gas: MAX_FEE,
        gas_limit: 21_000,
        to: executor(Net::Base),
        value: 0,
        data: vec![],
        access_list: vec![],
    })
    .encode_unsigned()
}

#[test]
fn only_the_authorized_noop_form_is_accepted() {
    verify_nonce_burn(&noop_tx(NONCE), &plan()).unwrap();
    assert_eq!(verify_nonce_burn(&noop_tx(NONCE + 1), &plan()).unwrap_err().code, ErrorCode::UnverifiableTransaction, "nonce");
    let mut t = match EvmTx::decode_unsigned(&noop_tx(NONCE)).unwrap() {
        EvmTx::Type2(t) => t,
        _ => unreachable!(),
    };
    t.data = vec![0];
    assert!(verify_nonce_burn(&EvmTx::Type2(t.clone()).encode_unsigned(), &plan()).is_err(), "calldata");
    t.data.clear();
    t.to = [0x01; 20];
    assert!(verify_nonce_burn(&EvmTx::Type2(t.clone()).encode_unsigned(), &plan()).is_err(), "target");
    t.to = executor(Net::Base);
    t.gas_limit = 21_001;
    assert!(verify_nonce_burn(&EvmTx::Type2(t.clone()).encode_unsigned(), &plan()).is_err(), "gas");
    let mut tight = plan();
    tight.lanes[1].fee_budget = Amount(21_000 * MAX_FEE - 1);
    assert_eq!(verify_nonce_burn(&noop_tx(NONCE), &tight).unwrap_err().code, ErrorCode::BudgetExceeded, "lane fee budget");
}

fn obs(included: bool, success: bool, consumed_by: Option<[u8; 32]>) -> Bytes {
    let o = TxObservation {
        included,
        block_height: if included { 1990 } else { 0 },
        block_hash: Bytes(if included { vec![3; 32] } else { vec![] }),
        success,
        gas_used: 21_000,
        effective_gas_price: Amount(BASE_FEE),
        l1_fee: Amount(0),
        operator_fee: Amount(0),
        confirmations: if included { 11 } else { 0 },
        nonce_consumed_by: consumed_by.map(|h| Bytes(h.to_vec())),
    };
    Bytes(oic_canonical_encoding::canonical_bytes(&o).unwrap())
}

fn base_evidence(account_nonce: u64, items: &[([u8; 32], Bytes)], commitment: &str) -> EvidenceBundle {
    let mut ev = evidence(Net::Base);
    ev.items.insert(nonce_key(&executor(Net::Base)), Bytes(account_nonce.to_be_bytes().to_vec()));
    for (h, o) in items {
        ev.items.insert(tx_key(h), o.clone());
    }
    ev.state.commitment = commitment.into();
    ev
}

#[test]
fn fence_fixtures_allow_at_most_one_principal_debit() {
    let base = chain_profile(Net::Base);
    let p = plan();
    let decide = |ev: &EvidenceBundle, noop: Option<&[u8; 32]>| decide_fence(&p, &base, &DIRECT_HASH, noop, ev).unwrap();

    // Direct winner (success and revert alike): zero deposits.
    for success in [true, false] {
        let ev = base_evidence(NONCE + 1, &[(DIRECT_HASH, obs(true, success, None)), (NOOP_HASH, obs(false, false, Some(DIRECT_HASH)))], "finalized");
        assert_eq!(decide(&ev, Some(&NOOP_HASH)), FenceDecision::NoDeposit);
        let mut r = FallbackRecord::new(p.clone()).unwrap();
        assert!(r.authorize_deposit(FenceDecision::NoDeposit).is_err());
        // A later (wrong) eligible decision cannot reopen it.
        assert!(r.authorize_deposit(FenceDecision::DepositEligible).is_err());
        assert_eq!(r.deposits_authorized, 0);
        assert_eq!(r.principal_debits(), 1, "the direct transaction is the one debit");
    }

    // No-op winner: exactly one eligible deposit after the finalized fence.
    let noop_won = base_evidence(NONCE + 1, &[(DIRECT_HASH, obs(false, false, Some(NOOP_HASH))), (NOOP_HASH, obs(true, true, None))], "finalized");
    assert_eq!(decide(&noop_won, Some(&NOOP_HASH)), FenceDecision::DepositEligible);
    let mut r = FallbackRecord::new(p.clone()).unwrap();
    r.authorize_deposit(FenceDecision::DepositEligible).unwrap();
    // Restart, then try again: still one.
    let mut restored = FallbackRecord::from_bytes(&r.to_bytes().unwrap()).unwrap();
    assert_eq!(restored, r);
    assert_eq!(restored.authorize_deposit(FenceDecision::DepositEligible).unwrap_err().code, ErrorCode::ResourceConflict);
    assert_eq!(restored.deposits_authorized, 1);
    assert_eq!(restored.principal_debits(), 1);

    // Withheld proof: no no-op hash, or no no-op observation.
    assert_eq!(decide(&noop_won, None), FenceDecision::Withhold);
    let no_obs = base_evidence(NONCE + 1, &[], "finalized");
    assert_eq!(decide(&no_obs, Some(&NOOP_HASH)), FenceDecision::Withhold);
    let mut w = FallbackRecord::new(p.clone()).unwrap();
    assert_eq!(w.authorize_deposit(FenceDecision::Withhold).unwrap_err().code, ErrorCode::StaleEvidence);
    assert_eq!(w.principal_debits(), 0);

    // Delayed no-op: included but not yet under the finalized commitment,
    // or the nonce not yet advanced. Withhold, then eligible once finalized.
    let latest = base_evidence(NONCE + 1, &[(NOOP_HASH, obs(true, true, None))], "latest");
    assert_eq!(decide(&latest, Some(&NOOP_HASH)), FenceDecision::Withhold);
    let pending = base_evidence(NONCE, &[(NOOP_HASH, obs(false, false, None))], "finalized");
    assert_eq!(decide(&pending, Some(&NOOP_HASH)), FenceDecision::Withhold);
    assert_eq!(decide(&noop_won, Some(&NOOP_HASH)), FenceDecision::DepositEligible);
    w.authorize_deposit(FenceDecision::DepositEligible).unwrap();
    assert_eq!(w.principal_debits(), 1);
}

#[test]
fn the_three_lane_reservations_are_distinct_under_one_parent() {
    let p = plan();
    p.validate().unwrap();
    let ids: Vec<_> = p.lanes.iter().map(|l| l.reservation_id).collect();
    assert_eq!(ids, vec![Hash32(DIRECT), Hash32(NOOP), Hash32(DEPOSIT)]);
    assert!(p.lanes.iter().all(|l| l.parent == Hash32(PARENT)));
    let mut dup = plan();
    dup.lanes[2].reservation_id = Hash32(DIRECT);
    assert_eq!(dup.validate().unwrap_err().code, ErrorCode::ScopeMismatch);
    let mut orphan = plan();
    orphan.lanes[1].parent = Hash32([0; 32]);
    assert_eq!(orphan.validate().unwrap_err().code, ErrorCode::ScopeMismatch);
    let mut order = plan();
    order.lanes.swap(0, 2);
    assert!(order.validate().is_err());
    // Restoring a record with another schema version is refused.
    let mut r = FallbackRecord::new(plan()).unwrap();
    r.schema_version = 9;
    assert_eq!(FallbackRecord::from_bytes(&oic_canonical_encoding::canonical_bytes(&r).unwrap()).unwrap_err().code, ErrorCode::UnsupportedCapability);
}
