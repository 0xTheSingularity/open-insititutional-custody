//! O03.05 (0xTheSingularity/uvm#2451): the atomic approve, use, clear
//! sequence. Execution on contracts (zero residual allowance on success,
//! revert and expiry) is in `contracts/test/SpotExecutor.t.sol`.
//!
//! Verify: `cargo test --locked -p oic-adapter-evm --test spot_allowance`

mod spot_fixtures;

use oic_adapter_evm::evidence::{allowances_key, AllowanceEntry, AllowanceInventory};
use oic_adapter_evm::spot::action::*;
use oic_adapter_evm::tx::EvmTx;
use oic_domain_types::*;
use spot_fixtures::*;

fn refused(s: &Scenario, what: &str) -> ErrorCode {
    let e = s.verify().expect_err(what);
    e.code
}

#[test]
fn the_reviewed_sequence_is_accepted_and_round_trips() {
    for s in [uniswap_scenario(Net::Ethereum), uniswap_scenario(Net::Base), pancake_scenario()] {
        s.verify().expect("fixture");
        let data = encode_k02_action(&s.action);
        assert_eq!(decode_k02_action(&data).unwrap(), s.action);
    }
}

#[test]
fn spender_units_extra_calls_and_missing_clearance_are_refused() {
    let s = uniswap_scenario(Net::Ethereum);
    let router = addr(ETH_SWAP_ROUTER02);
    let token = addr(ETH_USDC);
    let amount = u128::from(SWAP_IN_UNITS);

    let mut spender = s.clone();
    spender.action.calls[0].data = encode_approve(&[0x66; 20], amount);
    spender.action.calls[2].data = encode_approve(&[0x66; 20], 0);
    assert_eq!(refused(&spender, "changed spender"), ErrorCode::UnverifiableTransaction);

    let mut extra_unit = s.clone();
    extra_unit.action.calls[0].data = encode_approve(&router, amount + 1);
    assert_eq!(refused(&extra_unit, "one extra unit"), ErrorCode::UnverifiableTransaction);

    let mut appended = s.clone();
    appended.action.calls.push(ExecutorCall { target: token, value: 0, data: encode_approve(&router, 0) });
    assert_eq!(refused(&appended, "appended call"), ErrorCode::UnverifiableTransaction);

    let mut no_clear = s.clone();
    no_clear.action.calls.pop();
    assert_eq!(refused(&no_clear, "removed clearance"), ErrorCode::UnverifiableTransaction);

    let mut partial_clear = s.clone();
    partial_clear.action.calls[2].data = encode_approve(&router, 1);
    assert_eq!(refused(&partial_clear, "clearance to one"), ErrorCode::UnverifiableTransaction);

    let mut standalone = s.clone();
    standalone.action.calls.truncate(1);
    assert_eq!(refused(&standalone, "standalone approval"), ErrorCode::UnverifiableTransaction);

    let mut use_is_approve = s.clone();
    use_is_approve.action.calls[1].data = encode_approve(&router, amount);
    assert_eq!(refused(&use_is_approve, "use call is an approval"), ErrorCode::UnverifiableTransaction);

    let mut value = s.clone();
    value.action.calls[0].value = 1;
    assert_eq!(refused(&value, "approval with value"), ErrorCode::UnverifiableTransaction);

    let mut other_token = s.clone();
    other_token.action.calls[2].target = addr(ETH_WETH);
    assert_eq!(refused(&other_token, "clearance on another token"), ErrorCode::UnverifiableTransaction);

    let mut reservation = s.clone();
    reservation.action.reservation_id[0] ^= 1;
    assert_eq!(refused(&reservation, "another reservation"), ErrorCode::UnverifiableTransaction);

    let mut later = s.clone();
    later.action.deadline += 1;
    assert_eq!(refused(&later, "deadline plus one second"), ErrorCode::UnverifiableTransaction);
}

#[test]
fn non_canonical_and_standalone_envelopes_are_refused() {
    let s = uniswap_scenario(Net::Ethereum);
    // One trailing byte after the canonical encoding (an appended payload).
    let mut data = encode_k02_action(&s.action);
    data.push(0);
    assert_eq!(decode_k02_action(&data).unwrap_err().code, ErrorCode::UnverifiableTransaction);
    // A standalone approval sent straight to the token, outside K02.
    let mut tx = s.tx.clone();
    tx.to = addr(ETH_USDC);
    tx.data = encode_approve(&addr(ETH_SWAP_ROUTER02), u128::from(SWAP_IN_UNITS));
    let bytes = EvmTx::Type2(tx).encode_unsigned();
    let e = oic_adapter_evm::spot::verify_spot_action(&bytes, &s.chain, &s.enrolled, &s.key, &s.manifest, &s.order, &s.evidence, &s.policy).unwrap_err();
    assert_eq!(e.code, ErrorCode::UnverifiableTransaction, "{e}");
}

#[test]
fn an_unexpected_starting_allowance_is_refused_unless_policy_admits_it() {
    let mut s = uniswap_scenario(Net::Ethereum);
    let funded = Net::Ethereum.funded();
    let mut amount = vec![0u8; 32];
    amount[31] = 1;
    let inv = AllowanceInventory {
        owner: Bytes(funded.to_vec()),
        as_of_height: 2000,
        as_of_hash: Bytes(vec![9; 32]),
        entries: vec![AllowanceEntry { token: Bytes(addr(ETH_USDC).to_vec()), spender: Bytes([0x55; 20].to_vec()), amount: Bytes(amount), permit2: false }],
    };
    s.evidence.items.insert(allowances_key(&funded), Bytes(oic_canonical_encoding::canonical_bytes(&inv).unwrap()));
    assert_eq!(refused(&s, "starting allowance"), ErrorCode::UnsupportedCapability);
    s.policy.allow_starting_allowance = true;
    s.verify().expect("policy switch admits it");
    // A stale inventory is refused even when empty.
    let mut stale = uniswap_scenario(Net::Ethereum);
    let inv = AllowanceInventory { owner: Bytes(funded.to_vec()), as_of_height: 1999, as_of_hash: Bytes(vec![9; 32]), entries: vec![] };
    stale.evidence.items.insert(allowances_key(&funded), Bytes(oic_canonical_encoding::canonical_bytes(&inv).unwrap()));
    assert_eq!(refused(&stale, "stale inventory"), ErrorCode::StaleEvidence);
}
