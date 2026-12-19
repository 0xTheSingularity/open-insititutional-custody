//! The legacy funded-contract action and its atomic allowance sequence
//! (O03.05, 0xTheSingularity/uvm#2451), used only under
//! [`super::profile::K02Abi::LegacyExecuteBatch`]. K02's `OrderAccount` is
//! the default; see [`super::order_account`].
//!
//! The outer transaction calls the funded contract with
//! `execute(bytes32 reservationId, uint256 deadline, (address,uint256,bytes)[] calls)`.
//! The contract reverts after `deadline`, runs `calls` in order, and then
//! requires every allowance a call in the batch approved to be zero again
//! (`contracts/test/SpotExecutor.t.sol` is the reference fixture).
//!
//! [`verify_atomic_sequence`] accepts exactly three calls: `token.approve(spender,
//! amount)`, one use call to `spender`, and `token.approve(spender, 0)`.
//! A standalone approval, a missing clearance, an extra call, another
//! spender or one extra unit is refused. The use call is returned for its
//! venue decoder.

use super::abi::{require_canonical, split_selector, word_addr, word_u128, Args, Enc, Tok};
use super::profile::SpotPolicy;
use crate::address::Address;
use oic_domain_types::{EvidenceBundle, OicError, OicResult};

/// `keccak256("execute(bytes32,uint256,(address,uint256,bytes)[])")[..4]`.
pub const SELECTOR_EXECUTE: [u8; 4] = [0x52, 0xf7, 0xee, 0x26];
/// `keccak256("approve(address,uint256)")[..4]`.
pub const SELECTOR_APPROVE: [u8; 4] = [0x09, 0x5e, 0xa7, 0xb3];

/// One call the funded contract makes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecutorCall {
    /// Called contract.
    pub target: Address,
    /// Native value forwarded.
    pub value: u128,
    /// Calldata.
    pub data: Vec<u8>,
}

/// A decoded K02 `execute`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct K02Action {
    /// The reservation this action spends.
    pub reservation_id: [u8; 32],
    /// Unix time after which the contract reverts.
    pub deadline: u64,
    /// The calls, in order.
    pub calls: Vec<ExecutorCall>,
}

/// Canonical calldata of `action`.
pub fn encode_k02_action(action: &K02Action) -> Vec<u8> {
    let calls = action.calls.iter().map(|c| vec![Tok::Word(word_addr(&c.target)), Tok::Word(word_u128(c.value)), Tok::Bytes(c.data.clone())]).collect();
    Enc::call(SELECTOR_EXECUTE, &[Tok::Word(action.reservation_id), Tok::Word(word_u128(u128::from(action.deadline))), Tok::Tuples(calls)])
}

/// Decode the funded contract's calldata strictly.
pub fn decode_k02_action(data: &[u8]) -> OicResult<K02Action> {
    let (sel, args) = split_selector(data)?;
    if sel != SELECTOR_EXECUTE {
        return Err(OicError::unsupported(format!("funded-contract selector 0x{} is not K02 execute", hex::encode(sel))));
    }
    let a = Args(args);
    let reservation_id = *a.word(0)?;
    let deadline = a.uint_bits(1, 64)?;
    let (n, elems) = a.array(2)?;
    let mut calls = Vec::with_capacity(n);
    for i in 0..n {
        let t = elems.tail(i)?;
        calls.push(ExecutorCall { target: t.address(0)?, value: t.uint(1)?, data: t.bytes(2)?.to_vec() });
    }
    let action = K02Action { reservation_id, deadline, calls };
    require_canonical(data, &encode_k02_action(&action), "K02 execute")?;
    Ok(action)
}

/// `approve(spender, amount)` calldata.
pub fn encode_approve(spender: &Address, amount: u128) -> Vec<u8> {
    Enc::call(SELECTOR_APPROVE, &[Tok::Word(word_addr(spender)), Tok::Word(word_u128(amount))])
}

fn decode_approve(data: &[u8]) -> OicResult<(Address, u128)> {
    let (sel, args) = split_selector(data)?;
    if sel != SELECTOR_APPROVE {
        return Err(OicError::unverifiable("expected ERC-20 approve(address,uint256)"));
    }
    let a = Args(args);
    let out = (a.address(0)?, a.uint(1)?);
    require_canonical(data, &encode_approve(&out.0, out.1), "approve")?;
    Ok(out)
}

/// What the reservation authorizes the sequence to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AllowanceExpectation {
    /// The reservation id the action must carry.
    pub reservation_id: [u8; 32],
    /// The signed execution deadline.
    pub deadline: u64,
    /// Input token.
    pub token: Address,
    /// The funded contract that owns the token (and grants the allowance).
    pub owner: Address,
    /// The one spender, which is also the use call's target.
    pub spender: Address,
    /// Exact approved units.
    pub amount: u128,
}

/// Verify the approve, use, clear sequence and return the use call.
///
/// Refuses (`UnverifiableTransaction`): another reservation id or deadline,
/// any call count but three (a standalone approval, a missing clearance or
/// an appended call), a call to another token, any native value on an
/// approval, another spender or amount on the approval, a use call to
/// anything but the spender, and a clearance that is not `approve(spender, 0)`.
/// Also refuses (`UnsupportedCapability`) when the owner already has an
/// outstanding allowance and the policy does not admit one.
pub fn verify_atomic_sequence<'a>(
    action: &'a K02Action,
    exp: &AllowanceExpectation,
    evidence: &EvidenceBundle,
    policy: &SpotPolicy,
) -> OicResult<&'a ExecutorCall> {
    if action.reservation_id != exp.reservation_id {
        return Err(OicError::unverifiable("K02 action names another reservation"));
    }
    if action.deadline != exp.deadline {
        return Err(OicError::unverifiable(format!("K02 deadline {} is not the signed deadline {}", action.deadline, exp.deadline)));
    }
    let [approve, use_call, clear] = action.calls.as_slice() else {
        return Err(OicError::unverifiable(format!(
            "K02 action has {} calls; exactly approve, use and clear are permitted",
            action.calls.len()
        )));
    };
    for (call, what) in [(approve, "approval"), (clear, "clearance")] {
        if call.target != exp.token || call.value != 0 {
            return Err(OicError::unverifiable(format!("{what} must be a zero-value call to the input token")));
        }
    }
    let (spender, amount) = decode_approve(&approve.data)?;
    if spender != exp.spender {
        return Err(OicError::unverifiable("approval names another spender"));
    }
    if amount != exp.amount {
        return Err(OicError::unverifiable(format!("approval of {amount} units is not the reserved {}", exp.amount)));
    }
    if use_call.target != exp.spender {
        return Err(OicError::unverifiable("the use call does not go to the approved spender"));
    }
    if decode_approve(&use_call.data).is_ok() {
        return Err(OicError::unverifiable("the use call is another approval"));
    }
    let (cleared, rest) = decode_approve(&clear.data)?;
    if cleared != exp.spender || rest != 0 {
        return Err(OicError::unverifiable("the clearance does not set the spender's allowance to zero"));
    }
    if !policy.allow_starting_allowance {
        // Empty inventory at (or after) the evidence block, as for transfers.
        crate::check_allowances(evidence, &exp.owner)?;
    }
    Ok(use_call)
}
