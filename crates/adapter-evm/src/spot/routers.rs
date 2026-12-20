//! Every swap router release 0 may meet on its EVM chains (decision D47,
//! O03.06 and O03.07; 0xTheSingularity/uvm#2452, #2453).
//!
//! | [`RouterFamily`] | Deployments | Calls decoded |
//! | --- | --- | --- |
//! | `UniswapSwapRouter` | Uniswap SwapRouter (Ethereum); PancakeSwap V3 SwapRouter (BNB) | `exactInputSingle`, `exactInput`, each with a deadline |
//! | `SwapRouter02` | Uniswap SwapRouter02 (Ethereum, Base); PancakeSwap V3 SmartRouter (BNB) | `exactInputSingle`, `exactInput`, v2 `swapExactTokensForTokens` |
//! | `UniversalRouter` | Uniswap Universal Router (Ethereum, Base); PancakeSwap Universal Router (BNB) | `execute(commands, inputs[, deadline])` with one `V3_SWAP_EXACT_IN` or `V2_SWAP_EXACT_IN` command |
//! | `UniswapV2Router02` | PancakeSwap v2 router (BNB) | `swapExactTokensForTokens` with a deadline |
//! | `AerodromeRouter` | Aerodrome router (Base) | `swapExactTokensForTokens` over `Route[]` |
//!
//! [`decode_router_call`] reads one call strictly and re-encodes it, so
//! trailing bytes, dirty padding and non-standard offsets are refused. It
//! decodes multi-hop paths, but [`verify_router_call`] accepts only one hop,
//! exactly the order's input to its output, on the pool the profile's
//! venue derives. Fee-on-transfer variants, `multicall` wrappers, Universal
//! Router commands other than the two exact-input swaps, the allow-revert
//! flag and sentinel recipients (`address(1)`, `address(2)`) are refused.
//!
//! K02's `OrderAccount` never grants Permit2: for the Universal Router it
//! transfers exactly `amountIn` to the router and sends `payerIsUser =
//! false`. [`verify_router_call`] accepts only that shape and refuses
//! `payerIsUser = true`. The legacy batch cannot make the transfer, so only
//! K02 signs a Universal Router call.

use super::abi::{require_canonical, split_selector, word_addr, word_u128, Args, Enc, Tok};
use super::action::ExecutorCall;
use super::profile::{SpotPolicy, VenueDeployment};
use super::swap::{require_code, uniswap_v2_pair, uniswap_v3_pool, SwapTerms, SELECTOR_EXACT_INPUT_SINGLE, SELECTOR_SWAP_EXACT_TOKENS_FOR_TOKENS};
use crate::address::{keccak256, to_address, Address};
use oic_domain_types::{EvidenceBundle, OicError, OicResult};
use serde::{Deserialize, Serialize};

/// Uniswap SwapRouter `exactInputSingle((address,address,uint24,address,uint256,uint256,uint256,uint160))`.
pub const SELECTOR_V1_EXACT_INPUT_SINGLE: [u8; 4] = [0x41, 0x4b, 0xf3, 0x89];
/// Uniswap SwapRouter `exactInput((bytes,address,uint256,uint256,uint256))`.
pub const SELECTOR_V1_EXACT_INPUT: [u8; 4] = [0xc0, 0x4b, 0x8d, 0x59];
/// SwapRouter02 `exactInput((bytes,address,uint256,uint256))`.
pub const SELECTOR_02_EXACT_INPUT: [u8; 4] = [0xb8, 0x58, 0x18, 0x3f];
/// SwapRouter02 `swapExactTokensForTokens(uint256,uint256,address[],address)`.
pub const SELECTOR_02_V2_SWAP: [u8; 4] = [0x47, 0x2b, 0x43, 0xf3];
/// Universal Router `execute(bytes,bytes[],uint256)`.
pub const SELECTOR_UR_EXECUTE: [u8; 4] = [0x35, 0x93, 0x56, 0x4c];
/// Universal Router `execute(bytes,bytes[])`, without a deadline.
pub const SELECTOR_UR_EXECUTE_NO_DEADLINE: [u8; 4] = [0x24, 0x85, 0x6b, 0xc3];
/// Aerodrome `swapExactTokensForTokens(uint256,uint256,(address,address,bool,address)[],address,uint256)`.
pub const SELECTOR_AERODROME_SWAP: [u8; 4] = [0xca, 0xc8, 0x8e, 0xa9];
/// Universal Router command `V3_SWAP_EXACT_IN`.
pub const UR_V3_SWAP_EXACT_IN: u8 = 0x00;
/// Universal Router command `V2_SWAP_EXACT_IN`.
pub const UR_V2_SWAP_EXACT_IN: u8 = 0x08;
/// Most hops a decoded path may have.
pub const MAX_HOPS: usize = 4;

/// The ABI a profile's router speaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum RouterFamily {
    /// Uniswap v3 SwapRouter and PancakeSwap V3 SwapRouter.
    UniswapSwapRouter,
    /// Uniswap SwapRouter02 and PancakeSwap V3 SmartRouter.
    SwapRouter02,
    /// Uniswap and PancakeSwap Universal Router.
    UniversalRouter,
    /// Uniswap v2 Router02 and PancakeSwap v2 router.
    UniswapV2Router02,
    /// Aerodrome router on Base.
    AerodromeRouter,
}

/// One hop of a decoded swap.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Hop {
    /// A v3 pool at a fee tier.
    V3 { token_in: Address, token_out: Address, fee: u32 },
    /// A v2 pair.
    V2 { token_in: Address, token_out: Address },
    /// An Aerodrome pool.
    Aerodrome { token_in: Address, token_out: Address, stable: bool, factory: Address },
}

impl Hop {
    fn tokens(&self) -> (Address, Address) {
        match self {
            Hop::V3 { token_in, token_out, .. } | Hop::V2 { token_in, token_out } | Hop::Aerodrome { token_in, token_out, .. } => (*token_in, *token_out),
        }
    }
}

/// Which call of its family a [`RouterSwap`] came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallShape {
    /// SwapRouter `exactInputSingle` (with deadline).
    V1ExactInputSingle,
    /// SwapRouter `exactInput` (with deadline).
    V1ExactInput,
    /// SwapRouter02 `exactInputSingle`.
    ExactInputSingle02,
    /// SwapRouter02 `exactInput`.
    ExactInput02,
    /// SwapRouter02 v2 `swapExactTokensForTokens`.
    V2Swap02,
    /// Router02 `swapExactTokensForTokens` (with deadline).
    V2Router02Swap,
    /// Universal Router `V3_SWAP_EXACT_IN`; `true` when `execute` carries a deadline.
    UniversalV3ExactIn(bool),
    /// Universal Router `V2_SWAP_EXACT_IN`; `true` when `execute` carries a deadline.
    UniversalV2ExactIn(bool),
    /// Aerodrome `swapExactTokensForTokens`.
    AerodromeSwap,
}

/// One router call, normalized.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouterSwap {
    /// The call it came from.
    pub shape: CallShape,
    /// The hops, in order.
    pub hops: Vec<Hop>,
    /// Proceeds recipient.
    pub recipient: Address,
    /// Exact input.
    pub amount_in: u128,
    /// Minimum output.
    pub min_out: u128,
    /// The router's own deadline, when the call has one.
    pub deadline: Option<u64>,
    /// `sqrtPriceLimitX96` word (only `exactInputSingle` has one; zero otherwise).
    pub sqrt_price_limit: [u8; 32],
    /// Universal Router `payerIsUser`: `true` pulls input from the caller
    /// through Permit2, `false` spends what the caller already transferred
    /// to the router (the K02 shape). Always `false` for other families.
    pub payer_is_user: bool,
}

fn v3_path(hops: &[Hop]) -> OicResult<Vec<u8>> {
    let mut out = Vec::new();
    for (i, h) in hops.iter().enumerate() {
        let Hop::V3 { token_in, token_out, fee } = h else {
            return Err(OicError::invalid_request("a v3 path holds only v3 hops"));
        };
        if i == 0 {
            out.extend(token_in);
        }
        out.extend(&fee.to_be_bytes()[1..]);
        out.extend(token_out);
    }
    Ok(out)
}

fn read_v3_path(path: &[u8]) -> OicResult<Vec<Hop>> {
    if path.len() < 43 || !(path.len() - 20).is_multiple_of(23) {
        return Err(OicError::unverifiable(format!("v3 path of {} bytes is not token (fee token)+", path.len())));
    }
    let n = (path.len() - 20) / 23;
    if n > MAX_HOPS {
        return Err(OicError::unverifiable(format!("v3 path of {n} hops is above the {MAX_HOPS}-hop bound")));
    }
    Ok((0..n)
        .map(|i| {
            let o = i * 23;
            Hop::V3 {
                token_in: path[o..o + 20].try_into().expect("20 bytes"),
                fee: u32::from_be_bytes([0, path[o + 20], path[o + 21], path[o + 22]]),
                token_out: path[o + 23..o + 43].try_into().expect("20 bytes"),
            }
        })
        .collect())
}

fn v2_path(hops: &[Hop]) -> OicResult<Vec<Address>> {
    let mut out = Vec::new();
    for (i, h) in hops.iter().enumerate() {
        let Hop::V2 { token_in, token_out } = h else {
            return Err(OicError::invalid_request("a v2 path holds only v2 hops"));
        };
        if i == 0 {
            out.push(*token_in);
        }
        out.push(*token_out);
    }
    Ok(out)
}

fn read_v2_path(a: &Args<'_>, i: usize) -> OicResult<Vec<Hop>> {
    let (n, elems) = a.array(i)?;
    if !(2..=MAX_HOPS + 1).contains(&n) {
        return Err(OicError::unverifiable(format!("v2 path of {n} tokens is outside 2..={}", MAX_HOPS + 1)));
    }
    let tokens = (0..n).map(|j| elems.address(j)).collect::<OicResult<Vec<_>>>()?;
    Ok(tokens.windows(2).map(|w| Hop::V2 { token_in: w[0], token_out: w[1] }).collect())
}

fn u(v: u128) -> Tok {
    Tok::Word(word_u128(v))
}

fn ad(a: &Address) -> Tok {
    Tok::Word(word_addr(a))
}

fn deadline_word(d: Option<u64>) -> OicResult<Tok> {
    d.map(|d| u(u128::from(d))).ok_or_else(|| OicError::invalid_request("this call shape carries a deadline"))
}

fn ur_input(s: &RouterSwap) -> OicResult<Vec<u8>> {
    let path = match s.shape {
        CallShape::UniversalV3ExactIn(_) => Tok::Bytes(v3_path(&s.hops)?),
        _ => Tok::Array(v2_path(&s.hops)?.iter().map(ad).collect()),
    };
    Ok(Enc::tuple(&[ad(&s.recipient), u(s.amount_in), u(s.min_out), path, u(u128::from(s.payer_is_user))]))
}

/// Canonical calldata of `s`. Refuses hops that do not chain, which a
/// token path cannot express.
pub fn encode_router_call(s: &RouterSwap) -> OicResult<Vec<u8>> {
    if s.hops.windows(2).any(|w| w[0].tokens().1 != w[1].tokens().0) {
        return Err(OicError::invalid_request("route hops do not chain"));
    }
    Ok(match s.shape {
        CallShape::V1ExactInputSingle | CallShape::ExactInputSingle02 => {
            let [Hop::V3 { token_in, token_out, fee }] = s.hops.as_slice() else {
                return Err(OicError::invalid_request("exactInputSingle has one v3 hop"));
            };
            let mut t = vec![ad(token_in), ad(token_out), u(u128::from(*fee)), ad(&s.recipient)];
            if s.shape == CallShape::V1ExactInputSingle {
                t.push(deadline_word(s.deadline)?);
            }
            t.extend([u(s.amount_in), u(s.min_out), Tok::Word(s.sqrt_price_limit)]);
            let sel = if s.shape == CallShape::V1ExactInputSingle { SELECTOR_V1_EXACT_INPUT_SINGLE } else { SELECTOR_EXACT_INPUT_SINGLE };
            Enc::call(sel, &[Tok::Tuple(t)])
        }
        CallShape::V1ExactInput => Enc::call(
            SELECTOR_V1_EXACT_INPUT,
            &[Tok::Tuple(vec![Tok::Bytes(v3_path(&s.hops)?), ad(&s.recipient), deadline_word(s.deadline)?, u(s.amount_in), u(s.min_out)])],
        ),
        CallShape::ExactInput02 => Enc::call(SELECTOR_02_EXACT_INPUT, &[Tok::Tuple(vec![Tok::Bytes(v3_path(&s.hops)?), ad(&s.recipient), u(s.amount_in), u(s.min_out)])]),
        CallShape::V2Swap02 => Enc::call(SELECTOR_02_V2_SWAP, &[u(s.amount_in), u(s.min_out), Tok::Array(v2_path(&s.hops)?.iter().map(ad).collect()), ad(&s.recipient)]),
        CallShape::V2Router02Swap => Enc::call(
            SELECTOR_SWAP_EXACT_TOKENS_FOR_TOKENS,
            &[u(s.amount_in), u(s.min_out), Tok::Array(v2_path(&s.hops)?.iter().map(ad).collect()), ad(&s.recipient), deadline_word(s.deadline)?],
        ),
        CallShape::UniversalV3ExactIn(with) | CallShape::UniversalV2ExactIn(with) => {
            let cmd = if matches!(s.shape, CallShape::UniversalV3ExactIn(_)) { UR_V3_SWAP_EXACT_IN } else { UR_V2_SWAP_EXACT_IN };
            let mut t = vec![Tok::Bytes(vec![cmd]), Tok::Array(vec![Tok::Bytes(ur_input(s)?)])];
            if with {
                t.push(deadline_word(s.deadline)?);
            }
            Enc::call(if with { SELECTOR_UR_EXECUTE } else { SELECTOR_UR_EXECUTE_NO_DEADLINE }, &t)
        }
        CallShape::AerodromeSwap => {
            let routes = s
                .hops
                .iter()
                .map(|h| match h {
                    Hop::Aerodrome { token_in, token_out, stable, factory } => Ok(Tok::Tuple(vec![ad(token_in), ad(token_out), u(u128::from(*stable)), ad(factory)])),
                    _ => Err(OicError::invalid_request("an Aerodrome route holds only Aerodrome hops")),
                })
                .collect::<OicResult<Vec<_>>>()?;
            Enc::call(SELECTOR_AERODROME_SWAP, &[u(s.amount_in), u(s.min_out), Tok::Array(routes), ad(&s.recipient), deadline_word(s.deadline)?])
        }
    })
}

fn swap(shape: CallShape, hops: Vec<Hop>, recipient: Address, amount_in: u128, min_out: u128, deadline: Option<u64>) -> RouterSwap {
    RouterSwap { shape, hops, recipient, amount_in, min_out, deadline, sqrt_price_limit: [0; 32], payer_is_user: false }
}

fn decode_universal(a: &Args<'_>, with_deadline: bool) -> OicResult<RouterSwap> {
    let commands = a.bytes(0)?;
    let (n, inputs) = a.array(1)?;
    let [cmd] = commands else {
        return Err(OicError::unsupported(format!("Universal Router call has {} commands; exactly one swap is decoded", commands.len())));
    };
    if n != 1 {
        return Err(OicError::unverifiable(format!("Universal Router call has {n} inputs for one command")));
    }
    let input = Args(inputs.bytes(0)?);
    let deadline = if with_deadline { Some(a.uint_bits(2, 64)?) } else { None };
    let (shape, hops) = match *cmd {
        UR_V3_SWAP_EXACT_IN => (CallShape::UniversalV3ExactIn(with_deadline), read_v3_path(input.bytes(3)?)?),
        UR_V2_SWAP_EXACT_IN => (CallShape::UniversalV2ExactIn(with_deadline), read_v2_path(&input, 3)?),
        c => return Err(OicError::unsupported(format!("Universal Router command 0x{c:02x} is not an exact-input swap (the allow-revert flag is refused too)"))),
    };
    let mut s = swap(shape, hops, input.address(0)?, input.uint(1)?, input.uint(2)?, deadline);
    s.payer_is_user = input.boolean(4)?;
    // The inner input must itself be canonical.
    require_canonical(input.0, &ur_input(&s)?, "Universal Router swap input")?;
    Ok(s)
}

/// Decode one call to a router of `family`, strictly.
///
/// Refuses (`UnsupportedCapability`) a selector the family does not have
/// or this decoder does not read, and (`UnverifiableTransaction`) any
/// malformed or non-canonical encoding.
pub fn decode_router_call(family: RouterFamily, data: &[u8]) -> OicResult<RouterSwap> {
    let (sel, args) = split_selector(data)?;
    let a = Args(args);
    use RouterFamily as F;
    let s = match (family, sel) {
        (F::UniswapSwapRouter, SELECTOR_V1_EXACT_INPUT_SINGLE) | (F::SwapRouter02, SELECTOR_EXACT_INPUT_SINGLE) => {
            let v1 = family == F::UniswapSwapRouter;
            let k = usize::from(v1);
            let limit = *a.word(6 + k)?;
            if limit[..12].iter().any(|b| *b != 0) {
                return Err(OicError::unverifiable("sqrtPriceLimitX96 exceeds uint160"));
            }
            let hop = Hop::V3 { token_in: a.address(0)?, token_out: a.address(1)?, fee: u32::try_from(a.uint_bits(2, 24)?).expect("24 bits") };
            let deadline = if v1 { Some(a.uint_bits(4, 64)?) } else { None };
            let shape = if v1 { CallShape::V1ExactInputSingle } else { CallShape::ExactInputSingle02 };
            let mut s = swap(shape, vec![hop], a.address(3)?, a.uint(4 + k)?, a.uint(5 + k)?, deadline);
            s.sqrt_price_limit = limit;
            s
        }
        (F::UniswapSwapRouter, SELECTOR_V1_EXACT_INPUT) => {
            let t = a.tail(0)?;
            swap(CallShape::V1ExactInput, read_v3_path(t.bytes(0)?)?, t.address(1)?, t.uint(3)?, t.uint(4)?, Some(t.uint_bits(2, 64)?))
        }
        (F::SwapRouter02, SELECTOR_02_EXACT_INPUT) => {
            let t = a.tail(0)?;
            swap(CallShape::ExactInput02, read_v3_path(t.bytes(0)?)?, t.address(1)?, t.uint(2)?, t.uint(3)?, None)
        }
        (F::SwapRouter02, SELECTOR_02_V2_SWAP) => swap(CallShape::V2Swap02, read_v2_path(&a, 2)?, a.address(3)?, a.uint(0)?, a.uint(1)?, None),
        (F::UniswapV2Router02, SELECTOR_SWAP_EXACT_TOKENS_FOR_TOKENS) => {
            swap(CallShape::V2Router02Swap, read_v2_path(&a, 2)?, a.address(3)?, a.uint(0)?, a.uint(1)?, Some(a.uint_bits(4, 64)?))
        }
        (F::UniversalRouter, SELECTOR_UR_EXECUTE) => decode_universal(&a, true)?,
        (F::UniversalRouter, SELECTOR_UR_EXECUTE_NO_DEADLINE) => decode_universal(&a, false)?,
        (F::AerodromeRouter, SELECTOR_AERODROME_SWAP) => {
            let (n, routes) = a.array(2)?;
            if !(1..=MAX_HOPS).contains(&n) {
                return Err(OicError::unverifiable(format!("Aerodrome route of {n} hops is outside 1..={MAX_HOPS}")));
            }
            let hops = (0..n)
                .map(|i| Ok(Hop::Aerodrome { token_in: routes.address(4 * i)?, token_out: routes.address(4 * i + 1)?, stable: routes.boolean(4 * i + 2)?, factory: routes.address(4 * i + 3)? }))
                .collect::<OicResult<Vec<_>>>()?;
            swap(CallShape::AerodromeSwap, hops, a.address(3)?, a.uint(0)?, a.uint(1)?, Some(a.uint_bits(4, 64)?))
        }
        _ => return Err(OicError::unsupported(format!("selector 0x{} is not a decoded {family:?} swap", hex::encode(sel)))),
    };
    // Consecutive hops must chain.
    if s.hops.windows(2).any(|w| w[0].tokens().1 != w[1].tokens().0) {
        return Err(OicError::unverifiable("route hops do not chain"));
    }
    require_canonical(data, &encode_router_call(&s)?, &format!("{family:?} swap"))?;
    Ok(s)
}

/// Aerodrome pool address: an OpenZeppelin `Clones` (EIP-1167) clone of
/// `implementation` deployed by `factory` with salt
/// `keccak256(abi.encodePacked(token0, token1, stable))`.
pub fn aerodrome_pool(factory: &Address, implementation: &Address, a: &Address, b: &Address, stable: bool) -> OicResult<Address> {
    let (t0, t1) = if a < b { (a, b) } else if a > b { (b, a) } else { return Err(OicError::unverifiable("a pool needs two distinct tokens")) };
    let salt = keccak256(&[t0.as_slice(), t1.as_slice(), &[u8::from(stable)]].concat());
    let init = [&hex::decode("3d602d80600a3d3981f3363d3d373d3d3d363d73").expect("hex")[..], implementation, &hex::decode("5af43d82803e903d91602b57fd5bf3").expect("hex")].concat();
    let mut pre = vec![0xff];
    pre.extend(factory);
    pre.extend(salt);
    pre.extend(keccak256(&init));
    Ok(keccak256(&pre)[12..].try_into().expect("20 bytes"))
}

/// Refuse a minimum output other than the signed floor (or, under
/// [`SpotPolicy::allow_stricter_min_out`], below it).
pub(crate) fn check_min_out(decoded: u128, signed: u128, policy: &SpotPolicy) -> OicResult<()> {
    let ok = decoded == signed || (policy.allow_stricter_min_out && decoded > signed);
    if !ok {
        return Err(OicError::unverifiable(format!("minimum output {decoded} is not the signed floor {signed}")));
    }
    Ok(())
}

/// The router a swap venue calls.
pub fn venue_router(venue: &VenueDeployment) -> OicResult<Address> {
    match venue {
        VenueDeployment::UniswapV3 { router, .. } | VenueDeployment::UniswapV2 { router, .. } | VenueDeployment::Aerodrome { router, .. } => to_address(router.as_slice(), "router"),
        _ => Err(OicError::scope("spot profile venue is not a swap router")),
    }
}

/// Verify one router call against the order; returns the pool it trades
/// against.
///
/// Refuses: a venue that is not a swap router or a hop kind the venue does
/// not deploy (`ScopeMismatch`); a call to another router or with native
/// value, more than one hop, another token pair or direction, fee tier,
/// stable flag or factory, recipient, exact input, price limit, router
/// deadline, a weaker (by default, any other) minimum output, a Universal
/// Router `payerIsUser = true`, and a derived pool with no code
/// (`UnverifiableTransaction`); missing pool evidence (`StaleEvidence`).
pub fn verify_router_call(call: &ExecutorCall, family: RouterFamily, venue: &VenueDeployment, terms: &SwapTerms, evidence: &EvidenceBundle, policy: &SpotPolicy) -> OicResult<Address> {
    if call.target != venue_router(venue)? || call.value != 0 {
        return Err(OicError::unverifiable("swap call is not a zero-value call to the profile's router deployment"));
    }
    let s = decode_router_call(family, &call.data)?;
    let [hop] = s.hops.as_slice() else {
        return Err(OicError::unverifiable(format!("swap has {} hops; only [input, output] is permitted (multihop refused)", s.hops.len())));
    };
    if hop.tokens() != (terms.token_in, terms.token_out) {
        return Err(OicError::unverifiable("swap token pair or direction differs from the order"));
    }
    let pool = match (hop, venue) {
        (Hop::V3 { fee, .. }, VenueDeployment::UniswapV3 { factory, pool_init_code_hash, .. }) => {
            if *fee != terms.fee_tier {
                return Err(OicError::unverifiable(format!("fee tier {fee} is not the order's {}", terms.fee_tier)));
            }
            uniswap_v3_pool(&to_address(factory.as_slice(), "factory")?, &pool_init_code_hash.0, &terms.token_in, &terms.token_out, *fee)?
        }
        (Hop::V2 { .. }, VenueDeployment::UniswapV2 { factory, pair_init_code_hash, .. }) => uniswap_v2_pair(&to_address(factory.as_slice(), "factory")?, &pair_init_code_hash.0, &terms.token_in, &terms.token_out)?,
        (Hop::Aerodrome { stable, factory: hop_factory, .. }, VenueDeployment::Aerodrome { factory, pool_implementation, stable: venue_stable, .. }) => {
            let factory = to_address(factory.as_slice(), "factory")?;
            if stable != venue_stable || *hop_factory != factory {
                return Err(OicError::unverifiable("Aerodrome route's stable flag or factory differs from the profile's pool"));
            }
            aerodrome_pool(&factory, &to_address(pool_implementation.as_slice(), "pool implementation")?, &terms.token_in, &terms.token_out, *stable)?
        }
        _ => return Err(OicError::scope("the call's pool kind is not the profile's venue")),
    };
    if s.recipient != terms.recipient {
        return Err(OicError::unverifiable("swap recipient differs from the order"));
    }
    if s.amount_in != terms.amount_in {
        return Err(OicError::unverifiable(format!("exact input {} is not the reserved {}", s.amount_in, terms.amount_in)));
    }
    if s.sqrt_price_limit != terms.sqrt_price_limit {
        return Err(OicError::unverifiable("price limit differs from the order"));
    }
    if let Some(d) = s.deadline {
        if d != terms.deadline {
            return Err(OicError::unverifiable(format!("router deadline {d} is not the signed deadline {}", terms.deadline)));
        }
    }
    if s.payer_is_user {
        return Err(OicError::unverifiable("Universal Router payerIsUser must be false: K02 transfers exactly amountIn and never grants Permit2"));
    }
    check_min_out(s.min_out, terms.min_amount_out, policy)?;
    require_code(evidence, &pool, "derived pool")?;
    Ok(pool)
}
