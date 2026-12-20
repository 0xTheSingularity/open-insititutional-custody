//! Venue decoders for spot swaps.
//!
//! * Ethereum and Base (O03.06, 0xTheSingularity/uvm#2452): Uniswap v3
//!   SwapRouter02 `exactInputSingle`. Each network has its own router,
//!   factory and pool; the pool is derived with CREATE2 from the profile's
//!   factory and must have code at the evidence block. SwapRouter02's
//!   struct carries no deadline, so the native execution deadline is the
//!   K02 action's, which the funded contract enforces.
//! * BNB Smart Chain (O03.07, 0xTheSingularity/uvm#2453): PancakeSwap v2
//!   `swapExactTokensForTokens`, path exactly `[WBNB, output]`, with its own
//!   deadline argument, which must equal the signed deadline.
//!
//! Each verifier takes [`SwapTerms`] already resolved through the UTH
//! manifest and compares every argument. Every other router shape (D47)
//! is in [`super::routers`].

use super::abi::{require_canonical, split_selector, word_addr, word_u128, Args, Enc, Tok};
use super::action::ExecutorCall;
use super::profile::{SpotPolicy, VenueDeployment};
use super::routers::{verify_router_call, RouterFamily};
use crate::address::{keccak256, Address};
use crate::evidence::{code_key, get_hash, EMPTY_CODE_HASH};
use oic_domain_types::{EvidenceBundle, OicError, OicResult};

/// `keccak256("exactInputSingle((address,address,uint24,address,uint256,uint256,uint160))")[..4]`.
pub const SELECTOR_EXACT_INPUT_SINGLE: [u8; 4] = [0x04, 0xe4, 0x5a, 0xaf];
/// `keccak256("swapExactTokensForTokens(uint256,uint256,address[],address,uint256)")[..4]`.
pub const SELECTOR_SWAP_EXACT_TOKENS_FOR_TOKENS: [u8; 4] = [0x38, 0xed, 0x17, 0x39];

/// Swap terms after UTH resolution, in native base units.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwapTerms {
    /// Input token.
    pub token_in: Address,
    /// Output token.
    pub token_out: Address,
    /// Exact input.
    pub amount_in: u128,
    /// Signed minimum output.
    pub min_amount_out: u128,
    /// Proceeds recipient.
    pub recipient: Address,
    /// Signed execution deadline (unix seconds).
    pub deadline: u64,
    /// Uniswap v3 fee tier (hundredths of a basis point); ignored on v2.
    pub fee_tier: u32,
    /// Uniswap v3 `sqrtPriceLimitX96` word; zero means no limit.
    pub sqrt_price_limit: [u8; 32],
}

/// Decoded `exactInputSingle` arguments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExactInputSingle {
    /// `tokenIn`.
    pub token_in: Address,
    /// `tokenOut`.
    pub token_out: Address,
    /// `fee` (uint24).
    pub fee: u32,
    /// `recipient`.
    pub recipient: Address,
    /// `amountIn`.
    pub amount_in: u128,
    /// `amountOutMinimum`.
    pub amount_out_minimum: u128,
    /// `sqrtPriceLimitX96` as its word (uint160).
    pub sqrt_price_limit: [u8; 32],
}

/// Canonical `exactInputSingle` calldata.
pub fn encode_exact_input_single(p: &ExactInputSingle) -> Vec<u8> {
    Enc::call(
        SELECTOR_EXACT_INPUT_SINGLE,
        &[
            Tok::Word(word_addr(&p.token_in)),
            Tok::Word(word_addr(&p.token_out)),
            Tok::Word(word_u128(u128::from(p.fee))),
            Tok::Word(word_addr(&p.recipient)),
            Tok::Word(word_u128(p.amount_in)),
            Tok::Word(word_u128(p.amount_out_minimum)),
            Tok::Word(p.sqrt_price_limit),
        ],
    )
}

/// Decode `exactInputSingle` strictly.
pub fn decode_exact_input_single(data: &[u8]) -> OicResult<ExactInputSingle> {
    let (sel, args) = split_selector(data)?;
    if sel != SELECTOR_EXACT_INPUT_SINGLE {
        return Err(OicError::unsupported(format!("router selector 0x{} is not SwapRouter02 exactInputSingle", hex::encode(sel))));
    }
    let a = Args(args);
    let limit = *a.word(6)?;
    if limit[..12].iter().any(|b| *b != 0) {
        return Err(OicError::unverifiable("sqrtPriceLimitX96 exceeds uint160"));
    }
    let p = ExactInputSingle {
        token_in: a.address(0)?,
        token_out: a.address(1)?,
        fee: u32::try_from(a.uint_bits(2, 24)?).expect("24 bits"),
        recipient: a.address(3)?,
        amount_in: a.uint(4)?,
        amount_out_minimum: a.uint(5)?,
        sqrt_price_limit: limit,
    };
    require_canonical(data, &encode_exact_input_single(&p), "exactInputSingle")?;
    Ok(p)
}

/// Decoded `swapExactTokensForTokens` arguments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwapExactTokensForTokens {
    /// `amountIn`.
    pub amount_in: u128,
    /// `amountOutMin`.
    pub amount_out_min: u128,
    /// `path`.
    pub path: Vec<Address>,
    /// `to`.
    pub to: Address,
    /// `deadline`.
    pub deadline: u64,
}

/// Canonical `swapExactTokensForTokens` calldata.
pub fn encode_swap_exact_tokens_for_tokens(p: &SwapExactTokensForTokens) -> Vec<u8> {
    Enc::call(
        SELECTOR_SWAP_EXACT_TOKENS_FOR_TOKENS,
        &[
            Tok::Word(word_u128(p.amount_in)),
            Tok::Word(word_u128(p.amount_out_min)),
            Tok::Words(p.path.iter().map(word_addr).collect()),
            Tok::Word(word_addr(&p.to)),
            Tok::Word(word_u128(u128::from(p.deadline))),
        ],
    )
}

/// Decode `swapExactTokensForTokens` strictly.
pub fn decode_swap_exact_tokens_for_tokens(data: &[u8]) -> OicResult<SwapExactTokensForTokens> {
    let (sel, args) = split_selector(data)?;
    if sel != SELECTOR_SWAP_EXACT_TOKENS_FOR_TOKENS {
        return Err(OicError::unsupported(format!("router selector 0x{} is not swapExactTokensForTokens", hex::encode(sel))));
    }
    let a = Args(args);
    let (n, elems) = a.array(2)?;
    let path = (0..n).map(|i| elems.address(i)).collect::<OicResult<Vec<_>>>()?;
    let p = SwapExactTokensForTokens { amount_in: a.uint(0)?, amount_out_min: a.uint(1)?, path, to: a.address(3)?, deadline: a.uint_bits(4, 64)? };
    require_canonical(data, &encode_swap_exact_tokens_for_tokens(&p), "swapExactTokensForTokens")?;
    Ok(p)
}

fn create2(deployer: &Address, salt: &[u8; 32], init_code_hash: &[u8; 32]) -> Address {
    let mut pre = Vec::with_capacity(85);
    pre.push(0xff);
    pre.extend_from_slice(deployer);
    pre.extend_from_slice(salt);
    pre.extend_from_slice(init_code_hash);
    keccak256(&pre)[12..].try_into().expect("20 bytes")
}

fn sorted(a: &Address, b: &Address) -> OicResult<(Address, Address)> {
    match a.cmp(b) {
        std::cmp::Ordering::Less => Ok((*a, *b)),
        std::cmp::Ordering::Greater => Ok((*b, *a)),
        std::cmp::Ordering::Equal => Err(OicError::unverifiable("a pool needs two distinct tokens")),
    }
}

/// Uniswap v3 pool address: CREATE2 by `factory` with salt
/// `keccak256(abi.encode(token0, token1, fee))`.
pub fn uniswap_v3_pool(factory: &Address, init_code_hash: &[u8; 32], a: &Address, b: &Address, fee: u32) -> OicResult<Address> {
    let (t0, t1) = sorted(a, b)?;
    let salt = keccak256(&[word_addr(&t0), word_addr(&t1), word_u128(u128::from(fee))].concat());
    Ok(create2(factory, &salt, init_code_hash))
}

/// Uniswap v2 family pair address: CREATE2 by `factory` with salt
/// `keccak256(abi.encodePacked(token0, token1))`.
pub fn uniswap_v2_pair(factory: &Address, init_code_hash: &[u8; 32], a: &Address, b: &Address) -> OicResult<Address> {
    let (t0, t1) = sorted(a, b)?;
    Ok(create2(factory, &keccak256(&[t0, t1].concat()), init_code_hash))
}

pub(crate) fn require_code(evidence: &EvidenceBundle, account: &Address, what: &str) -> OicResult<()> {
    if get_hash(evidence, &code_key(account))? == EMPTY_CODE_HASH {
        return Err(OicError::unverifiable(format!("{what} 0x{} has no code at the evidence block", hex::encode(account))));
    }
    Ok(())
}

/// Verify a SwapRouter02 `exactInputSingle` use call (Uniswap v3);
/// returns the pool. [`super::routers::verify_router_call`] under
/// [`RouterFamily::SwapRouter02`], kept for callers of the single shape.
pub fn verify_uniswap_v3_call(call: &ExecutorCall, venue: &VenueDeployment, terms: &SwapTerms, evidence: &EvidenceBundle, policy: &SpotPolicy) -> OicResult<Address> {
    if !matches!(venue, VenueDeployment::UniswapV3 { .. }) {
        return Err(OicError::scope("spot profile venue is not Uniswap v3"));
    }
    verify_router_call(call, RouterFamily::SwapRouter02, venue, terms, evidence, policy)
}

/// Verify a Router02 `swapExactTokensForTokens` use call (PancakeSwap v2);
/// returns the pair. [`super::routers::verify_router_call`] under
/// [`RouterFamily::UniswapV2Router02`].
pub fn verify_pancake_v2_call(call: &ExecutorCall, venue: &VenueDeployment, terms: &SwapTerms, evidence: &EvidenceBundle, policy: &SpotPolicy) -> OicResult<Address> {
    if !matches!(venue, VenueDeployment::UniswapV2 { .. }) {
        return Err(OicError::scope("spot profile venue is not a Uniswap v2 family router"));
    }
    verify_router_call(call, RouterFamily::UniswapV2Router02, venue, terms, evidence, policy)
}
