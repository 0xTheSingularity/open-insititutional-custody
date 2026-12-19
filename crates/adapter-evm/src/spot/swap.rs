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
//! manifest and compares every argument.

use super::abi::{require_canonical, split_selector, word_addr, word_u128, Args, Enc, Tok};
use super::action::ExecutorCall;
use super::profile::{SpotPolicy, VenueDeployment};
use crate::address::{keccak256, to_address, Address};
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

fn check_min_out(decoded: u128, signed: u128, policy: &SpotPolicy) -> OicResult<()> {
    let ok = decoded == signed || (policy.allow_stricter_min_out && decoded > signed);
    if !ok {
        return Err(OicError::unverifiable(format!("minimum output {decoded} is not the signed floor {signed}")));
    }
    Ok(())
}

/// Verify a Uniswap v3 use call; returns the pool it trades against.
///
/// Refuses: a profile venue that is not Uniswap v3 (`ScopeMismatch`), a
/// call to another router or with native value, another token pair or
/// direction, fee tier, recipient, exact input, price limit or a weaker
/// (or, by default, any other) minimum output (`UnverifiableTransaction`),
/// and a derived pool with no code or missing evidence.
pub fn verify_uniswap_v3_call(call: &ExecutorCall, venue: &VenueDeployment, terms: &SwapTerms, evidence: &EvidenceBundle, policy: &SpotPolicy) -> OicResult<Address> {
    let VenueDeployment::UniswapV3 { router, factory, pool_init_code_hash } = venue else {
        return Err(OicError::scope("spot profile venue is not Uniswap v3"));
    };
    if call.target != to_address(router.as_slice(), "router")? || call.value != 0 {
        return Err(OicError::unverifiable("swap call is not a zero-value call to the profile's router deployment"));
    }
    let p = decode_exact_input_single(&call.data)?;
    if (p.token_in, p.token_out) != (terms.token_in, terms.token_out) {
        return Err(OicError::unverifiable("swap token pair or direction differs from the order"));
    }
    if p.fee != terms.fee_tier {
        return Err(OicError::unverifiable(format!("fee tier {} is not the order's {}", p.fee, terms.fee_tier)));
    }
    if p.recipient != terms.recipient {
        return Err(OicError::unverifiable("swap recipient differs from the order"));
    }
    if p.amount_in != terms.amount_in {
        return Err(OicError::unverifiable(format!("exact input {} is not the reserved {}", p.amount_in, terms.amount_in)));
    }
    if p.sqrt_price_limit != terms.sqrt_price_limit {
        return Err(OicError::unverifiable("price limit differs from the order"));
    }
    check_min_out(p.amount_out_minimum, terms.min_amount_out, policy)?;
    let factory = to_address(factory.as_slice(), "factory")?;
    let pool = uniswap_v3_pool(&factory, &pool_init_code_hash.0, &p.token_in, &p.token_out, p.fee)?;
    require_code(evidence, &pool, "derived pool")?;
    Ok(pool)
}

/// Verify a PancakeSwap v2 use call; returns the pair it trades against.
///
/// Refuses as [`verify_uniswap_v3_call`] does, plus a path other than
/// exactly `[token_in, token_out]` (reversed, multihop or unapproved
/// intermediate) and a deadline other than the signed one.
pub fn verify_pancake_v2_call(call: &ExecutorCall, venue: &VenueDeployment, terms: &SwapTerms, evidence: &EvidenceBundle, policy: &SpotPolicy) -> OicResult<Address> {
    let VenueDeployment::UniswapV2 { router, factory, pair_init_code_hash, .. } = venue else {
        return Err(OicError::scope("spot profile venue is not a Uniswap v2 family router"));
    };
    if call.target != to_address(router.as_slice(), "router")? || call.value != 0 {
        return Err(OicError::unverifiable("swap call is not a zero-value call to the profile's router deployment"));
    }
    let p = decode_swap_exact_tokens_for_tokens(&call.data)?;
    if p.path != [terms.token_in, terms.token_out] {
        return Err(OicError::unverifiable("swap path is not exactly [input, output]; reversed and multihop paths are refused"));
    }
    if p.to != terms.recipient {
        return Err(OicError::unverifiable("swap recipient differs from the order"));
    }
    if p.amount_in != terms.amount_in {
        return Err(OicError::unverifiable(format!("exact input {} is not the reserved {}", p.amount_in, terms.amount_in)));
    }
    if p.deadline != terms.deadline {
        return Err(OicError::unverifiable(format!("router deadline {} is not the signed deadline {}", p.deadline, terms.deadline)));
    }
    check_min_out(p.amount_out_min, terms.min_amount_out, policy)?;
    let factory = to_address(factory.as_slice(), "factory")?;
    let pair = uniswap_v2_pair(&factory, &pair_init_code_hash.0, &p.path[0], &p.path[1])?;
    require_code(evidence, &pair, "derived pair")?;
    Ok(pair)
}
