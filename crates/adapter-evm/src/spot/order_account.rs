//! The K02 `OrderAccount.executeSwap` call (O03.05, O03.06, O03.07;
//! 0xTheSingularity/uvm#2451, #2452, #2453).
//!
//! K02's funded order account (uvm `contracts/evm/src/OrderAccount.sol` at
//! `193e43fb2`, provisional) takes one call per order:
//!
//! ```text
//! executeSwap(Mandate m, bytes signature, uint256 fee, bytes venueCall)
//! ```
//!
//! `m` is the desk's EIP-712 mandate, a static tuple of 21 fields encoded
//! inline. `venueCall` is the exact SwapRouter02 / PancakeSwap V3
//! `exactInputSingle` calldata, and the account itself approves the
//! spender, makes the call and clears the allowance. This module decodes
//! the call strictly, rebuilds the mandate digest, recovers its signer, and
//! repeats the account's own venue-call check ([`check_venue_call`]) so a
//! candidate the account would revert is refused before signing.
//! [`crate::spot::verify_spot_action`] compares the decoded fields with the
//! reservation.
//!
//! Selected by [`super::profile::K02Abi::OrderAccountExecuteSwap`], the
//! default. The earlier `execute(bytes32,uint256,(address,uint256,bytes)[])`
//! batch stays behind [`super::profile::K02Abi::LegacyExecuteBatch`].

use super::abi::{require_canonical, split_selector, word_addr, word_u128, Args, Enc, Tok};
use super::profile::SpotPolicy;
use super::swap::{decode_exact_input_single, ExactInputSingle};
use crate::address::{keccak256, Address};
use crate::tx::RawSignature;
use oic_domain_types::{OicError, OicResult};

/// `executeSwap((uint256,address,uint64,bytes32,bytes32,uint64,bytes32,address,address,address,address,address,uint24,address,uint256,uint256,address,uint256,uint256,uint256,uint64),bytes,uint256,bytes)`.
pub const SELECTOR_EXECUTE_SWAP: [u8; 4] = [0xce, 0x44, 0x78, 0x8b];
/// The EIP-712 type string of `OrderAccount.Mandate`.
pub const MANDATE_TYPE: &str = "Mandate(uint256 network,address account,uint64 grantId,bytes32 entitlement,bytes32 branch,uint64 orderNonce,bytes32 mappingDigest,address router,address spender,address pool,address tokenIn,address tokenOut,uint24 fee,address recipient,uint256 maxIn,uint256 maxFee,address feeRecipient,uint256 minOut,uint256 netMinOut,uint256 maxOutsideCost,uint64 deadline)";
/// EIP-712 domain name.
pub const DOMAIN_NAME: &str = "UVM OrderAccount";
/// EIP-712 domain version. Provisional until F01.02 freezes the format.
pub const DOMAIN_VERSION: &str = "0-provisional";
const DOMAIN_TYPE: &str = "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)";
/// Mirrors `OrderAccount.DESTINATION_MAY_RECEIVE`: the enrolled exit
/// destination may receive proceeds directly when the mandate names it.
pub const DESTINATION_MAY_RECEIVE: bool = true;
/// Number of head words of the inline mandate tuple.
const MANDATE_WORDS: usize = 21;

/// The desk's signed order, field for field as `OrderAccount.Mandate`.
/// `uint256` amounts above `u128` are refused when decoding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mandate {
    /// `network`: the chain id.
    pub network: u64,
    /// `account`: the order account (EIP-712 verifying contract).
    pub account: Address,
    /// `grantId`.
    pub grant_id: u64,
    /// `entitlement`, consumed once by the account.
    pub entitlement: [u8; 32],
    /// `branch`.
    pub branch: [u8; 32],
    /// `orderNonce`, retired once by the account.
    pub order_nonce: u64,
    /// `mappingDigest` of the venue record.
    pub mapping_digest: [u8; 32],
    /// `router`, the venue call's target.
    pub router: Address,
    /// `spender` the account approves.
    pub spender: Address,
    /// `pool`.
    pub pool: Address,
    /// `tokenIn`.
    pub token_in: Address,
    /// `tokenOut`.
    pub token_out: Address,
    /// `fee` tier (uint24).
    pub fee: u32,
    /// `recipient` of the proceeds.
    pub recipient: Address,
    /// `maxIn`.
    pub max_in: u128,
    /// `maxFee`, the ceiling of the outer `fee` argument.
    pub max_fee: u128,
    /// `feeRecipient`.
    pub fee_recipient: Address,
    /// `minOut`, the token floor.
    pub min_out: u128,
    /// `netMinOut`.
    pub net_min_out: u128,
    /// `maxOutsideCost`.
    pub max_outside_cost: u128,
    /// `deadline` (inclusive on chain).
    pub deadline: u64,
}

impl Mandate {
    fn words(&self) -> [[u8; 32]; MANDATE_WORDS] {
        let u = |v: u64| word_u128(u128::from(v));
        [
            u(self.network),
            word_addr(&self.account),
            u(self.grant_id),
            self.entitlement,
            self.branch,
            u(self.order_nonce),
            self.mapping_digest,
            word_addr(&self.router),
            word_addr(&self.spender),
            word_addr(&self.pool),
            word_addr(&self.token_in),
            word_addr(&self.token_out),
            word_u128(u128::from(self.fee)),
            word_addr(&self.recipient),
            word_u128(self.max_in),
            word_u128(self.max_fee),
            word_addr(&self.fee_recipient),
            word_u128(self.min_out),
            word_u128(self.net_min_out),
            word_u128(self.max_outside_cost),
            u(self.deadline),
        ]
    }

    fn read(a: &Args<'_>) -> OicResult<Self> {
        Ok(Mandate {
            network: a.uint_bits(0, 64)?,
            account: a.address(1)?,
            grant_id: a.uint_bits(2, 64)?,
            entitlement: *a.word(3)?,
            branch: *a.word(4)?,
            order_nonce: a.uint_bits(5, 64)?,
            mapping_digest: *a.word(6)?,
            router: a.address(7)?,
            spender: a.address(8)?,
            pool: a.address(9)?,
            token_in: a.address(10)?,
            token_out: a.address(11)?,
            fee: u32::try_from(a.uint_bits(12, 24)?).expect("24 bits"),
            recipient: a.address(13)?,
            max_in: a.uint(14)?,
            max_fee: a.uint(15)?,
            fee_recipient: a.address(16)?,
            min_out: a.uint(17)?,
            net_min_out: a.uint(18)?,
            max_outside_cost: a.uint(19)?,
            deadline: a.uint_bits(20, 64)?,
        })
    }

    /// `keccak256(abi.encode(MANDATE_TYPEHASH, m))`.
    pub fn struct_hash(&self) -> [u8; 32] {
        let mut pre = mandate_typehash().to_vec();
        self.words().iter().for_each(|w| pre.extend(w));
        keccak256(&pre)
    }

    /// The EIP-712 digest the desk key signs, under the domain of
    /// `self.network` and `self.account` (the account checks both equal its
    /// chain and address before it recovers).
    pub fn digest(&self) -> [u8; 32] {
        let mut pre = vec![0x19, 0x01];
        pre.extend(domain_separator(self.network, &self.account));
        pre.extend(self.struct_hash());
        keccak256(&pre)
    }

    /// `OrderAccount.venueId` of the mandate's route.
    pub fn venue_id(&self) -> [u8; 32] {
        venue_id(&self.router, &self.spender, &self.pool, &self.token_in, &self.token_out, self.fee, &self.mapping_digest)
    }

    /// `OrderAccount.outputFloor`: the larger of `minOut` and
    /// `netMinOut + maxOutsideCost`. Overflow, which reverts on chain, is
    /// refused.
    pub fn output_floor(&self) -> OicResult<u128> {
        let net = self.net_min_out.checked_add(self.max_outside_cost).ok_or_else(|| OicError::unverifiable("netMinOut + maxOutsideCost overflows"))?;
        Ok(net.max(self.min_out))
    }
}

/// `keccak256(MANDATE_TYPE)`.
pub fn mandate_typehash() -> [u8; 32] {
    keccak256(MANDATE_TYPE.as_bytes())
}

/// The OpenZeppelin `EIP712` domain separator of an account.
pub fn domain_separator(chain_id: u64, account: &Address) -> [u8; 32] {
    let words = [
        keccak256(DOMAIN_TYPE.as_bytes()),
        keccak256(DOMAIN_NAME.as_bytes()),
        keccak256(DOMAIN_VERSION.as_bytes()),
        word_u128(u128::from(chain_id)),
        word_addr(account),
    ];
    keccak256(&words.concat())
}

/// `OrderAccount.venueId`: `keccak256(abi.encode(router, spender, pool,
/// tokenIn, tokenOut, fee, mappingDigest))`.
pub fn venue_id(router: &Address, spender: &Address, pool: &Address, token_in: &Address, token_out: &Address, fee: u32, mapping_digest: &[u8; 32]) -> [u8; 32] {
    let words = [word_addr(router), word_addr(spender), word_addr(pool), word_addr(token_in), word_addr(token_out), word_u128(u128::from(fee)), *mapping_digest];
    keccak256(&words.concat())
}

/// A decoded `executeSwap` call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecuteSwap {
    /// The signed mandate.
    pub mandate: Mandate,
    /// The desk signature: 65 bytes `r || s || v`.
    pub signature: Vec<u8>,
    /// The quote fee in `tokenIn` base units.
    pub fee: u128,
    /// The complete venue calldata.
    pub venue_call: Vec<u8>,
}

/// Canonical calldata of `call`.
pub fn encode_execute_swap(call: &ExecuteSwap) -> Vec<u8> {
    let mut tokens: Vec<Tok> = call.mandate.words().into_iter().map(Tok::Word).collect();
    tokens.push(Tok::Bytes(call.signature.clone()));
    tokens.push(Tok::Word(word_u128(call.fee)));
    tokens.push(Tok::Bytes(call.venue_call.clone()));
    Enc::call(SELECTOR_EXECUTE_SWAP, &tokens)
}

/// Decode the account calldata strictly: selector, every field in range,
/// and byte-for-byte the canonical encoding (no appended data).
pub fn decode_execute_swap(data: &[u8]) -> OicResult<ExecuteSwap> {
    let (sel, args) = split_selector(data)?;
    if sel != SELECTOR_EXECUTE_SWAP {
        return Err(OicError::unsupported(format!("funded-contract selector 0x{} is not K02 OrderAccount.executeSwap", hex::encode(sel))));
    }
    let a = Args(args);
    let call = ExecuteSwap {
        mandate: Mandate::read(&a)?,
        signature: a.bytes(MANDATE_WORDS)?.to_vec(),
        fee: a.uint(MANDATE_WORDS + 1)?,
        venue_call: a.bytes(MANDATE_WORDS + 2)?.to_vec(),
    };
    require_canonical(data, &encode_execute_swap(&call), "K02 executeSwap")?;
    Ok(call)
}

/// Split a 65-byte `r || s || v` signature (`v` 27 or 28), as OpenZeppelin
/// v5 `ECDSA.tryRecover(bytes32, bytes)` reads it.
pub fn parse_signature(sig: &[u8]) -> OicResult<RawSignature> {
    let [r @ .., v] = sig else {
        return Err(OicError::invalid_signature("mandate signature is empty"));
    };
    if sig.len() != 65 {
        return Err(OicError::invalid_signature(format!("mandate signature is {} bytes; the account accepts only 65", sig.len())));
    }
    let y_parity = match v {
        27 | 28 => v - 27,
        _ => return Err(OicError::invalid_signature(format!("mandate signature v is {v}; the account accepts only 27 or 28"))),
    };
    Ok(RawSignature { y_parity, r: r[..32].try_into().expect("32 bytes"), s: r[32..].try_into().expect("32 bytes") })
}

/// `parse_signature`'s inverse.
pub fn signature_bytes(sig: &RawSignature) -> Vec<u8> {
    [sig.r.as_slice(), sig.s.as_slice(), &[sig.y_parity + 27]].concat()
}

/// Recover the mandate's signer (low `s` only, as the account requires).
pub fn recover_mandate_signer(m: &Mandate, signature: &[u8]) -> OicResult<Address> {
    crate::recover_address(&m.digest(), &parse_signature(signature)?)
}

/// The account's `_checkVenueCall`: exact length and selector, the
/// mandate's tokens, fee tier and recipient, `amountOutMinimum` equal to
/// `floor` (or, only under [`SpotPolicy::allow_stricter_min_out`], above
/// it, matching `EXACT_MIN_OUT = false`), a zero price limit, and a
/// non-zero input of at most `maxIn`. Returns the decoded call.
pub fn check_venue_call(m: &Mandate, floor: u128, venue_call: &[u8], policy: &SpotPolicy) -> OicResult<ExactInputSingle> {
    let p = decode_exact_input_single(venue_call)?;
    let mismatch = |field: &str| Err(OicError::unverifiable(format!("venue call {field} differs from the mandate")));
    if p.token_in != m.token_in {
        return mismatch("tokenIn");
    }
    if p.token_out != m.token_out {
        return mismatch("tokenOut");
    }
    if p.fee != m.fee {
        return mismatch("fee tier");
    }
    if p.recipient != m.recipient {
        return mismatch("recipient");
    }
    let min_ok = p.amount_out_minimum == floor || (policy.allow_stricter_min_out && p.amount_out_minimum > floor);
    if !min_ok {
        return Err(OicError::unverifiable(format!("amountOutMinimum {} is not the mandate floor {floor}", p.amount_out_minimum)));
    }
    if p.sqrt_price_limit != [0; 32] {
        return mismatch("price limit (the account requires zero)");
    }
    if p.amount_in == 0 {
        return Err(OicError::unverifiable("venue call input is zero"));
    }
    if p.amount_in > m.max_in {
        return Err(OicError::unverifiable(format!("venue call input {} is above maxIn {}", p.amount_in, m.max_in)));
    }
    Ok(p)
}
