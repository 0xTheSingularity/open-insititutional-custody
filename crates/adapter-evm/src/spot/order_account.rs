//! K02's `OrderAccount` calls (O03.05-O03.08, O03.10;
//! 0xTheSingularity/uvm#2451-#2454, #2456; decisions D47, D75).
//!
//! K02's funded order account (uvm `contracts/evm/src/OrderAccount.sol` at
//! `a9eff9757`, provisional) takes one of three typed calls per order, each
//! with a desk-signed EIP-712 mandate:
//!
//! ```text
//! executeSwap(Mandate m, bytes signature, uint256 fee, bytes call)    0x166693d4
//! executeBurn(BurnMandate m, bytes signature)                         0xbe7466a9
//! executeDeposit(DepositMandate m, bytes signature, bytes data)       0xdea3d6c6
//! ```
//!
//! Every mandate is a static tuple encoded inline. For a swap the executor
//! supplies the venue call, which must equal [`venue_call`] byte for byte
//! for one of four venue kinds ([`KIND_SWAP_ROUTER`] to [`KIND_AERODROME`]).
//! For a burn and a deposit the account builds the `depositForBurn` and
//! `depositTransaction` calls itself ([`burn_call`], [`deposit_call`]).
//! This module decodes each call strictly, rebuilds the mandate digests and
//! recovers their signer. [`crate::spot::verify_spot_action`] and
//! [`crate::spot::fallback::verify_k02_deposit`] compare the decoded fields
//! with the reservation.

use super::abi::{require_canonical, split_selector, word_addr, word_u128, Args, Enc, Tok};
use super::cctp::{encode_deposit_for_burn, DepositForBurn};
use super::fallback::{encode_deposit_transaction, PortalDeposit};
use super::routers::{decode_router_call, encode_router_call, CallShape, Hop, RouterFamily, RouterSwap};
use crate::address::{keccak256, Address};
use crate::tx::RawSignature;
use oic_domain_types::{OicError, OicResult};

/// `executeSwap(Mandate,bytes,uint256,bytes)`.
pub const SELECTOR_EXECUTE_SWAP: [u8; 4] = [0x16, 0x66, 0x93, 0xd4];
/// `executeBurn(BurnMandate,bytes)`.
pub const SELECTOR_EXECUTE_BURN: [u8; 4] = [0xbe, 0x74, 0x66, 0xa9];
/// `executeDeposit(DepositMandate,bytes,bytes)`.
pub const SELECTOR_EXECUTE_DEPOSIT: [u8; 4] = [0xde, 0xa3, 0xd6, 0xc6];
/// The EIP-712 type string of `OrderAccount.Mandate`.
pub const MANDATE_TYPE: &str = "Mandate(uint256 network,address account,uint64 grantId,bytes32 entitlement,bytes32 branch,uint64 orderNonce,uint8 venueKind,bytes32 mappingDigest,address router,address spender,address pool,address tokenIn,address tokenOut,uint24 fee,address recipient,uint256 maxIn,uint256 maxFee,address feeRecipient,uint256 minOut,uint256 netMinOut,uint256 maxOutsideCost,uint64 deadline)";
/// The EIP-712 type string of `OrderAccount.BurnMandate`.
pub const BURN_MANDATE_TYPE: &str = "BurnMandate(uint256 network,address account,uint64 grantId,bytes32 entitlement,bytes32 branch,uint64 orderNonce,address messenger,address burnToken,uint256 amount,uint32 destinationDomain,bytes32 mintRecipient,bytes32 destinationCaller,uint256 maxFee,uint32 minFinalityThreshold,uint64 deadline)";
/// The EIP-712 type string of `OrderAccount.DepositMandate`.
pub const DEPOSIT_MANDATE_TYPE: &str = "DepositMandate(uint256 network,address account,uint64 grantId,bytes32 entitlement,bytes32 branch,uint64 orderNonce,address portal,address to,uint256 value,uint64 gasLimit,bytes32 dataHash,uint64 deadline)";
/// EIP-712 domain name.
pub const DOMAIN_NAME: &str = "UVM OrderAccount";
/// EIP-712 domain version. Provisional until F01.02 freezes the format.
pub const DOMAIN_VERSION: &str = "0-provisional";
const DOMAIN_TYPE: &str = "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)";

/// Venue kind 0: Uniswap V3 SwapRouter and PancakeSwap V3 SwapRouter.
pub const KIND_SWAP_ROUTER: u8 = 0;
/// Venue kind 1: Uniswap SwapRouter02 and PancakeSwap V3 SmartRouter.
pub const KIND_SWAP_ROUTER_02: u8 = 1;
/// Venue kind 2: Uniswap and PancakeSwap Universal Routers.
pub const KIND_UNIVERSAL_ROUTER: u8 = 2;
/// Venue kind 3: Aerodrome on Base. The mandate's `fee` is the stable flag
/// (0 or 1) and its `pool` is the pool factory.
pub const KIND_AERODROME: u8 = 3;

const MANDATE_WORDS: usize = 22;
const BURN_WORDS: usize = 15;
const DEPOSIT_WORDS: usize = 12;

fn u(v: u64) -> [u8; 32] {
    word_u128(u128::from(v))
}

/// The router family of a venue kind.
pub fn kind_family(kind: u8) -> OicResult<RouterFamily> {
    Ok(match kind {
        KIND_SWAP_ROUTER => RouterFamily::UniswapSwapRouter,
        KIND_SWAP_ROUTER_02 => RouterFamily::SwapRouter02,
        KIND_UNIVERSAL_ROUTER => RouterFamily::UniversalRouter,
        KIND_AERODROME => RouterFamily::AerodromeRouter,
        k => return Err(OicError::unverifiable(format!("venue kind {k} is not 0 to 3"))),
    })
}

/// The venue kind of a router family; `None` for a family K02 never calls
/// (PancakeSwap v2, dropped by D75).
pub fn family_kind(family: RouterFamily) -> Option<u8> {
    match family {
        RouterFamily::UniswapSwapRouter => Some(KIND_SWAP_ROUTER),
        RouterFamily::SwapRouter02 => Some(KIND_SWAP_ROUTER_02),
        RouterFamily::UniversalRouter => Some(KIND_UNIVERSAL_ROUTER),
        RouterFamily::AerodromeRouter => Some(KIND_AERODROME),
        RouterFamily::UniswapV2Router02 => None,
    }
}

/// The fields every mandate shares; the account checks them in
/// `_authorize`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MandateHeader {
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
    /// `deadline` (inclusive on chain).
    pub deadline: u64,
}

/// The desk's signed swap, field for field as `OrderAccount.Mandate`.
/// `uint256` amounts above `u128` are refused when decoding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mandate {
    /// `network`.
    pub network: u64,
    /// `account`.
    pub account: Address,
    /// `grantId`.
    pub grant_id: u64,
    /// `entitlement`.
    pub entitlement: [u8; 32],
    /// `branch`.
    pub branch: [u8; 32],
    /// `orderNonce`.
    pub order_nonce: u64,
    /// `venueKind`, 0 to 3.
    pub venue_kind: u8,
    /// `mappingDigest` of the venue record.
    pub mapping_digest: [u8; 32],
    /// `router`, the venue call's target.
    pub router: Address,
    /// `spender` the account approves (or, for kind 2, transfers to).
    pub spender: Address,
    /// `pool`; the pool factory for kind 3.
    pub pool: Address,
    /// `tokenIn`.
    pub token_in: Address,
    /// `tokenOut`.
    pub token_out: Address,
    /// `fee` tier (uint24); the stable flag for kind 3.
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
    /// `deadline`.
    pub deadline: u64,
}

impl Mandate {
    fn words(&self) -> [[u8; 32]; MANDATE_WORDS] {
        [
            u(self.network),
            word_addr(&self.account),
            u(self.grant_id),
            self.entitlement,
            self.branch,
            u(self.order_nonce),
            u(u64::from(self.venue_kind)),
            self.mapping_digest,
            word_addr(&self.router),
            word_addr(&self.spender),
            word_addr(&self.pool),
            word_addr(&self.token_in),
            word_addr(&self.token_out),
            u(u64::from(self.fee)),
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
            venue_kind: u8::try_from(a.uint_bits(6, 8)?).expect("8 bits"),
            mapping_digest: *a.word(7)?,
            router: a.address(8)?,
            spender: a.address(9)?,
            pool: a.address(10)?,
            token_in: a.address(11)?,
            token_out: a.address(12)?,
            fee: u32::try_from(a.uint_bits(13, 24)?).expect("24 bits"),
            recipient: a.address(14)?,
            max_in: a.uint(15)?,
            max_fee: a.uint(16)?,
            fee_recipient: a.address(17)?,
            min_out: a.uint(18)?,
            net_min_out: a.uint(19)?,
            max_outside_cost: a.uint(20)?,
            deadline: a.uint_bits(21, 64)?,
        })
    }

    /// `keccak256(abi.encode(MANDATE_TYPEHASH, m))`.
    pub fn struct_hash(&self) -> [u8; 32] {
        struct_hash(MANDATE_TYPE, &self.words())
    }

    /// The EIP-712 digest the desk key signs.
    pub fn digest(&self) -> [u8; 32] {
        typed_digest(self.network, &self.account, self.struct_hash())
    }

    /// The shared fields.
    pub fn header(&self) -> MandateHeader {
        MandateHeader { network: self.network, account: self.account, grant_id: self.grant_id, entitlement: self.entitlement, branch: self.branch, order_nonce: self.order_nonce, deadline: self.deadline }
    }

    /// `OrderAccount.venueId` of the mandate's route.
    pub fn venue_id(&self) -> [u8; 32] {
        venue_id(self.venue_kind, &self.router, &self.spender, &self.pool, &self.token_in, &self.token_out, self.fee, &self.mapping_digest)
    }

    /// `OrderAccount.outputFloor`: the larger of `minOut` and
    /// `netMinOut + maxOutsideCost`. Overflow, which reverts on chain, is
    /// refused.
    pub fn output_floor(&self) -> OicResult<u128> {
        let net = self.net_min_out.checked_add(self.max_outside_cost).ok_or_else(|| OicError::unverifiable("netMinOut + maxOutsideCost overflows"))?;
        Ok(net.max(self.min_out))
    }
}

/// The desk's signed CCTP burn, as `OrderAccount.BurnMandate`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BurnMandate {
    /// `network`.
    pub network: u64,
    /// `account`.
    pub account: Address,
    /// `grantId`.
    pub grant_id: u64,
    /// `entitlement`.
    pub entitlement: [u8; 32],
    /// `branch`.
    pub branch: [u8; 32],
    /// `orderNonce`.
    pub order_nonce: u64,
    /// `messenger`: TokenMessengerV2.
    pub messenger: Address,
    /// `burnToken`.
    pub burn_token: Address,
    /// `amount`, exact.
    pub amount: u128,
    /// `destinationDomain`.
    pub destination_domain: u32,
    /// `mintRecipient`.
    pub mint_recipient: [u8; 32],
    /// `destinationCaller`.
    pub destination_caller: [u8; 32],
    /// `maxFee`.
    pub max_fee: u128,
    /// `minFinalityThreshold`.
    pub min_finality_threshold: u32,
    /// `deadline`.
    pub deadline: u64,
}

impl BurnMandate {
    fn words(&self) -> [[u8; 32]; BURN_WORDS] {
        [
            u(self.network),
            word_addr(&self.account),
            u(self.grant_id),
            self.entitlement,
            self.branch,
            u(self.order_nonce),
            word_addr(&self.messenger),
            word_addr(&self.burn_token),
            word_u128(self.amount),
            u(u64::from(self.destination_domain)),
            self.mint_recipient,
            self.destination_caller,
            word_u128(self.max_fee),
            u(u64::from(self.min_finality_threshold)),
            u(self.deadline),
        ]
    }

    fn read(a: &Args<'_>) -> OicResult<Self> {
        Ok(BurnMandate {
            network: a.uint_bits(0, 64)?,
            account: a.address(1)?,
            grant_id: a.uint_bits(2, 64)?,
            entitlement: *a.word(3)?,
            branch: *a.word(4)?,
            order_nonce: a.uint_bits(5, 64)?,
            messenger: a.address(6)?,
            burn_token: a.address(7)?,
            amount: a.uint(8)?,
            destination_domain: u32::try_from(a.uint_bits(9, 32)?).expect("32 bits"),
            mint_recipient: *a.word(10)?,
            destination_caller: *a.word(11)?,
            max_fee: a.uint(12)?,
            min_finality_threshold: u32::try_from(a.uint_bits(13, 32)?).expect("32 bits"),
            deadline: a.uint_bits(14, 64)?,
        })
    }

    /// `keccak256(abi.encode(BURN_MANDATE_TYPEHASH, m))`.
    pub fn struct_hash(&self) -> [u8; 32] {
        struct_hash(BURN_MANDATE_TYPE, &self.words())
    }

    /// The EIP-712 digest the desk key signs.
    pub fn digest(&self) -> [u8; 32] {
        typed_digest(self.network, &self.account, self.struct_hash())
    }

    /// The shared fields.
    pub fn header(&self) -> MandateHeader {
        MandateHeader { network: self.network, account: self.account, grant_id: self.grant_id, entitlement: self.entitlement, branch: self.branch, order_nonce: self.order_nonce, deadline: self.deadline }
    }

    /// `OrderAccount.burnRouteId` of the mandate's route.
    pub fn route_id(&self) -> [u8; 32] {
        burn_route_id(&self.messenger, &self.burn_token, self.destination_domain, &self.mint_recipient, &self.destination_caller)
    }
}

/// The desk's signed OP portal deposit, as `OrderAccount.DepositMandate`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DepositMandate {
    /// `network`.
    pub network: u64,
    /// `account`.
    pub account: Address,
    /// `grantId`.
    pub grant_id: u64,
    /// `entitlement`.
    pub entitlement: [u8; 32],
    /// `branch`.
    pub branch: [u8; 32],
    /// `orderNonce`.
    pub order_nonce: u64,
    /// `portal`.
    pub portal: Address,
    /// `to`: the L2 target.
    pub to: Address,
    /// `value`: native value sent and forwarded.
    pub value: u128,
    /// `gasLimit` on L2.
    pub gas_limit: u64,
    /// `dataHash`: keccak256 of the L2 calldata.
    pub data_hash: [u8; 32],
    /// `deadline`.
    pub deadline: u64,
}

impl DepositMandate {
    fn words(&self) -> [[u8; 32]; DEPOSIT_WORDS] {
        [
            u(self.network),
            word_addr(&self.account),
            u(self.grant_id),
            self.entitlement,
            self.branch,
            u(self.order_nonce),
            word_addr(&self.portal),
            word_addr(&self.to),
            word_u128(self.value),
            u(self.gas_limit),
            self.data_hash,
            u(self.deadline),
        ]
    }

    fn read(a: &Args<'_>) -> OicResult<Self> {
        Ok(DepositMandate {
            network: a.uint_bits(0, 64)?,
            account: a.address(1)?,
            grant_id: a.uint_bits(2, 64)?,
            entitlement: *a.word(3)?,
            branch: *a.word(4)?,
            order_nonce: a.uint_bits(5, 64)?,
            portal: a.address(6)?,
            to: a.address(7)?,
            value: a.uint(8)?,
            gas_limit: a.uint_bits(9, 64)?,
            data_hash: *a.word(10)?,
            deadline: a.uint_bits(11, 64)?,
        })
    }

    /// `keccak256(abi.encode(DEPOSIT_MANDATE_TYPEHASH, m))`.
    pub fn struct_hash(&self) -> [u8; 32] {
        struct_hash(DEPOSIT_MANDATE_TYPE, &self.words())
    }

    /// The EIP-712 digest the desk key signs.
    pub fn digest(&self) -> [u8; 32] {
        typed_digest(self.network, &self.account, self.struct_hash())
    }

    /// The shared fields.
    pub fn header(&self) -> MandateHeader {
        MandateHeader { network: self.network, account: self.account, grant_id: self.grant_id, entitlement: self.entitlement, branch: self.branch, order_nonce: self.order_nonce, deadline: self.deadline }
    }

    /// `OrderAccount.portalRouteId` of the mandate's route.
    pub fn route_id(&self) -> [u8; 32] {
        portal_route_id(&self.portal, &self.to)
    }
}

fn struct_hash(type_string: &str, words: &[[u8; 32]]) -> [u8; 32] {
    let mut pre = keccak256(type_string.as_bytes()).to_vec();
    words.iter().for_each(|w| pre.extend(w));
    keccak256(&pre)
}

fn typed_digest(chain_id: u64, account: &Address, struct_hash: [u8; 32]) -> [u8; 32] {
    let mut pre = vec![0x19, 0x01];
    pre.extend(domain_separator(chain_id, account));
    pre.extend(struct_hash);
    keccak256(&pre)
}

/// `keccak256(MANDATE_TYPE)`.
pub fn mandate_typehash() -> [u8; 32] {
    keccak256(MANDATE_TYPE.as_bytes())
}

/// The OpenZeppelin `EIP712` domain separator of an account.
pub fn domain_separator(chain_id: u64, account: &Address) -> [u8; 32] {
    let words = [keccak256(DOMAIN_TYPE.as_bytes()), keccak256(DOMAIN_NAME.as_bytes()), keccak256(DOMAIN_VERSION.as_bytes()), u(chain_id), word_addr(account)];
    keccak256(&words.concat())
}

/// `OrderAccount.venueId`: `keccak256(abi.encode(kind, router, spender,
/// pool, tokenIn, tokenOut, fee, mappingDigest))`.
#[allow(clippy::too_many_arguments)]
pub fn venue_id(kind: u8, router: &Address, spender: &Address, pool: &Address, token_in: &Address, token_out: &Address, fee: u32, mapping_digest: &[u8; 32]) -> [u8; 32] {
    let words = [u(u64::from(kind)), word_addr(router), word_addr(spender), word_addr(pool), word_addr(token_in), word_addr(token_out), u(u64::from(fee)), *mapping_digest];
    keccak256(&words.concat())
}

/// `OrderAccount.burnRouteId`: `keccak256(abi.encode("cctp-v2", messenger,
/// burnToken, destinationDomain, mintRecipient, destinationCaller))`.
pub fn burn_route_id(messenger: &Address, burn_token: &Address, domain: u32, mint_recipient: &[u8; 32], destination_caller: &[u8; 32]) -> [u8; 32] {
    keccak256(&Enc::tuple(&[
        Tok::Bytes(b"cctp-v2".to_vec()),
        Tok::Word(word_addr(messenger)),
        Tok::Word(word_addr(burn_token)),
        Tok::Word(u(u64::from(domain))),
        Tok::Word(*mint_recipient),
        Tok::Word(*destination_caller),
    ]))
}

/// `OrderAccount.portalRouteId`: `keccak256(abi.encode("op-portal", portal, to))`.
pub fn portal_route_id(portal: &Address, to: &Address) -> [u8; 32] {
    keccak256(&Enc::tuple(&[Tok::Bytes(b"op-portal".to_vec()), Tok::Word(word_addr(portal)), Tok::Word(word_addr(to))]))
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

/// A decoded `executeBurn` call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecuteBurn {
    /// The signed mandate.
    pub mandate: BurnMandate,
    /// The desk signature.
    pub signature: Vec<u8>,
}

/// A decoded `executeDeposit` call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecuteDeposit {
    /// The signed mandate.
    pub mandate: DepositMandate,
    /// The desk signature.
    pub signature: Vec<u8>,
    /// The L2 calldata, which must hash to `dataHash`.
    pub data: Vec<u8>,
}

/// Canonical calldata of `call`.
pub fn encode_execute_swap(call: &ExecuteSwap) -> Vec<u8> {
    let mut tokens: Vec<Tok> = call.mandate.words().into_iter().map(Tok::Word).collect();
    tokens.extend([Tok::Bytes(call.signature.clone()), Tok::Word(word_u128(call.fee)), Tok::Bytes(call.venue_call.clone())]);
    Enc::call(SELECTOR_EXECUTE_SWAP, &tokens)
}

/// Canonical calldata of `call`.
pub fn encode_execute_burn(call: &ExecuteBurn) -> Vec<u8> {
    let mut tokens: Vec<Tok> = call.mandate.words().into_iter().map(Tok::Word).collect();
    tokens.push(Tok::Bytes(call.signature.clone()));
    Enc::call(SELECTOR_EXECUTE_BURN, &tokens)
}

/// Canonical calldata of `call`.
pub fn encode_execute_deposit(call: &ExecuteDeposit) -> Vec<u8> {
    let mut tokens: Vec<Tok> = call.mandate.words().into_iter().map(Tok::Word).collect();
    tokens.extend([Tok::Bytes(call.signature.clone()), Tok::Bytes(call.data.clone())]);
    Enc::call(SELECTOR_EXECUTE_DEPOSIT, &tokens)
}

fn expect_selector<'a>(data: &'a [u8], want: [u8; 4], what: &str) -> OicResult<Args<'a>> {
    let (sel, args) = split_selector(data)?;
    if sel != want {
        return Err(OicError::unsupported(format!("funded-contract selector 0x{} is not K02 OrderAccount.{what}", hex::encode(sel))));
    }
    Ok(Args(args))
}

/// Decode `executeSwap` strictly: selector, every field in range, and byte
/// for byte the canonical encoding (no appended data).
pub fn decode_execute_swap(data: &[u8]) -> OicResult<ExecuteSwap> {
    let a = expect_selector(data, SELECTOR_EXECUTE_SWAP, "executeSwap")?;
    let call = ExecuteSwap { mandate: Mandate::read(&a)?, signature: a.bytes(MANDATE_WORDS)?.to_vec(), fee: a.uint(MANDATE_WORDS + 1)?, venue_call: a.bytes(MANDATE_WORDS + 2)?.to_vec() };
    require_canonical(data, &encode_execute_swap(&call), "K02 executeSwap")?;
    Ok(call)
}

/// Decode `executeBurn` strictly.
pub fn decode_execute_burn(data: &[u8]) -> OicResult<ExecuteBurn> {
    let a = expect_selector(data, SELECTOR_EXECUTE_BURN, "executeBurn")?;
    let call = ExecuteBurn { mandate: BurnMandate::read(&a)?, signature: a.bytes(BURN_WORDS)?.to_vec() };
    require_canonical(data, &encode_execute_burn(&call), "K02 executeBurn")?;
    Ok(call)
}

/// Decode `executeDeposit` strictly.
pub fn decode_execute_deposit(data: &[u8]) -> OicResult<ExecuteDeposit> {
    let a = expect_selector(data, SELECTOR_EXECUTE_DEPOSIT, "executeDeposit")?;
    let call = ExecuteDeposit { mandate: DepositMandate::read(&a)?, signature: a.bytes(DEPOSIT_WORDS)?.to_vec(), data: a.bytes(DEPOSIT_WORDS + 1)?.to_vec() };
    require_canonical(data, &encode_execute_deposit(&call), "K02 executeDeposit")?;
    Ok(call)
}

/// The mandate header of any of the three K02 calls.
pub fn decode_header(data: &[u8]) -> OicResult<MandateHeader> {
    match split_selector(data)?.0 {
        SELECTOR_EXECUTE_SWAP => Ok(decode_execute_swap(data)?.mandate.header()),
        SELECTOR_EXECUTE_BURN => Ok(decode_execute_burn(data)?.mandate.header()),
        SELECTOR_EXECUTE_DEPOSIT => Ok(decode_execute_deposit(data)?.mandate.header()),
        s => Err(OicError::unsupported(format!("selector 0x{} is not a K02 OrderAccount call", hex::encode(s)))),
    }
}

/// Split a 65-byte `r || s || v` signature (`v` 27 or 28), as OpenZeppelin
/// v5 `ECDSA.tryRecover(bytes32, bytes)` reads it.
pub fn parse_signature(sig: &[u8]) -> OicResult<RawSignature> {
    if sig.len() != 65 {
        return Err(OicError::invalid_signature(format!("mandate signature is {} bytes; the account accepts only 65", sig.len())));
    }
    let y_parity = match sig[64] {
        v @ (27 | 28) => v - 27,
        v => return Err(OicError::invalid_signature(format!("mandate signature v is {v}; the account accepts only 27 or 28"))),
    };
    Ok(RawSignature { y_parity, r: sig[..32].try_into().expect("32 bytes"), s: sig[32..64].try_into().expect("32 bytes") })
}

/// `parse_signature`'s inverse.
pub fn signature_bytes(sig: &RawSignature) -> Vec<u8> {
    [sig.r.as_slice(), sig.s.as_slice(), &[sig.y_parity + 27]].concat()
}

/// Recover the signer of `digest` (low `s` only, as the account requires).
pub fn recover_signer(digest: &[u8; 32], signature: &[u8]) -> OicResult<Address> {
    crate::recover_address(digest, &parse_signature(signature)?)
}

/// Recover a swap mandate's signer.
pub fn recover_mandate_signer(m: &Mandate, signature: &[u8]) -> OicResult<Address> {
    recover_signer(&m.digest(), signature)
}

/// K02 `BadVenue`: for Aerodrome (kind 3) `fee` is the stable flag, so
/// any value above 1 names no route (uvm `fcda29af9`).
pub fn check_aerodrome_fee(m: &Mandate) -> OicResult<()> {
    if m.venue_kind == KIND_AERODROME && m.fee > 1 {
        return Err(OicError::scope(format!("Aerodrome mandate fee {} is not a stable flag (0 or 1): no route", m.fee)));
    }
    Ok(())
}

/// `OrderAccount.venueCall`: the exact venue call a mandate permits for
/// `amount_in` at output floor `floor`. Kind 2 sends one
/// `V3_SWAP_EXACT_IN` with `payerIsUser = false`, after the account
/// transfers exactly `amount_in` to the router.
pub fn venue_call(m: &Mandate, floor: u128, amount_in: u128) -> OicResult<Vec<u8>> {
    let hop = if m.venue_kind == KIND_AERODROME {
        check_aerodrome_fee(m)?;
        Hop::Aerodrome { token_in: m.token_in, token_out: m.token_out, stable: m.fee == 1, factory: m.pool }
    } else {
        Hop::V3 { token_in: m.token_in, token_out: m.token_out, fee: m.fee }
    };
    let shape = match m.venue_kind {
        KIND_SWAP_ROUTER => CallShape::V1ExactInputSingle,
        KIND_SWAP_ROUTER_02 => CallShape::ExactInputSingle02,
        KIND_UNIVERSAL_ROUTER => CallShape::UniversalV3ExactIn(true),
        KIND_AERODROME => CallShape::AerodromeSwap,
        k => return Err(OicError::unverifiable(format!("venue kind {k} is not 0 to 3"))),
    };
    let deadline = (m.venue_kind != KIND_SWAP_ROUTER_02).then_some(m.deadline);
    encode_router_call(&RouterSwap { shape, hops: vec![hop], recipient: m.recipient, amount_in, min_out: floor, deadline, sqrt_price_limit: [0; 32], payer_is_user: false })
}

/// The account's `_checkVenueCall`: decode under the mandate's venue kind,
/// require a non-zero input of at most `maxIn` and a Universal Router
/// `payerIsUser = false`, then require the call to equal
/// [`venue_call`]`(m, floor, amountIn)` byte for byte. That fixes tokens,
/// fee tier or stable flag, recipient, router deadline, `amountOutMinimum
/// == floor` (D63), a zero price limit, one hop and the encoding.
pub fn check_venue_call(m: &Mandate, floor: u128, call: &[u8]) -> OicResult<RouterSwap> {
    check_aerodrome_fee(m)?;
    let s = decode_router_call(kind_family(m.venue_kind)?, call)?;
    if s.payer_is_user {
        return Err(OicError::unverifiable("Universal Router payerIsUser must be false: K02 transfers exactly amountIn and never grants Permit2"));
    }
    if s.amount_in == 0 {
        return Err(OicError::unverifiable("venue call input is zero"));
    }
    if s.amount_in > m.max_in {
        return Err(OicError::unverifiable(format!("venue call input {} is above maxIn {}", s.amount_in, m.max_in)));
    }
    if s.min_out != floor {
        return Err(OicError::unverifiable(format!("amountOutMinimum {} is not the mandate floor {floor}", s.min_out)));
    }
    if call != venue_call(m, floor, s.amount_in)? {
        return Err(OicError::unverifiable("venue call differs from the call the mandate permits (tokens, fee, recipient, deadline, price limit or path)"));
    }
    Ok(s)
}

/// The `depositForBurn` call `executeBurn` makes.
pub fn burn_call(m: &BurnMandate) -> Vec<u8> {
    encode_deposit_for_burn(&DepositForBurn {
        amount: m.amount,
        destination_domain: m.destination_domain,
        mint_recipient: m.mint_recipient,
        burn_token: m.burn_token,
        destination_caller: m.destination_caller,
        max_fee: m.max_fee,
        min_finality_threshold: m.min_finality_threshold,
    })
}

/// The `depositTransaction` call `executeDeposit` makes (creation is
/// always false).
pub fn deposit_call(m: &DepositMandate, data: &[u8]) -> Vec<u8> {
    encode_deposit_transaction(&PortalDeposit { to: m.to, value: m.value, gas_limit: m.gas_limit, is_creation: false, data: data.to_vec() })
}
