//! Evidence item keys and value formats understood by the EVM adapter.
//!
//! All hex in keys is lowercase, without a `0x` prefix.
//!
//! | key                               | value                                                    |
//! |-----------------------------------|----------------------------------------------------------|
//! | `chain_id`                        | 8-byte big-endian chain id                                |
//! | `genesis_hash`                    | 32-byte hash of block 0                                   |
//! | `nonce:<sender hex>`              | 8-byte big-endian next account nonce at evidence block   |
//! | `base_fee`                        | 16-byte big-endian base fee per gas                       |
//! | `priority_fee`                    | 16-byte big-endian priority fee per gas                   |
//! | `gas_estimate`                    | canonical [`GasEstimate`] for the exact call being built  |
//! | `l1_fee_params`                   | canonical [`L1FeeParams`] (OP Stack fee model only)       |
//! | `l2_safety_heads`                 | canonical [`L2SafetyHeads`] (OP Stack, for `l2_settlement`) |
//! | `code:<address hex>`              | 32-byte keccak256 of the account code at evidence block   |
//! | `code_bytes:<contract hex>`       | the contract's runtime code; must hash to `code:` (ERC-20) |
//! | `storage:<contract hex>:<slot hex>` | 32-byte storage word at evidence block                  |
//! | `loupe:<contract hex>`            | output of [`loupe_probe`] at evidence block (ERC-20)      |
//! | `allowances:<owner hex>`          | canonical [`AllowanceInventory`] of the sender            |
//! | `tx:<tx hash hex>`                | canonical bytes of [`TxObservation`]                      |
//! | `signed_tx:<candidate_id>:<rev>`  | signed transaction bytes for a possibly-issued candidate  |
//!
//! How a source fills a bundle for one transfer: read `chain_id` and the
//! hash of block 0 once; at the view block read the base fee, the priority
//! fee, `nonce:` and `code:` of the sender, run `eth_estimateGas` for the
//! exact `(from, to, value, data)` the adapter will build and store it as
//! [`GasEstimate`]; for an ERC-20 add `code:` and `code_bytes:` of the
//! contract, the storage word of every slot in [`PROXY_SLOTS`], and the
//! `eth_call` output of [`loupe_probe`] for the contract.
//! `services/chain-rpc/src/evm.rs` (`EvmRpcClient::build_evidence`) and
//! `crates/chain-simulator/src/evm.rs` are the two producers in this
//! repository.

use crate::address::Address;
use oic_domain_types::{Amount, Bytes, EvidenceBundle, OicError, OicResult};
use serde::{Deserialize, Serialize};

/// Key of the 8-byte big-endian chain id the source's node reports.
pub const KEY_CHAIN_ID: &str = "chain_id";
/// Key of the 16-byte big-endian base fee per gas at the evidence block.
pub const KEY_BASE_FEE: &str = "base_fee";
/// Key of the 16-byte big-endian priority fee per gas the builder offers.
pub const KEY_PRIORITY_FEE: &str = "priority_fee";
/// Key of the 32-byte hash of block 0.
pub const KEY_GENESIS_HASH: &str = "genesis_hash";
/// Key of the canonical [`GasEstimate`].
pub const KEY_GAS_ESTIMATE: &str = "gas_estimate";
/// Key of the canonical [`L1FeeParams`]; required on OP Stack profiles.
pub const KEY_L1_FEE_PARAMS: &str = "l1_fee_params";
/// Key of the canonical [`L2SafetyHeads`]; read by `l2_settlement`.
pub const KEY_L2_SAFETY_HEADS: &str = "l2_safety_heads";

/// EIP-1967 implementation slot: `keccak256("eip1967.proxy.implementation") - 1`.
pub const EIP1967_IMPLEMENTATION_SLOT: [u8; 32] = [
    0x36, 0x08, 0x94, 0xa1, 0x3b, 0xa1, 0xa3, 0x21, 0x06, 0x67, 0xc8, 0x28, 0x49, 0x2d, 0xb9, 0x8d, 0xca, 0x3e, 0x20, 0x76, 0xcc, 0x37,
    0x35, 0xa9, 0x20, 0xa3, 0xca, 0x50, 0x5d, 0x38, 0x2b, 0xbc,
];
/// EIP-1967 beacon slot: `keccak256("eip1967.proxy.beacon") - 1`.
pub const EIP1967_BEACON_SLOT: [u8; 32] = [
    0xa3, 0xf0, 0xad, 0x74, 0xe5, 0x42, 0x3a, 0xeb, 0xfd, 0x80, 0xd3, 0xef, 0x43, 0x46, 0x57, 0x83, 0x35, 0xa9, 0xa7, 0x2a, 0xea, 0xee,
    0x59, 0xff, 0x6c, 0xb3, 0x58, 0x2b, 0x35, 0x13, 0x3d, 0x50,
];

/// EIP-1967 admin slot, set by OpenZeppelin transparent proxies:
/// `keccak256("eip1967.proxy.admin") - 1`.
pub const EIP1967_ADMIN_SLOT: [u8; 32] = [0xb5, 0x31, 0x27, 0x68, 0x4a, 0x56, 0x8b, 0x31, 0x73, 0xae, 0x13, 0xb9, 0xf8, 0xa6, 0x01, 0x6e, 0x24, 0x3e, 0x63, 0xb6, 0xe8, 0xee, 0x11, 0x78, 0xd6, 0xa7, 0x17, 0x85, 0x0b, 0x5d, 0x61, 0x03];
/// EIP-1822 (UUPS) logic slot: `keccak256("PROXIABLE")`.
pub const EIP1822_PROXIABLE_SLOT: [u8; 32] = [0xc5, 0xf1, 0x6f, 0x0f, 0xcc, 0x63, 0x9f, 0xa4, 0x8a, 0x69, 0x47, 0x83, 0x6d, 0x98, 0x50, 0xf5, 0x04, 0x79, 0x85, 0x23, 0xbf, 0x8c, 0x9a, 0x3a, 0x87, 0xd5, 0x87, 0x6c, 0xf6, 0x22, 0xbc, 0xf7];

/// Implementation slot of the pre-EIP-1967 OpenZeppelin (zeppelinos)
/// `AdminUpgradeabilityProxy`, still used by Circle's USDC on several
/// networks: `keccak256("org.zeppelinos.proxy.implementation")`.
pub const ZEPPELINOS_IMPLEMENTATION_SLOT: [u8; 32] = [
    0x70, 0x50, 0xc9, 0xe0, 0xf4, 0xca, 0x76, 0x9c, 0x69, 0xbd, 0x3a, 0x8e, 0xf7, 0x40, 0xbc, 0x37, 0x93, 0x4f, 0x8e, 0x2c, 0x03, 0x6e,
    0x5a, 0x72, 0x3f, 0xd8, 0xee, 0x04, 0x8e, 0xd3, 0xf8, 0xc3,
];
/// Admin slot of the same proxy: `keccak256("org.zeppelinos.proxy.admin")`.
pub const ZEPPELINOS_ADMIN_SLOT: [u8; 32] = [
    0x10, 0xd6, 0xa5, 0x4a, 0x47, 0x54, 0xc8, 0x86, 0x9d, 0x68, 0x86, 0xb5, 0xf5, 0xd7, 0xfb, 0xfa, 0x5b, 0x45, 0x22, 0x23, 0x7e, 0xa5,
    0xc6, 0x0d, 0x11, 0xbc, 0x4e, 0x7a, 0x1f, 0xf9, 0x39, 0x0b,
];

/// Every storage slot whose non-zero value marks a contract as an
/// upgradeable proxy, with the pattern it belongs to. An ERC-20 transfer
/// needs a `storage:` item for each; the adapter refuses the asset when any
/// of them is set. These are the standardized and widely deployed fixed
/// slots; a proxy that keeps its target in any other slot is not covered.
pub const PROXY_SLOTS: [([u8; 32], &str); 6] = [
    (EIP1967_IMPLEMENTATION_SLOT, "EIP-1967 implementation"),
    (EIP1967_BEACON_SLOT, "EIP-1967 beacon"),
    (EIP1967_ADMIN_SLOT, "EIP-1967 admin (OpenZeppelin transparent proxy)"),
    (EIP1822_PROXIABLE_SLOT, "EIP-1822 UUPS"),
    (ZEPPELINOS_IMPLEMENTATION_SLOT, "zeppelinos implementation"),
    (ZEPPELINOS_ADMIN_SLOT, "zeppelinos admin"),
];

/// Selector of the EIP-2535 loupe function `facetAddresses()`.
pub const FACET_ADDRESSES_SELECTOR: [u8; 4] = [0x52, 0xef, 0x6b, 0x2c];

/// Key `loupe:<contract hex>` of the output of [`loupe_probe`] run at the
/// evidence block; read it with [`diamond_facets`].
pub fn loupe_key(contract: &Address) -> String {
    format!("loupe:{}", hex::encode(contract))
}

/// Gas each [`call_probe`] gives an `allowance` read: a contract cannot make
/// one read cost more.
pub const ALLOWANCE_READ_GAS: u32 = 100_000;
/// Return data an `allowance` read keeps: Permit2's three words.
pub const ALLOWANCE_READ_MAX_OUT: u16 = 96;
/// Gas the `loupe:` probe gives `facetAddresses()`.
pub const LOUPE_GAS: u32 = 3_000_000;
/// Return data the `loupe:` probe keeps: an `address[]` of up to 512 facets.
pub const LOUPE_MAX_OUT: u16 = 32 * (2 + 512);

/// Creation code that, run by `eth_call` without a `to`, `STATICCALL`s
/// `target` with `calldata` and at most `gas`, and returns a success word
/// (0 or 1), a word with the call's full return data size, and the first
/// `min(size, max_out)` bytes of that data; read it with [`probe_result`].
///
/// Why a probe and not a plain `eth_call` to `target`: a plain call that
/// reverts comes back as a node error, which cannot be told apart from a
/// failing node without parsing error text. Inside the probe a revert, an
/// out-of-gas and an oversized answer are data, so a node error remains an
/// error and the source fails closed, while the called contract can neither
/// fail the call nor choose how much it returns or costs.
///
/// ```
/// use oic_adapter_evm::evidence::call_probe;
/// let probe = call_probe(&[0xaa; 20], &[1, 2, 3, 4], 50_000, 32);
/// assert!(probe.windows(20).any(|w| w == [0xaa; 20]) && probe.ends_with(&[1, 2, 3, 4]));
/// ```
pub fn call_probe(target: &Address, calldata: &[u8], gas: u32, max_out: u16) -> Vec<u8> {
    const PREFIX_LEN: u16 = 77;
    let len = u16::try_from(calldata.len()).expect("probe calldata fits in 64 KiB").to_be_bytes();
    let max = max_out.to_be_bytes();
    // Arguments sit above the output area, so the output is zero past what the call wrote.
    let args = (64 + max_out).to_be_bytes();
    let mut code = vec![0x61, len[0], len[1], 0x61];
    code.extend_from_slice(&PREFIX_LEN.to_be_bytes());
    code.extend_from_slice(&[0x61, args[0], args[1], 0x39]); // CODECOPY calldata to args
    code.extend_from_slice(&[0x61, max[0], max[1], 0x60, 0x40]); // retSize max_out, retOffset 64
    code.extend_from_slice(&[0x61, len[0], len[1], 0x61, args[0], args[1], 0x73]); // argsSize, argsOffset, PUSH20
    code.extend_from_slice(target);
    code.push(0x63); // PUSH4 gas
    code.extend_from_slice(&gas.to_be_bytes());
    code.push(0xfa); // STATICCALL
    code.extend_from_slice(&[0x60, 0x00, 0x52]); // MSTORE success at 0
    code.extend_from_slice(&[0x3d, 0x60, 0x20, 0x52]); // MSTORE RETURNDATASIZE at 32
    // RETURN 0..64 + min(RETURNDATASIZE, max_out), branch-free:
    // min = r ^ ((r ^ m) * (m < r)).
    code.extend_from_slice(&[0x3d, 0x61, max[0], max[1], 0x81, 0x81, 0x10]); // [m<r, m, r]
    code.extend_from_slice(&[0x91, 0x80, 0x91, 0x18, 0x91, 0x90, 0x91, 0x02, 0x18]); // [min]
    code.extend_from_slice(&[0x60, 0x40, 0x01, 0x60, 0x00, 0xf3]); // RETURN 0..64+min
    debug_assert_eq!(code.len(), usize::from(PREFIX_LEN));
    code.extend_from_slice(calldata);
    code
}

/// What a [`call_probe`] run reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeOutcome<'a> {
    /// The call reverted or ran out of its gas.
    Reverted,
    /// The call succeeded and returned this data, at most `max_out` bytes.
    Returned(&'a [u8]),
    /// The call succeeded but returned more than `max_out` bytes.
    Oversized,
}

/// Decode a [`call_probe`] output run with `max_out`.
/// `UnverifiableTransaction` when the output is not the probe's shape: a
/// success word of 0 or 1, a size word, and exactly `min(size, max_out)`
/// bytes of data.
pub fn probe_result(output: &[u8], max_out: u16) -> OicResult<ProbeOutcome<'_>> {
    let bad = || OicError::unverifiable("call probe output is not a success word, a size word and the truncated data");
    if output.len() < 64 || output[..31].iter().any(|b| *b != 0) || output[31] > 1 || output[32..56].iter().any(|b| *b != 0) {
        return Err(bad());
    }
    let size = u64::from_be_bytes(output[56..64].try_into().expect("8 bytes"));
    let data = &output[64..];
    if data.len() as u64 != size.min(u64::from(max_out)) {
        return Err(bad());
    }
    Ok(match (output[31], size > u64::from(max_out)) {
        (0, _) => ProbeOutcome::Reverted,
        (_, true) => ProbeOutcome::Oversized,
        _ => ProbeOutcome::Returned(data),
    })
}

/// [`call_probe`] of `contract.facetAddresses()`, the EIP-2535 loupe, with
/// [`LOUPE_GAS`] and [`LOUPE_MAX_OUT`]; its output is the `loupe:` item.
pub fn loupe_probe(contract: &Address) -> Vec<u8> {
    call_probe(contract, &FACET_ADDRESSES_SELECTOR, LOUPE_GAS, LOUPE_MAX_OUT)
}

/// The facets an EIP-2535 diamond reports, decoded from a [`loupe_probe`]
/// output: `Some` when `facetAddresses()` succeeded and returned an ABI
/// `address[]` with at least one entry.
///
/// A plain contract has no `facetAddresses()` and reverts, or answers with
/// something that is not a non-empty address list; both are `None`.
/// EIP-2535 requires every diamond to implement the loupe, and a diamond
/// with no facets cannot run any function. Errors as [`probe_result`].
///
/// ```
/// use oic_adapter_evm::evidence::diamond_facets;
/// let word = |v: u8| { let mut w = [0u8; 32]; w[31] = v; w };
/// // Reverted with no data: success 0, size 0.
/// assert_eq!(diamond_facets(&[word(0), word(0)].concat()).unwrap(), None);
/// let mut facet = [0u8; 32];
/// facet[12..].copy_from_slice(&[0xfa; 20]);
/// let out = [word(1), word(96), word(0x20), word(1), facet].concat();
/// assert_eq!(diamond_facets(&out).unwrap(), Some(vec![[0xfa; 20]]));
/// ```
pub fn diamond_facets(probe_output: &[u8]) -> OicResult<Option<Vec<Address>>> {
    let ret = match probe_result(probe_output, LOUPE_MAX_OUT)? {
        ProbeOutcome::Reverted => return Ok(None),
        // The registered token chose to answer with more than 512 facets'
        // worth of data: refuse rather than guess.
        ProbeOutcome::Oversized => return Err(OicError::unverifiable("facetAddresses() answered above the loupe probe's bound")),
        ProbeOutcome::Returned(ret) => ret,
    };
    let word = |i: usize| ret.get(32 * i..32 * (i + 1));
    let small = |w: &[u8]| -> Option<usize> { w[..24].iter().all(|b| *b == 0).then(|| u64::from_be_bytes(w[24..].try_into().expect("8 bytes")) as usize) };
    let (Some(offset), Some(n)) = (word(0).and_then(small), word(1).and_then(small)) else { return Ok(None) };
    if offset != 32 || n == 0 || n.checked_add(2).and_then(|w| w.checked_mul(32)) != Some(ret.len()) {
        return Ok(None);
    }
    let mut facets = Vec::with_capacity(n);
    for i in 0..n {
        let w = word(2 + i).expect("length checked");
        if w[..12].iter().any(|b| *b != 0) {
            return Ok(None);
        }
        facets.push(w[12..].try_into().expect("20 bytes"));
    }
    Ok(Some(facets))
}

/// Largest `code_bytes:` item the adapter reads: twice the EIP-170 contract
/// size limit, so a corrupt or hostile item is refused with bounded work.
pub const MAX_CODE_BYTES: usize = 2 * 24_576;

/// Runtime code of an EIP-1167 minimal proxy: `prefix || target || suffix`.
const EIP1167_PREFIX: [u8; 10] = [0x36, 0x3d, 0x3d, 0x37, 0x3d, 0x3d, 0x3d, 0x36, 0x3d, 0x73];
const EIP1167_SUFFIX: [u8; 15] = [0x5a, 0xf4, 0x3d, 0x82, 0x80, 0x3e, 0x90, 0x3d, 0x91, 0x60, 0x2b, 0x57, 0xfd, 0x5b, 0xf3];
/// Runtime code of an ERC-7511 minimal proxy (the PUSH0 form of EIP-1167).
const ERC7511_PREFIX: [u8; 9] = [0x36, 0x5f, 0x5f, 0x37, 0x5f, 0x5f, 0x36, 0x5f, 0x73];
const ERC7511_SUFFIX: [u8; 15] = [0x5a, 0xf4, 0x3d, 0x5f, 0x5f, 0x3e, 0x5f, 0x3d, 0x91, 0x60, 0x2a, 0x57, 0xfd, 0x5b, 0xf3];

/// The address an EIP-1167 (or ERC-7511) minimal proxy delegates every call
/// to, or `None` when `code` is not exactly one of those runtime codes.
///
/// A minimal proxy has no storage slot to read; its target is baked into its
/// code, so detection needs the code itself (`code_bytes:`), not its hash.
///
/// ```
/// use oic_adapter_evm::evidence::minimal_proxy_target;
/// let code = [&hex::decode("363d3d373d3d3d363d73").unwrap()[..], &[0xaa; 20], &hex::decode("5af43d82803e903d91602b57fd5bf3").unwrap()].concat();
/// assert_eq!(minimal_proxy_target(&code), Some([0xaa; 20]));
/// assert_eq!(minimal_proxy_target(b"plain token code"), None);
/// ```
pub fn minimal_proxy_target(code: &[u8]) -> Option<Address> {
    for (prefix, suffix) in [(&EIP1167_PREFIX[..], &EIP1167_SUFFIX[..]), (&ERC7511_PREFIX[..], &ERC7511_SUFFIX[..])] {
        if code.len() == prefix.len() + 20 + suffix.len() && code.starts_with(prefix) && code.ends_with(suffix) {
            return code[prefix.len()..prefix.len() + 20].try_into().ok();
        }
    }
    None
}

/// `keccak256("Approval(address,address,uint256)")`, topic 0 of an ERC-20
/// `Approval` log.
pub const APPROVAL_TOPIC0: [u8; 32] = [
    0x8c, 0x5b, 0xe1, 0xe5, 0xeb, 0xec, 0x7d, 0x5b, 0xd1, 0x4f, 0x71, 0x42, 0x7d, 0x1e, 0x84, 0xf3, 0xdd, 0x03, 0x14, 0xc0, 0xf7, 0xb2,
    0x29, 0x1e, 0x5b, 0x20, 0x0a, 0xc8, 0xc7, 0xc3, 0xb9, 0x25,
];

/// `keccak256("Transfer(address,address,uint256)")`, topic 0 of an ERC-20
/// `Transfer` log.
pub const TRANSFER_TOPIC0: [u8; 32] = [0xdd, 0xf2, 0x52, 0xad, 0x1b, 0xe2, 0xc8, 0x9b, 0x69, 0xc2, 0xb0, 0x68, 0xfc, 0x37, 0x8d, 0xaa, 0x95, 0x2b, 0xa7, 0xf1, 0x63, 0xc4, 0xa1, 0x16, 0x28, 0xf5, 0x5a, 0x4d, 0xf5, 0x23, 0xb3, 0xef];

/// Uniswap Permit2, deployed at the same address on every network it
/// supports. Its `AllowanceTransfer` keeps allowances of its own:
/// `allowance(owner, token, spender)` lets `spender` pull `owner`'s `token`
/// through Permit2 (which itself needs an ERC-20 allowance from `owner`).
pub const PERMIT2_ADDRESS: Address = [0x00, 0x00, 0x00, 0x00, 0x00, 0x22, 0xd4, 0x73, 0x03, 0x0f, 0x11, 0x6d, 0xde, 0xe9, 0xf6, 0xb4, 0x3a, 0xc7, 0x8b, 0xa3];
/// `keccak256("Approval(address,address,address,uint160,uint48)")`, Permit2's
/// `approve`; topics owner, token, spender.
pub const PERMIT2_APPROVAL_TOPIC0: [u8; 32] = [0xda, 0x9f, 0xa7, 0xc1, 0xb0, 0x04, 0x02, 0xc1, 0x7d, 0x01, 0x61, 0xb2, 0x49, 0xb1, 0xab, 0x8b, 0xbe, 0xc0, 0x47, 0xc5, 0xa5, 0x22, 0x07, 0xb9, 0xc1, 0x12, 0xde, 0xff, 0xd8, 0x17, 0x03, 0x6b];
/// `keccak256("Permit(address,address,address,uint160,uint48,uint48)")`,
/// Permit2's signature-based `permit`; topics owner, token, spender.
pub const PERMIT2_PERMIT_TOPIC0: [u8; 32] = [0xc6, 0xa3, 0x77, 0xbf, 0xc4, 0xeb, 0x12, 0x00, 0x24, 0xa8, 0xac, 0x08, 0xee, 0xf2, 0x05, 0xbe, 0x16, 0xb8, 0x17, 0x02, 0x08, 0x12, 0xc7, 0x32, 0x23, 0xe8, 0x1d, 0x1b, 0xdb, 0x97, 0x08, 0xec];
/// `keccak256("Lockdown(address,address,address)")`, Permit2's revocation;
/// topic owner, data token and spender.
pub const PERMIT2_LOCKDOWN_TOPIC0: [u8; 32] = [0x89, 0xb1, 0xad, 0xd1, 0x5e, 0xff, 0x56, 0xb3, 0xdf, 0xe2, 0x99, 0xad, 0x94, 0xe0, 0x1f, 0x2b, 0x52, 0xfb, 0xcb, 0x80, 0xae, 0x1a, 0x3b, 0xae, 0xa6, 0xae, 0x8c, 0x04, 0xcb, 0x2b, 0x98, 0xa4];

/// One ERC-20 `Approval(owner, spender, value)` log: after it, `spender`
/// may move up to `value` of `owner`'s `token` balance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalLog {
    /// Token contract that emitted the log (20 bytes).
    pub token: Bytes,
    /// Account that granted the allowance (20 bytes).
    pub owner: Bytes,
    /// Account allowed to spend (20 bytes).
    pub spender: Bytes,
    /// The full `uint256` value as 32 big-endian bytes (unlimited approvals
    /// exceed `u128`); a Permit2 `uint160` is left-padded the same way, and a
    /// Permit2 `Lockdown` is zero.
    pub amount: Bytes,
    /// The allowance is held by Permit2 ([`PERMIT2_ADDRESS`]) for `token`,
    /// not by the token contract.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub permit2: bool,
}

/// Decode one log as an ERC-20 `Approval`.
///
/// Returns `Ok(None)` for any other log, including ERC-721 `Approval`
/// (four topics) and any log that reuses the topic with other fields, so a
/// stranger's contract cannot stop an indexer. A malformed Permit2 log is
/// `UnverifiableTransaction`. Indexers (the reconciler's block sources)
/// call it for every receipt log.
///
/// ```
/// use oic_adapter_evm::evidence::{parse_approval_log, APPROVAL_TOPIC0};
/// let topic = |b: u8| { let mut t = [0u8; 32]; t[12..].copy_from_slice(&[b; 20]); t };
/// let log = parse_approval_log(&[0xc0; 20], &[APPROVAL_TOPIC0, topic(1), topic(2)], &[0xff; 32]).unwrap().unwrap();
/// assert_eq!((log.owner.as_slice(), log.spender.as_slice()), (&[1u8; 20][..], &[2u8; 20][..]));
/// assert!(parse_approval_log(&[0xc0; 20], &[[0; 32]], &[]).unwrap().is_none());
/// assert!(parse_approval_log(&[0xc0; 20], &[APPROVAL_TOPIC0, [0xff; 32], topic(2)], &[0; 64]).unwrap().is_none(), "not an ERC-20 approval");
/// ```
pub fn parse_approval_log(address: &Address, topics: &[[u8; 32]], data: &[u8]) -> OicResult<Option<ApprovalLog>> {
    if *address == PERMIT2_ADDRESS {
        return parse_permit2_log(topics, data);
    }
    if topics.len() != 3 || topics[0] != APPROVAL_TOPIC0 {
        return Ok(None);
    }
    // Any contract can emit this topic with other fields: not an ERC-20 approval.
    if topics[1][..12].iter().chain(&topics[2][..12]).any(|b| *b != 0) || data.len() != 32 {
        return Ok(None);
    }
    Ok(Some(ApprovalLog {
        token: Bytes(address.to_vec()),
        owner: Bytes(topics[1][12..].to_vec()),
        spender: Bytes(topics[2][12..].to_vec()),
        amount: Bytes(data.to_vec()),
        permit2: false,
    }))
}

/// Sender, recipient and amount of an ERC-20 `Transfer` log. `None` for any
/// other log, including ERC-721 (four topics), a contract that reuses the
/// topic with other fields, and an amount above `u128`. Any contract can emit
/// those, so an indexer skips them instead of stopping; no enrolled token
/// does, and reconciliation compares enrolled balances with the chain.
///
/// ```
/// use oic_adapter_evm::{address::keccak256, evidence::{parse_transfer_log, TRANSFER_TOPIC0}};
/// assert_eq!(TRANSFER_TOPIC0, keccak256(b"Transfer(address,address,uint256)"));
/// let topic = |b: u8| { let mut t = [0u8; 32]; t[12..].copy_from_slice(&[b; 20]); t };
/// let topics = [TRANSFER_TOPIC0, topic(1), topic(2)];
/// let mut data = [0u8; 32];
/// data[31] = 7;
/// assert_eq!(parse_transfer_log(&topics, &data), Some(([1; 20], [2; 20], 7)));
/// assert_eq!(parse_transfer_log(&topics, &[0xff; 32]), None, "amount above u128");
/// assert_eq!(parse_transfer_log(&topics, &[0; 64]), None, "two data words");
/// assert_eq!(parse_transfer_log(&[TRANSFER_TOPIC0, [0xff; 32], topic(2)], &data), None, "not an address");
/// ```
pub fn parse_transfer_log(topics: &[[u8; 32]], data: &[u8]) -> Option<(Address, Address, u128)> {
    let [topic0, from, to] = topics else { return None };
    let amount: [u8; 32] = data.try_into().ok()?;
    if *topic0 != TRANSFER_TOPIC0 || amount[..16].iter().chain(&from[..12]).chain(&to[..12]).any(|b| *b != 0) {
        return None;
    }
    Some((from[12..].try_into().ok()?, to[12..].try_into().ok()?, u128::from_be_bytes(amount[16..].try_into().ok()?)))
}

/// Permit2's `Approval` and `Permit` set an allowance (`uint160` amount
/// in the first data word); `Lockdown` revokes one (amount zero). Other
/// Permit2 logs, such as nonce invalidations, change no allowance.
fn parse_permit2_log(topics: &[[u8; 32]], data: &[u8]) -> OicResult<Option<ApprovalLog>> {
    let malformed = || OicError::unverifiable("malformed Permit2 allowance log");
    let address_word = |w: &[u8]| -> OicResult<Bytes> { if w[..12].iter().any(|b| *b != 0) { Err(malformed()) } else { Ok(Bytes(w[12..32].to_vec())) } };
    let (owner, token, spender, amount) = match topics.first() {
        Some(t) if *t == PERMIT2_APPROVAL_TOPIC0 || *t == PERMIT2_PERMIT_TOPIC0 => {
            let words = if *t == PERMIT2_APPROVAL_TOPIC0 { 2 } else { 3 };
            if topics.len() != 4 || data.len() != 32 * words {
                return Err(malformed());
            }
            // uint160 amount, uint48 expiration (and uint48 nonce): high bytes are zero.
            if data[..12].iter().chain(&data[32..58]).chain(data.get(64..90).unwrap_or(&[])).any(|b| *b != 0) {
                return Err(malformed());
            }
            (address_word(&topics[1])?, address_word(&topics[2])?, address_word(&topics[3])?, Bytes(data[..32].to_vec()))
        }
        Some(t) if *t == PERMIT2_LOCKDOWN_TOPIC0 => {
            if topics.len() != 2 || data.len() != 64 {
                return Err(malformed());
            }
            (address_word(&topics[1])?, address_word(&data[..32])?, address_word(&data[32..])?, Bytes(vec![0; 32]))
        }
        _ => return Ok(None),
    };
    Ok(Some(ApprovalLog { token, owner, spender, amount, permit2: true }))
}

/// One outstanding (non-zero) ERC-20 allowance granted by the inventory's
/// owner.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct AllowanceEntry {
    /// Token contract (20 bytes).
    pub token: Bytes,
    /// Spender (20 bytes).
    pub spender: Bytes,
    /// Last approved `uint256` value, 32 big-endian bytes, never zero.
    pub amount: Bytes,
    /// The allowance is held by Permit2 ([`PERMIT2_ADDRESS`]): `spender`
    /// may pull `token` through Permit2's `transferFrom`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub permit2: bool,
}

/// Every outstanding ERC-20 and Permit2 allowance an account has granted,
/// as of a block (RFC 0001 §9.3: "wallets with existing allowances require
/// inventory").
///
/// What it is for: an allowance is authority over the wallet's tokens that
/// no signature of ours controls, so the adapter refuses to sign for a
/// wallet whose inventory is not empty (see `crate::check_allowances` via
/// `build_candidate`/`verify_candidate`).
///
/// How to produce it: index ERC-20 `Approval` logs and Permit2
/// `Approval`/`Permit`/`Lockdown` logs ([`parse_approval_log`]) of every
/// enrolled wallet (the reconciler does this,
/// `Reconciler::allowance_inventory`), keep the last value per
/// `(token, spender, permit2)`, drop zeros, sort the entries, and record the
/// indexed head as `as_of_height`/`as_of_hash`. A live source then replaces
/// each value with the one the chain reports at the evidence block for
/// every pair any log ever named, zero or not (a pair whose contract
/// cannot answer `allowance` keeps its logged value)
/// (`EvmRpcClient::live_allowance_inventory` in `services/chain-rpc`), so
/// an allowance raised, lowered or spent without an `Approval` log is seen
/// for those pairs. Insert it under [`allowances_key`] of the owner. The
/// development simulator produces the same item from its state
/// (`EvmEvidenceQuery::allowances`).
///
/// Limits: a pair is found only through a log. An allowance granted to a
/// spender no `Approval`, `Permit` or `Lockdown` log ever named (a token
/// that sets allowances without emitting `Approval`, such as a
/// non-conforming ERC-20, a storage write by privileged token code, or an
/// EIP-2612 `permit` on a token that omits the log) cannot be enumerated
/// from a node, which offers no way to list a mapping's keys. Operator
/// approvals (`ApprovalForAll`) are an ERC-721/1155 concept and do not
/// apply to the fungible assets this adapter moves.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowanceInventory {
    /// Account the inventory covers; must equal the key's owner.
    pub owner: Bytes,
    /// Indexed block height; must be at least the evidence state height.
    pub as_of_height: u64,
    /// Hash of that block (32 bytes); at the evidence height it must equal the
    /// evidence block hash.
    pub as_of_hash: Bytes,
    /// Outstanding allowances, strictly sorted by `(token, spender, permit2)`; the adapter
    /// signs only when this is empty.
    pub entries: Vec<AllowanceEntry>,
}

/// Key of the [`AllowanceInventory`] of `owner`.
pub fn allowances_key(owner: &Address) -> String {
    format!("allowances:{}", hex::encode(owner))
}

/// Read and shape-check the [`AllowanceInventory`] of `owner`.
///
/// `StaleEvidence` when the item is missing, not canonical, names another
/// owner, has a hash that is not 32 bytes, or has entries that are not
/// strictly sorted, not 20/20/32 bytes, or zero.
pub fn get_allowance_inventory(ev: &EvidenceBundle, owner: &Address) -> OicResult<AllowanceInventory> {
    let key = allowances_key(owner);
    let raw = get_item(ev, &key)?;
    let inv: AllowanceInventory = oic_canonical_encoding::from_canonical_bytes(raw)
        .map_err(|e| OicError::stale_evidence(format!("evidence item `{key}` is not a canonical AllowanceInventory: {}", e.detail)))?;
    let bad = |what: &str| OicError::stale_evidence(format!("evidence item `{key}`: {what}"));
    if inv.owner.as_slice() != owner {
        return Err(bad("owner differs from the key"));
    }
    if inv.as_of_hash.len() != 32 {
        return Err(bad("as_of_hash must be 32 bytes"));
    }
    for e in &inv.entries {
        if e.token.len() != 20 || e.spender.len() != 20 || e.amount.len() != 32 || e.amount.0.iter().all(|b| *b == 0) {
            return Err(bad("entries must be 20-byte token, 20-byte spender and a non-zero 32-byte amount"));
        }
    }
    if inv.entries.windows(2).any(|w| (&w[0].token, &w[0].spender, w[0].permit2) >= (&w[1].token, &w[1].spender, w[1].permit2)) {
        return Err(bad("entries must be strictly sorted by (token, spender, permit2)"));
    }
    Ok(inv)
}

/// keccak256 of empty code: an account with this code hash has no code.
pub const EMPTY_CODE_HASH: [u8; 32] = [
    0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7, 0x03, 0xc0, 0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82,
    0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85, 0xa4, 0x70,
];

/// Key `nonce:<sender hex>` of the sender's next nonce (8 bytes big-endian);
/// read it with [`get_u64`].
pub fn nonce_key(sender: &Address) -> String {
    format!("nonce:{}", hex::encode(sender))
}

/// Key `code:<address hex>` of the account's 32-byte code hash; the sender
/// must have [`EMPTY_CODE_HASH`].
pub fn code_key(contract: &Address) -> String {
    format!("code:{}", hex::encode(contract))
}

/// Key of the runtime code of `contract`; see [`minimal_proxy_target`].
pub fn code_bytes_key(contract: &Address) -> String {
    format!("code_bytes:{}", hex::encode(contract))
}

/// Key of one storage word of `contract`, such as
/// `storage_key(&token, &EIP1967_IMPLEMENTATION_SLOT)`. Read it back with
/// [`get_hash`]; an absent item is missing evidence, not a zero word.
pub fn storage_key(contract: &Address, slot: &[u8; 32]) -> String {
    format!("storage:{}:{}", hex::encode(contract), hex::encode(slot))
}

/// Key `tx:<tx hash hex>` of a [`TxObservation`]; read it with
/// [`get_tx_observation`].
pub fn tx_key(hash: &[u8; 32]) -> String {
    format!("tx:{}", hex::encode(hash))
}

/// Key `signed_tx:<candidate_id>:<revision>` of the signed bytes of a
/// possibly issued candidate; `prove_invalidation` needs one per candidate.
pub fn signed_tx_key(candidate_id: &str, revision: u32) -> String {
    format!("signed_tx:{candidate_id}:{revision}")
}

/// Gas used by one call at the evidence block, as `eth_estimateGas` reports
/// it, bound to the exact call so the adapter can check it describes the
/// transaction being built (RFC 0001 §9.2 "Estimate gas using evidence").
///
/// How to use it: a source runs the estimate for `(from, to, value, data)`
/// of the transfer and inserts the result under [`KEY_GAS_ESTIMATE`]. The
/// adapter refuses a candidate whose call differs from the estimated one,
/// whose gas limit is below `gas`, or whose gas limit exceeds
/// `crate::gas_limit_for_estimate(gas)`. A call that reverts during
/// estimation has no estimate, and the source omits the item. Test:
/// `gas_limit_is_bound_to_the_estimated_call` in `tests/adapter.rs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GasEstimate {
    /// Sender of the estimated call.
    pub from: Bytes,
    /// Target of the estimated call.
    pub to: Bytes,
    /// Wei sent with the estimated call.
    pub value: Amount,
    /// Calldata of the estimated call.
    pub data: Bytes,
    /// Gas the node estimated; at least the intrinsic 21,000.
    pub gas: u64,
}

/// OP Stack fee parameters read from the `GasPriceOracle` predeploy at the
/// evidence block: the L1 data-fee inputs (`l1BaseFee()`, `baseFeeScalar()`,
/// `blobBaseFee()`, `blobBaseFeeScalar()`) and the operator fee the oracle
/// reports for a gas amount (`getOperatorFee(operator_fee_gas)`).
///
/// Required under [`KEY_L1_FEE_PARAMS`] when the profile's network binding
/// uses `EvmFeeModel::OpStack`. The adapter derives the worst-case L1 data
/// fee with `crate::l1_data_fee_cap` and the worst-case operator fee with
/// `crate::operator_fee_cap`.
///
/// How to fill the operator fee: set `operator_fee_gas` to the gas limit the
/// transaction will carry (for an adapter-built transfer,
/// `crate::gas_limit_for_estimate(estimate)`) and `operator_fee` to the
/// oracle's `getOperatorFee(operator_fee_gas)`. Asking the oracle keeps the
/// formula with the chain: Isthmus charges `constant + gas * scalar / 1e6`,
/// Jovian `constant + gas * scalar * 100`, and both charge the worst case on
/// the gas limit. An oracle without `getOperatorFee` (before Isthmus) has
/// no such method; the live client then fails instead of reporting zero.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct L1FeeParams {
    /// `GasPriceOracle.l1BaseFee()`.
    pub l1_base_fee: Amount,
    /// `GasPriceOracle.baseFeeScalar()`.
    pub base_fee_scalar: u32,
    /// `GasPriceOracle.blobBaseFee()`.
    pub blob_base_fee: Amount,
    /// `GasPriceOracle.blobBaseFeeScalar()`.
    pub blob_base_fee_scalar: u32,
    /// Gas amount `operator_fee` was computed for; must be at least the
    /// transaction's gas limit.
    pub operator_fee_gas: u64,
    /// `GasPriceOracle.getOperatorFee(operator_fee_gas)` at the evidence block.
    pub operator_fee: Amount,
}

/// The OP Stack node's `safe` and `finalized` L2 heads at the time the
/// evidence was read, for reporting L2 inclusion and L1 settlement as
/// separate facts (RFC 0001 §9.4).
///
/// `safe` is the newest L2 block derived from batch data already included on
/// L1; `finalized` is the newest L2 block derived from L1 blocks that are
/// themselves finalized. Read them with `eth_getBlockByNumber("safe")` and
/// `("finalized")` and insert under [`KEY_L2_SAFETY_HEADS`]; see
/// `crate::l2_settlement`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct L2SafetyHeads {
    /// Height of the node's `safe` L2 head.
    pub safe_height: u64,
    /// Hash of that block (32 bytes).
    pub safe_hash: Bytes,
    /// Height of the node's `finalized` L2 head; never above `safe_height`.
    pub finalized_height: u64,
    /// Hash of that block (32 bytes).
    pub finalized_hash: Bytes,
}

/// Receipt-level observation of one transaction hash at the evidence block.
///
///
/// Insert it under [`tx_key`] of the transaction hash. `observe` maps it to
/// `Submitted`, `Included` or `Finalized`; `prove_invalidation` reads
/// `nonce_consumed_by`. Test: `observe_maps_lifecycle`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxObservation {
    /// Whether the transaction is in a block on the canonical chain.
    pub included: bool,
    /// Inclusion height; must not exceed the evidence state height.
    pub block_height: u64,
    /// Inclusion block hash (32 bytes when `included`).
    pub block_hash: Bytes,
    /// Receipt status; a reverted transaction is still included and still pays
    /// its fee.
    pub success: bool,
    /// Receipt `gasUsed`.
    pub gas_used: u64,
    /// Receipt `effectiveGasPrice`.
    pub effective_gas_price: Amount,
    /// L1 data fee charged on an OP Stack chain (receipt `l1Fee`); zero on L1.
    pub l1_fee: Amount,
    /// OP Stack operator fee charged (Isthmus and later): the oracle's
    /// `getOperatorFee(gas_used)` at the inclusion block; zero on L1 and
    /// whenever the receipt reports no operator fee parameters.
    pub operator_fee: Amount,
    /// Blocks on the canonical chain from the inclusion block to the evidence head, inclusive.
    pub confirmations: u64,
    /// When `included == false`: hash of the *other* transaction that consumed this sender/nonce.
    pub nonce_consumed_by: Option<Bytes>,
}

/// Raw bytes of evidence item `key`; `StaleEvidence` when it is missing.
pub fn get_item<'a>(ev: &'a EvidenceBundle, key: &str) -> OicResult<&'a [u8]> {
    ev.items
        .get(key)
        .map(|b| b.as_slice())
        .ok_or_else(|| OicError::stale_evidence(format!("required evidence item `{key}` is missing")))
}

fn fixed<const N: usize>(ev: &EvidenceBundle, key: &str) -> OicResult<[u8; N]> {
    get_item(ev, key)?
        .try_into()
        .map_err(|_| OicError::stale_evidence(format!("evidence item `{key}` must be {N} bytes")))
}

/// Item `key` as an 8-byte big-endian `u64`; `StaleEvidence` when missing or
/// not 8 bytes.
pub fn get_u64(ev: &EvidenceBundle, key: &str) -> OicResult<u64> {
    Ok(u64::from_be_bytes(fixed::<8>(ev, key)?))
}

/// Item `key` as a 16-byte big-endian `u128`; `StaleEvidence` when missing or
/// not 16 bytes.
pub fn get_u128(ev: &EvidenceBundle, key: &str) -> OicResult<u128> {
    Ok(u128::from_be_bytes(fixed::<16>(ev, key)?))
}

/// Item `key` as 32 bytes; `StaleEvidence` when missing or not 32 bytes.
pub fn get_hash(ev: &EvidenceBundle, key: &str) -> OicResult<[u8; 32]> {
    fixed::<32>(ev, key)
}

/// Read the [`GasEstimate`]; `StaleEvidence` when missing or not canonical.
pub fn get_gas_estimate(ev: &EvidenceBundle) -> OicResult<GasEstimate> {
    let raw = get_item(ev, KEY_GAS_ESTIMATE)?;
    oic_canonical_encoding::from_canonical_bytes(raw)
        .map_err(|e| OicError::stale_evidence(format!("evidence item `{KEY_GAS_ESTIMATE}` is not a canonical GasEstimate: {}", e.detail)))
}

/// Read the [`L2SafetyHeads`]; `StaleEvidence` when missing, not canonical,
/// or a hash is not 32 bytes.
pub fn get_l2_safety_heads(ev: &EvidenceBundle) -> OicResult<L2SafetyHeads> {
    let raw = get_item(ev, KEY_L2_SAFETY_HEADS)?;
    let h: L2SafetyHeads = oic_canonical_encoding::from_canonical_bytes(raw)
        .map_err(|e| OicError::stale_evidence(format!("evidence item `{KEY_L2_SAFETY_HEADS}` is not canonical L2SafetyHeads: {}", e.detail)))?;
    if h.safe_hash.len() != 32 || h.finalized_hash.len() != 32 {
        return Err(OicError::stale_evidence(format!("evidence item `{KEY_L2_SAFETY_HEADS}` hashes must be 32 bytes")));
    }
    Ok(h)
}

/// Read the [`L1FeeParams`]; `StaleEvidence` when missing or not canonical.
pub fn get_l1_fee_params(ev: &EvidenceBundle) -> OicResult<L1FeeParams> {
    let raw = get_item(ev, KEY_L1_FEE_PARAMS)?;
    oic_canonical_encoding::from_canonical_bytes(raw)
        .map_err(|e| OicError::stale_evidence(format!("evidence item `{KEY_L1_FEE_PARAMS}` is not canonical L1FeeParams: {}", e.detail)))
}

/// Read the [`TxObservation`] of `hash`; `StaleEvidence` when it is missing,
/// not canonical, or has a block hash or `nonce_consumed_by` that is not 32
/// bytes.
pub fn get_tx_observation(ev: &EvidenceBundle, hash: &[u8; 32]) -> OicResult<TxObservation> {
    let key = tx_key(hash);
    let raw = get_item(ev, &key)?;
    let obs: TxObservation = oic_canonical_encoding::from_canonical_bytes(raw)
        .map_err(|e| OicError::stale_evidence(format!("evidence item `{key}` is not a canonical TxObservation: {}", e.detail)))?;
    if obs.included && obs.block_hash.len() != 32 {
        return Err(OicError::stale_evidence(format!("evidence item `{key}` block_hash must be 32 bytes")));
    }
    if let Some(other) = &obs.nonce_consumed_by {
        if other.len() != 32 {
            return Err(OicError::stale_evidence(format!("evidence item `{key}` nonce_consumed_by must be 32 bytes")));
        }
    }
    Ok(obs)
}
