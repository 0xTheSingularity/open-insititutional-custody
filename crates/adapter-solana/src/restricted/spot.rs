//! Exact spot swap (O04.06, 0xTheSingularity/uvm#2462).
//!
//! A program identifier cannot constrain a swap's economics. A
//! [`SpotSwapExpectation`], derived from the signed order, names the venue,
//! pool, vaults, mints, the owner's two token accounts, the exact input,
//! the output floor and a deadline. [`verify_spot_swap`] accepts a message
//! whose only action is one exact-input swap matching it. Any other
//! instruction is refused: an appended transfer, a `SyncNative`, or a
//! `CloseAccount` that would unwrap SOL the order did not ask to unwrap.
//! Wrapped SOL stays a token balance, distinct from native SOL.
//!
//! The one venue profile is [`RAYDIUM_CLMM_SWAP_V2`], the fixture the
//! ticket proposes; it needs independent approval before use. Its account
//! order follows `raydium-io/raydium-clmm`
//! `programs/amm/src/instructions/swap_v2.rs` (`SwapSingleV2`).
//!
//! Pool state comes from a rooted [`ClmmPoolEvidence`] item read at the
//! bundle's own slot; an item from another slot is mixed-root evidence and
//! is refused. The input account must hold at least the exact input.
//! [`reconcile_swap`] checks token deltas after execution.

use super::signers::{check_signer_roles, SignerPlan, SignerPolicy, SignerRole};
use super::{account_at, anchor_discriminator, parse, program_of, split_envelope, Envelope, Limits};
use crate::address::{to_base58, Pubkey, MEMO_V2_PROGRAM_ID, TOKEN_2022_PROGRAM_ID, TOKEN_PROGRAM_ID};
use crate::evidence::*;
use oic_domain_types::{Bytes, EvidenceBundle, OicError, OicResult};
use serde::{Deserialize, Serialize};

/// `CAMMCzo5YL8w4VFF8KVHrK22GGUsp5VTaW7grrKgrWqK`, Raydium concentrated
/// liquidity.
pub const RAYDIUM_CLMM_PROGRAM_ID: Pubkey = [
    165, 213, 202, 158, 4, 207, 93, 181, 144, 183, 20, 186, 47, 227, 44, 177, 89, 19, 63, 193, 193, 146, 183, 34, 87, 253, 7, 211, 156, 176, 64, 30,
];
/// `So11111111111111111111111111111111111111112`, the wrapped SOL mint.
pub const NATIVE_MINT: Pubkey = [
    6, 155, 136, 87, 254, 171, 129, 132, 251, 104, 127, 99, 70, 24, 192, 53, 218, 196, 57, 220, 26, 235, 59, 85, 152, 160, 240, 0, 0, 0, 0, 1,
];

/// An approved venue version: program, instruction and named accounts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpotVenue {
    /// Name and version recorded with the decoded action.
    pub version: &'static str,
    /// Venue program.
    pub program_id: Pubkey,
    /// Anchor discriminator of the swap instruction.
    pub instruction: &'static str,
    /// Accounts before the tick arrays.
    pub named_accounts: usize,
    /// Most tick array accounts after them.
    pub max_tick_arrays: usize,
}

/// Raydium CLMM `swap_v2`, the fixture venue. Pending independent approval.
pub const RAYDIUM_CLMM_SWAP_V2: SpotVenue =
    SpotVenue { version: "raydium-clmm/swap_v2", program_id: RAYDIUM_CLMM_PROGRAM_ID, instruction: "swap_v2", named_accounts: 13, max_tick_arrays: 4 };

/// Key `clmm_pool:<pool base58>` of a [`ClmmPoolEvidence`].
pub fn clmm_pool_key(pool: &Pubkey) -> String {
    format!("clmm_pool:{}", to_base58(pool))
}

/// A CLMM pool as read from the chain, with the slot it was read at.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClmmPoolEvidence {
    pub amm_config: Bytes,
    pub token_mint_0: Bytes,
    pub token_mint_1: Bytes,
    pub token_vault_0: Bytes,
    pub token_vault_1: Bytes,
    pub observation: Bytes,
    /// Slot of the read; must equal the bundle's slot.
    pub slot: u64,
}

/// The one swap a signed order allows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpotSwapExpectation {
    pub venue: SpotVenue,
    /// Wallet that owns both token accounts and signs the swap.
    pub owner: Pubkey,
    pub pool: Pubkey,
    pub input_mint: Pubkey,
    pub output_mint: Pubkey,
    pub input_vault: Pubkey,
    pub output_vault: Pubkey,
    /// Owner's account spent from.
    pub input_token_account: Pubkey,
    /// Owner's account credited: the order's destination.
    pub output_token_account: Pubkey,
    /// Exactly this much input is spent: the authorized proceeds.
    pub exact_input: u64,
    /// The signed output floor.
    pub minimum_output: u64,
    /// Last block height at which the quote may be signed.
    pub deadline_block_height: u64,
}

/// The decoded swap of a verified message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedSwap {
    pub venue_version: &'static str,
    pub exact_input: u64,
    pub minimum_output: u64,
    pub tick_arrays: Vec<Pubkey>,
    pub envelope: Envelope,
    pub signers: SignerPlan,
}

/// Verify a swap message against `exp`. The signer policy must name the
/// owner as [`SignerRole::FundedOwner`].
///
/// Errors: `UnsupportedCapability` for any other instruction (transfer,
/// unwrap, second swap); `UnverifiableTransaction` for a changed venue,
/// pool, vault, mint, account, input or a floor below the signed floor;
/// `StaleEvidence` for a passed deadline or mixed-root pool evidence;
/// `BudgetExceeded` when the input account cannot cover the exact input.
pub fn verify_spot_swap(
    bytes: &[u8],
    exp: &SpotSwapExpectation,
    policy: &SignerPolicy,
    limits: &Limits,
    evidence: &EvidenceBundle,
) -> OicResult<VerifiedSwap> {
    let p = parse(bytes, evidence)?;
    let msg = &p.msg;
    let envelope = split_envelope(&p, limits)?;
    let signers = check_signer_roles(msg, bytes, policy)?;
    if policy.key(SignerRole::FundedOwner) != Some(exp.owner) {
        return Err(OicError::invalid_request("signer policy does not name the swap owner as FundedOwner"));
    }
    for &j in &envelope.body {
        let other = &msg.instructions[j];
        // SPL Token CloseAccount (9) and SyncNative (17) unwrap or rewrap SOL.
        if program_of(msg, other)? == TOKEN_PROGRAM_ID && matches!(other.data.first(), Some(9 | 17)) {
            return Err(OicError::unsupported("an unrequested wrap or unwrap of SOL (CloseAccount or SyncNative) is not allowed"));
        }
    }
    let [i] = envelope.body[..] else {
        return Err(OicError::unsupported("a swap message must contain exactly one action: the swap"));
    };
    let ix = &msg.instructions[i];
    if program_of(msg, ix)? != exp.venue.program_id {
        return Err(OicError::unsupported("the action does not invoke the approved venue"));
    }

    // Data: discriminator || amount u64 || threshold u64 || sqrt price limit u128 || is_base_input bool.
    let data = ix.data.as_slice();
    let body = data
        .strip_prefix(&anchor_discriminator(exp.venue.instruction)[..])
        .filter(|b| b.len() == 33)
        .ok_or_else(|| OicError::unverifiable(format!("venue instruction is not a well-formed {}", exp.venue.version)))?;
    let amount = u64::from_le_bytes(body[0..8].try_into().map_err(|_| OicError::internal("8 bytes"))?);
    let threshold = u64::from_le_bytes(body[8..16].try_into().map_err(|_| OicError::internal("8 bytes"))?);
    if body[16..32].iter().any(|b| *b != 0) {
        return Err(OicError::unverifiable("a price limit would allow a partial fill; only a zero limit (full fill or fail) is accepted"));
    }
    if body[32] != 1 {
        return Err(OicError::unverifiable("only exact-input swaps (is_base_input) are accepted"));
    }
    if amount != exp.exact_input {
        return Err(OicError::unverifiable(format!("swap input {amount} differs from the authorized {}", exp.exact_input)));
    }
    if threshold < exp.minimum_output {
        return Err(OicError::unverifiable(format!("swap floor {threshold} is below the signed floor {}", exp.minimum_output)));
    }

    let pool = canonical_item::<ClmmPoolEvidence>(evidence, &clmm_pool_key(&exp.pool))?;
    if pool.slot != evidence.state.height {
        return Err(OicError::stale_evidence("pool evidence is from another slot than the bundle (mixed-root evidence)"));
    }
    let vaults = [(&pool.token_mint_0, &pool.token_vault_0), (&pool.token_mint_1, &pool.token_vault_1)];
    let side = |mint: &Pubkey, vault: &Pubkey| vaults.iter().any(|(m, v)| m.as_slice() == mint && v.as_slice() == vault);
    if exp.input_mint == exp.output_mint || !side(&exp.input_mint, &exp.input_vault) || !side(&exp.output_mint, &exp.output_vault) {
        return Err(OicError::unverifiable("expected vaults and mints are not the pool's two sides"));
    }

    let n = ix.accounts.len();
    if n < exp.venue.named_accounts + 1 || n > exp.venue.named_accounts + exp.venue.max_tick_arrays {
        return Err(OicError::unverifiable(format!("swap names {n} accounts; expected the named accounts and 1..={} tick arrays", exp.venue.max_tick_arrays)));
    }
    for (pos, name, writable, want) in [
        (1, "amm_config", false, key(&pool.amm_config)?),
        (2, "pool_state", true, exp.pool),
        (3, "input_token_account", true, exp.input_token_account),
        (4, "output_token_account", true, exp.output_token_account),
        (5, "input_vault", true, exp.input_vault),
        (6, "output_vault", true, exp.output_vault),
        (7, "observation_state", true, key(&pool.observation)?),
        (8, "token_program", false, TOKEN_PROGRAM_ID),
        (9, "token_program_2022", false, TOKEN_2022_PROGRAM_ID),
        (10, "memo_program", false, MEMO_V2_PROGRAM_ID),
        (11, "input_vault_mint", false, exp.input_mint),
        (12, "output_vault_mint", false, exp.output_mint),
    ] {
        if account_at(&p, ix, pos, name, false, writable)? != want {
            return Err(OicError::unverifiable(format!("swap account `{name}` is not the expected account")));
        }
    }
    let payer_idx = usize::from(ix.accounts[0]);
    if msg.account_keys.get(payer_idx) != Some(&exp.owner) || !msg.is_signer(payer_idx) {
        return Err(OicError::unverifiable("swap payer is not the owner, or does not sign"));
    }
    let named: Vec<u8> = ix.accounts[..exp.venue.named_accounts].to_vec();
    let mut tick_arrays = Vec::new();
    for pos in exp.venue.named_accounts..n {
        if named.contains(&ix.accounts[pos]) {
            return Err(OicError::unverifiable("a tick array slot repeats a named swap account"));
        }
        tick_arrays.push(account_at(&p, ix, pos, "tick_array", false, true)?);
    }

    let height = view_block_height(evidence)?;
    if height > exp.deadline_block_height {
        return Err(OicError::stale_evidence(format!("quote deadline {} passed at block height {height}", exp.deadline_block_height)));
    }
    for (account, mint) in [(&exp.input_token_account, &exp.input_mint), (&exp.output_token_account, &exp.output_mint)] {
        let ta = get_token_account(evidence, account)?;
        if ta.owner.as_slice() != exp.owner || ta.mint.as_slice() != mint || ta.state != TOKEN_ACCOUNT_INITIALIZED {
            return Err(OicError::unverifiable("owner token account evidence does not match the expected owner and mint"));
        }
        if ta.delegate.is_some() {
            return Err(OicError::unverifiable("owner token account has a delegate that could move its balance"));
        }
    }
    if get_token_account(evidence, &exp.input_token_account)?.amount < exp.exact_input {
        return Err(OicError::budget("the input account does not hold the exact input"));
    }
    Ok(VerifiedSwap { venue_version: exp.venue.version, exact_input: amount, minimum_output: threshold, tick_arrays, envelope, signers })
}

fn key(b: &Bytes) -> OicResult<Pubkey> {
    b.as_slice().try_into().map_err(|_| OicError::stale_evidence("pool evidence address must be 32 bytes"))
}

fn canonical_item<T: serde::de::DeserializeOwned>(ev: &EvidenceBundle, k: &str) -> OicResult<T> {
    oic_canonical_encoding::from_canonical_bytes(get_item(ev, k)?).map_err(|e| OicError::stale_evidence(format!("evidence item `{k}` is not canonical: {}", e.detail)))
}

/// Token deltas of an executed swap, from rooted balances before and after.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SwapDeltas {
    pub spent: u64,
    pub received: u64,
}

/// Check executed balances: exactly the exact input left the input account
/// and at least the floor reached the output account.
pub fn reconcile_swap(exp: &SpotSwapExpectation, input_before: u64, input_after: u64, output_before: u64, output_after: u64) -> OicResult<SwapDeltas> {
    let spent = input_before.checked_sub(input_after).ok_or_else(|| OicError::unverifiable("input balance grew"))?;
    let received = output_after.checked_sub(output_before).ok_or_else(|| OicError::unverifiable("output balance shrank"))?;
    if spent != exp.exact_input {
        return Err(OicError::unverifiable(format!("swap spent {spent}, not the exact input {}", exp.exact_input)));
    }
    if received < exp.minimum_output {
        return Err(OicError::unverifiable(format!("swap delivered {received}, below the floor {}", exp.minimum_output)));
    }
    Ok(SwapDeltas { spent, received })
}
