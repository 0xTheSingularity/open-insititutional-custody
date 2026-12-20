//! Exact spot swap on Raydium (O04.06, 0xTheSingularity/uvm#2462).
//!
//! A program identifier cannot constrain a swap's economics. A
//! [`SpotSwapExpectation`], derived from the signed order, names the pool
//! type, pool, vaults, mints, the owner's two token accounts, the exact
//! input, the output floor and a deadline. [`verify_spot_swap`] accepts a
//! message whose only action is one exact-input swap matching it. Any other
//! instruction is refused: an appended transfer, a `SyncNative`, or a
//! `CloseAccount` that would unwrap SOL the order did not ask to unwrap.
//! Wrapped SOL stays a token balance, distinct from native SOL.
//!
//! Every Raydium pool type is supported (decision D42), each with its own
//! instruction and account layout:
//!
//! | [`RaydiumPoolKind`] | instruction | layout source |
//! |---|---|---|
//! | `Clmm` | `swap_v2`, zero price limit (full fill or fail) | `raydium-clmm` `swap_v2.rs` (`SwapSingleV2`) |
//! | `Cpmm` | `swap_base_input` | `raydium-cp-swap` `swap_base_input.rs` (`Swap`) |
//! | `AmmV4` | `SwapBaseInV2` (tag 16, order book disabled) | `raydium-amm` `instruction.rs` |
//!
//! AMM v4's older `SwapBaseIn` (tag 9) also touches an OpenBook market whose
//! accounts the pool evidence does not cover, so it is refused. Exact-output
//! swaps of every type are refused.
//!
//! Pool state comes from a rooted [`RaydiumPoolEvidence`] item read at the
//! bundle's own slot; an item from another slot is mixed-root evidence and
//! is refused, and so is a pool of another type than expected. Vault
//! authorities (CPMM, AMM v4) are derived independently. The input account
//! must hold at least the exact input. [`reconcile_swap`] checks token
//! deltas after execution.

use super::signers::{check_signer_roles, SignerPlan, SignerPolicy, SignerRole};
use super::{account_at, anchor_discriminator, parse, program_of, split_envelope, Envelope, Limits, Parsed};
use crate::address::{find_program_address, to_base58, Pubkey, MEMO_V2_PROGRAM_ID, TOKEN_2022_PROGRAM_ID, TOKEN_PROGRAM_ID};
use crate::evidence::*;
use crate::message::CompiledInstruction;
use oic_domain_types::{Bytes, EvidenceBundle, OicError, OicResult};
use serde::{Deserialize, Serialize};

/// `CAMMCzo5YL8w4VFF8KVHrK22GGUsp5VTaW7grrKgrWqK`, Raydium concentrated
/// liquidity.
pub const RAYDIUM_CLMM_PROGRAM_ID: Pubkey = [
    165, 213, 202, 158, 4, 207, 93, 181, 144, 183, 20, 186, 47, 227, 44, 177, 89, 19, 63, 193, 193, 146, 183, 34, 87, 253, 7, 211, 156, 176, 64, 30,
];
/// `CPMMoo8L3F4NbTegBCKVNunggL7H1ZpdTHKxQB5qKP1C`, Raydium constant product.
pub const RAYDIUM_CPMM_PROGRAM_ID: Pubkey = [
    169, 42, 90, 139, 79, 41, 89, 82, 132, 37, 80, 170, 147, 253, 91, 149, 181, 172, 230, 168, 235, 146, 12, 147, 148, 46, 67, 105, 12, 32, 236, 115,
];
/// `675kPX9MHTjS2zt1qfr1NYHuzeLXfQM9H24wFSUt1Mp8`, Raydium AMM v4.
pub const RAYDIUM_AMM_V4_PROGRAM_ID: Pubkey = [
    75, 217, 73, 196, 54, 2, 195, 63, 32, 119, 144, 237, 22, 163, 82, 76, 161, 185, 151, 92, 241, 33, 162, 169, 12, 255, 236, 125, 248, 182, 138, 205,
];
/// `So11111111111111111111111111111111111111112`, the wrapped SOL mint.
pub const NATIVE_MINT: Pubkey = [
    6, 155, 136, 87, 254, 171, 129, 132, 251, 104, 127, 99, 70, 24, 192, 53, 218, 196, 57, 220, 26, 235, 59, 85, 152, 160, 240, 0, 0, 0, 0, 1,
];
/// Seed of the CPMM vault authority (`GpMZbSM2GgvTKHJirzeGfMFoaZ8UR2X7F4v8vHTvxFbL` on mainnet).
pub const CPMM_AUTH_SEED: &[u8] = b"vault_and_lp_mint_auth_seed";
/// Seed of the AMM v4 vault authority (`5Q544fKrFoe6tsEbD7S8EmxGTJYAKtTVhAW5Q5pge4j1` on mainnet).
pub const AMM_V4_AUTH_SEED: &[u8] = b"amm authority";
/// AMM v4 `SwapBaseInV2` instruction tag.
pub const AMM_V4_SWAP_BASE_IN_V2: u8 = 16;
/// Most CLMM tick array accounts after the named accounts.
pub const CLMM_MAX_TICK_ARRAYS: usize = 4;

/// A Raydium pool type. Each has its own program, instruction and layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum RaydiumPoolKind {
    /// Concentrated liquidity, `swap_v2`.
    Clmm,
    /// Constant product (CP-Swap), `swap_base_input`.
    Cpmm,
    /// Legacy AMM v4, `SwapBaseInV2`.
    AmmV4,
}

impl RaydiumPoolKind {
    /// Every supported pool type.
    pub const ALL: [RaydiumPoolKind; 3] = [RaydiumPoolKind::Clmm, RaydiumPoolKind::Cpmm, RaydiumPoolKind::AmmV4];

    /// The pool type's program.
    pub fn program_id(self) -> Pubkey {
        match self {
            RaydiumPoolKind::Clmm => RAYDIUM_CLMM_PROGRAM_ID,
            RaydiumPoolKind::Cpmm => RAYDIUM_CPMM_PROGRAM_ID,
            RaydiumPoolKind::AmmV4 => RAYDIUM_AMM_V4_PROGRAM_ID,
        }
    }

    /// Venue and instruction recorded with the decoded action.
    pub fn version(self) -> &'static str {
        match self {
            RaydiumPoolKind::Clmm => "raydium-clmm/swap_v2",
            RaydiumPoolKind::Cpmm => "raydium-cpmm/swap_base_input",
            RaydiumPoolKind::AmmV4 => "raydium-amm-v4/swap_base_in_v2",
        }
    }

    /// The vault authority the swap names, derived from the program; CLMM
    /// names none (its pool account owns the vaults).
    pub fn vault_authority(self) -> OicResult<Option<Pubkey>> {
        let seed = match self {
            RaydiumPoolKind::Clmm => return Ok(None),
            RaydiumPoolKind::Cpmm => CPMM_AUTH_SEED,
            RaydiumPoolKind::AmmV4 => AMM_V4_AUTH_SEED,
        };
        Ok(Some(find_program_address(&[seed], &self.program_id())?.0))
    }
}

/// Key `raydium_pool:<pool base58>` of a [`RaydiumPoolEvidence`].
pub fn raydium_pool_key(pool: &Pubkey) -> String {
    format!("raydium_pool:{}", to_base58(pool))
}

/// A Raydium pool as read from the chain, with the slot it was read at.
/// Mint 0 and vault 0 are CLMM/CPMM token 0 and AMM v4's coin side.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RaydiumPoolEvidence {
    /// Pool type, from the account's owner program.
    pub kind: RaydiumPoolKind,
    /// Config account (CLMM, CPMM); `None` for AMM v4.
    pub amm_config: Option<Bytes>,
    pub token_mint_0: Bytes,
    pub token_mint_1: Bytes,
    pub token_vault_0: Bytes,
    pub token_vault_1: Bytes,
    /// Observation account (CLMM, CPMM); `None` for AMM v4.
    pub observation: Option<Bytes>,
    /// Slot of the read; must equal the bundle's slot.
    pub slot: u64,
}

/// The one swap a signed order allows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpotSwapExpectation {
    /// Pool type of `pool`.
    pub kind: RaydiumPoolKind,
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
    /// CLMM tick arrays; empty for other pool types.
    pub tick_arrays: Vec<Pubkey>,
    pub envelope: Envelope,
    pub signers: SignerPlan,
}

/// Verify a swap message against `exp`. The signer policy must name the
/// owner as [`SignerRole::FundedOwner`].
///
/// Errors: `UnsupportedCapability` for any other instruction (transfer,
/// unwrap, second swap, AMM v4 order-book swap); `UnverifiableTransaction`
/// for a changed program, pool type, pool, vault, mint, authority, account,
/// input, an exact-output swap or a floor below the signed floor;
/// `StaleEvidence` for a passed deadline or mixed-root pool evidence;
/// `BudgetExceeded` when the input account cannot cover the exact input.
pub fn verify_spot_swap(
    bytes: &[u8],
    exp: &SpotSwapExpectation,
    policy: &SignerPolicy,
    limits: &Limits,
    evidence: &EvidenceBundle,
) -> OicResult<VerifiedSwap> {
    super::require_rooted(evidence)?;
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
    if program_of(msg, ix)? != exp.kind.program_id() {
        return Err(OicError::unsupported("the action does not invoke the expected Raydium pool program"));
    }

    let (amount, threshold) = decode_swap_data(exp.kind, &ix.data)?;
    if amount != exp.exact_input {
        return Err(OicError::unverifiable(format!("swap input {amount} differs from the authorized {}", exp.exact_input)));
    }
    if threshold < exp.minimum_output {
        return Err(OicError::unverifiable(format!("swap floor {threshold} is below the signed floor {}", exp.minimum_output)));
    }

    let pool = canonical_item::<RaydiumPoolEvidence>(evidence, &raydium_pool_key(&exp.pool))?;
    if pool.kind != exp.kind {
        return Err(OicError::unverifiable(format!("pool evidence is a {:?} pool, not {:?}", pool.kind, exp.kind)));
    }
    if pool.slot != evidence.state.height {
        return Err(OicError::stale_evidence("pool evidence is from another slot than the bundle (mixed-root evidence)"));
    }
    let vaults = [(&pool.token_mint_0, &pool.token_vault_0), (&pool.token_mint_1, &pool.token_vault_1)];
    let side = |mint: &Pubkey, vault: &Pubkey| vaults.iter().any(|(m, v)| m.as_slice() == mint && v.as_slice() == vault);
    if exp.input_mint == exp.output_mint || !side(&exp.input_mint, &exp.input_vault) || !side(&exp.output_mint, &exp.output_vault) {
        return Err(OicError::unverifiable("expected vaults and mints are not the pool's two sides"));
    }

    let tick_arrays = match exp.kind {
        RaydiumPoolKind::Clmm => check_clmm_accounts(&p, ix, exp, &pool)?,
        RaydiumPoolKind::Cpmm => check_cpmm_accounts(&p, ix, exp, &pool)?,
        RaydiumPoolKind::AmmV4 => check_amm_v4_accounts(&p, ix, exp, &pool)?,
    };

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
    Ok(VerifiedSwap { venue_version: exp.kind.version(), exact_input: amount, minimum_output: threshold, tick_arrays, envelope, signers })
}

fn le_u64(b: &[u8]) -> u64 {
    let mut v = [0u8; 8];
    v.copy_from_slice(&b[..8]);
    u64::from_le_bytes(v)
}

/// `(exact input, output floor)` of one exact-input swap instruction.
pub fn decode_swap_data(kind: RaydiumPoolKind, data: &[u8]) -> OicResult<(u64, u64)> {
    let malformed = || OicError::unverifiable(format!("venue instruction is not a well-formed {}", kind.version()));
    match kind {
        // discriminator || amount || threshold || sqrt price limit u128 || is_base_input bool
        RaydiumPoolKind::Clmm => {
            let body = data.strip_prefix(&anchor_discriminator("swap_v2")[..]).filter(|b| b.len() == 33).ok_or_else(malformed)?;
            if body[16..32].iter().any(|b| *b != 0) {
                return Err(OicError::unverifiable("a price limit would allow a partial fill; only a zero limit (full fill or fail) is accepted"));
            }
            if body[32] != 1 {
                return Err(OicError::unverifiable("only exact-input swaps (is_base_input) are accepted"));
            }
            Ok((le_u64(&body[0..8]), le_u64(&body[8..16])))
        }
        // discriminator || amount_in || minimum_amount_out; swap_base_output
        // has another discriminator and fails as malformed.
        RaydiumPoolKind::Cpmm => {
            let body = data.strip_prefix(&anchor_discriminator("swap_base_input")[..]).filter(|b| b.len() == 16).ok_or_else(malformed)?;
            Ok((le_u64(&body[0..8]), le_u64(&body[8..16])))
        }
        // tag || amount_in || minimum_amount_out
        RaydiumPoolKind::AmmV4 => match data.split_first() {
            Some((&AMM_V4_SWAP_BASE_IN_V2, body)) if body.len() == 16 => Ok((le_u64(&body[0..8]), le_u64(&body[8..16]))),
            Some((9, _)) => Err(OicError::unsupported("AMM v4 SwapBaseIn routes through an OpenBook market; only SwapBaseInV2 is accepted")),
            Some((11 | 17, _)) => Err(OicError::unverifiable("only exact-input swaps (SwapBaseInV2) are accepted")),
            _ => Err(malformed()),
        },
    }
}

fn check_accounts(p: &Parsed, ix: &CompiledInstruction, expected: &[(usize, &str, bool, Pubkey)]) -> OicResult<()> {
    for (pos, name, writable, want) in expected {
        if account_at(p, ix, *pos, name, false, *writable)? != *want {
            return Err(OicError::unverifiable(format!("swap account `{name}` is not the expected account")));
        }
    }
    Ok(())
}

/// The owner at `pos` signs. Its writability follows from also paying fees,
/// so it is not checked here.
fn check_owner(p: &Parsed, ix: &CompiledInstruction, pos: usize, owner: &Pubkey) -> OicResult<()> {
    let idx = usize::from(ix.accounts[pos]);
    if p.msg.account_keys.get(idx) != Some(owner) || !p.msg.is_signer(idx) {
        return Err(OicError::unverifiable("swap owner is not the expected owner, or does not sign"));
    }
    Ok(())
}

fn evidence_key(b: &Option<Bytes>, what: &str) -> OicResult<Pubkey> {
    key(b.as_ref().ok_or_else(|| OicError::stale_evidence(format!("pool evidence has no {what}")))?)
}

fn authority(kind: RaydiumPoolKind) -> OicResult<Pubkey> {
    kind.vault_authority()?.ok_or_else(|| OicError::internal("pool type has no vault authority"))
}

fn check_clmm_accounts(p: &Parsed, ix: &CompiledInstruction, exp: &SpotSwapExpectation, pool: &RaydiumPoolEvidence) -> OicResult<Vec<Pubkey>> {
    const NAMED: usize = 13;
    let n = ix.accounts.len();
    if !(NAMED + 1..=NAMED + CLMM_MAX_TICK_ARRAYS).contains(&n) {
        return Err(OicError::unverifiable(format!("swap names {n} accounts; expected {NAMED} and 1..={CLMM_MAX_TICK_ARRAYS} tick arrays")));
    }
    check_accounts(p, ix, &[
        (1, "amm_config", false, evidence_key(&pool.amm_config, "amm_config")?),
        (2, "pool_state", true, exp.pool),
        (3, "input_token_account", true, exp.input_token_account),
        (4, "output_token_account", true, exp.output_token_account),
        (5, "input_vault", true, exp.input_vault),
        (6, "output_vault", true, exp.output_vault),
        (7, "observation_state", true, evidence_key(&pool.observation, "observation")?),
        (8, "token_program", false, TOKEN_PROGRAM_ID),
        (9, "token_program_2022", false, TOKEN_2022_PROGRAM_ID),
        (10, "memo_program", false, MEMO_V2_PROGRAM_ID),
        (11, "input_vault_mint", false, exp.input_mint),
        (12, "output_vault_mint", false, exp.output_mint),
    ])?;
    check_owner(p, ix, 0, &exp.owner)?;
    let named = &ix.accounts[..NAMED];
    let mut tick_arrays = Vec::new();
    for pos in NAMED..n {
        if named.contains(&ix.accounts[pos]) {
            return Err(OicError::unverifiable("a tick array slot repeats a named swap account"));
        }
        tick_arrays.push(account_at(p, ix, pos, "tick_array", false, true)?);
    }
    Ok(tick_arrays)
}

fn check_cpmm_accounts(p: &Parsed, ix: &CompiledInstruction, exp: &SpotSwapExpectation, pool: &RaydiumPoolEvidence) -> OicResult<Vec<Pubkey>> {
    if ix.accounts.len() != 13 {
        return Err(OicError::unverifiable(format!("CPMM swap must name exactly 13 accounts, found {}", ix.accounts.len())));
    }
    check_accounts(p, ix, &[
        (1, "authority", false, authority(RaydiumPoolKind::Cpmm)?),
        (2, "amm_config", false, evidence_key(&pool.amm_config, "amm_config")?),
        (3, "pool_state", true, exp.pool),
        (4, "input_token_account", true, exp.input_token_account),
        (5, "output_token_account", true, exp.output_token_account),
        (6, "input_vault", true, exp.input_vault),
        (7, "output_vault", true, exp.output_vault),
        // Token-2022 mints are not onboarded: both programs are SPL Token.
        (8, "input_token_program", false, TOKEN_PROGRAM_ID),
        (9, "output_token_program", false, TOKEN_PROGRAM_ID),
        (10, "input_token_mint", false, exp.input_mint),
        (11, "output_token_mint", false, exp.output_mint),
        (12, "observation_state", true, evidence_key(&pool.observation, "observation")?),
    ])?;
    check_owner(p, ix, 0, &exp.owner)?;
    Ok(Vec::new())
}

fn check_amm_v4_accounts(p: &Parsed, ix: &CompiledInstruction, exp: &SpotSwapExpectation, pool: &RaydiumPoolEvidence) -> OicResult<Vec<Pubkey>> {
    if ix.accounts.len() != 8 {
        return Err(OicError::unverifiable(format!("AMM v4 SwapBaseInV2 must name exactly 8 accounts, found {}", ix.accounts.len())));
    }
    check_accounts(p, ix, &[
        (0, "token_program", false, TOKEN_PROGRAM_ID),
        (1, "amm", true, exp.pool),
        (2, "amm_authority", false, authority(RaydiumPoolKind::AmmV4)?),
        (3, "coin_vault", true, key(&pool.token_vault_0)?),
        (4, "pc_vault", true, key(&pool.token_vault_1)?),
        (5, "user_source_token_account", true, exp.input_token_account),
        (6, "user_destination_token_account", true, exp.output_token_account),
    ])?;
    check_owner(p, ix, 7, &exp.owner)?;
    Ok(Vec::new())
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
