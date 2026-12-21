//! Restricted Solana profiles: offline verifiers for the exact native
//! actions of release 0's order flow (0xTheSingularity/uvm#2147).
//!
//! The transfer verifier in the crate root accepts one SOL or SPL transfer
//! signed by the wallet alone. An order also needs native actions that a
//! recipient check cannot express: a signer set with distinct roles, an
//! authorized token account creation, a CCTP receive, a spot swap, a source
//! lock and its payout or refund. Each submodule decodes the complete
//! message for one of those actions and compares it with a typed
//! expectation derived from the signed order. It refuses any instruction,
//! account, signer or amount the expectation does not name.
//!
//! | module | ticket | checks |
//! |---|---|---|
//! | [`signers`] | O04.01 to O04.03 | reserved durable nonce, exact signer roles, privileges, packet and compute limits, one signature per role |
//! | [`token_account`] | O04.04 | one authorized associated token account creation and its rent |
//! | [`cctp`] | O04.05 | a CCTP v2 `receive_message` against the attested burn, destination and relay payer |
//! | [`spot`] | O04.06 | one exact-input swap on a Raydium CLMM, CPMM or AMM v4 pool against pool, vaults, mints and the output floor |
//! | [`lock`] | O04.07, O04.08 | one exclusive source lock per principal and one payout or refund per claim |
//! | [`order_account`] | O04, D97, D108, D118 | the uvm order-account program's `Open`, `Swap`, `Lock`, `Cancel` and `CancelBelow` against the signed `SolanaOrder` mandate and the owner's nonce floor |
//! | [`outcome`] | O04.10 | rooted evidence of a durable-nonce attempt: filled, failed with the nonce consumed, or unknown |
//!
//! Every verifier is pure: no I/O and no clock. Chain state arrives as
//! [`EvidenceBundle`] items, as in the crate root. Legacy and v0 messages
//! are accepted (decision D44); a v0 message's lookup tables are resolved from evidence
//! ([`crate::resolve_accounts`]) and every resolved account is checked by
//! position like a static one. Signers and programs are always static.
//!
//! These profiles are not yet reachable through
//! [`oic_adapter_api::ChainAdapter`], whose intents describe transfers only.
//! The finalized reservation binding (O02) and the signer wiring (O05) call
//! them once those land.
//!
//! Verify: `cargo test -p oic-adapter-solana --test restricted_o04`.

pub mod cctp;
pub mod lock;
pub mod order_account;
pub mod outcome;
pub mod signers;
pub mod spot;
pub mod token_account;

use crate::address::Pubkey;
use crate::instruction::{decode_instruction, SolanaInstruction};
use crate::message::{CompiledInstruction, Message, MessageVersion};
use oic_domain_types::{EvidenceBundle, OicError, OicResult};
use sha2::{Digest, Sha256};

pub use signers::{NonceReservation, SignerPlan, SignerPolicy, SignerRole};

/// Compute and fee limits an approved restricted profile allows. Start
/// from [`FIXTURE_LIMITS`] until K03's measurements replace it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Highest `SetComputeUnitLimit` accepted. The message must set one.
    pub max_compute_units: u32,
    /// Highest priority fee in lamports: `ceil(limit * price / 1e6)`.
    pub max_priority_fee_lamports: u64,
}

/// Approved default caps (decisions D12, D43): 400,000 compute units and a
/// 10,000-lamport priority fee, until R03 and K03 measurements replace them.
pub const FIXTURE_LIMITS: Limits = Limits { max_compute_units: 400_000, max_priority_fee_lamports: 10_000 };

/// What a restricted message spends besides its effect.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    /// The durable nonce account the message advances first, if any.
    pub durable_nonce: Option<Pubkey>,
    /// Explicit compute-unit limit.
    pub compute_unit_limit: u32,
    /// Compute-unit price in micro-lamports (0 when not set).
    pub compute_unit_price_micro_lamports: u64,
    /// `ceil(limit * price / 1e6)` lamports.
    pub priority_fee_lamports: u64,
    /// Indexes of the remaining instructions, in order: the action itself.
    pub body: Vec<usize>,
}

/// A decoded message and its fully resolved account list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Parsed {
    /// The message.
    pub msg: Message,
    /// Static keys, then lookup-resolved writable, then lookup-resolved
    /// read-only keys.
    pub keys: Vec<Pubkey>,
}

/// Decode `bytes` and resolve its lookup tables from `evidence`.
/// `Message::decode` already refuses a transaction that would exceed the
/// 1,232-byte packet with its signatures.
pub fn parse(bytes: &[u8], evidence: &EvidenceBundle) -> OicResult<Parsed> {
    let msg = Message::decode(bytes)?;
    let keys = match msg.version {
        MessageVersion::Legacy => msg.account_keys.clone(),
        MessageVersion::V0 => crate::resolve_accounts(&msg, evidence)?.0,
    };
    Ok(Parsed { msg, keys })
}

/// Split a message into its envelope and its body. The envelope is an
/// optional first `AdvanceNonceAccount` and at most one of each compute
/// budget instruction, the limit being mandatory and bounded by `limits`.
/// An `AdvanceNonceAccount` anywhere but first, or naming another sysvar
/// than RecentBlockhashes, is refused.
pub fn split_envelope(p: &Parsed, limits: &Limits) -> OicResult<Envelope> {
    let msg = &p.msg;
    let mut durable_nonce = None;
    let mut cu_limit = None;
    let mut cu_price = None;
    let mut body = Vec::new();
    for (i, ix) in msg.instructions.iter().enumerate() {
        let program = program_of(msg, ix)?;
        if program != crate::address::SYSTEM_PROGRAM_ID && program != crate::address::COMPUTE_BUDGET_PROGRAM_ID {
            body.push(i);
            continue;
        }
        match decode_instruction(msg, &p.keys, ix)? {
            SolanaInstruction::AdvanceNonceAccount { nonce_account, sysvar, .. } => {
                if i != 0 || ix.accounts.first().is_none_or(|a| usize::from(*a) >= msg.account_keys.len()) {
                    return Err(OicError::unverifiable("AdvanceNonceAccount must be the first instruction, once, with a static nonce account"));
                }
                if sysvar != crate::address::SYSVAR_RECENT_BLOCKHASHES_ID {
                    return Err(OicError::unverifiable("AdvanceNonceAccount sysvar account is not SysvarRecentB1ockHashes"));
                }
                durable_nonce = Some(nonce_account);
            }
            SolanaInstruction::SetComputeUnitLimit { units } => {
                if cu_limit.replace(units).is_some() {
                    return Err(OicError::unsupported("duplicate SetComputeUnitLimit instruction"));
                }
            }
            SolanaInstruction::SetComputeUnitPrice { micro_lamports } => {
                if cu_price.replace(micro_lamports).is_some() {
                    return Err(OicError::unsupported("duplicate SetComputeUnitPrice instruction"));
                }
            }
            _ => body.push(i),
        }
    }
    let Some(limit) = cu_limit else {
        return Err(OicError::unverifiable("a restricted message must set an explicit compute-unit limit"));
    };
    if limit > limits.max_compute_units {
        return Err(OicError::budget(format!("compute-unit limit {limit} exceeds the approved {}", limits.max_compute_units)));
    }
    let price = cu_price.unwrap_or(0);
    let priority = (u128::from(limit) * u128::from(price)).div_ceil(1_000_000);
    let priority = u64::try_from(priority).map_err(|_| OicError::budget("priority fee exceeds u64"))?;
    if priority > limits.max_priority_fee_lamports {
        return Err(OicError::budget(format!("priority fee {priority} exceeds the approved {}", limits.max_priority_fee_lamports)));
    }
    if body.is_empty() {
        return Err(OicError::unsupported("message has no action besides its envelope"));
    }
    Ok(Envelope { durable_nonce, compute_unit_limit: limit, compute_unit_price_micro_lamports: price, priority_fee_lamports: priority, body })
}

/// Program invoked by `ix`.
pub fn program_of(msg: &Message, ix: &CompiledInstruction) -> OicResult<Pubkey> {
    msg.account_keys.get(usize::from(ix.program_id_index)).copied().ok_or_else(|| OicError::unverifiable("program id index out of range"))
}

/// The account at position `pos` of `ix`, with its privileges checked
/// exactly: a signer or writable flag the expectation does not grant is a
/// privilege escalation and is refused like a missing one.
pub fn account_at(p: &Parsed, ix: &CompiledInstruction, pos: usize, name: &str, signer: bool, writable: bool) -> OicResult<Pubkey> {
    let msg = &p.msg;
    let idx = usize::from(*ix.accounts.get(pos).ok_or_else(|| OicError::unverifiable(format!("instruction is missing account `{name}`")))?);
    let key = *p.keys.get(idx).ok_or_else(|| OicError::unverifiable("instruction account index out of range"))?;
    if msg.is_signer(idx) != signer {
        return Err(OicError::unverifiable(format!("account `{name}` must {}be a signer", if signer { "" } else { "not " })));
    }
    if msg.is_writable(idx) != writable {
        return Err(OicError::unverifiable(format!("account `{name}` must {}be writable", if writable { "" } else { "not " })));
    }
    Ok(key)
}

/// Refuse `ix` unless it names exactly `n` accounts.
pub fn expect_accounts(ix: &CompiledInstruction, n: usize, what: &str) -> OicResult<()> {
    if ix.accounts.len() != n {
        return Err(OicError::unverifiable(format!("{what} must name exactly {n} accounts, found {}", ix.accounts.len())));
    }
    Ok(())
}

/// First 8 bytes of `SHA256("global:<name>")`, the Anchor instruction
/// discriminator.
pub fn anchor_discriminator(name: &str) -> [u8; 8] {
    let h = Sha256::digest(format!("global:{name}").as_bytes());
    let mut out = [0u8; 8];
    out.copy_from_slice(&h[..8]);
    out
}

/// Refuse evidence that is not at the profile's finality commitment.
/// Restricted profiles act only on rooted state.
pub fn require_rooted(evidence: &EvidenceBundle) -> OicResult<()> {
    if evidence.state.commitment != crate::evidence::COMMITMENT_FINALIZED {
        return Err(OicError::stale_evidence(format!(
            "restricted profiles need finalized evidence, got `{}`",
            evidence.state.commitment
        )));
    }
    Ok(())
}
