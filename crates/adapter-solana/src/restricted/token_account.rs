//! Authorized token account creation (O04.04, 0xTheSingularity/uvm#2460).
//!
//! Deriving an address does not grant permission to create it or to spend
//! its rent. [`verify_token_account_creation`] accepts one
//! `CreateIdempotent` of the associated token account that a
//! [`TokenAccountCreation`] names, paid by the named payer, within the
//! approved rent. Each of the payer, owner, mint, account and token program
//! is compared separately; the account must be the independently derived
//! program address of (owner, token program, mint).
//!
//! Account state comes from rooted evidence, never from a missing item:
//! either [`account_absent_key`] (the read found no account) or a
//! `token_account:` item. An existing account with the authorized owner
//! and mint is accepted as a no-op that spends no rent: `CreateIdempotent`
//! leaves it, its delegate (such as an exit delegate) and its balance
//! unchanged. An existing account with another owner or mint, a frozen
//! account, or a close authority other than the owner is refused.
//!
//! Only the original SPL Token program is accepted, and the mint must be an
//! initialized 82-byte mint owned by it: token extensions are not reviewed.

use super::signers::{check_signer_roles, SignerPlan, SignerPolicy};
use super::{parse, split_envelope, Envelope, Limits};
use crate::address::{associated_token_address, to_base58, Pubkey, TOKEN_PROGRAM_ID};
use crate::evidence::*;
use crate::instruction::{decode_instruction, SolanaInstruction};
use oic_domain_types::{EvidenceBundle, OicError, OicResult};

/// Key `account_absent:<address base58>`: one byte `0x01`, written by an
/// evidence source that read the address at the bundle's state and found
/// no account. Absence of a `token_account:` item proves nothing.
pub fn account_absent_key(account: &Pubkey) -> String {
    format!("account_absent:{}", to_base58(account))
}

/// The creation an approved order allows. Every field is compared with the
/// decoded instruction separately.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenAccountCreation {
    /// Funded account that pays the rent and the fee.
    pub payer: Pubkey,
    /// Owner of the new token account.
    pub owner: Pubkey,
    /// Mint of the new token account.
    pub mint: Pubkey,
    /// The one account that may be created.
    pub account: Pubkey,
    /// Token program; only the original SPL Token program is accepted.
    pub token_program: Pubkey,
    /// Most rent the payer may spend.
    pub max_rent_lamports: u64,
}

/// What the verified message does to the account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CreationEffect {
    /// Creates the absent account and moves `rent_lamports` into it.
    Creates { rent_lamports: u64 },
    /// The account already exists as authorized; nothing changes and no
    /// rent moves.
    AlreadyExists { existing: TokenAccountEvidence },
}

/// A creation message that passed every check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedCreation {
    /// Effect on the account.
    pub effect: CreationEffect,
    /// Fee and compute envelope.
    pub envelope: Envelope,
    /// Who signs, in order.
    pub signers: SignerPlan,
}

/// Verify a message that creates `auth.account`. See the module docs.
///
/// Errors: `UnsupportedCapability` for any other instruction or a second
/// creation; `UnverifiableTransaction` for a substituted payer, owner, mint,
/// account or program, a non-idempotent create, or an unexpected existing
/// account; `BudgetExceeded` when the rent exceeds the approved rent;
/// `StaleEvidence` when account state is missing or contradictory.
pub fn verify_token_account_creation(
    bytes: &[u8],
    auth: &TokenAccountCreation,
    policy: &SignerPolicy,
    limits: &Limits,
    evidence: &EvidenceBundle,
) -> OicResult<VerifiedCreation> {
    super::require_rooted(evidence)?;
    let p = parse(bytes, evidence)?;
    let msg = &p.msg;
    let envelope = split_envelope(&p, limits)?;
    let signers = check_signer_roles(msg, bytes, policy)?;
    let [i] = envelope.body[..] else {
        return Err(OicError::unsupported("a creation message must contain exactly one action: the authorized creation"));
    };
    let SolanaInstruction::CreateAssociatedTokenAccount { idempotent, payer, ata, owner, mint, token_program } =
        decode_instruction(msg, &p.keys, &msg.instructions[i])?
    else {
        return Err(OicError::unsupported("the action is not an associated token account creation"));
    };
    if !idempotent {
        return Err(OicError::unverifiable("only CreateIdempotent is accepted; Create fails on an existing account"));
    }
    if auth.token_program != TOKEN_PROGRAM_ID {
        return Err(OicError::unsupported("authorized token program is not the original SPL Token program"));
    }
    for (what, got, want) in [
        ("payer", payer, auth.payer),
        ("owner", owner, auth.owner),
        ("mint", mint, auth.mint),
        ("account", ata, auth.account),
        ("token program", token_program, auth.token_program),
    ] {
        if got != want {
            return Err(OicError::unverifiable(format!("creation {what} is not the authorized {what}")));
        }
    }
    if msg.account_keys[0] != auth.payer {
        return Err(OicError::unverifiable("fee payer is not the authorized payer"));
    }
    if associated_token_address(&auth.owner, &auth.mint, &auth.token_program)? != auth.account {
        return Err(OicError::unverifiable("authorized account is not the derived address of (owner, token program, mint)"));
    }
    check_mint(evidence, &auth.mint)?;

    let absent = evidence.items.get(&account_absent_key(&auth.account));
    let present = evidence.items.contains_key(&token_account_key(&auth.account));
    let effect = match (absent, present) {
        (Some(_), true) => return Err(OicError::stale_evidence("evidence says the account is both absent and present")),
        (None, false) => return Err(OicError::stale_evidence("evidence does not establish whether the account exists")),
        (Some(v), false) => {
            if v.as_slice() != [1] {
                return Err(OicError::stale_evidence("account_absent item must be the single byte 0x01"));
            }
            let rent = get_u64(evidence, KEY_RENT_TOKEN_ACCOUNT)?;
            if rent > auth.max_rent_lamports {
                return Err(OicError::budget(format!("creation rent {rent} exceeds the approved {}", auth.max_rent_lamports)));
            }
            CreationEffect::Creates { rent_lamports: rent }
        }
        (None, true) => {
            let existing = get_token_account(evidence, &auth.account)?;
            if existing.mint.as_slice() != auth.mint || existing.owner.as_slice() != auth.owner {
                return Err(OicError::unverifiable("an account with another owner or mint already exists at the authorized address"));
            }
            if existing.state != TOKEN_ACCOUNT_INITIALIZED {
                return Err(OicError::unverifiable("the existing account is not initialized and unfrozen"));
            }
            if existing.close_authority.as_ref().is_some_and(|c| c.as_slice() != auth.owner) {
                return Err(OicError::unverifiable("the existing account has a close authority other than its owner"));
            }
            CreationEffect::AlreadyExists { existing }
        }
    };
    Ok(VerifiedCreation { effect, envelope, signers })
}

fn check_mint(evidence: &EvidenceBundle, mint: &Pubkey) -> OicResult<()> {
    let m = get_mint(evidence, mint)?;
    if m.owner_program.as_slice() != TOKEN_PROGRAM_ID {
        return Err(OicError::unverifiable("mint is not owned by the original SPL Token program"));
    }
    if m.data_len != crate::SPL_MINT_LEN || !m.is_initialized {
        return Err(OicError::unsupported("mint is not an initialized 82-byte SPL Token mint (extensions are unsupported)"));
    }
    Ok(())
}
