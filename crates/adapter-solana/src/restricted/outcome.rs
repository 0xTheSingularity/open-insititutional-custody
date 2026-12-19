//! Outcome of a durable-nonce attempt from rooted evidence (O04.10, the
//! adapter half of 0xTheSingularity/uvm#2466).
//!
//! A durable-nonce transaction that fails still advances its nonce and pays
//! its fee: the nonce is consumed, nothing is filled, and the next attempt
//! needs separate authorization. A recent-blockhash expiry says nothing
//! about it. [`reconcile_nonce_attempt`] classifies one recorded attempt
//! from the transaction's finalized observation, the nonce account after
//! it, and the payer and token balances before and after:
//!
//! - [`NonceAttemptOutcome::Filled`]: success, nonce advanced, fee charged.
//! - [`NonceAttemptOutcome::FailedNonceConsumed`]: failure, nonce advanced,
//!   exactly the fee charged, zero token movement.
//! - [`NonceAttemptOutcome::Unknown`]: no finalized observation yet. Keep the
//!   nonce slot locked and do not sign again.
//!
//! Evidence that contradicts itself (a nonce that did not advance under a
//! landed transaction, a payer delta other than the fee, tokens moved by a
//! failed transaction) is an error, never a guess. The classification is a
//! pure function of the evidence, so repeating it after a restart gives the
//! same single fee. Recording it once is the write plane's job
//! (`runtime/src/hilsa/write_outcome.rs` in uvm).

use crate::address::Pubkey;
use crate::evidence::{commitment_rank, get_nonce_account, get_tx_observation, COMMITMENT_FINALIZED};
use crate::message::Transaction;
use oic_domain_types::{EvidenceBundle, OicError, OicResult};

/// The attempt as recorded before dispatch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NonceAttempt {
    /// Signed transaction bytes, exactly as dispatched.
    pub signed: Vec<u8>,
    /// Nonce account the message advances.
    pub nonce_account: Pubkey,
    /// Token accounts whose balances settle the fill.
    pub token_accounts: Vec<Pubkey>,
}

/// Balances read at the reservation snapshot and at the outcome's root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Balances {
    pub payer_lamports: u64,
    /// One balance per [`NonceAttempt::token_accounts`], same order.
    pub tokens: Vec<u64>,
}

/// Verified outcome of one attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NonceAttemptOutcome {
    /// Executed; `token_deltas` are signed changes per token account.
    Filled { fee: u64, next_nonce: [u8; 32], token_deltas: Vec<i128> },
    /// Failed with the nonce consumed and the fee charged; zero fill.
    FailedNonceConsumed { fee: u64, next_nonce: [u8; 32] },
    /// Not yet finalized or not observed: keep the slot locked.
    Unknown,
}

/// Classify `attempt` from `evidence` (finalized, with the transaction's
/// `tx:` item and the nonce account's `nonce_account:` item) and the
/// balances before and after. See the module docs.
pub fn reconcile_nonce_attempt(attempt: &NonceAttempt, evidence: &EvidenceBundle, before: &Balances, after: &Balances) -> OicResult<NonceAttemptOutcome> {
    let tx = Transaction::decode(&attempt.signed)?;
    let nonce_before = tx.message.recent_blockhash;
    let sig = tx.signatures[0];
    if !evidence.items.contains_key(&crate::evidence::tx_key(&sig)) {
        return Ok(NonceAttemptOutcome::Unknown);
    }
    let obs = get_tx_observation(evidence, &sig)?;
    if commitment_rank(&obs.commitment) != commitment_rank(COMMITMENT_FINALIZED) || evidence.state.commitment != COMMITMENT_FINALIZED {
        return Ok(NonceAttemptOutcome::Unknown);
    }
    let (_, next_nonce) = get_nonce_account(evidence, &attempt.nonce_account)?;
    if next_nonce == nonce_before {
        return Err(OicError::unverifiable("the transaction landed but its nonce did not advance; the evidence conflicts"));
    }
    if before.tokens.len() != attempt.token_accounts.len() || after.tokens.len() != attempt.token_accounts.len() {
        return Err(OicError::invalid_request("one balance per recorded token account is required"));
    }
    let spent = before.payer_lamports.checked_sub(after.payer_lamports).ok_or_else(|| OicError::unverifiable("payer balance grew across the attempt"))?;
    let token_deltas: Vec<i128> = before.tokens.iter().zip(&after.tokens).map(|(b, a)| i128::from(*a) - i128::from(*b)).collect();
    if obs.success {
        let expected = obs.fee.checked_add(obs.account_funding).ok_or_else(|| OicError::unverifiable("fee overflows"))?;
        if spent < expected {
            return Err(OicError::unverifiable("payer paid less than the observed fee"));
        }
        return Ok(NonceAttemptOutcome::Filled { fee: obs.fee, next_nonce, token_deltas });
    }
    if spent != obs.fee {
        return Err(OicError::unverifiable(format!("failed attempt moved {spent} lamports from the payer, not the fee {}", obs.fee)));
    }
    if token_deltas.iter().any(|d| *d != 0) {
        return Err(OicError::unverifiable("a failed attempt cannot move tokens"));
    }
    Ok(NonceAttemptOutcome::FailedNonceConsumed { fee: obs.fee, next_nonce })
}
