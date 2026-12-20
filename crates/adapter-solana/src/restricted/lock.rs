//! Exclusive source lock and its payout or refund (O04.07, O04.08;
//! 0xTheSingularity/uvm#2463, #2464).
//!
//! One principal supports at most one outstanding source entitlement,
//! whatever route, provider or transport retry asks for another. Three
//! layers enforce it:
//!
//! 1. On chain, the guarded lock account is the program address of
//!    `[LockProgramProfile::lock_seed, source token account]`. It names no
//!    route, claim or provider, so a second lock of the same source account
//!    cannot be created while the first exists.
//! 2. Before signing, [`verify_source_lock`] decodes the lock instruction
//!    and requires that it commits to exactly the signed
//!    [`SourceLockTerms`], that rooted evidence shows no lock yet, that the
//!    quote is current and that the payer can pay.
//! 3. In the signer, [`SourceEntitlements`] admits one outstanding claim
//!    per lock account. It survives restart through its canonical bytes and
//!    is never released on uncertainty: only a settlement removes the
//!    claim's authority.
//!
//! Settlement has two exclusive branches. [`evaluate_settlement`] returns
//! `Payout` only when final proof shows every destination obligation
//! delivered in full by the cutoff, `Refund` only after the cutoff plus the
//! proof grace with the obligations incomplete, and `Pending` otherwise.
//! [`verify_settlement`] checks the native payout or refund instruction,
//! and [`SourceEntitlements::settle`] consumes the claim once.
//!
//! K03 has not fixed the lock program's interface. [`PROPOSED_LOCK_ABI`] is
//! the approved default (decision D40); the program
//! id is always supplied by configuration.

use super::signers::{check_signer_roles, SignerPlan, SignerPolicy, SignerRole};
use super::token_account::account_absent_key;
use super::{account_at, anchor_discriminator, expect_accounts, parse, program_of, split_envelope, Envelope, Limits};
use crate::address::{find_program_address, to_base58, Pubkey, SYSTEM_PROGRAM_ID, TOKEN_PROGRAM_ID};
use crate::evidence::*;
use oic_domain_types::{Amount, EvidenceBundle, Hash32, OicError, OicResult};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Instruction names and seed of a guarded lock program.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockProgramProfile {
    /// Lock program; supplied by configuration once K03 deploys it.
    pub program_id: Pubkey,
    /// Anchor name of the lock instruction.
    pub lock: &'static str,
    /// Anchor name of the payout instruction.
    pub payout: &'static str,
    /// Anchor name of the refund instruction.
    pub refund: &'static str,
    /// First seed of the lock account; the second is the source account.
    pub lock_seed: &'static [u8],
}

/// Approved interface (D40): `lock_source(commitment, principal)`,
/// `settle_payout(commitment)`, `settle_refund(commitment)`, lock account
/// seeded by the source token account alone.
pub const PROPOSED_LOCK_ABI: LockProgramProfile =
    LockProgramProfile { program_id: [0; 32], lock: "lock_source", payout: "settle_payout", refund: "settle_refund", lock_seed: b"source_lock" };

/// How long after the cutoff a late proof of timely completion is still
/// awaited before a refund is allowed, in the same unit as
/// [`SourceLockTerms::cutoff`]. Approved default (D41).
pub const DEFAULT_PROOF_GRACE: u64 = 150;

/// Evidence key of the 8-byte LE rent of a lock account.
pub const KEY_RENT_SOURCE_LOCK: &str = "rent_exempt_minimum:source_lock";

/// Key `lamports:<account base58>`: 8-byte LE balance at the bundle's state.
pub fn lamports_key(account: &Pubkey) -> String {
    format!("lamports:{}", to_base58(account))
}

/// Key `source_lock:<lock account base58>` of a [`SourceLockEvidence`].
pub fn source_lock_key(lock_account: &Pubkey) -> String {
    format!("source_lock:{}", to_base58(lock_account))
}

/// A lock account as read from the chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceLockEvidence {
    /// Terms commitment the lock holds.
    pub commitment: Hash32,
    /// Branch that consumed it, if any.
    pub settled: Option<Branch>,
}

/// One obligation the provider must meet on a destination chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Obligation {
    /// Destination chain identifier.
    pub chain: u32,
    /// Asset identity on that chain.
    pub asset: [u8; 32],
    /// Who must receive it.
    pub beneficiary: [u8; 32],
    /// Amount in the asset's base units (wei for ETH).
    pub amount: Amount,
}

/// The immutable terms one lock commits to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceLockTerms {
    pub parent_order: [u8; 32],
    pub claim_id: [u8; 32],
    pub route_id: [u8; 32],
    /// Provider paid on completion.
    pub provider: Pubkey,
    /// Funded owner of the source account; signs the lock.
    pub spender: Pubkey,
    pub source_token_account: Pubkey,
    pub mint: Pubkey,
    /// Locked principal in base units.
    pub principal: u64,
    pub obligations: Vec<Obligation>,
    /// Provider's token account credited on payout.
    pub payout_destination: Pubkey,
    /// Spender's token account credited on refund.
    pub refund_destination: Pubkey,
    /// Completion deadline, in the unit the settlement evidence reports.
    pub cutoff: u64,
    /// Last block height at which the quote may be signed.
    pub quote_expiry_block_height: u64,
}

impl SourceLockTerms {
    /// `SHA256("oic/solana/source-lock/v1" || canonical(terms))`.
    pub fn commitment(&self) -> OicResult<Hash32> {
        let mut b = b"oic/solana/source-lock/v1".to_vec();
        b.extend(oic_canonical_encoding::canonical_bytes(self)?);
        Ok(oic_canonical_encoding::sha256(&b))
    }

    /// The lock account of the source account under `profile`.
    pub fn lock_account(&self, profile: &LockProgramProfile) -> OicResult<Pubkey> {
        Ok(find_program_address(&[profile.lock_seed, &self.source_token_account], &profile.program_id)?.0)
    }
}

/// A lock message that passed every check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedLock {
    pub lock_account: Pubkey,
    pub commitment: Hash32,
    pub envelope: Envelope,
    pub signers: SignerPlan,
}

/// Verify a lock message. The policy must name the spender as
/// [`SignerRole::FundedOwner`]. Refuses an existing lock (this claim's or a
/// competing one), a stale quote, a source account that cannot cover the
/// principal, a payer that cannot pay fee and rent, and any instruction or
/// account the terms do not name.
pub fn verify_source_lock(
    bytes: &[u8],
    terms: &SourceLockTerms,
    profile: &LockProgramProfile,
    policy: &SignerPolicy,
    limits: &Limits,
    evidence: &EvidenceBundle,
) -> OicResult<VerifiedLock> {
    super::require_rooted(evidence)?;
    let p = parse(bytes, evidence)?;
    let msg = &p.msg;
    let envelope = split_envelope(&p, limits)?;
    let signers = check_signer_roles(msg, bytes, policy)?;
    if policy.key(SignerRole::FundedOwner) != Some(terms.spender) {
        return Err(OicError::invalid_request("signer policy does not name the spender as FundedOwner"));
    }
    let [i] = envelope.body[..] else {
        return Err(OicError::unsupported("a lock message must contain exactly one action: the lock"));
    };
    let ix = &msg.instructions[i];
    if program_of(msg, ix)? != profile.program_id {
        return Err(OicError::unverifiable("the action does not invoke the approved lock program"));
    }
    let commitment = terms.commitment()?;
    let mut want = anchor_discriminator(profile.lock).to_vec();
    want.extend_from_slice(&commitment.0);
    want.extend_from_slice(&terms.principal.to_le_bytes());
    if ix.data != want {
        return Err(OicError::unverifiable("lock data does not commit to the signed terms and principal"));
    }
    let lock_account = terms.lock_account(profile)?;
    check_settlement_accounts(&p, ix, 6, terms.spender, &[
        (1, "source_token_account", true, terms.source_token_account),
        (2, "lock_account", true, lock_account),
        (3, "mint", false, terms.mint),
        (4, "token_program", false, TOKEN_PROGRAM_ID),
        (5, "system_program", false, SYSTEM_PROGRAM_ID),
    ])?;

    let height = view_block_height(evidence)?;
    if height > terms.quote_expiry_block_height {
        return Err(OicError::stale_evidence(format!("quote expired at block height {}", terms.quote_expiry_block_height)));
    }
    match lock_state(evidence, &lock_account)? {
        None => {}
        Some(l) if l.commitment == commitment => {
            return Err(OicError::resource_conflict("this claim's lock already exists; reconcile it instead of signing again"))
        }
        Some(_) => return Err(OicError::resource_conflict("a competing claim already locks this principal")),
    }
    let src = get_token_account(evidence, &terms.source_token_account)?;
    if src.owner.as_slice() != terms.spender || src.mint.as_slice() != terms.mint || src.state != TOKEN_ACCOUNT_INITIALIZED || src.delegate.is_some() {
        return Err(OicError::unverifiable("source account is not an undelegated, initialized account of the spender and mint"));
    }
    if src.amount < terms.principal {
        return Err(OicError::budget("source account does not hold the principal"));
    }
    let payer = msg.account_keys[0];
    let rent = get_u64(evidence, KEY_RENT_SOURCE_LOCK)?;
    let cost = u64::from(msg.header.num_required_signatures)
        .checked_mul(get_u64(evidence, KEY_LAMPORTS_PER_SIGNATURE)?)
        .and_then(|x| x.checked_add(envelope.priority_fee_lamports))
        .and_then(|x| x.checked_add(rent))
        .ok_or_else(|| OicError::budget("lock cost overflows"))?;
    if get_u64(evidence, &lamports_key(&payer))? < cost {
        return Err(OicError::budget(format!("payer cannot pay {cost} lamports of fee and lock rent")));
    }
    Ok(VerifiedLock { lock_account, commitment, envelope, signers })
}

/// The lock at `lock_account` from rooted evidence: `None` when an
/// `account_absent` item proves it absent. Missing or contradictory
/// evidence is `StaleEvidence`.
pub fn lock_state(evidence: &EvidenceBundle, lock_account: &Pubkey) -> OicResult<Option<SourceLockEvidence>> {
    let absent = evidence.items.get(&account_absent_key(lock_account));
    match (absent, evidence.items.get(&source_lock_key(lock_account))) {
        (Some(a), None) if a.as_slice() == [1] => Ok(None),
        (None, Some(raw)) => oic_canonical_encoding::from_canonical_bytes(raw.as_slice())
            .map(Some)
            .map_err(|e| OicError::stale_evidence(format!("source_lock item is not canonical: {}", e.detail))),
        _ => Err(OicError::stale_evidence("evidence does not establish whether the lock account exists")),
    }
}

fn check_settlement_accounts(
    p: &super::Parsed,
    ix: &crate::message::CompiledInstruction,
    count: usize,
    signer: Pubkey,
    rest: &[(usize, &str, bool, Pubkey)],
) -> OicResult<()> {
    let msg = &p.msg;
    expect_accounts(ix, count, "lock program instruction")?;
    let idx = usize::from(ix.accounts[0]);
    if msg.account_keys.get(idx) != Some(&signer) || !msg.is_signer(idx) {
        return Err(OicError::unverifiable("lock program instruction is not signed by the expected authority"));
    }
    for (pos, name, writable, want) in rest {
        if account_at(p, ix, *pos, name, false, *writable)? != *want {
            return Err(OicError::unverifiable(format!("lock program account `{name}` is not the expected account")));
        }
    }
    Ok(())
}

/// A settlement branch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Branch {
    /// Pay the provider after proven delivery.
    Payout,
    /// Return the principal after proven noncompletion.
    Refund,
}

/// Final, authenticated evidence that one obligation was delivered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryProof {
    /// Index into [`SourceLockTerms::obligations`].
    pub obligation: usize,
    pub chain: u32,
    pub asset: [u8; 32],
    pub beneficiary: [u8; 32],
    pub delivered: Amount,
    /// When delivery completed, in the cutoff's unit.
    pub completed_at: u64,
    /// Whether the destination chain has finalized it.
    pub finalized: bool,
}

/// What the evidence allows now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettlementVerdict {
    Payout,
    Refund,
    /// Keep the claim outstanding.
    Pending,
}

/// Decide the branch from authenticated proofs at time `now` (the cutoff's
/// unit, read from rooted state). Every obligation needs a finalized proof
/// for the exact chain, asset and beneficiary, delivering at least its
/// amount, completed by the cutoff. A late proof of timely completion still
/// pays out. A refund waits until `cutoff + grace`.
pub fn evaluate_settlement(terms: &SourceLockTerms, proofs: &[DeliveryProof], now: u64, grace: u64) -> SettlementVerdict {
    let complete = terms.obligations.iter().enumerate().all(|(i, o)| {
        proofs.iter().any(|p| {
            p.obligation == i
                && p.finalized
                && p.chain == o.chain
                && p.asset == o.asset
                && p.beneficiary == o.beneficiary
                && p.delivered >= o.amount
                && p.completed_at <= terms.cutoff
        })
    });
    if complete && !terms.obligations.is_empty() {
        SettlementVerdict::Payout
    } else if now > terms.cutoff.saturating_add(grace) {
        SettlementVerdict::Refund
    } else {
        SettlementVerdict::Pending
    }
}

/// Verify the native payout or refund instruction for `branch`: signed by
/// the relay (independent of trading signers), naming the lock account,
/// the source account and the branch's fixed destination, and committing
/// to the terms. Rooted evidence must show this claim's lock, unsettled.
pub fn verify_settlement(
    bytes: &[u8],
    terms: &SourceLockTerms,
    branch: Branch,
    profile: &LockProgramProfile,
    policy: &SignerPolicy,
    limits: &Limits,
    evidence: &EvidenceBundle,
) -> OicResult<Envelope> {
    super::require_rooted(evidence)?;
    let p = parse(bytes, evidence)?;
    let msg = &p.msg;
    let envelope = split_envelope(&p, limits)?;
    check_signer_roles(msg, bytes, policy)?;
    let relay = policy.key(SignerRole::Relay).ok_or_else(|| OicError::invalid_request("signer policy names no relay"))?;
    let [i] = envelope.body[..] else {
        return Err(OicError::unsupported("a settlement message must contain exactly one action"));
    };
    let ix = &msg.instructions[i];
    if program_of(msg, ix)? != profile.program_id {
        return Err(OicError::unverifiable("the action does not invoke the approved lock program"));
    }
    let commitment = terms.commitment()?;
    let (name, destination) = match branch {
        Branch::Payout => (profile.payout, terms.payout_destination),
        Branch::Refund => (profile.refund, terms.refund_destination),
    };
    let mut want = anchor_discriminator(name).to_vec();
    want.extend_from_slice(&commitment.0);
    if ix.data != want {
        return Err(OicError::unverifiable(format!("settlement data is not {name} for the signed terms")));
    }
    let lock_account = terms.lock_account(profile)?;
    check_settlement_accounts(&p, ix, 5, relay, &[
        (1, "lock_account", true, lock_account),
        (2, "source_token_account", true, terms.source_token_account),
        (3, "destination_token_account", true, destination),
        (4, "token_program", false, TOKEN_PROGRAM_ID),
    ])?;
    match lock_state(evidence, &lock_account)? {
        Some(l) if l.commitment == commitment && l.settled.is_none() => Ok(envelope),
        Some(l) if l.commitment == commitment => Err(OicError::resource_conflict(format!("the claim was already settled by {:?}", l.settled))),
        Some(_) => Err(OicError::unverifiable("the lock holds other terms")),
        None => Err(OicError::unverifiable("no lock exists for these terms")),
    }
}

/// State of one entitlement in the signer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entitlement {
    pub commitment: Hash32,
    pub route_id: [u8; 32],
    pub settled: Option<Branch>,
}

/// Result of [`SourceEntitlements::reserve`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reserve {
    /// First reservation of this principal.
    New,
    /// The same terms again, such as a transport retry or a restart: no new
    /// authority is granted.
    SameClaim,
}

/// The signer's record of outstanding entitlements, one per lock account.
/// Persist its canonical bytes durably before signing; reload them on
/// restart.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceEntitlements {
    pub by_lock: BTreeMap<String, Entitlement>,
}

impl SourceEntitlements {
    /// Reserve the principal for `terms`. A competing claim, route or
    /// provider on the same source account is `ResourceConflict`, and so is
    /// a new claim after settlement: an old order never gets new rights.
    pub fn reserve(&mut self, terms: &SourceLockTerms, profile: &LockProgramProfile) -> OicResult<Reserve> {
        let key = to_base58(&terms.lock_account(profile)?);
        let commitment = terms.commitment()?;
        match self.by_lock.get(&key) {
            Some(e) if e.commitment == commitment && e.settled.is_none() => Ok(Reserve::SameClaim),
            Some(e) if e.settled.is_some() => Err(OicError::resource_conflict("this principal's lock was already settled")),
            Some(_) => Err(OicError::resource_conflict("another claim already holds this principal")),
            None => {
                self.by_lock.insert(key, Entitlement { commitment, route_id: terms.route_id, settled: None });
                Ok(Reserve::New)
            }
        }
    }

    /// Consume the claim with `branch`. Replaying the same branch is a
    /// no-op; the other branch is `ResourceConflict`.
    pub fn settle(&mut self, terms: &SourceLockTerms, profile: &LockProgramProfile, branch: Branch) -> OicResult<bool> {
        let key = to_base58(&terms.lock_account(profile)?);
        let commitment = terms.commitment()?;
        let e = self.by_lock.get_mut(&key).filter(|e| e.commitment == commitment).ok_or_else(|| OicError::invalid_request("no entitlement for these terms"))?;
        match e.settled {
            None => {
                e.settled = Some(branch);
                Ok(true)
            }
            Some(b) if b == branch => Ok(false),
            Some(b) => Err(OicError::resource_conflict(format!("the claim was already consumed by {b:?}"))),
        }
    }

    /// Canonical bytes to persist.
    pub fn to_bytes(&self) -> OicResult<Vec<u8>> {
        oic_canonical_encoding::canonical_bytes(self)
    }

    /// Reload persisted bytes.
    pub fn from_bytes(b: &[u8]) -> OicResult<Self> {
        oic_canonical_encoding::from_canonical_bytes(b).map_err(|e| OicError::invalid_request(format!("entitlements are not canonical: {}", e.detail)))
    }
}
