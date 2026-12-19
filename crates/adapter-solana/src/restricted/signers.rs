//! Reserved durable nonce and exact signer roles (O04.01 to O04.03,
//! 0xTheSingularity/uvm#2457, #2458, #2459).
//!
//! A reservation names one durable nonce: its account, stored value and
//! authority, the payer, and the digest of the one message it authorizes.
//! [`check_reserved_nonce`] holds a candidate to that reservation and to
//! rooted nonce-account evidence read at the reservation's snapshot height.
//!
//! A [`SignerPolicy`] names every key that must sign and the role each key
//! plays. [`check_signer_roles`] decodes the compiled privileges and refuses
//! a missing, extra or substituted signer, a role the policy did not allow
//! to share a key, and any signer other than the fee payer that is writable.
//! [`assemble_role_signatures`] then verifies each signature independently,
//! in the message's signer order, before it assembles the transaction.

use super::{parse, program_of};
use crate::address::{Pubkey, SYSTEM_PROGRAM_ID, SYSVAR_RECENT_BLOCKHASHES_ID};
use crate::evidence::get_nonce_account;
use crate::instruction::SYSTEM_IX_ADVANCE_NONCE;
use crate::message::{Message, Transaction, SIGNATURE_LEN};
use ed25519_dalek::{Signature, VerifyingKey};
use oic_domain_types::{EvidenceBundle, Hash32, OicError, OicResult};

/// One durable nonce reserved for one message, as the finalized
/// reservation binding (O02) carries it to the signer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NonceReservation {
    /// The System Program nonce account.
    pub nonce_account: Pubkey,
    /// The value stored in it, which the message carries as its blockhash.
    pub nonce_value: [u8; 32],
    /// The key that may advance the nonce.
    pub nonce_authority: Pubkey,
    /// The fee payer, the message's first key.
    pub payer: Pubkey,
    /// SHA-256 of the exact unsigned message bytes the reservation
    /// authorizes. Any other message needs a new reservation.
    pub candidate_sha256: Hash32,
    /// Slot of the finalized snapshot the reservation read the nonce at.
    /// Evidence from any other slot is mixed-height and refused.
    pub snapshot_slot: u64,
}

/// Hold `bytes` to `reservation`: the reserved value is the blockhash, the
/// first instruction advances the reserved account under the reserved
/// authority, no other instruction advances a nonce, the payer matches, the
/// digest matches, and rooted evidence at the reservation's slot shows the
/// same authority and value.
///
/// Errors: `UnverifiableTransaction` for an unrelated blockhash, a missing,
/// misplaced, reordered or second advance, a changed account, authority,
/// payer or digest; `StaleEvidence` for evidence at another slot, not
/// finalized, or holding another value (already consumed).
pub fn check_reserved_nonce(bytes: &[u8], reservation: &NonceReservation, evidence: &EvidenceBundle) -> OicResult<Message> {
    let msg = parse(bytes, evidence)?.msg;
    if oic_canonical_encoding::sha256(bytes) != reservation.candidate_sha256 {
        return Err(OicError::unverifiable("message digest differs from the reserved candidate; a changed candidate needs a new reservation"));
    }
    if msg.recent_blockhash != reservation.nonce_value {
        return Err(OicError::unverifiable("message blockhash is not the reserved durable nonce value"));
    }
    if msg.account_keys[0] != reservation.payer {
        return Err(OicError::unverifiable("fee payer is not the reserved payer"));
    }
    for (i, ix) in msg.instructions.iter().enumerate() {
        let advances = program_of(&msg, ix)? == SYSTEM_PROGRAM_ID && ix.data.get(..4) == Some(&SYSTEM_IX_ADVANCE_NONCE.to_le_bytes()[..]);
        if advances != (i == 0) {
            return Err(OicError::unverifiable("the reserved nonce advance must be the first instruction and the only advance"));
        }
    }
    let first = &msg.instructions[0];
    let key = |pos: usize| first.accounts.get(pos).and_then(|a| msg.account_keys.get(usize::from(*a))).copied();
    if first.data.len() != 4 || first.accounts.len() != 3 {
        return Err(OicError::unverifiable("malformed AdvanceNonceAccount instruction"));
    }
    if key(0) != Some(reservation.nonce_account) || key(1) != Some(SYSVAR_RECENT_BLOCKHASHES_ID) || key(2) != Some(reservation.nonce_authority) {
        return Err(OicError::unverifiable("AdvanceNonceAccount does not name the reserved account, sysvar and authority"));
    }
    let nonce_idx = usize::from(first.accounts[0]);
    let auth_idx = usize::from(first.accounts[2]);
    if !msg.is_writable(nonce_idx) || msg.is_signer(nonce_idx) || !msg.is_signer(auth_idx) {
        return Err(OicError::unverifiable("AdvanceNonceAccount privileges are wrong"));
    }
    super::require_rooted(evidence)?;
    if evidence.state.height != reservation.snapshot_slot {
        return Err(OicError::stale_evidence(format!(
            "nonce evidence is at slot {}, the reservation at slot {}; mixed-height evidence is refused",
            evidence.state.height, reservation.snapshot_slot
        )));
    }
    let (authority, value) = get_nonce_account(evidence, &reservation.nonce_account)?;
    if authority != reservation.nonce_authority {
        return Err(OicError::unverifiable("rooted nonce account authority differs from the reservation"));
    }
    if value != reservation.nonce_value {
        return Err(OicError::stale_evidence("rooted nonce account holds another value: the reserved value is consumed or stale"));
    }
    Ok(msg)
}

/// What a signing key does for the message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignerRole {
    /// Pays fees and rent; the first key, writable.
    FeePayer,
    /// Advances the durable nonce.
    NonceAuthority,
    /// Executes the order (F01 executor identity).
    Executor,
    /// Owns the funded token account the action spends from.
    FundedOwner,
    /// The approved relay named as CCTP destination caller.
    Relay,
}

/// The exact signer set of one restricted action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignerPolicy {
    /// Every role that must sign and the key that plays it. A role listed
    /// twice is refused.
    pub roles: Vec<(SignerRole, Pubkey)>,
    /// Role pairs that may share one key. Every other pair must use
    /// distinct keys.
    pub shared: Vec<(SignerRole, SignerRole)>,
}

impl SignerPolicy {
    /// A policy where `payer` is the only signer.
    pub fn payer_only(payer: Pubkey) -> Self {
        SignerPolicy { roles: vec![(SignerRole::FeePayer, payer)], shared: vec![] }
    }

    /// The key that plays `role`, if the policy names one.
    pub fn key(&self, role: SignerRole) -> Option<Pubkey> {
        self.roles.iter().find(|(r, _)| *r == role).map(|(_, k)| *k)
    }

    fn may_share(&self, a: SignerRole, b: SignerRole) -> bool {
        self.shared.iter().any(|&(x, y)| (x, y) == (a, b) || (x, y) == (b, a))
    }
}

/// Signing keys in message order, each with the roles it plays, and the
/// digest every signature covers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignerPlan {
    /// SHA-256 of the message bytes.
    pub message_sha256: Hash32,
    /// One entry per required signature, in the message's order.
    pub signers: Vec<(Pubkey, Vec<SignerRole>)>,
}

/// Decode the compiled signer privileges and hold them to `policy`.
///
/// Refuses (`UnverifiableTransaction`): a fee payer that is not the
/// policy's [`SignerRole::FeePayer`], a required signer the policy does not
/// name, a policy key the message does not require, two roles on one key
/// unless [`SignerPolicy::shared`] allows the pair, and a writable signer
/// other than the fee payer.
pub fn check_signer_roles(msg: &Message, bytes: &[u8], policy: &SignerPolicy) -> OicResult<SignerPlan> {
    let mut seen = Vec::new();
    for (role, _) in &policy.roles {
        if seen.contains(role) {
            return Err(OicError::invalid_request(format!("signer policy lists role {role:?} twice")));
        }
        seen.push(*role);
    }
    let payer = policy.key(SignerRole::FeePayer).ok_or_else(|| OicError::invalid_request("signer policy names no fee payer"))?;
    if msg.account_keys[0] != payer {
        return Err(OicError::unverifiable("fee payer is not the policy's fee payer"));
    }
    let nsig = usize::from(msg.header.num_required_signatures);
    let writable_signers = nsig - usize::from(msg.header.num_readonly_signed_accounts);
    if writable_signers != 1 {
        return Err(OicError::unverifiable("only the fee payer may be a writable signer"));
    }
    let mut signers = Vec::with_capacity(nsig);
    for key in &msg.account_keys[..nsig] {
        let roles: Vec<SignerRole> = policy.roles.iter().filter(|(_, k)| k == key).map(|(r, _)| *r).collect();
        if roles.is_empty() {
            return Err(OicError::unverifiable(format!("message requires a signature from {}, which no role names", crate::address::to_base58(key))));
        }
        for (i, a) in roles.iter().enumerate() {
            if let Some(b) = roles[i + 1..].iter().find(|b| !policy.may_share(*a, **b)) {
                return Err(OicError::unverifiable(format!("roles {a:?} and {b:?} share one key, which the policy does not permit")));
            }
        }
        signers.push((*key, roles));
    }
    for (role, key) in &policy.roles {
        if !msg.account_keys[..nsig].contains(key) {
            return Err(OicError::unverifiable(format!("the {role:?} key is not a required signer of the message")));
        }
    }
    Ok(SignerPlan { message_sha256: oic_canonical_encoding::sha256(bytes), signers })
}

/// Verify one signature per required signer, in message order, each over
/// the same message bytes, and assemble the transaction. A missing,
/// additional, reordered or substituted signature fails with
/// `InvalidSignature` before anything is assembled.
pub fn assemble_role_signatures(bytes: &[u8], plan: &SignerPlan, signatures: &[[u8; SIGNATURE_LEN]]) -> OicResult<Vec<u8>> {
    if oic_canonical_encoding::sha256(bytes) != plan.message_sha256 {
        return Err(OicError::unverifiable("message differs from the one the signer plan covers"));
    }
    if signatures.len() != plan.signers.len() {
        return Err(OicError::invalid_signature(format!("expected {} signatures, got {}", plan.signers.len(), signatures.len())));
    }
    for ((key, roles), sig) in plan.signers.iter().zip(signatures) {
        let vk = VerifyingKey::from_bytes(key).map_err(|_| OicError::invalid_signature("signer key is not a valid Ed25519 point"))?;
        vk.verify_strict(bytes, &Signature::from_bytes(sig))
            .map_err(|_| OicError::invalid_signature(format!("signature for {roles:?} does not verify over the message")))?;
    }
    let tx = Transaction::encode(signatures, bytes);
    Transaction::decode(&tx)?;
    Ok(tx)
}
