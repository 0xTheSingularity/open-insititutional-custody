//! CCTP v2 receive (O04.05, 0xTheSingularity/uvm#2461).
//!
//! A completed burn on the source chain may produce one fixed credit on
//! Solana, delivered by an independently funded SOL payer. Under the
//! approved default (D113, which replaced D14) the burn names the zero
//! destination caller, so anyone may submit the receive, and the credit
//! still goes only to the fixed recipient. A relay pinned as destination
//! caller ([`DestinationCallerPolicy::PinnedTo`]) remains available as a
//! non-default policy. [`verify_cctp_receive`] decodes the `receive_message`
//! instruction of Circle's MessageTransmitterV2 and its attested message,
//! then binds source and destination domains, the message nonce, sender,
//! burn token, the exact recipient token account and the credit
//! (`amount - fee_executed`) to a [`CctpReceiveExpectation`].
//!
//! Layout source: `circlefin/solana-cctp-contracts`, programs/v2
//! (`message.rs`, `burn_message.rs`, `receive_message.rs`,
//! `handle_receive_finalized_message.rs`). The account positions below
//! follow those files; OIC maintainers must confirm them against the
//! deployed program before the profile is approved.
//!
//! The program checks the attesters' signatures; this verifier binds the
//! SHA-256 of the attested message bytes and the attestation's shape only.
//! The `used_nonce` account, a program address of the message nonce, makes
//! a second receive of the same message fail on chain; [`reconcile_receive`]
//! recovers a lost acknowledgment by that identity without receiving again.

use super::signers::{check_signer_roles, SignerPlan, SignerPolicy, SignerRole};
use super::{account_at, anchor_discriminator, expect_accounts, parse, program_of, split_envelope, Envelope, Limits};
use crate::address::{find_program_address, Pubkey, SYSTEM_PROGRAM_ID, TOKEN_PROGRAM_ID};
use crate::evidence::*;
use oic_domain_types::{EvidenceBundle, Hash32, OicError, OicResult};

/// `CCTPV2Sm4AdWt5296sk4P66VBZ7bEhcARwFaaS9YPbeC`, MessageTransmitterV2.
pub const MESSAGE_TRANSMITTER_V2: Pubkey = [
    166, 95, 200, 28, 225, 158, 220, 210, 210, 195, 64, 176, 47, 166, 27, 225, 213, 186, 221, 225, 89, 40, 51, 221, 249, 32, 9, 216, 207, 104, 84, 85,
];
/// `CCTPV2vPZJS2u2BBsUoscuikbYjnpFmbFsvVuJdgUMQe`, TokenMessengerMinterV2.
pub const TOKEN_MESSENGER_MINTER_V2: Pubkey = [
    166, 95, 200, 29, 15, 239, 168, 134, 12, 179, 184, 63, 8, 155, 2, 36, 190, 138, 102, 135, 183, 174, 73, 245, 148, 192, 185, 180, 215, 233, 56, 147,
];
/// Circle's domain number for Solana.
pub const SOLANA_DOMAIN: u32 = 5;
/// CCTP v2 message and burn message version.
pub const CCTP_V2_VERSION: u32 = 1;
/// Accounts of `receive_message` (9, with `event_cpi`) plus the remaining
/// accounts of `handle_receive_finalized_message` after its authority (11).
pub const RECEIVE_ACCOUNT_COUNT: usize = 20;
/// Position of `recipient_token_account` in the receive instruction.
pub const RECIPIENT_TOKEN_ACCOUNT_POS: usize = 15;
/// Evidence key of the 8-byte LE rent the payer funds for the `used_nonce`
/// account.
pub const KEY_RENT_USED_NONCE: &str = "rent_exempt_minimum:cctp_used_nonce";
/// Length of one attester signature (secp256k1 r, s, v).
pub const ATTESTER_SIGNATURE_LEN: usize = 65;

const HEADER_LEN: usize = 148;
const BURN_LEN: usize = 228;

/// Who may submit the receive. [`DEFAULT_DESTINATION_CALLER`] is the
/// approved default (D113).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DestinationCallerPolicy {
    /// The burn names `relay` as destination caller and `relay` signs.
    /// Non-default since D113 replaced D14; kept for a route that pins
    /// its relay.
    PinnedTo(Pubkey),
    /// The burn names the zero caller; any signer may submit, and the
    /// credit still reaches only the fixed recipient. The default (D113).
    Unrestricted,
}

/// Approved destination caller rule (D113): the zero caller.
pub const DEFAULT_DESTINATION_CALLER: DestinationCallerPolicy = DestinationCallerPolicy::Unrestricted;

/// A decoded CCTP v2 message carrying a burn.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CctpMessage {
    pub source_domain: u32,
    pub destination_domain: u32,
    /// Message nonce, the identity the `used_nonce` account records.
    pub nonce: [u8; 32],
    pub sender: [u8; 32],
    pub recipient: [u8; 32],
    pub destination_caller: [u8; 32],
    pub min_finality_threshold: u32,
    pub finality_threshold_executed: u32,
    pub burn_token: [u8; 32],
    pub mint_recipient: [u8; 32],
    pub amount: u64,
    pub message_sender: [u8; 32],
    pub max_fee: u64,
    pub fee_executed: u64,
    pub expiration_block: u64,
    pub hook_data: Vec<u8>,
}

fn be32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn key32(b: &[u8], at: usize) -> [u8; 32] {
    let mut k = [0u8; 32];
    k.copy_from_slice(&b[at..at + 32]);
    k
}

/// A 32-byte big-endian integer field that must fit u64.
fn uint256_u64(b: &[u8], at: usize, what: &str) -> OicResult<u64> {
    if b[at..at + 24].iter().any(|x| *x != 0) {
        return Err(OicError::unverifiable(format!("CCTP burn {what} exceeds u64")));
    }
    let mut v = [0u8; 8];
    v.copy_from_slice(&b[at + 24..at + 32]);
    Ok(u64::from_be_bytes(v))
}

/// Strictly decode a CCTP v2 message whose body is a v2 burn message.
pub fn decode_cctp_v2_message(bytes: &[u8]) -> OicResult<CctpMessage> {
    if bytes.len() < HEADER_LEN + BURN_LEN {
        return Err(OicError::unverifiable(format!("CCTP message is {} bytes, shorter than a burn message", bytes.len())));
    }
    if be32(bytes, 0) != CCTP_V2_VERSION {
        return Err(OicError::unsupported("CCTP message version is not v2"));
    }
    let body = &bytes[HEADER_LEN..];
    if be32(body, 0) != CCTP_V2_VERSION {
        return Err(OicError::unsupported("CCTP burn message version is not v2"));
    }
    Ok(CctpMessage {
        source_domain: be32(bytes, 4),
        destination_domain: be32(bytes, 8),
        nonce: key32(bytes, 12),
        sender: key32(bytes, 44),
        recipient: key32(bytes, 76),
        destination_caller: key32(bytes, 108),
        min_finality_threshold: be32(bytes, 140),
        finality_threshold_executed: be32(bytes, 144),
        burn_token: key32(body, 4),
        mint_recipient: key32(body, 36),
        amount: uint256_u64(body, 68, "amount")?,
        message_sender: key32(body, 100),
        max_fee: uint256_u64(body, 132, "max fee")?,
        fee_executed: uint256_u64(body, 164, "fee executed")?,
        expiration_block: uint256_u64(body, 196, "expiration block")?,
        hook_data: body[BURN_LEN..].to_vec(),
    })
}

/// The one receive a signed order allows, fixed before the burn.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CctpReceiveExpectation {
    /// MessageTransmitterV2 program.
    pub message_transmitter: Pubkey,
    /// TokenMessengerMinterV2 program, the message recipient.
    pub token_messenger_minter: Pubkey,
    /// Source domain (6 for Base).
    pub source_domain: u32,
    /// Token messenger on the source chain, the message sender.
    pub source_sender: [u8; 32],
    /// Burned token on the source chain.
    pub burn_token: [u8; 32],
    /// Message nonce of the attested burn.
    pub nonce: [u8; 32],
    /// SHA-256 of the attested message bytes.
    pub attested_message_sha256: Hash32,
    /// Burned amount in USDC base units.
    pub amount: u64,
    /// Most the relay may deduct.
    pub max_deduction: u64,
    /// The fixed credit: `amount - fee_executed`.
    pub credit: u64,
    /// The exact USDC token account credited.
    pub recipient_token_account: Pubkey,
    /// Funded wallet that owns it.
    pub recipient_owner: Pubkey,
    /// Solana USDC mint.
    pub usdc_mint: Pubkey,
    /// Destination caller rule; normally [`DEFAULT_DESTINATION_CALLER`].
    pub caller: DestinationCallerPolicy,
    /// Most lamports the payer may spend: signature fees, priority fee and
    /// the `used_nonce` rent.
    pub max_payer_lamports: u64,
}

/// A receive message that passed every check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedReceive {
    /// Decoded attested message.
    pub message: CctpMessage,
    /// The `used_nonce` program address: the one-time identity on chain.
    pub used_nonce: Pubkey,
    /// Units credited to the recipient.
    pub credit: u64,
    /// Worst-case lamports the payer spends.
    pub payer_lamports: u64,
    /// Fee and compute envelope.
    pub envelope: Envelope,
    /// Who signs, in order.
    pub signers: SignerPlan,
}

/// Verify a `receive_message` transaction against `exp`. The signer policy
/// must name the independent payer as [`SignerRole::FeePayer`] and, under
/// [`DestinationCallerPolicy::PinnedTo`], the relay as
/// [`SignerRole::Relay`]; any other signer, a trading signer included, is
/// refused.
pub fn verify_cctp_receive(
    bytes: &[u8],
    exp: &CctpReceiveExpectation,
    policy: &SignerPolicy,
    limits: &Limits,
    evidence: &EvidenceBundle,
) -> OicResult<VerifiedReceive> {
    super::require_rooted(evidence)?;
    let p = parse(bytes, evidence)?;
    let msg = &p.msg;
    let envelope = split_envelope(&p, limits)?;
    let signers = check_signer_roles(msg, bytes, policy)?;
    let [i] = envelope.body[..] else {
        return Err(OicError::unsupported("a receive message must contain exactly one action: receive_message"));
    };
    let ix = &msg.instructions[i];
    if program_of(msg, ix)? != exp.message_transmitter {
        return Err(OicError::unverifiable("the action does not invoke the approved MessageTransmitter"));
    }
    let (message_bytes, attestation) = decode_receive_data(&ix.data)?;
    if oic_canonical_encoding::sha256(message_bytes) != exp.attested_message_sha256 {
        return Err(OicError::unverifiable("receive message bytes differ from the attested message"));
    }
    if attestation.is_empty() || attestation.len() % ATTESTER_SIGNATURE_LEN != 0 {
        return Err(OicError::unverifiable("attestation is not a list of 65-byte attester signatures"));
    }
    let m = decode_cctp_v2_message(message_bytes)?;
    for (what, ok) in [
        ("source domain", m.source_domain == exp.source_domain),
        ("destination domain", m.destination_domain == SOLANA_DOMAIN),
        ("nonce", m.nonce == exp.nonce),
        ("sender", m.sender == exp.source_sender),
        ("recipient program", m.recipient == exp.token_messenger_minter),
        ("burn token", m.burn_token == exp.burn_token),
        ("mint recipient", m.mint_recipient == exp.recipient_token_account),
        ("amount", m.amount == exp.amount),
    ] {
        if !ok {
            return Err(OicError::unverifiable(format!("attested burn {what} differs from the expectation")));
        }
    }
    if !m.hook_data.is_empty() {
        return Err(OicError::unsupported("burn hooks are not supported"));
    }
    if m.expiration_block != 0 && evidence.state.height >= m.expiration_block {
        return Err(OicError::stale_evidence("the burn message has expired at the evidence slot"));
    }
    if m.fee_executed > m.max_fee || m.fee_executed > exp.max_deduction {
        return Err(OicError::budget(format!("fee executed {} exceeds the burn's or the order's maximum", m.fee_executed)));
    }
    let credit = m.amount.checked_sub(m.fee_executed).ok_or_else(|| OicError::unverifiable("fee executed exceeds the amount"))?;
    if credit != exp.credit {
        return Err(OicError::unverifiable(format!("credit {credit} differs from the fixed credit {}", exp.credit)));
    }

    expect_accounts(ix, RECEIVE_ACCOUNT_COUNT, "receive_message")?;
    let payer = account_at(&p, ix, 0, "payer", true, true)?;
    if Some(payer) != policy.key(SignerRole::FeePayer) {
        return Err(OicError::unverifiable("receive payer is not the independent SOL payer"));
    }
    let caller = account_at(&p, ix, 1, "caller", true, false)?;
    match exp.caller {
        DestinationCallerPolicy::PinnedTo(relay) => {
            if m.destination_caller != relay || caller != relay || policy.key(SignerRole::Relay) != Some(relay) {
                return Err(OicError::unverifiable("destination caller is not the pinned relay"));
            }
        }
        DestinationCallerPolicy::Unrestricted => {
            if m.destination_caller != [0; 32] {
                return Err(OicError::unverifiable("burn restricts the destination caller but the policy expects none"));
            }
        }
    }
    let (authority_pda, _) = find_program_address(&[b"message_transmitter_authority", &exp.token_messenger_minter], &exp.message_transmitter)?;
    let (used_nonce, _) = find_program_address(&[b"used_nonce", &m.nonce], &exp.message_transmitter)?;
    for (pos, name, writable, want) in [
        (2, "authority_pda", false, authority_pda),
        (4, "used_nonce", true, used_nonce),
        (5, "receiver", false, exp.token_messenger_minter),
        (6, "system_program", false, SYSTEM_PROGRAM_ID),
        (17, "token_program", false, TOKEN_PROGRAM_ID),
        (RECIPIENT_TOKEN_ACCOUNT_POS, "recipient_token_account", true, exp.recipient_token_account),
    ] {
        if account_at(&p, ix, pos, name, false, writable)? != want {
            return Err(OicError::unverifiable(format!("receive account `{name}` is not the expected account")));
        }
    }
    let recipient_idx = ix.accounts[RECIPIENT_TOKEN_ACCOUNT_POS];
    if ix.accounts.iter().filter(|a| **a == recipient_idx).count() != 1 {
        return Err(OicError::unverifiable("the recipient token account appears more than once"));
    }

    let ta = get_token_account(evidence, &exp.recipient_token_account)?;
    if ta.mint.as_slice() != exp.usdc_mint || ta.owner.as_slice() != exp.recipient_owner || ta.state != TOKEN_ACCOUNT_INITIALIZED {
        return Err(OicError::unverifiable("recipient token account is not an initialized USDC account of the funded wallet"));
    }
    if ta.close_authority.as_ref().is_some_and(|c| c.as_slice() != exp.recipient_owner) {
        return Err(OicError::unverifiable("recipient token account has a close authority other than its owner"));
    }
    let lamports_per_signature = get_u64(evidence, KEY_LAMPORTS_PER_SIGNATURE)?;
    let rent = get_u64(evidence, KEY_RENT_USED_NONCE)?;
    let payer_lamports = u64::from(msg.header.num_required_signatures)
        .checked_mul(lamports_per_signature)
        .and_then(|x| x.checked_add(envelope.priority_fee_lamports))
        .and_then(|x| x.checked_add(rent))
        .ok_or_else(|| OicError::budget("payer cost overflows"))?;
    if payer_lamports > exp.max_payer_lamports {
        return Err(OicError::budget(format!("payer would spend {payer_lamports} lamports, more than the approved {}", exp.max_payer_lamports)));
    }
    Ok(VerifiedReceive { message: m, used_nonce, credit, payer_lamports, envelope, signers })
}

/// Split Anchor `receive_message` data: discriminator, then Borsh
/// `Vec<u8>` message and `Vec<u8>` attestation, nothing after.
pub fn decode_receive_data(data: &[u8]) -> OicResult<(&[u8], &[u8])> {
    let rest = data
        .strip_prefix(&anchor_discriminator("receive_message")[..])
        .ok_or_else(|| OicError::unsupported("MessageTransmitter instruction is not receive_message"))?;
    let (message, rest) = borsh_bytes(rest)?;
    let (attestation, rest) = borsh_bytes(rest)?;
    if !rest.is_empty() {
        return Err(OicError::unverifiable("receive_message data has trailing bytes"));
    }
    Ok((message, attestation))
}

fn borsh_bytes(b: &[u8]) -> OicResult<(&[u8], &[u8])> {
    let len = b.get(..4).ok_or_else(|| OicError::unverifiable("truncated receive_message data"))?;
    let len = u32::from_le_bytes([len[0], len[1], len[2], len[3]]) as usize;
    let end = len.checked_add(4).filter(|e| *e <= b.len()).ok_or_else(|| OicError::unverifiable("truncated receive_message data"))?;
    Ok((&b[4..end], &b[end..]))
}

/// Delivery state after a lost or uncertain acknowledgment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReceiveState {
    /// The message was received and credited exactly `credit` once.
    Credited { credit: u64 },
    /// No rooted evidence of receipt yet: keep the delivery pending and
    /// never burn again or redirect.
    Pending,
}

/// Recover a receive by message identity from rooted evidence: whether the
/// `used_nonce` account exists, and the recipient's balance before the
/// receive and now. A used nonce with a balance change other than the
/// fixed credit is a conflict, not a success.
pub fn reconcile_receive(verified: &VerifiedReceive, used_nonce_exists: bool, balance_before: u64, balance_now: u64) -> OicResult<ReceiveState> {
    if !used_nonce_exists {
        if balance_now != balance_before {
            return Err(OicError::unverifiable("recipient balance moved without a used nonce; reconcile manually"));
        }
        return Ok(ReceiveState::Pending);
    }
    match balance_now.checked_sub(balance_before) {
        Some(d) if d == verified.credit => Ok(ReceiveState::Credited { credit: d }),
        _ => Err(OicError::unverifiable("used nonce exists but the recipient balance change is not the fixed credit")),
    }
}
