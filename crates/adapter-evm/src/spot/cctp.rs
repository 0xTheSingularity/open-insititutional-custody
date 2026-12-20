//! Base CCTP v2 burns (O03.08, 0xTheSingularity/uvm#2454).
//!
//! [`verify_cctp_burn`] decodes TokenMessengerV2
//! `depositForBurn(amount, destinationDomain, mintRecipient, burnToken,
//! destinationCaller, maxFee, minFinalityThreshold)` and binds every
//! argument: the messenger deployment and burn token come from the
//! profile, the mint recipient must be the Solana token account named by
//! independently authenticated [`SolanaRecipient`] evidence (O04 owns that
//! verification), the caller follows [`CallerPolicy`] (D113 (c), which
//! replaces D14: by default the caller is zero and anyone may mint to the
//! fixed recipient), the fee may not exceed the ceiling, and the finality
//! threshold must be the signed one.

use super::abi::{require_canonical, split_selector, word_addr, word_u128, Args, Enc, Tok};
use super::action::ExecutorCall;
use super::profile::{SpotPolicy, VenueDeployment};
use crate::address::{to_address, Address};
use oic_domain_types::{OicError, OicResult};

/// `keccak256("depositForBurn(uint256,uint32,bytes32,address,bytes32,uint256,uint32)")[..4]`.
pub const SELECTOR_DEPOSIT_FOR_BURN: [u8; 4] = [0x8e, 0x02, 0x50, 0xee];
/// CCTP domain of Solana.
pub const SOLANA_DOMAIN: u32 = 5;

/// Decoded `depositForBurn`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DepositForBurn {
    /// Burned units.
    pub amount: u128,
    /// CCTP destination domain.
    pub destination_domain: u32,
    /// 32-byte mint recipient (a Solana token account).
    pub mint_recipient: [u8; 32],
    /// Burned token.
    pub burn_token: Address,
    /// Who may submit the mint; zero means anyone.
    pub destination_caller: [u8; 32],
    /// Largest fee Circle may take, in burned units.
    pub max_fee: u128,
    /// Minimum finality threshold (1000 fast, 2000 standard).
    pub min_finality_threshold: u32,
}

/// Canonical `depositForBurn` calldata.
pub fn encode_deposit_for_burn(b: &DepositForBurn) -> Vec<u8> {
    Enc::call(
        SELECTOR_DEPOSIT_FOR_BURN,
        &[
            Tok::Word(word_u128(b.amount)),
            Tok::Word(word_u128(u128::from(b.destination_domain))),
            Tok::Word(b.mint_recipient),
            Tok::Word(word_addr(&b.burn_token)),
            Tok::Word(b.destination_caller),
            Tok::Word(word_u128(b.max_fee)),
            Tok::Word(word_u128(u128::from(b.min_finality_threshold))),
        ],
    )
}

/// Decode `depositForBurn` strictly.
pub fn decode_deposit_for_burn(data: &[u8]) -> OicResult<DepositForBurn> {
    let (sel, args) = split_selector(data)?;
    if sel != SELECTOR_DEPOSIT_FOR_BURN {
        return Err(OicError::unsupported(format!("messenger selector 0x{} is not depositForBurn", hex::encode(sel))));
    }
    let a = Args(args);
    let b = DepositForBurn {
        amount: a.uint(0)?,
        destination_domain: u32::try_from(a.uint_bits(1, 32)?).expect("32 bits"),
        mint_recipient: *a.word(2)?,
        burn_token: a.address(3)?,
        destination_caller: *a.word(4)?,
        max_fee: a.uint(5)?,
        min_finality_threshold: u32::try_from(a.uint_bits(6, 32)?).expect("32 bits"),
    };
    require_canonical(data, &encode_deposit_for_burn(&b), "depositForBurn")?;
    Ok(b)
}

/// Authenticated Solana destination evidence (from O04's verifier).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SolanaRecipient {
    /// Owner wallet.
    pub owner: [u8; 32],
    /// Destination mint.
    pub mint: [u8; 32],
    /// Token program that owns the account.
    pub token_program: [u8; 32],
    /// The token account (the associated token account of owner and mint).
    pub token_account: [u8; 32],
    /// Whether the account exists at the evidence slot.
    pub account_exists: bool,
}

/// Who may submit the mint on the destination.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CallerPolicy {
    /// Only this caller (a relay). Not the default since D113; an order
    /// may still pin one.
    Pinned([u8; 32]),
    /// Anyone: `destinationCaller` is zero (D113 (c), the default).
    Anyone,
}

/// What the order authorizes the burn to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BurnTerms {
    /// Exact burned units.
    pub amount: u128,
    /// Destination domain.
    pub destination_domain: u32,
    /// Authenticated destination.
    pub recipient: SolanaRecipient,
    /// The mint the order approves on the destination.
    pub approved_mint: [u8; 32],
    /// F01's approved delivery authority.
    pub caller: CallerPolicy,
    /// Ceiling on `maxFee`.
    pub max_fee_ceiling: u128,
    /// Signed finality threshold.
    pub finality_threshold: u32,
    /// Whether F01 permits creating a missing destination account.
    pub account_creation_permitted: bool,
}

/// Verify a CCTP use call against the profile and the order.
///
/// Refuses (`ScopeMismatch`) a venue that is not CCTP v2 and
/// (`UnverifiableTransaction`): another messenger or native value, another
/// burn token, amount, domain or finality threshold, a fee above the
/// ceiling, a recipient that is not the authenticated token account, a
/// destination mint the order did not approve, a missing account the
/// policy does not let us create, a caller other than the one the order's
/// [`CallerPolicy`] names, and a zero caller under
/// [`SpotPolicy::refuse_zero_cctp_caller`] (the rejected D14 path).
pub fn verify_cctp_burn(call: &ExecutorCall, venue: &VenueDeployment, terms: &BurnTerms, policy: &SpotPolicy) -> OicResult<DepositForBurn> {
    let VenueDeployment::CctpV2 { token_messenger, burn_token } = venue else {
        return Err(OicError::scope("spot profile venue is not CCTP v2"));
    };
    if call.target != to_address(token_messenger.as_slice(), "token messenger")? || call.value != 0 {
        return Err(OicError::unverifiable("burn is not a zero-value call to the profile's TokenMessengerV2"));
    }
    let b = decode_deposit_for_burn(&call.data)?;
    if b.burn_token != to_address(burn_token.as_slice(), "burn token")? {
        return Err(OicError::unverifiable("burn token is not the profile's token"));
    }
    if b.amount != terms.amount {
        return Err(OicError::unverifiable(format!("burn of {} units is not the reserved {}", b.amount, terms.amount)));
    }
    if b.destination_domain != terms.destination_domain {
        return Err(OicError::unverifiable(format!("destination domain {} is not {}", b.destination_domain, terms.destination_domain)));
    }
    if b.max_fee > terms.max_fee_ceiling {
        return Err(OicError::unverifiable(format!("maxFee {} exceeds the ceiling {}", b.max_fee, terms.max_fee_ceiling)));
    }
    if b.min_finality_threshold != terms.finality_threshold {
        return Err(OicError::unverifiable(format!("finality threshold {} is not the signed {}", b.min_finality_threshold, terms.finality_threshold)));
    }
    let r = &terms.recipient;
    if r.mint != terms.approved_mint {
        return Err(OicError::unverifiable("destination evidence names a mint the order did not approve"));
    }
    if b.mint_recipient != r.token_account {
        return Err(OicError::unverifiable("mint recipient is not the authenticated destination token account"));
    }
    if !r.account_exists && !terms.account_creation_permitted {
        return Err(OicError::unverifiable("destination token account does not exist and account creation is not authorized"));
    }
    match &terms.caller {
        CallerPolicy::Pinned(c) if b.destination_caller == *c && *c != [0u8; 32] => {}
        CallerPolicy::Anyone if b.destination_caller == [0u8; 32] && !policy.refuse_zero_cctp_caller => {}
        CallerPolicy::Anyone if b.destination_caller == [0u8; 32] => {
            return Err(OicError::unverifiable("a zero destination caller is refused under SpotPolicy::refuse_zero_cctp_caller (the D14 path D113 replaced)"))
        }
        _ => return Err(OicError::unverifiable("destination caller differs from the approved delivery authority")),
    }
    Ok(b)
}
