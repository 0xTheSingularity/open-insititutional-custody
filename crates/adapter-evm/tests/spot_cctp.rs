//! O03.08 (0xTheSingularity/uvm#2454): Base CCTP v2 burns.
//!
//! The vector is Base transaction 0xb759fff7…2b71, a recorded 200 USDC Base
//! to Solana fast burn (calldata minus an 8-byte frontend tag), as pinned in
//! uvm `gateway/src/route/cctp.rs`. Its mint recipient is derived here
//! independently with the Solana adapter's associated token account
//! derivation.
//!
//! Verify: `cargo test --locked -p oic-adapter-evm --test spot_cctp`

mod spot_fixtures;

use oic_adapter_evm::spot::cctp::*;
use oic_adapter_evm::spot::SpotEffect;
use oic_adapter_solana::address::{associated_token_address, TOKEN_PROGRAM_ID};
use oic_domain_types::*;
use spot_fixtures::*;

const RECORDED_BURN: &str = concat!(
    "8e0250ee",
    "000000000000000000000000000000000000000000000000000000000bebc200",
    "0000000000000000000000000000000000000000000000000000000000000005",
    "c38a5589e96c252f9034c59fee5a4227caf7ea474f1663817770831dfc81ee5f",
    "000000000000000000000000833589fcd6edb6e08f4c7c32d4f71b54bda02913",
    "caa0da1eec44e89949baa43ecd3fde9fa3b551c53f9dba7492caa875cfa5c474",
    "0000000000000000000000000000000000000000000000000000000000006590",
    "00000000000000000000000000000000000000000000000000000000000003e8",
);
const OWNER: &str = "B4jd7D8QcHmhLuWmeGfMvKSRmEwzyBfCzMW5Fb98jaSg";
const SOLANA_USDC: &str = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
const AMOUNT: u64 = 200_000_000;

fn b58(s: &str) -> [u8; 32] {
    bs58::decode(s).into_vec().unwrap().try_into().unwrap()
}

fn caller() -> [u8; 32] {
    h32("caa0da1eec44e89949baa43ecd3fde9fa3b551c53f9dba7492caa875cfa5c474").0
}

fn recipient() -> SolanaRecipient {
    let owner = b58(OWNER);
    let mint = b58(SOLANA_USDC);
    SolanaRecipient { owner, mint, token_program: TOKEN_PROGRAM_ID, token_account: associated_token_address(&owner, &mint, &TOKEN_PROGRAM_ID).unwrap(), account_exists: true }
}

fn terms() -> BurnTerms {
    BurnTerms {
        amount: u128::from(AMOUNT),
        destination_domain: SOLANA_DOMAIN,
        recipient: recipient(),
        approved_mint: b58(SOLANA_USDC),
        caller: CallerPolicy::Pinned(caller()),
        max_fee_ceiling: 26_000,
        finality_threshold: 1000,
        account_creation_permitted: false,
    }
}

fn recorded() -> Vec<u8> {
    hex::decode(RECORDED_BURN).unwrap()
}

#[test]
fn the_recorded_vector_decodes_and_its_recipient_is_derived_independently() {
    let b = decode_deposit_for_burn(&recorded()).unwrap();
    assert_eq!(b.amount, 200_000_000);
    assert_eq!(b.destination_domain, 5);
    assert_eq!(b.max_fee, 26_000);
    assert_eq!(b.min_finality_threshold, 1000);
    assert_eq!(b.burn_token, addr(BASE_USDC));
    assert_eq!(b.destination_caller, caller());
    assert_eq!(b.mint_recipient, recipient().token_account, "ATA(owner, USDC mint, SPL Token) is the recorded recipient");
    assert_eq!(bs58::encode(b.mint_recipient).into_string(), "EAJqyp4VNz5pMsqt21QDJUUtGY2mqJKxcm2oiH6iGcJJ");
    assert_eq!(encode_deposit_for_burn(&b), recorded(), "byte-exact re-encoding");

    let s = cctp_scenario(AMOUNT, recorded(), terms());
    let v = s.verify().expect("recorded burn under the pinned-caller policy");
    assert_eq!(v.effect, SpotEffect::Burn(b));
}

#[test]
fn pinned_and_zero_callers_follow_their_policies() {
    let b = decode_deposit_for_burn(&recorded()).unwrap();
    let zero = encode_deposit_for_burn(&DepositForBurn { destination_caller: [0; 32], ..b.clone() });

    // Zero caller under the "anyone" policy: accepted by default (D113 (c)).
    let anyone = BurnTerms { caller: CallerPolicy::Anyone, ..terms() };
    let mut s = cctp_scenario(AMOUNT, zero.clone(), anyone.clone());
    assert!(!oic_adapter_evm::spot::profile::SpotPolicy::default().refuse_zero_cctp_caller);
    s.verify().expect("zero caller under the default policy");
    // The rejected D14 path, off by default, still refuses it.
    s.policy.refuse_zero_cctp_caller = true;
    assert_eq!(s.verify().unwrap_err().code, ErrorCode::UnverifiableTransaction);
    // Non-default: an order that pins a relay refuses the zero caller.
    assert!(cctp_scenario(AMOUNT, zero.clone(), terms()).verify().is_err());
    // A pinned caller under the "anyone" policy is not what it permits.
    assert!(cctp_scenario(AMOUNT, recorded(), anyone).verify().is_err());
    // A zero pinned caller is never a pin.
    assert!(cctp_scenario(AMOUNT, zero, BurnTerms { caller: CallerPolicy::Pinned([0; 32]), ..terms() }).verify().is_err());
}

#[test]
fn each_argument_mutated_separately_is_refused() {
    let b = decode_deposit_for_burn(&recorded()).unwrap();
    let mutations: Vec<(&str, DepositForBurn)> = vec![
        ("amount", DepositForBurn { amount: b.amount + 1, ..b.clone() }),
        ("domain", DepositForBurn { destination_domain: 6, ..b.clone() }),
        ("recipient", DepositForBurn { mint_recipient: { let mut r = b.mint_recipient; r[31] ^= 1; r }, ..b.clone() }),
        ("burn token", DepositForBurn { burn_token: addr(BASE_USDBC), ..b.clone() }),
        ("caller", DepositForBurn { destination_caller: { let mut c = b.destination_caller; c[0] ^= 1; c }, ..b.clone() }),
        ("fee one above the ceiling", DepositForBurn { max_fee: 26_001, ..b.clone() }),
        ("threshold", DepositForBurn { min_finality_threshold: 2000, ..b.clone() }),
    ];
    for (what, m) in mutations {
        let e = cctp_scenario(AMOUNT, encode_deposit_for_burn(&m), terms()).verify().unwrap_err();
        assert_eq!(e.code, ErrorCode::UnverifiableTransaction, "{what}: {e}");
    }
    // A lower fee stays within the ceiling.
    cctp_scenario(AMOUNT, encode_deposit_for_burn(&DepositForBurn { max_fee: 25_999, ..b.clone() }), terms()).verify().expect("lower fee");

    // Another messenger deployment.
    let mut s = cctp_scenario(AMOUNT, recorded(), terms());
    s.action.calls[1].target = [0x28; 20];
    assert!(s.verify().is_err());
    // Trailing bytes (the recorded frontend tag) are refused.
    let mut tagged = recorded();
    tagged.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef, 0, 0, 0, 1]);
    assert_eq!(decode_deposit_for_burn(&tagged).unwrap_err().code, ErrorCode::UnverifiableTransaction);
}

#[test]
fn destination_evidence_and_account_creation_are_enforced() {
    // Evidence for another mint.
    let mut other_mint = terms();
    other_mint.recipient.mint = [0x11; 32];
    assert!(cctp_scenario(AMOUNT, recorded(), other_mint).verify().is_err());
    // Evidence naming another token account (owner's wallet instead of its ATA).
    let mut wallet = terms();
    wallet.recipient.token_account = wallet.recipient.owner;
    assert!(cctp_scenario(AMOUNT, recorded(), wallet).verify().is_err());
    // Missing account without permission to create it.
    let mut missing = terms();
    missing.recipient.account_exists = false;
    assert!(cctp_scenario(AMOUNT, recorded(), missing.clone()).verify().is_err());
    missing.account_creation_permitted = true;
    cctp_scenario(AMOUNT, recorded(), missing).verify().expect("creation authorized");
}
