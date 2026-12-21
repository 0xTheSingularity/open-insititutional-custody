//! Restricted Solana profiles of O04 (0xTheSingularity/uvm#2147), offline.
//!
//! Every key, account and amount is synthetic; the amounts are the ones the
//! tickets name. Each test feeds one substitution at a time and expects the
//! verifier to refuse it before any signature is requested.

use ed25519_dalek::{Signer, SigningKey, Verifier};
use oic_adapter_solana::address::*;
use oic_adapter_solana::evidence::*;
use oic_adapter_solana::instruction::*;
use oic_adapter_solana::message::{AddressTableLookup, CompiledInstruction, Message, MessageHeader, MessageVersion, Transaction, PACKET_DATA_SIZE};
use oic_adapter_solana::restricted::cctp::*;
use oic_adapter_solana::restricted::lock::*;
use oic_adapter_solana::restricted::outcome::*;
use oic_adapter_solana::restricted::signers::*;
use oic_adapter_solana::restricted::spot::*;
use oic_adapter_solana::restricted::token_account::*;
use oic_adapter_solana::restricted::{anchor_discriminator, Limits, FIXTURE_LIMITS};
use oic_adapter_solana::{compile_legacy_message, InstructionSpec};
use oic_domain_types::*;
use std::collections::BTreeMap;

const SLOT: u64 = 1_000;
const LAMPORTS_PER_SIG: u64 = 5_000;
const HEAD_HASH: [u8; 32] = [0x44; 32];
const NONCE_A: [u8; 32] = [0x55; 32];
const NONCE_B: [u8; 32] = [0x56; 32];
const NONCE_ACCOUNT: Pubkey = [0x33; 32];
const LIMITS: Limits = FIXTURE_LIMITS;

fn kp(seed: u8) -> SigningKey {
    let mut b = [0x22u8; 32];
    b[0] = seed;
    SigningKey::from_bytes(&b)
}

fn pk(seed: u8) -> Pubkey {
    kp(seed).verifying_key().to_bytes()
}

fn code<T: std::fmt::Debug>(r: OicResult<T>) -> ErrorCode {
    r.unwrap_err().code
}

fn le64(v: u64) -> Bytes {
    Bytes(v.to_le_bytes().to_vec())
}

fn canon<T: serde::Serialize>(v: &T) -> Bytes {
    Bytes(oic_canonical_encoding::canonical_bytes(v).unwrap())
}

/// Finalized evidence at `SLOT` with a block height and the base fee.
fn ev() -> EvidenceBundle {
    let mut items = BTreeMap::new();
    items.insert(KEY_LAMPORTS_PER_SIGNATURE.to_string(), le64(LAMPORTS_PER_SIG));
    items.insert(KEY_BLOCK_HEIGHT.to_string(), le64(900));
    EvidenceBundle {
        attestations: Vec::new(),
        chain_profile_id: ChainProfileId::unchecked("solana-devnet-v1"),
        network_id: NetworkId::unchecked("solana-devnet"),
        state: StateReference { height: SLOT, hash: Bytes(vec![7; 32]), commitment: "finalized".into() },
        sources: vec![EvidenceSourceId::unchecked("dev-node")],
        trust_level: EvidenceTrustLevel::DevelopmentSimulator,
        observed_at: UnixSeconds(1_700_000_000),
        max_staleness_seconds: 60,
        verifier_version: "test".into(),
        items,
    }
}

fn with_nonce(mut e: EvidenceBundle, authority: Pubkey, value: [u8; 32]) -> EvidenceBundle {
    e.items.insert(
        nonce_account_key(&NONCE_ACCOUNT),
        canon(&NonceAccountEvidence { authority: Bytes(authority.to_vec()), durable_nonce: Bytes(value.to_vec()) }),
    );
    e
}

fn spec(program_id: Pubkey, accounts: &[(Pubkey, bool, bool)], data: Vec<u8>) -> InstructionSpec {
    InstructionSpec { program_id, accounts: accounts.to_vec(), data }
}

fn advance(authority: Pubkey) -> InstructionSpec {
    spec(SYSTEM_PROGRAM_ID, &[(NONCE_ACCOUNT, false, true), (SYSVAR_RECENT_BLOCKHASHES_ID, false, false), (authority, true, false)], advance_nonce_account_data())
}

fn cu(limit: u32) -> InstructionSpec {
    spec(COMPUTE_BUDGET_PROGRAM_ID, &[], set_compute_unit_limit_data(limit))
}

fn cu_price(price: u64) -> InstructionSpec {
    spec(COMPUTE_BUDGET_PROGRAM_ID, &[], set_compute_unit_price_data(price))
}

fn compile(payer: Pubkey, specs: &[InstructionSpec], blockhash: [u8; 32]) -> Vec<u8> {
    compile_legacy_message(&payer, specs, blockhash).unwrap().encode()
}

fn sha(b: &[u8]) -> Hash32 {
    oic_canonical_encoding::sha256(b)
}

fn token_account(mint: Pubkey, owner: Pubkey, amount: u64) -> TokenAccountEvidence {
    TokenAccountEvidence { mint: Bytes(mint.to_vec()), owner: Bytes(owner.to_vec()), amount, delegate: None, close_authority: None, state: TOKEN_ACCOUNT_INITIALIZED }
}

fn usdc() -> Pubkey {
    [0xc6; 32]
}

// ---------------------------------------------------------------------------
// O04.01 and O04.02: reserved durable nonce (#2457, #2458)
// ---------------------------------------------------------------------------

fn reserved(bytes: &[u8]) -> NonceReservation {
    NonceReservation { nonce_account: NONCE_ACCOUNT, nonce_value: NONCE_A, nonce_authority: pk(1), payer: pk(1), candidate_sha256: sha(bytes), snapshot_slot: SLOT }
}

fn reserved_transfer(blockhash: [u8; 32]) -> Vec<u8> {
    let p = pk(1);
    compile(p, &[advance(p), cu(10_000), spec(SYSTEM_PROGRAM_ID, &[(p, true, true), ([0x22; 32], false, true)], system_transfer_data(5_000))], blockhash)
}

#[test]
fn reserved_nonce_is_the_blockhash_and_advances_first() {
    let bytes = reserved_transfer(NONCE_A);
    let e = with_nonce(ev(), pk(1), NONCE_A);
    let msg = check_reserved_nonce(&bytes, &reserved(&bytes), &e).unwrap();
    assert_eq!(msg.recent_blockhash, NONCE_A);
    // Independent decode of instruction zero: System Program, [nonce, sysvar, authority], tag 4.
    let first = &msg.instructions[0];
    assert_eq!(msg.account_keys[usize::from(first.program_id_index)], SYSTEM_PROGRAM_ID);
    let keys: Vec<Pubkey> = first.accounts.iter().map(|a| msg.account_keys[usize::from(*a)]).collect();
    assert_eq!(keys, [NONCE_ACCOUNT, SYSVAR_RECENT_BLOCKHASHES_ID, pk(1)]);
    assert_eq!(first.data, [4, 0, 0, 0]);
}

#[test]
fn reserved_nonce_refuses_every_changed_binding() {
    let bytes = reserved_transfer(NONCE_A);
    let r = reserved(&bytes);
    let good = with_nonce(ev(), pk(1), NONCE_A);

    // Unrelated (head) blockhash, even with a reservation over those bytes.
    let head = reserved_transfer(HEAD_HASH);
    assert_eq!(code(check_reserved_nonce(&head, &reserved(&head), &good)), ErrorCode::UnverifiableTransaction);
    // A different message than the reserved digest.
    let other = compile(pk(1), &[advance(pk(1)), cu(10_000), spec(SYSTEM_PROGRAM_ID, &[(pk(1), true, true), ([0x22; 32], false, true)], system_transfer_data(5_001))], NONCE_A);
    assert_eq!(code(check_reserved_nonce(&other, &r, &good)), ErrorCode::UnverifiableTransaction);
    // Changed account, authority or payer in the reservation.
    for bad in [
        NonceReservation { nonce_account: [0x34; 32], ..r.clone() },
        NonceReservation { nonce_authority: pk(9), ..r.clone() },
        NonceReservation { payer: pk(9), ..r.clone() },
    ] {
        assert_eq!(code(check_reserved_nonce(&bytes, &bad, &good)), ErrorCode::UnverifiableTransaction);
    }
    // Rooted account authority changed.
    assert_eq!(code(check_reserved_nonce(&bytes, &r, &with_nonce(ev(), pk(9), NONCE_A))), ErrorCode::UnverifiableTransaction);
    // Stale or consumed value: the account already holds B.
    assert_eq!(code(check_reserved_nonce(&bytes, &r, &with_nonce(ev(), pk(1), NONCE_B))), ErrorCode::StaleEvidence);
    // Mixed-height evidence and unrooted evidence.
    let mut mixed = good.clone();
    mixed.state.height = SLOT + 1;
    assert_eq!(code(check_reserved_nonce(&bytes, &r, &mixed)), ErrorCode::StaleEvidence);
    let mut confirmed = good.clone();
    confirmed.state.commitment = "confirmed".into();
    assert_eq!(code(check_reserved_nonce(&bytes, &r, &confirmed)), ErrorCode::StaleEvidence);
    // No nonce evidence at all.
    assert_eq!(code(check_reserved_nonce(&bytes, &r, &ev())), ErrorCode::StaleEvidence);
}

#[test]
fn reserved_nonce_refuses_reordered_and_injected_advances() {
    let p = pk(1);
    let e = with_nonce(ev(), p, NONCE_A);
    let transfer = || spec(SYSTEM_PROGRAM_ID, &[(p, true, true), ([0x22; 32], false, true)], system_transfer_data(5_000));
    for specs in [vec![cu(10_000), advance(p), transfer()], vec![advance(p), cu(10_000), transfer(), advance(p)], vec![cu(10_000), transfer()]] {
        let bytes = compile(p, &specs, NONCE_A);
        assert_eq!(code(check_reserved_nonce(&bytes, &reserved(&bytes), &e)), ErrorCode::UnverifiableTransaction);
    }
}

#[test]
fn reserved_packet_counts_signatures_1232_accepted_1233_refused() {
    let p = pk(1);
    let e = with_nonce(ev(), p, NONCE_A);
    let with_padding = |n: usize| {
        compile_legacy_message(&p, &[advance(p), cu(10_000), spec(MEMO_V2_PROGRAM_ID, &[], vec![b'x'; n])], NONCE_A).map(|m| m.encode())
    };
    let mut n = 0;
    while with_padding(n + 1).is_ok() {
        n += 1;
    }
    let bytes = with_padding(n).unwrap();
    assert_eq!(1 + 64 + bytes.len(), PACKET_DATA_SIZE);
    assert_eq!(PACKET_DATA_SIZE, 1_232);
    check_reserved_nonce(&bytes, &reserved(&bytes), &e).unwrap();
    assert_eq!(code(with_padding(n + 1)), ErrorCode::UnverifiableTransaction);
}

// ---------------------------------------------------------------------------
// O04.03: exact signer roles (#2459)
// ---------------------------------------------------------------------------

/// Payer 1, nonce authority 2, funded owner 3 (a TransferChecked authority).
fn three_role_message(owner_writable: bool) -> Vec<u8> {
    let (p, a, o) = (pk(1), pk(2), pk(3));
    compile(
        p,
        &[
            advance(a),
            cu(50_000),
            spec(TOKEN_PROGRAM_ID, &[([0x61; 32], false, true), (usdc(), false, false), ([0x62; 32], false, true), (o, true, owner_writable)], transfer_checked_data(1, 6)),
        ],
        NONCE_A,
    )
}

fn three_roles() -> SignerPolicy {
    SignerPolicy { roles: vec![(SignerRole::FeePayer, pk(1)), (SignerRole::NonceAuthority, pk(2)), (SignerRole::FundedOwner, pk(3))], shared: vec![] }
}

#[test]
fn distinct_roles_each_sign_the_same_message() {
    let bytes = three_role_message(false);
    let msg = Message::decode(&bytes).unwrap();
    let plan = check_signer_roles(&msg, &bytes, &three_roles()).unwrap();
    assert_eq!(plan.message_sha256, sha(&bytes));
    let order: Vec<Pubkey> = plan.signers.iter().map(|(k, _)| *k).collect();
    assert_eq!(order, msg.account_keys[..3]);
    let sigs: Vec<[u8; 64]> = order.iter().map(|k| [1u8, 2, 3].iter().map(|s| kp(*s)).find(|sk| sk.verifying_key().to_bytes() == *k).unwrap().sign(&bytes).to_bytes()).collect();
    let tx = Transaction::decode(&assemble_role_signatures(&bytes, &plan, &sigs).unwrap()).unwrap();
    // Each signature verified again with an independent verifier.
    for (sig, key) in tx.signatures.iter().zip(&tx.message.account_keys) {
        ed25519_dalek::VerifyingKey::from_bytes(key).unwrap().verify(&tx.message_bytes, &ed25519_dalek::Signature::from_bytes(sig)).unwrap();
    }

    // Missing, additional, reordered and substituted signatures.
    let missing = &sigs[..2];
    let mut extra = sigs.clone();
    extra.push(sigs[0]);
    let mut reordered = sigs.clone();
    reordered.swap(1, 2);
    let mut substituted = sigs.clone();
    substituted[2] = kp(9).sign(&bytes).to_bytes();
    for bad in [missing.to_vec(), extra, reordered, substituted] {
        assert_eq!(code(assemble_role_signatures(&bytes, &plan, &bad)), ErrorCode::InvalidSignature);
    }
}

#[test]
fn a_shared_role_needs_explicit_permission() {
    let p = pk(1);
    let bytes = compile(p, &[advance(p), cu(10_000), spec(SYSTEM_PROGRAM_ID, &[(p, true, true), ([0x22; 32], false, true)], system_transfer_data(1))], NONCE_A);
    let msg = Message::decode(&bytes).unwrap();
    let mut policy = SignerPolicy { roles: vec![(SignerRole::FeePayer, p), (SignerRole::NonceAuthority, p)], shared: vec![] };
    assert_eq!(code(check_signer_roles(&msg, &bytes, &policy)), ErrorCode::UnverifiableTransaction);
    policy.shared.push((SignerRole::NonceAuthority, SignerRole::FeePayer));
    let plan = check_signer_roles(&msg, &bytes, &policy).unwrap();
    assert_eq!(plan.signers, vec![(p, vec![SignerRole::FeePayer, SignerRole::NonceAuthority])]);
}

#[test]
fn missing_extra_substituted_or_escalated_signers_are_refused() {
    let bytes = three_role_message(false);
    let msg = Message::decode(&bytes).unwrap();
    let base = three_roles();
    // Policy names an executor the message never asks to sign.
    let mut missing = base.clone();
    missing.roles.push((SignerRole::Executor, pk(4)));
    // Message needs the owner, policy does not name it.
    let extra = SignerPolicy { roles: base.roles[..2].to_vec(), shared: vec![] };
    // Owner substituted.
    let mut substituted = base.clone();
    substituted.roles[2].1 = pk(5);
    // Payer substituted.
    let mut payer = base.clone();
    payer.roles[0].1 = pk(5);
    for policy in [missing, extra, substituted, payer] {
        assert_eq!(code(check_signer_roles(&msg, &bytes, &policy)), ErrorCode::UnverifiableTransaction);
    }
    // The owner as a writable signer is a privilege escalation.
    let escalated = three_role_message(true);
    assert_eq!(code(check_signer_roles(&Message::decode(&escalated).unwrap(), &escalated, &base)), ErrorCode::UnverifiableTransaction);
}

#[test]
fn compute_limits_hold_at_the_boundary() {
    use oic_adapter_solana::restricted::{parse, split_envelope};
    let p = pk(1);
    let msg = |specs: &[InstructionSpec]| compile(p, specs, NONCE_A);
    let body = || spec(SYSTEM_PROGRAM_ID, &[(p, true, true), ([0x22; 32], false, true)], system_transfer_data(1));
    let envelope = |b: &[u8]| split_envelope(&parse(b, &ev()).unwrap(), &LIMITS);
    // Exactly at the approved limit and priority fee: 400,000 CU at 25,000 micro-lamports = 10,000 lamports.
    let at = envelope(&msg(&[cu(400_000), cu_price(25_000), body()])).unwrap();
    assert_eq!((at.compute_unit_limit, at.priority_fee_lamports), (400_000, 10_000));
    assert_eq!(code(envelope(&msg(&[cu(400_001), body()]))), ErrorCode::BudgetExceeded);
    assert_eq!(code(envelope(&msg(&[cu(400_000), cu_price(25_003), body()]))), ErrorCode::BudgetExceeded);
    assert_eq!(code(envelope(&msg(&[body()]))), ErrorCode::UnverifiableTransaction);
    assert_eq!(code(envelope(&msg(&[cu(1), cu(1), body()]))), ErrorCode::UnsupportedCapability);
}

// ---------------------------------------------------------------------------
// O04.04: authorized token account creation (#2460)
// ---------------------------------------------------------------------------

const RENT: u64 = 2_039_280;

fn mint_evidence(program: Pubkey) -> MintEvidence {
    MintEvidence { owner_program: Bytes(program.to_vec()), data_len: 82, decimals: 6, is_initialized: true, mint_authority: None, freeze_authority: None }
}

struct Creation {
    auth: TokenAccountCreation,
    evidence: EvidenceBundle,
}

/// Payer 1 creates the USDC account of wallet 3; evidence says it is absent.
fn creation() -> Creation {
    let (payer, owner) = (pk(1), pk(3));
    let account = associated_token_address(&owner, &usdc(), &TOKEN_PROGRAM_ID).unwrap();
    let mut e = ev();
    e.items.insert(KEY_RENT_TOKEN_ACCOUNT.to_string(), le64(RENT));
    e.items.insert(mint_key(&usdc()), canon(&mint_evidence(TOKEN_PROGRAM_ID)));
    e.items.insert(account_absent_key(&account), Bytes(vec![1]));
    Creation {
        auth: TokenAccountCreation { payer, owner, mint: usdc(), account, token_program: TOKEN_PROGRAM_ID, max_rent_lamports: RENT },
        evidence: e,
    }
}

fn create_message(payer: Pubkey, account: Pubkey, owner: Pubkey, mint: Pubkey, token_program: Pubkey, data: Vec<u8>) -> Vec<u8> {
    compile(
        payer,
        &[
            cu(30_000),
            spec(ATA_PROGRAM_ID, &[(payer, true, true), (account, false, true), (owner, false, false), (mint, false, false), (SYSTEM_PROGRAM_ID, false, false), (token_program, false, false)], data),
        ],
        HEAD_HASH,
    )
}

fn authorized(c: &Creation) -> Vec<u8> {
    let a = &c.auth;
    create_message(a.payer, a.account, a.owner, a.mint, a.token_program, ata_create_idempotent_data())
}

#[test]
fn an_approved_creation_of_an_absent_account_spends_its_rent_once() {
    let c = creation();
    let v = verify_token_account_creation(&authorized(&c), &c.auth, &SignerPolicy::payer_only(pk(1)), &LIMITS, &c.evidence).unwrap();
    assert_eq!(v.effect, CreationEffect::Creates { rent_lamports: RENT });
    assert_eq!(v.signers.signers.len(), 1);
}

#[test]
fn an_existing_authorized_account_keeps_its_exit_delegate_and_costs_no_rent() {
    let mut c = creation();
    c.evidence.items.remove(&account_absent_key(&c.auth.account));
    let mut existing = token_account(usdc(), pk(3), 7);
    existing.delegate = Some(Bytes(vec![0xde; 32])); // exit delegate
    c.evidence.items.insert(token_account_key(&c.auth.account), canon(&existing));
    let v = verify_token_account_creation(&authorized(&c), &c.auth, &SignerPolicy::payer_only(pk(1)), &LIMITS, &c.evidence).unwrap();
    assert_eq!(v.effect, CreationEffect::AlreadyExists { existing: existing.clone() });

    // Conflicting existing accounts: another owner, another mint, frozen, foreign close authority.
    let mut other_owner = existing.clone();
    other_owner.owner = Bytes(pk(9).to_vec());
    let mut other_mint = existing.clone();
    other_mint.mint = Bytes(vec![0xc7; 32]);
    let mut frozen = existing.clone();
    frozen.state = TOKEN_ACCOUNT_FROZEN;
    let mut closer = existing;
    closer.close_authority = Some(Bytes(pk(9).to_vec()));
    for conflict in [other_owner, other_mint, frozen, closer] {
        c.evidence.items.insert(token_account_key(&c.auth.account), canon(&conflict));
        assert_eq!(code(verify_token_account_creation(&authorized(&c), &c.auth, &SignerPolicy::payer_only(pk(1)), &LIMITS, &c.evidence)), ErrorCode::UnverifiableTransaction);
    }
}

#[test]
fn each_substituted_creation_field_is_refused() {
    let c = creation();
    let a = &c.auth;
    let policy = SignerPolicy::payer_only(a.payer);
    let other_mint = [0xc7; 32];
    let other_owner = pk(9);
    let cases: Vec<(Vec<u8>, SignerPolicy, ErrorCode)> = vec![
        // Mint, with the account derived for it so only the mint differs.
        (create_message(a.payer, associated_token_address(&a.owner, &other_mint, &TOKEN_PROGRAM_ID).unwrap(), a.owner, other_mint, TOKEN_PROGRAM_ID, ata_create_idempotent_data()), policy.clone(), ErrorCode::UnverifiableTransaction),
        // Owner, likewise.
        (create_message(a.payer, associated_token_address(&other_owner, &a.mint, &TOKEN_PROGRAM_ID).unwrap(), other_owner, a.mint, TOKEN_PROGRAM_ID, ata_create_idempotent_data()), policy.clone(), ErrorCode::UnverifiableTransaction),
        // Account: a non-derived address.
        (create_message(a.payer, [0x99; 32], a.owner, a.mint, TOKEN_PROGRAM_ID, ata_create_idempotent_data()), policy.clone(), ErrorCode::UnverifiableTransaction),
        // Payer: another funded key that signs for itself.
        (create_message(pk(4), a.account, a.owner, a.mint, TOKEN_PROGRAM_ID, ata_create_idempotent_data()), SignerPolicy::payer_only(pk(4)), ErrorCode::UnverifiableTransaction),
        // Token program: Token-2022.
        (create_message(a.payer, a.account, a.owner, a.mint, TOKEN_2022_PROGRAM_ID, ata_create_idempotent_data()), policy.clone(), ErrorCode::UnsupportedCapability),
        // Non-idempotent Create.
        (create_message(a.payer, a.account, a.owner, a.mint, TOKEN_PROGRAM_ID, vec![]), policy.clone(), ErrorCode::UnverifiableTransaction),
    ];
    for (bytes, p, want) in cases {
        assert_eq!(code(verify_token_account_creation(&bytes, a, &p, &LIMITS, &c.evidence)), want);
    }
    // Another program invoked in place of the ATA program.
    let wrong_program = compile(a.payer, &[cu(30_000), spec([0x77; 32], &[(a.payer, true, true), (a.account, false, true)], vec![1])], HEAD_HASH);
    assert_eq!(code(verify_token_account_creation(&wrong_program, a, &policy, &LIMITS, &c.evidence)), ErrorCode::UnsupportedCapability);
    // A second action after the creation.
    let two = compile(
        a.payer,
        &[
            cu(30_000),
            spec(ATA_PROGRAM_ID, &[(a.payer, true, true), (a.account, false, true), (a.owner, false, false), (a.mint, false, false), (SYSTEM_PROGRAM_ID, false, false), (TOKEN_PROGRAM_ID, false, false)], ata_create_idempotent_data()),
            spec(SYSTEM_PROGRAM_ID, &[(a.payer, true, true), ([0x22; 32], false, true)], system_transfer_data(1)),
        ],
        HEAD_HASH,
    );
    assert_eq!(code(verify_token_account_creation(&two, a, &policy, &LIMITS, &c.evidence)), ErrorCode::UnsupportedCapability);
}

#[test]
fn excess_rent_and_unproven_account_state_are_refused() {
    let mut c = creation();
    c.evidence.items.insert(KEY_RENT_TOKEN_ACCOUNT.to_string(), le64(RENT + 1));
    let policy = SignerPolicy::payer_only(pk(1));
    assert_eq!(code(verify_token_account_creation(&authorized(&c), &c.auth, &policy, &LIMITS, &c.evidence)), ErrorCode::BudgetExceeded);
    let mut c = creation();
    c.evidence.items.remove(&account_absent_key(&c.auth.account));
    assert_eq!(code(verify_token_account_creation(&authorized(&c), &c.auth, &policy, &LIMITS, &c.evidence)), ErrorCode::StaleEvidence);
    let mut c = creation();
    c.evidence.items.insert(token_account_key(&c.auth.account), canon(&token_account(usdc(), pk(3), 0)));
    assert_eq!(code(verify_token_account_creation(&authorized(&c), &c.auth, &policy, &LIMITS, &c.evidence)), ErrorCode::StaleEvidence);
}

// ---------------------------------------------------------------------------
// O04.05: CCTP v2 receive (#2461)
// ---------------------------------------------------------------------------

const BASE_DOMAIN: u32 = 6;
const BURN_AMOUNT: u64 = 100_000_000;
const DEDUCTION: u64 = 200_000;
const USED_NONCE_RENT: u64 = 1_447_680;

#[derive(Clone)]
struct Burn {
    source: u32,
    destination: u32,
    nonce: [u8; 32],
    caller: [u8; 32],
    mint_recipient: [u8; 32],
    amount: u64,
    max_fee: u64,
    fee_executed: u64,
}

fn u256(v: u64) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[24..].copy_from_slice(&v.to_be_bytes());
    b
}

fn tmm() -> Pubkey {
    TOKEN_MESSENGER_MINTER_V2
}

fn source_sender() -> [u8; 32] {
    [0xaa; 32]
}

fn burn_token() -> [u8; 32] {
    [0xbb; 32]
}

fn recipient_ata() -> Pubkey {
    associated_token_address(&pk(3), &usdc(), &TOKEN_PROGRAM_ID).unwrap()
}

impl Burn {
    fn synthetic() -> Self {
        Burn { source: BASE_DOMAIN, destination: SOLANA_DOMAIN, nonce: [0x42; 32], caller: [0; 32], mint_recipient: recipient_ata(), amount: BURN_AMOUNT, max_fee: DEDUCTION, fee_executed: DEDUCTION }
    }

    /// Byte layout of circlefin/solana-cctp-contracts programs/v2 message.rs and burn_message.rs.
    fn encode(&self) -> Vec<u8> {
        let mut m = Vec::new();
        m.extend(1u32.to_be_bytes());
        m.extend(self.source.to_be_bytes());
        m.extend(self.destination.to_be_bytes());
        m.extend(self.nonce);
        m.extend(source_sender());
        m.extend(tmm());
        m.extend(self.caller);
        m.extend(2000u32.to_be_bytes());
        m.extend(2000u32.to_be_bytes());
        assert_eq!(m.len(), 148);
        m.extend(1u32.to_be_bytes());
        m.extend(burn_token());
        m.extend(self.mint_recipient);
        m.extend(u256(self.amount));
        m.extend([0xab; 32]);
        m.extend(u256(self.max_fee));
        m.extend(u256(self.fee_executed));
        m.extend(u256(0));
        assert_eq!(m.len(), 148 + 228);
        m
    }
}

/// The resolved account list of a receive, static keys first.
struct ReceiveKeys {
    payer: Pubkey,
    relay: Pubkey,
    used_nonce: Pubkey,
    recipient: Pubkey,
}

/// A v0 receive: payer and relay sign; the 20 accounts come from one lookup
/// table except the signers and the program.
fn receive_tx(burn: &Burn, k: &ReceiveKeys) -> (Vec<u8>, EvidenceBundle) {
    let (authority_pda, _) = find_program_address(&[b"message_transmitter_authority", &tmm()], &MESSAGE_TRANSMITTER_V2).unwrap();
    let named = |b: u8| [b; 32];
    let statics = vec![k.payer, k.relay, COMPUTE_BUDGET_PROGRAM_ID, MESSAGE_TRANSMITTER_V2];
    let writable = vec![k.used_nonce, named(0xe1), named(0xe2), k.recipient, named(0xe3)]; // used_nonce, local_token, fee_recipient, recipient, custody
    let readonly = vec![authority_pda, named(0xe4), SYSTEM_PROGRAM_ID, named(0xe5), tmm(), named(0xe6), named(0xe7), named(0xe8), named(0xe9), TOKEN_PROGRAM_ID, named(0xea)];
    let resolved: Vec<Pubkey> = statics.iter().chain(&writable).chain(&readonly).copied().collect();
    let at = |key: Pubkey| resolved.iter().position(|x| *x == key).unwrap() as u8;
    let order = [
        k.payer, k.relay, authority_pda, named(0xe4), k.used_nonce, tmm(), SYSTEM_PROGRAM_ID, named(0xe5), MESSAGE_TRANSMITTER_V2,
        named(0xe6), named(0xe7), named(0xe8), named(0xe1), named(0xe9), named(0xe2), k.recipient, named(0xe3), TOKEN_PROGRAM_ID, named(0xea), tmm(),
    ];
    let mut data = anchor_discriminator("receive_message").to_vec();
    let message = burn.encode();
    data.extend((message.len() as u32).to_le_bytes());
    data.extend(&message);
    data.extend(130u32.to_le_bytes());
    data.extend([0x11; 130]);
    let table: Pubkey = [0xf0; 32];
    let msg = Message {
        version: MessageVersion::V0,
        header: MessageHeader { num_required_signatures: 2, num_readonly_signed_accounts: 1, num_readonly_unsigned_accounts: 2 },
        account_keys: statics,
        recent_blockhash: HEAD_HASH,
        instructions: vec![
            CompiledInstruction { program_id_index: 2, accounts: vec![], data: set_compute_unit_limit_data(200_000) },
            CompiledInstruction { program_id_index: 3, accounts: order.iter().map(|k| at(*k)).collect(), data },
        ],
        address_table_lookups: vec![AddressTableLookup { account_key: table, writable_indexes: (0..5).collect(), readonly_indexes: (5..16).collect() }],
    };
    let mut e = ev();
    e.items.insert(
        alt_key(&table),
        canon(&AddressLookupTableEvidence { addresses: writable.iter().chain(&readonly).map(|a| Bytes(a.to_vec())).collect(), deactivation_slot: u64::MAX, last_extended_slot: 10 }),
    );
    e.items.insert(token_account_key(&recipient_ata()), canon(&token_account(usdc(), pk(3), 0)));
    e.items.insert(KEY_RENT_USED_NONCE.to_string(), le64(USED_NONCE_RENT));
    (msg.encode(), e)
}

fn receive_keys(burn: &Burn) -> ReceiveKeys {
    ReceiveKeys { payer: pk(8), relay: pk(7), used_nonce: find_program_address(&[b"used_nonce", &burn.nonce], &MESSAGE_TRANSMITTER_V2).unwrap().0, recipient: recipient_ata() }
}

fn receive_expectation() -> CctpReceiveExpectation {
    CctpReceiveExpectation {
        message_transmitter: MESSAGE_TRANSMITTER_V2,
        token_messenger_minter: tmm(),
        source_domain: BASE_DOMAIN,
        source_sender: source_sender(),
        burn_token: burn_token(),
        nonce: [0x42; 32],
        attested_message_sha256: sha(&Burn::synthetic().encode()),
        amount: BURN_AMOUNT,
        max_deduction: DEDUCTION,
        credit: 99_800_000,
        recipient_token_account: recipient_ata(),
        recipient_owner: pk(3),
        usdc_mint: usdc(),
        caller: DEFAULT_DESTINATION_CALLER,
        max_payer_lamports: 2 * LAMPORTS_PER_SIG + USED_NONCE_RENT,
    }
}

/// The non-default pinned-relay case: a burn naming relay 7 as caller.
fn pinned_burn() -> Burn {
    Burn { caller: pk(7), ..Burn::synthetic() }
}

fn pinned_expectation() -> CctpReceiveExpectation {
    CctpReceiveExpectation { attested_message_sha256: sha(&pinned_burn().encode()), caller: DestinationCallerPolicy::PinnedTo(pk(7)), ..receive_expectation() }
}

/// Independent payer 8 and submitter 7. No trading signer.
fn relay_policy() -> SignerPolicy {
    SignerPolicy { roles: vec![(SignerRole::FeePayer, pk(8)), (SignerRole::Relay, pk(7))], shared: vec![] }
}

#[test]
fn a_fixed_receive_credits_99_800_000_once_with_trading_signers_offline() {
    let burn = Burn::synthetic();
    let (bytes, e) = receive_tx(&burn, &receive_keys(&burn));
    let v = verify_cctp_receive(&bytes, &receive_expectation(), &relay_policy(), &LIMITS, &e).unwrap();
    assert_eq!(v.credit, 99_800_000);
    assert_eq!(v.message.amount - v.message.fee_executed, 99_800_000);
    assert_eq!(v.payer_lamports, 2 * LAMPORTS_PER_SIG + USED_NONCE_RENT);
    let signers: Vec<Pubkey> = v.signers.signers.iter().map(|(k, _)| *k).collect();
    assert_eq!(signers, [pk(8), pk(7)]);
    assert!(!signers.contains(&pk(10)), "the trading signer takes no part");

    // Recovery after a lost acknowledgment, by message identity.
    assert_eq!(reconcile_receive(&v, false, 5, 5).unwrap(), ReceiveState::Pending);
    assert_eq!(reconcile_receive(&v, true, 5, 5 + 99_800_000).unwrap(), ReceiveState::Credited { credit: 99_800_000 });
    assert!(reconcile_receive(&v, true, 5, 5 + 99_799_999).is_err());
    assert!(reconcile_receive(&v, false, 5, 6).is_err());
}

#[test]
fn altered_messages_destinations_and_signers_are_refused() {
    let exp = receive_expectation();
    let check = |burn: &Burn, keys: &ReceiveKeys, exp: &CctpReceiveExpectation, policy: &SignerPolicy| {
        let (bytes, e) = receive_tx(burn, keys);
        verify_cctp_receive(&bytes, exp, policy, &LIMITS, &e)
    };
    let burn = Burn::synthetic();
    let keys = receive_keys(&burn);
    // Altered attested messages: each field, with the expectation still pinned to the original attestation.
    for altered in [
        Burn { source: 0, ..burn.clone() },
        Burn { destination: 6, ..burn.clone() },
        Burn { nonce: [0x43; 32], ..burn.clone() },
        Burn { mint_recipient: [0x99; 32], ..burn.clone() },
        Burn { amount: BURN_AMOUNT + 1, ..burn.clone() },
        Burn { fee_executed: DEDUCTION - 1, ..burn.clone() },
        Burn { caller: pk(7), ..burn.clone() },
    ] {
        assert_eq!(code(check(&altered, &receive_keys(&altered), &exp, &relay_policy())), ErrorCode::UnverifiableTransaction);
    }
    // Redirected recipient account in the instruction.
    let redirected = ReceiveKeys { recipient: [0x99; 32], ..receive_keys(&burn) };
    assert_eq!(code(check(&burn, &redirected, &exp, &relay_policy())), ErrorCode::UnverifiableTransaction);
    // With the zero caller (D113) any submitter may deliver the fixed credit.
    let anyone = ReceiveKeys { relay: pk(11), ..receive_keys(&burn) };
    let anyone_policy = SignerPolicy { roles: vec![(SignerRole::FeePayer, pk(8)), (SignerRole::Relay, pk(11))], shared: vec![] };
    assert_eq!(check(&burn, &anyone, &exp, &anyone_policy).unwrap().credit, 99_800_000);
    // A substituted payer.
    let payer = ReceiveKeys { payer: pk(10), ..receive_keys(&burn) };
    assert_eq!(code(check(&burn, &payer, &exp, &relay_policy())), ErrorCode::UnverifiableTransaction);
    // Deduction above the order's maximum, with a matching attestation.
    let greedy = Burn { max_fee: DEDUCTION + 1, fee_executed: DEDUCTION + 1, ..burn.clone() };
    let greedy_exp = CctpReceiveExpectation { attested_message_sha256: sha(&greedy.encode()), credit: BURN_AMOUNT - DEDUCTION - 1, ..exp.clone() };
    assert_eq!(code(check(&greedy, &receive_keys(&greedy), &greedy_exp, &relay_policy())), ErrorCode::BudgetExceeded);
    // SOL payer budget one lamport short.
    let poor = CctpReceiveExpectation { max_payer_lamports: exp.max_payer_lamports - 1, ..exp.clone() };
    assert_eq!(code(check(&burn, &keys, &poor, &relay_policy())), ErrorCode::BudgetExceeded);
    // The default (zero caller) refuses a burn that pins a caller.
    let pinned = CctpReceiveExpectation { attested_message_sha256: sha(&pinned_burn().encode()), ..exp.clone() };
    assert_eq!(code(check(&pinned_burn(), &receive_keys(&pinned_burn()), &pinned, &relay_policy())), ErrorCode::UnverifiableTransaction);
}

#[test]
fn the_non_default_pinned_relay_policy_still_holds() {
    let exp = pinned_expectation();
    let burn = pinned_burn();
    let check = |burn: &Burn, keys: &ReceiveKeys, exp: &CctpReceiveExpectation, policy: &SignerPolicy| {
        let (bytes, e) = receive_tx(burn, keys);
        verify_cctp_receive(&bytes, exp, policy, &LIMITS, &e)
    };
    assert_eq!(check(&burn, &receive_keys(&burn), &exp, &relay_policy()).unwrap().credit, 99_800_000);
    // A trading signer, or any other submitter, instead of the pinned relay.
    for other in [pk(10), pk(11)] {
        let keys = ReceiveKeys { relay: other, ..receive_keys(&burn) };
        let policy = SignerPolicy { roles: vec![(SignerRole::FeePayer, pk(8)), (SignerRole::Relay, other)], shared: vec![] };
        assert_eq!(code(check(&burn, &keys, &exp, &policy)), ErrorCode::UnverifiableTransaction);
    }
    // The pinned policy refuses a zero-caller burn.
    let zero = Burn::synthetic();
    let zero_exp = CctpReceiveExpectation { attested_message_sha256: sha(&zero.encode()), ..exp.clone() };
    assert_eq!(code(check(&zero, &receive_keys(&zero), &zero_exp, &relay_policy())), ErrorCode::UnverifiableTransaction);
}

#[test]
fn a_reattested_burn_with_any_changed_field_is_still_refused() {
    let burn = Burn::synthetic();
    for altered in [
        Burn { source: 0, ..burn.clone() },
        Burn { destination: 6, ..burn.clone() },
        Burn { nonce: [0x43; 32], ..burn.clone() },
        Burn { mint_recipient: [0x99; 32], ..burn.clone() },
        Burn { amount: BURN_AMOUNT + 1, ..burn.clone() },
        Burn { fee_executed: DEDUCTION - 1, ..burn.clone() },
        Burn { caller: pk(7), ..burn.clone() },
    ] {
        let exp = CctpReceiveExpectation { attested_message_sha256: sha(&altered.encode()), ..receive_expectation() };
        let (bytes, e) = receive_tx(&altered, &receive_keys(&altered));
        assert_eq!(code(verify_cctp_receive(&bytes, &exp, &relay_policy(), &LIMITS, &e)), ErrorCode::UnverifiableTransaction);
    }
}

// ---------------------------------------------------------------------------
// O04.06: exact spot swap on every Raydium pool type (#2462, D42)
// ---------------------------------------------------------------------------

const SWAP_INPUT: u64 = 99_800_000;
const SWAP_FLOOR: u64 = 450_000_000;

struct SwapFx {
    exp: SpotSwapExpectation,
    evidence: EvidenceBundle,
    amm_config: Pubkey,
    observation: Pubkey,
}

/// A WSOL/USDC pool of `kind`: token 0 (AMM v4 coin) is wrapped SOL, token 1
/// (pc) is USDC. The owner swaps 99,800,000 USDC for at least the floor.
fn swap_fx(kind: RaydiumPoolKind) -> SwapFx {
    let owner = pk(3);
    let pool: Pubkey = [0xb0; 32];
    let (amm_config, observation) = ([0xb1; 32], [0xb2; 32]);
    let (usdc_vault, sol_vault) = ([0xb3; 32], [0xb4; 32]);
    let input = associated_token_address(&owner, &usdc(), &TOKEN_PROGRAM_ID).unwrap();
    let output = associated_token_address(&owner, &NATIVE_MINT, &TOKEN_PROGRAM_ID).unwrap();
    let anchored = kind != RaydiumPoolKind::AmmV4;
    let mut e = ev();
    e.items.insert(
        raydium_pool_key(&pool),
        canon(&RaydiumPoolEvidence {
            kind,
            amm_config: anchored.then(|| Bytes(amm_config.to_vec())),
            token_mint_0: Bytes(NATIVE_MINT.to_vec()),
            token_mint_1: Bytes(usdc().to_vec()),
            token_vault_0: Bytes(sol_vault.to_vec()),
            token_vault_1: Bytes(usdc_vault.to_vec()),
            observation: anchored.then(|| Bytes(observation.to_vec())),
            slot: SLOT,
        }),
    );
    e.items.insert(token_account_key(&input), canon(&token_account(usdc(), owner, SWAP_INPUT)));
    e.items.insert(token_account_key(&output), canon(&token_account(NATIVE_MINT, owner, 0)));
    SwapFx {
        exp: SpotSwapExpectation {
            kind,
            owner,
            pool,
            input_mint: usdc(),
            output_mint: NATIVE_MINT,
            input_vault: usdc_vault,
            output_vault: sol_vault,
            input_token_account: input,
            output_token_account: output,
            exact_input: SWAP_INPUT,
            minimum_output: SWAP_FLOOR,
            deadline_block_height: 950,
        },
        evidence: e,
        amm_config,
        observation,
    }
}

fn clmm_data(amount: u64, floor: u64, price_limit: u128, base_input: bool) -> Vec<u8> {
    let mut d = anchor_discriminator("swap_v2").to_vec();
    d.extend(amount.to_le_bytes());
    d.extend(floor.to_le_bytes());
    d.extend(price_limit.to_le_bytes());
    d.push(base_input as u8);
    d
}

/// Exact-input swap data of `kind`, encoded independently from each program's source.
fn swap_data(kind: RaydiumPoolKind, amount: u64, floor: u64) -> Vec<u8> {
    let mut d = match kind {
        RaydiumPoolKind::Clmm => return clmm_data(amount, floor, 0, true),
        RaydiumPoolKind::Cpmm => anchor_discriminator("swap_base_input").to_vec(),
        RaydiumPoolKind::AmmV4 => vec![16],
    };
    d.extend(amount.to_le_bytes());
    d.extend(floor.to_le_bytes());
    d
}

/// The swap instruction of `f`'s pool type, with `vault` in place of the input vault.
fn swap_ix(f: &SwapFx, vault: Pubkey, data: Vec<u8>) -> InstructionSpec {
    let x = &f.exp;
    let accounts: Vec<(Pubkey, bool, bool)> = match x.kind {
        RaydiumPoolKind::Clmm => vec![
            (x.owner, true, true),
            (f.amm_config, false, false),
            (x.pool, false, true),
            (x.input_token_account, false, true),
            (x.output_token_account, false, true),
            (x.input_vault, false, true),
            (x.output_vault, false, true),
            (f.observation, false, true),
            (TOKEN_PROGRAM_ID, false, false),
            (TOKEN_2022_PROGRAM_ID, false, false),
            (MEMO_V2_PROGRAM_ID, false, false),
            (x.input_mint, false, false),
            (x.output_mint, false, false),
            ([0xc1; 32], false, true),
            ([0xc2; 32], false, true),
        ],
        RaydiumPoolKind::Cpmm => vec![
            (x.owner, true, false),
            // GpMZbSM2GgvTKHJirzeGfMFoaZ8UR2X7F4v8vHTvxFbL, mainnet CPMM authority.
            (from_base58("GpMZbSM2GgvTKHJirzeGfMFoaZ8UR2X7F4v8vHTvxFbL").unwrap(), false, false),
            (f.amm_config, false, false),
            (x.pool, false, true),
            (x.input_token_account, false, true),
            (x.output_token_account, false, true),
            (x.input_vault, false, true),
            (x.output_vault, false, true),
            (TOKEN_PROGRAM_ID, false, false),
            (TOKEN_PROGRAM_ID, false, false),
            (x.input_mint, false, false),
            (x.output_mint, false, false),
            (f.observation, false, true),
        ],
        RaydiumPoolKind::AmmV4 => vec![
            (TOKEN_PROGRAM_ID, false, false),
            (x.pool, false, true),
            // 5Q544fKrFoe6tsEbD7S8EmxGTJYAKtTVhAW5Q5pge4j1, mainnet AMM v4 authority.
            (from_base58("5Q544fKrFoe6tsEbD7S8EmxGTJYAKtTVhAW5Q5pge4j1").unwrap(), false, false),
            (x.output_vault, false, true), // coin vault: wrapped SOL
            (x.input_vault, false, true),  // pc vault: USDC
            (x.input_token_account, false, true),
            (x.output_token_account, false, true),
            (x.owner, true, false),
        ],
    };
    let accounts: Vec<_> = accounts.into_iter().map(|(k, s, w)| (if k == x.input_vault { vault } else { k }, s, w)).collect();
    spec(x.kind.program_id(), &accounts, data)
}

fn owner_policy() -> SignerPolicy {
    SignerPolicy { roles: vec![(SignerRole::FeePayer, pk(3)), (SignerRole::FundedOwner, pk(3))], shared: vec![(SignerRole::FeePayer, SignerRole::FundedOwner)] }
}

fn swap_message(f: &SwapFx, extra: Vec<InstructionSpec>, vault: Pubkey, data: Vec<u8>) -> Vec<u8> {
    let mut specs = vec![cu(300_000), swap_ix(f, vault, data)];
    specs.extend(extra);
    compile(pk(3), &specs, HEAD_HASH)
}

fn good_swap(f: &SwapFx) -> Vec<u8> {
    swap_message(f, vec![], f.exp.input_vault, swap_data(f.exp.kind, SWAP_INPUT, SWAP_FLOOR))
}

fn verify_swap(f: &SwapFx, bytes: &[u8]) -> OicResult<VerifiedSwap> {
    verify_spot_swap(bytes, &f.exp, &owner_policy(), &LIMITS, &f.evidence)
}

#[test]
fn every_raydium_pool_type_passes_the_fixture_swap_of_99_800_000_usdc() {
    let versions = ["raydium-clmm/swap_v2", "raydium-cpmm/swap_base_input", "raydium-amm-v4/swap_base_in_v2"];
    for (kind, version) in RaydiumPoolKind::ALL.into_iter().zip(versions) {
        let f = swap_fx(kind);
        let v = verify_swap(&f, &good_swap(&f)).unwrap_or_else(|e| panic!("{kind:?}: {e:?}"));
        assert_eq!((v.exact_input, v.minimum_output, v.venue_version), (SWAP_INPUT, SWAP_FLOOR, version));
        let ticks: &[Pubkey] = if kind == RaydiumPoolKind::Clmm { &[[0xc1; 32], [0xc2; 32]] } else { &[] };
        assert_eq!(v.tick_arrays, ticks);
        // A higher floor than signed is allowed; it only protects the owner more.
        verify_swap(&f, &swap_message(&f, vec![], f.exp.input_vault, swap_data(kind, SWAP_INPUT, SWAP_FLOOR + 1))).unwrap();
    }
    // Executed deltas: exactly the input left, at least the floor arrived.
    let f = swap_fx(RaydiumPoolKind::Cpmm);
    assert_eq!(reconcile_swap(&f.exp, SWAP_INPUT, 0, 0, SWAP_FLOOR).unwrap(), SwapDeltas { spent: SWAP_INPUT, received: SWAP_FLOOR });
    assert!(reconcile_swap(&f.exp, SWAP_INPUT + 1, 0, 0, SWAP_FLOOR).is_err());
    assert!(reconcile_swap(&f.exp, SWAP_INPUT, 0, 0, SWAP_FLOOR - 1).is_err());
}

#[test]
fn on_every_pool_type_changed_input_floor_vault_extra_instruction_or_unwrap_is_refused() {
    for kind in RaydiumPoolKind::ALL {
        let f = swap_fx(kind);
        let x = &f.exp;
        let transfer = spec(TOKEN_PROGRAM_ID, &[(x.input_token_account, false, true), (usdc(), false, false), ([0x99; 32], false, true), (x.owner, true, false)], transfer_checked_data(1, 6));
        let unwrap = spec(TOKEN_PROGRAM_ID, &[(x.output_token_account, false, true), (x.owner, false, true), (x.owner, true, false)], vec![9]);
        let ok = || swap_data(kind, SWAP_INPUT, SWAP_FLOOR);
        let cases = vec![
            ("input + 1", swap_message(&f, vec![], x.input_vault, swap_data(kind, SWAP_INPUT + 1, SWAP_FLOOR)), ErrorCode::UnverifiableTransaction),
            ("floor - 1", swap_message(&f, vec![], x.input_vault, swap_data(kind, SWAP_INPUT, SWAP_FLOOR - 1)), ErrorCode::UnverifiableTransaction),
            ("wrong vault", swap_message(&f, vec![], [0xb5; 32], ok()), ErrorCode::UnverifiableTransaction),
            ("appended transfer", swap_message(&f, vec![transfer], x.input_vault, ok()), ErrorCode::UnsupportedCapability),
            ("unwrap", swap_message(&f, vec![unwrap], x.input_vault, ok()), ErrorCode::UnsupportedCapability),
        ];
        for (what, bytes, want) in cases {
            assert_eq!(code(verify_swap(&f, &bytes)), want, "{kind:?}: {what}");
        }
    }
}

#[test]
fn on_every_pool_type_a_stale_quote_mixed_root_or_short_input_is_refused() {
    for kind in RaydiumPoolKind::ALL {
        let mut f = swap_fx(kind);
        f.exp.deadline_block_height = 899;
        assert_eq!(code(verify_swap(&f, &good_swap(&f))), ErrorCode::StaleEvidence, "{kind:?}: deadline");
        let mut f = swap_fx(kind);
        let key = raydium_pool_key(&f.exp.pool);
        let mut pool: RaydiumPoolEvidence = oic_canonical_encoding::from_canonical_bytes(f.evidence.items[&key].as_slice()).unwrap();
        pool.slot = SLOT - 1;
        f.evidence.items.insert(key, canon(&pool));
        assert_eq!(code(verify_swap(&f, &good_swap(&f))), ErrorCode::StaleEvidence, "{kind:?}: mixed root");
        let mut f = swap_fx(kind);
        f.evidence.items.insert(token_account_key(&f.exp.input_token_account), canon(&token_account(usdc(), pk(3), SWAP_INPUT - 1)));
        assert_eq!(code(verify_swap(&f, &good_swap(&f))), ErrorCode::BudgetExceeded, "{kind:?}: short input");
    }
}

#[test]
fn on_every_pool_type_a_writable_escalation_of_a_read_only_account_is_refused() {
    // CLMM amm_config, CPMM authority, AMM v4 authority.
    for (kind, pos) in [(RaydiumPoolKind::Clmm, 1), (RaydiumPoolKind::Cpmm, 1), (RaydiumPoolKind::AmmV4, 2)] {
        let f = swap_fx(kind);
        let mut ix = swap_ix(&f, f.exp.input_vault, swap_data(kind, SWAP_INPUT, SWAP_FLOOR));
        ix.accounts[pos].2 = true;
        let bytes = compile(pk(3), &[cu(300_000), ix], HEAD_HASH);
        assert_eq!(code(verify_swap(&f, &bytes)), ErrorCode::UnverifiableTransaction, "{kind:?}");
    }
}

#[test]
fn a_pool_of_another_type_or_another_program_is_refused() {
    for kind in RaydiumPoolKind::ALL {
        for other in RaydiumPoolKind::ALL.into_iter().filter(|o| *o != kind) {
            // Evidence says the pool is `other`; the message and expectation say `kind`.
            let mut f = swap_fx(kind);
            let key = raydium_pool_key(&f.exp.pool);
            let mut pool: RaydiumPoolEvidence = oic_canonical_encoding::from_canonical_bytes(f.evidence.items[&key].as_slice()).unwrap();
            pool.kind = other;
            f.evidence.items.insert(key, canon(&pool));
            assert_eq!(code(verify_swap(&f, &good_swap(&f))), ErrorCode::UnverifiableTransaction, "{kind:?} evidence {other:?}");
            // A well-formed swap of `other` offered against an expectation of `kind`.
            let f = swap_fx(kind);
            assert_eq!(code(verify_swap(&f, &good_swap(&swap_fx(other)))), ErrorCode::UnsupportedCapability, "{kind:?} message {other:?}");
        }
    }
}

#[test]
fn pool_specific_partial_fill_exact_output_and_authority_substitutions_are_refused() {
    let refuse = |kind, data: Vec<u8>, want| {
        let f = swap_fx(kind);
        assert_eq!(code(verify_swap(&f, &swap_message(&f, vec![], f.exp.input_vault, data))), want, "{kind:?}");
    };
    // CLMM: a price limit (partial fill) and an exact-output swap.
    refuse(RaydiumPoolKind::Clmm, clmm_data(SWAP_INPUT, SWAP_FLOOR, 1, true), ErrorCode::UnverifiableTransaction);
    refuse(RaydiumPoolKind::Clmm, clmm_data(SWAP_INPUT, SWAP_FLOOR, 0, false), ErrorCode::UnverifiableTransaction);
    // CPMM: swap_base_output.
    let mut out = anchor_discriminator("swap_base_output").to_vec();
    out.extend(SWAP_INPUT.to_le_bytes());
    out.extend(SWAP_FLOOR.to_le_bytes());
    refuse(RaydiumPoolKind::Cpmm, out, ErrorCode::UnverifiableTransaction);
    // AMM v4: order-book SwapBaseIn (tag 9), SwapBaseOutV2 (tag 17), trailing data.
    let tagged = |tag: u8| [vec![tag], SWAP_INPUT.to_le_bytes().to_vec(), SWAP_FLOOR.to_le_bytes().to_vec()].concat();
    refuse(RaydiumPoolKind::AmmV4, tagged(9), ErrorCode::UnsupportedCapability);
    refuse(RaydiumPoolKind::AmmV4, tagged(17), ErrorCode::UnverifiableTransaction);
    refuse(RaydiumPoolKind::AmmV4, [tagged(16), vec![0]].concat(), ErrorCode::UnverifiableTransaction);

    // A substituted vault authority (CPMM, AMM v4) or a Token-2022 input or output program (CPMM).
    for (kind, pos, key) in [(RaydiumPoolKind::Cpmm, 1, [0x9a; 32]), (RaydiumPoolKind::AmmV4, 2, [0x9a; 32]), (RaydiumPoolKind::Cpmm, 8, TOKEN_2022_PROGRAM_ID), (RaydiumPoolKind::Cpmm, 9, TOKEN_2022_PROGRAM_ID)] {
        let f = swap_fx(kind);
        let mut ix = swap_ix(&f, f.exp.input_vault, swap_data(kind, SWAP_INPUT, SWAP_FLOOR));
        ix.accounts[pos].0 = key;
        let bytes = compile(pk(3), &[cu(300_000), ix], HEAD_HASH);
        assert_eq!(code(verify_swap(&f, &bytes)), ErrorCode::UnverifiableTransaction, "{kind:?} position {pos}");
    }
}

// ---------------------------------------------------------------------------
// O04.07 and O04.08: exclusive source lock, payout and refund (#2463, #2464)
// ---------------------------------------------------------------------------

const LOCK_PROGRAM: LockProgramProfile = LockProgramProfile { program_id: [0x4c; 32], ..PROPOSED_LOCK_ABI };
const PRINCIPAL: u64 = 100_000_000;
const LOCK_RENT: u64 = 1_500_000;

fn terms(route: u8) -> SourceLockTerms {
    SourceLockTerms {
        parent_order: [0x01; 32],
        claim_id: [route; 32],
        route_id: [route; 32],
        provider: pk(20),
        spender: pk(3),
        source_token_account: associated_token_address(&pk(3), &usdc(), &TOKEN_PROGRAM_ID).unwrap(),
        mint: usdc(),
        principal: PRINCIPAL,
        obligations: vec![
            Obligation { chain: 8453, asset: [0xd1; 32], beneficiary: [0xd2; 32], amount: Amount(99_400_000) },
            Obligation { chain: 8453, asset: [0xee; 32], beneficiary: [0xd3; 32], amount: Amount(120_000_000_000_000) },
        ],
        payout_destination: [0x21; 32],
        refund_destination: associated_token_address(&pk(3), &usdc(), &TOKEN_PROGRAM_ID).unwrap(),
        cutoff: 10_000,
        quote_expiry_block_height: 950,
    }
}

fn lock_evidence(t: &SourceLockTerms) -> EvidenceBundle {
    let mut e = ev();
    e.items.insert(account_absent_key(&t.lock_account(&LOCK_PROGRAM).unwrap()), Bytes(vec![1]));
    e.items.insert(token_account_key(&t.source_token_account), canon(&token_account(usdc(), pk(3), PRINCIPAL)));
    e.items.insert(KEY_RENT_SOURCE_LOCK.to_string(), le64(LOCK_RENT));
    e.items.insert(lamports_key(&pk(1)), le64(2 * LAMPORTS_PER_SIG + LOCK_RENT));
    e
}

fn lock_message(t: &SourceLockTerms, committed: &SourceLockTerms) -> Vec<u8> {
    let mut data = anchor_discriminator("lock_source").to_vec();
    data.extend(committed.commitment().unwrap().0);
    data.extend(committed.principal.to_le_bytes());
    compile(
        pk(1),
        &[
            cu(50_000),
            spec(
                LOCK_PROGRAM.program_id,
                &[
                    (t.spender, true, false),
                    (t.source_token_account, false, true),
                    (t.lock_account(&LOCK_PROGRAM).unwrap(), false, true),
                    (t.mint, false, false),
                    (TOKEN_PROGRAM_ID, false, false),
                    (SYSTEM_PROGRAM_ID, false, false),
                ],
                data,
            ),
        ],
        HEAD_HASH,
    )
}

fn spender_policy() -> SignerPolicy {
    SignerPolicy { roles: vec![(SignerRole::FeePayer, pk(1)), (SignerRole::FundedOwner, pk(3))], shared: vec![] }
}

#[test]
fn two_racing_routes_get_one_reservation_and_one_lock_account() {
    let (a, b) = (terms(0xa0), terms(0xb0));
    // Both routes target the same lock account: the chain admits one lock.
    assert_eq!(a.lock_account(&LOCK_PROGRAM).unwrap(), b.lock_account(&LOCK_PROGRAM).unwrap());
    verify_source_lock(&lock_message(&a, &a), &a, &LOCK_PROGRAM, &spender_policy(), &LIMITS, &lock_evidence(&a)).unwrap();
    verify_source_lock(&lock_message(&b, &b), &b, &LOCK_PROGRAM, &spender_policy(), &LIMITS, &lock_evidence(&b)).unwrap();

    let mut ent = SourceEntitlements::default();
    assert_eq!(ent.reserve(&a, &LOCK_PROGRAM).unwrap(), Reserve::New);
    assert_eq!(code(ent.reserve(&b, &LOCK_PROGRAM)), ErrorCode::ResourceConflict);
    // Replay of the same order and a restart after a lost response grant nothing new.
    assert_eq!(ent.reserve(&a, &LOCK_PROGRAM).unwrap(), Reserve::SameClaim);
    let mut restarted = SourceEntitlements::from_bytes(&ent.to_bytes().unwrap()).unwrap();
    assert_eq!(restarted, ent);
    assert_eq!(restarted.reserve(&a, &LOCK_PROGRAM).unwrap(), Reserve::SameClaim);
    assert_eq!(code(restarted.reserve(&b, &LOCK_PROGRAM)), ErrorCode::ResourceConflict);
    let changed_provider = SourceLockTerms { provider: pk(21), ..a.clone() };
    assert_eq!(code(restarted.reserve(&changed_provider, &LOCK_PROGRAM)), ErrorCode::ResourceConflict);
}

#[test]
fn an_existing_lock_stale_quote_low_sol_or_changed_terms_get_no_second_debit() {
    let a = terms(0xa0);
    let lock = a.lock_account(&LOCK_PROGRAM).unwrap();
    let verify = |bytes: &[u8], t: &SourceLockTerms, e: &EvidenceBundle| verify_source_lock(bytes, t, &LOCK_PROGRAM, &spender_policy(), &LIMITS, e);
    let bytes = lock_message(&a, &a);
    // After a lost response the lock exists on chain: reconcile, never sign again.
    for holder in [a.clone(), terms(0xb0)] {
        let mut e = lock_evidence(&a);
        e.items.remove(&account_absent_key(&lock));
        e.items.insert(source_lock_key(&lock), canon(&SourceLockEvidence { commitment: holder.commitment().unwrap(), settled: None }));
        assert_eq!(code(verify(&bytes, &a, &e)), ErrorCode::ResourceConflict);
    }
    let stale = SourceLockTerms { quote_expiry_block_height: 899, ..a.clone() };
    assert_eq!(code(verify(&lock_message(&stale, &stale), &stale, &lock_evidence(&stale))), ErrorCode::StaleEvidence);
    let mut poor = lock_evidence(&a);
    poor.items.insert(lamports_key(&pk(1)), le64(2 * LAMPORTS_PER_SIG + LOCK_RENT - 1));
    assert_eq!(code(verify(&bytes, &a, &poor)), ErrorCode::BudgetExceeded);
    // The message commits to other terms (changed provider) than the ones signed.
    let other = SourceLockTerms { provider: pk(21), ..a.clone() };
    assert_eq!(code(verify(&lock_message(&a, &other), &a, &lock_evidence(&a))), ErrorCode::UnverifiableTransaction);
    let mut thin = lock_evidence(&a);
    thin.items.insert(token_account_key(&a.source_token_account), canon(&token_account(usdc(), pk(3), PRINCIPAL - 1)));
    assert_eq!(code(verify(&bytes, &a, &thin)), ErrorCode::BudgetExceeded);
}

fn proofs(t: &SourceLockTerms, withhold_wei: u128, completed_at: u64) -> Vec<DeliveryProof> {
    t.obligations
        .iter()
        .enumerate()
        .map(|(i, o)| DeliveryProof {
            obligation: i,
            chain: o.chain,
            asset: o.asset,
            beneficiary: o.beneficiary,
            delivered: if i == 1 { Amount(o.amount.0 - withhold_wei) } else { o.amount },
            completed_at,
            finalized: true,
        })
        .collect()
}

#[test]
fn payout_needs_every_obligation_and_refund_needs_the_cutoff() {
    let t = terms(0xa0);
    let g = DEFAULT_PROOF_GRACE;
    assert_eq!(evaluate_settlement(&t, &proofs(&t, 0, t.cutoff), t.cutoff + 1, g), SettlementVerdict::Payout);
    // One wei short: never a premature payment; refund only after cutoff plus grace.
    assert_eq!(evaluate_settlement(&t, &proofs(&t, 1, t.cutoff), t.cutoff, g), SettlementVerdict::Pending);
    assert_eq!(evaluate_settlement(&t, &proofs(&t, 1, t.cutoff), t.cutoff + g, g), SettlementVerdict::Pending);
    assert_eq!(evaluate_settlement(&t, &proofs(&t, 1, t.cutoff), t.cutoff + g + 1, g), SettlementVerdict::Refund);
    // A late proof of timely completion still pays out; late completion does not.
    assert_eq!(evaluate_settlement(&t, &proofs(&t, 0, t.cutoff), t.cutoff + g + 1, g), SettlementVerdict::Payout);
    assert_eq!(evaluate_settlement(&t, &proofs(&t, 0, t.cutoff + 1), t.cutoff + g + 1, g), SettlementVerdict::Refund);
    // Nonfinal or wrong-beneficiary proofs count for nothing.
    let mut nonfinal = proofs(&t, 0, t.cutoff);
    nonfinal[0].finalized = false;
    assert_eq!(evaluate_settlement(&t, &nonfinal, t.cutoff, g), SettlementVerdict::Pending);
    let mut wrong = proofs(&t, 0, t.cutoff);
    wrong[1].beneficiary = [0xd4; 32];
    assert_eq!(evaluate_settlement(&t, &wrong, t.cutoff, g), SettlementVerdict::Pending);
}

#[test]
fn each_claim_settles_once_by_one_branch_across_restart() {
    let (paid, refunded) = (terms(0xa0), SourceLockTerms { source_token_account: [0x5a; 32], ..terms(0xb0) });
    let mut ent = SourceEntitlements::default();
    ent.reserve(&paid, &LOCK_PROGRAM).unwrap();
    ent.reserve(&refunded, &LOCK_PROGRAM).unwrap();
    assert!(ent.settle(&paid, &LOCK_PROGRAM, Branch::Payout).unwrap());
    assert!(ent.settle(&refunded, &LOCK_PROGRAM, Branch::Refund).unwrap());
    let mut restarted = SourceEntitlements::from_bytes(&ent.to_bytes().unwrap()).unwrap();
    // Replayed callbacks are no-ops; the other branch is a conflict.
    assert!(!restarted.settle(&paid, &LOCK_PROGRAM, Branch::Payout).unwrap());
    assert_eq!(code(restarted.settle(&paid, &LOCK_PROGRAM, Branch::Refund)), ErrorCode::ResourceConflict);
    assert_eq!(code(restarted.settle(&refunded, &LOCK_PROGRAM, Branch::Payout)), ErrorCode::ResourceConflict);
    // A settled principal never takes a new claim.
    assert_eq!(code(restarted.reserve(&paid, &LOCK_PROGRAM)), ErrorCode::ResourceConflict);
}

fn settle_message(t: &SourceLockTerms, name: &str, destination: Pubkey) -> Vec<u8> {
    let mut data = anchor_discriminator(name).to_vec();
    data.extend(t.commitment().unwrap().0);
    compile(
        pk(1),
        &[
            cu(50_000),
            spec(
                LOCK_PROGRAM.program_id,
                &[(pk(7), true, false), (t.lock_account(&LOCK_PROGRAM).unwrap(), false, true), (t.source_token_account, false, true), (destination, false, true), (TOKEN_PROGRAM_ID, false, false)],
                data,
            ),
        ],
        HEAD_HASH,
    )
}

#[test]
fn the_native_settlement_names_its_branch_destination_and_an_unsettled_lock() {
    let t = terms(0xa0);
    let lock = t.lock_account(&LOCK_PROGRAM).unwrap();
    let policy = SignerPolicy { roles: vec![(SignerRole::FeePayer, pk(1)), (SignerRole::Relay, pk(7))], shared: vec![] };
    let with_lock = |settled| {
        let mut e = ev();
        e.items.insert(source_lock_key(&lock), canon(&SourceLockEvidence { commitment: t.commitment().unwrap(), settled }));
        e
    };
    let verify = |bytes: &[u8], branch, e: &EvidenceBundle| verify_settlement(bytes, &t, branch, &LOCK_PROGRAM, &policy, &LIMITS, e);
    let payout = settle_message(&t, "settle_payout", t.payout_destination);
    let refund = settle_message(&t, "settle_refund", t.refund_destination);
    verify(&payout, Branch::Payout, &with_lock(None)).unwrap();
    verify(&refund, Branch::Refund, &with_lock(None)).unwrap();
    // Payout redirected to the refund destination, or the wrong branch's instruction.
    assert_eq!(code(verify(&settle_message(&t, "settle_payout", t.refund_destination), Branch::Payout, &with_lock(None))), ErrorCode::UnverifiableTransaction);
    assert_eq!(code(verify(&refund, Branch::Payout, &with_lock(None))), ErrorCode::UnverifiableTransaction);
    // A lock already consumed by either branch.
    for b in [Branch::Payout, Branch::Refund] {
        assert_eq!(code(verify(&payout, Branch::Payout, &with_lock(Some(b)))), ErrorCode::ResourceConflict);
    }
}

// ---------------------------------------------------------------------------
// O04.10: failed durable-nonce attempt (#2466, adapter half)
// ---------------------------------------------------------------------------

fn nonce_attempt() -> (NonceAttempt, [u8; 64]) {
    let p = pk(1);
    let bytes = compile(p, &[advance(p), cu(10_000), spec(SYSTEM_PROGRAM_ID, &[(p, true, true), ([0x22; 32], false, true)], system_transfer_data(5_000))], NONCE_A);
    let sig = kp(1).sign(&bytes).to_bytes();
    (NonceAttempt { signed: Transaction::encode(&[sig], &bytes), nonce_account: NONCE_ACCOUNT, token_accounts: vec![[0x61; 32]] }, sig)
}

fn observed(sig: &[u8; 64], success: bool, commitment: &str, next: [u8; 32]) -> EvidenceBundle {
    let mut e = with_nonce(ev(), pk(1), next);
    e.items.insert(
        tx_key(sig),
        canon(&TxObservation { slot: SLOT, block_hash: Bytes(vec![9; 32]), commitment: commitment.into(), success, fee: 5_000, account_funding: 0, err: (!success).then(|| "custom program error".into()) }),
    );
    e
}

fn balances(payer: u64, token: u64) -> Balances {
    Balances { payer_lamports: payer, tokens: vec![token] }
}

#[test]
fn a_failed_attempt_records_nonce_a_to_b_one_fee_and_zero_fill_after_restart_too() {
    let (attempt, sig) = nonce_attempt();
    let e = observed(&sig, false, "finalized", NONCE_B);
    let want = NonceAttemptOutcome::FailedNonceConsumed { fee: 5_000, next_nonce: NONCE_B };
    // Evidence repeated after a restart classifies the same single fee.
    for _ in 0..2 {
        assert_eq!(reconcile_nonce_attempt(&attempt, &e, &balances(1_000_000, 500), &balances(995_000, 500)).unwrap(), want);
    }
    // Controls: a successful fill, an unobserved attempt and an unrooted one.
    assert_eq!(
        reconcile_nonce_attempt(&attempt, &observed(&sig, true, "finalized", NONCE_B), &balances(1_000_000, 500), &balances(990_000, 400)).unwrap(),
        NonceAttemptOutcome::Filled { fee: 5_000, next_nonce: NONCE_B, token_deltas: vec![-100] }
    );
    assert_eq!(reconcile_nonce_attempt(&attempt, &with_nonce(ev(), pk(1), NONCE_A), &balances(1_000_000, 500), &balances(1_000_000, 500)).unwrap(), NonceAttemptOutcome::Unknown);
    assert_eq!(
        reconcile_nonce_attempt(&attempt, &observed(&sig, false, "confirmed", NONCE_B), &balances(1_000_000, 500), &balances(995_000, 500)).unwrap(),
        NonceAttemptOutcome::Unknown
    );
}

#[test]
fn contradictory_failure_evidence_is_refused() {
    let (attempt, sig) = nonce_attempt();
    let failed = observed(&sig, false, "finalized", NONCE_B);
    // Nonce did not advance, a second fee, a token movement on failure.
    assert!(reconcile_nonce_attempt(&attempt, &observed(&sig, false, "finalized", NONCE_A), &balances(1_000_000, 500), &balances(995_000, 500)).is_err());
    assert!(reconcile_nonce_attempt(&attempt, &failed, &balances(1_000_000, 500), &balances(990_000, 500)).is_err());
    assert!(reconcile_nonce_attempt(&attempt, &failed, &balances(1_000_000, 500), &balances(995_000, 499)).is_err());
}


// ---------------------------------------------------------------------------
// Review fixes: restricted profiles act only on rooted evidence
// ---------------------------------------------------------------------------

const UNROOTED: [&str; 2] = ["confirmed", "processed"];

fn unrooted(e: &EvidenceBundle, commitment: &str) -> EvidenceBundle {
    let mut e = e.clone();
    e.state.commitment = commitment.into();
    e
}

#[test]
fn token_account_creation_refuses_unrooted_evidence() {
    let c = creation();
    let policy = SignerPolicy::payer_only(pk(1));
    verify_token_account_creation(&authorized(&c), &c.auth, &policy, &LIMITS, &c.evidence).unwrap();
    for commitment in UNROOTED {
        let e = unrooted(&c.evidence, commitment);
        assert_eq!(code(verify_token_account_creation(&authorized(&c), &c.auth, &policy, &LIMITS, &e)), ErrorCode::StaleEvidence, "{commitment}");
    }
}

#[test]
fn cctp_receive_refuses_unrooted_evidence() {
    let burn = Burn::synthetic();
    let (bytes, e) = receive_tx(&burn, &receive_keys(&burn));
    verify_cctp_receive(&bytes, &receive_expectation(), &relay_policy(), &LIMITS, &e).unwrap();
    for commitment in UNROOTED {
        assert_eq!(code(verify_cctp_receive(&bytes, &receive_expectation(), &relay_policy(), &LIMITS, &unrooted(&e, commitment))), ErrorCode::StaleEvidence, "{commitment}");
    }
}

#[test]
fn spot_swap_refuses_unrooted_evidence_on_every_pool_type() {
    for kind in RaydiumPoolKind::ALL {
        let f = swap_fx(kind);
        let bytes = good_swap(&f);
        verify_swap(&f, &bytes).unwrap();
        for commitment in UNROOTED {
            let e = unrooted(&f.evidence, commitment);
            assert_eq!(code(verify_spot_swap(&bytes, &f.exp, &owner_policy(), &LIMITS, &e)), ErrorCode::StaleEvidence, "{kind:?} {commitment}");
        }
    }
}

#[test]
fn source_lock_refuses_unrooted_evidence() {
    let a = terms(0xa0);
    let bytes = lock_message(&a, &a);
    let e = lock_evidence(&a);
    verify_source_lock(&bytes, &a, &LOCK_PROGRAM, &spender_policy(), &LIMITS, &e).unwrap();
    for commitment in UNROOTED {
        assert_eq!(code(verify_source_lock(&bytes, &a, &LOCK_PROGRAM, &spender_policy(), &LIMITS, &unrooted(&e, commitment))), ErrorCode::StaleEvidence, "{commitment}");
    }
}

#[test]
fn settlement_refuses_unrooted_evidence() {
    let t = terms(0xa0);
    let policy = SignerPolicy { roles: vec![(SignerRole::FeePayer, pk(1)), (SignerRole::Relay, pk(7))], shared: vec![] };
    let mut e = ev();
    e.items.insert(source_lock_key(&t.lock_account(&LOCK_PROGRAM).unwrap()), canon(&SourceLockEvidence { commitment: t.commitment().unwrap(), settled: None }));
    let payout = settle_message(&t, "settle_payout", t.payout_destination);
    verify_settlement(&payout, &t, Branch::Payout, &LOCK_PROGRAM, &policy, &LIMITS, &e).unwrap();
    for commitment in UNROOTED {
        assert_eq!(code(verify_settlement(&payout, &t, Branch::Payout, &LOCK_PROGRAM, &policy, &LIMITS, &unrooted(&e, commitment))), ErrorCode::StaleEvidence, "{commitment}");
    }
}


// ---------------------------------------------------------------------------
// Review fixes: every named swap position and its evidence (#2462)
// ---------------------------------------------------------------------------

/// Named (non tick array) positions of each pool type's swap instruction.
fn named_positions(kind: RaydiumPoolKind) -> std::ops::Range<usize> {
    match kind {
        RaydiumPoolKind::Clmm | RaydiumPoolKind::Cpmm => 0..13,
        RaydiumPoolKind::AmmV4 => 0..8,
    }
}

fn swap_with(f: &SwapFx, edit: impl FnOnce(&mut InstructionSpec)) -> Vec<u8> {
    let mut ix = swap_ix(f, f.exp.input_vault, swap_data(f.exp.kind, SWAP_INPUT, SWAP_FLOOR));
    edit(&mut ix);
    compile(pk(3), &[cu(300_000), ix], HEAD_HASH)
}

#[test]
fn substituting_any_named_swap_account_is_refused_on_every_pool_type() {
    // Owner, pool, amm_config, authority, vaults, mints, programs, observation, user accounts.
    for kind in RaydiumPoolKind::ALL {
        let f = swap_fx(kind);
        for pos in named_positions(kind) {
            // A fresh key that keeps the original's privileges, so only the identity changes.
            let bytes = swap_with(&f, |ix| ix.accounts[pos].0 = [0x9a; 32]);
            assert_eq!(code(verify_swap(&f, &bytes)), ErrorCode::UnverifiableTransaction, "{kind:?} position {pos}");
        }
    }
}

#[test]
fn swapped_user_accounts_and_malformed_swap_data_are_refused() {
    for kind in RaydiumPoolKind::ALL {
        let f = swap_fx(kind);
        let (inp, out) = (f.exp.input_token_account, f.exp.output_token_account);
        let swapped = swap_with(&f, |ix| {
            for a in ix.accounts.iter_mut() {
                if a.0 == inp {
                    a.0 = out;
                } else if a.0 == out {
                    a.0 = inp;
                }
            }
        });
        assert_eq!(code(verify_swap(&f, &swapped)), ErrorCode::UnverifiableTransaction, "{kind:?} swapped accounts");
        let trailing = swap_message(&f, vec![], f.exp.input_vault, [swap_data(kind, SWAP_INPUT, SWAP_FLOOR), vec![0]].concat());
        assert_eq!(code(verify_swap(&f, &trailing)), ErrorCode::UnverifiableTransaction, "{kind:?} trailing byte");
        let mut wrong = swap_data(kind, SWAP_INPUT, SWAP_FLOOR);
        wrong[0] ^= 0xff;
        assert_eq!(code(verify_swap(&f, &swap_message(&f, vec![], f.exp.input_vault, wrong))), ErrorCode::UnverifiableTransaction, "{kind:?} wrong discriminator or tag");
    }
}

#[test]
fn owner_token_account_evidence_must_match_owner_mint_and_have_no_delegate() {
    for kind in RaydiumPoolKind::ALL {
        for (account, mint) in [(swap_fx(kind).exp.input_token_account, usdc()), (swap_fx(kind).exp.output_token_account, NATIVE_MINT)] {
            let other_owner = token_account(mint, pk(9), SWAP_INPUT);
            let other_mint = token_account([0xc7; 32], pk(3), SWAP_INPUT);
            let mut delegated = token_account(mint, pk(3), SWAP_INPUT);
            delegated.delegate = Some(Bytes(vec![0xde; 32]));
            let mut frozen = token_account(mint, pk(3), SWAP_INPUT);
            frozen.state = TOKEN_ACCOUNT_FROZEN;
            for (what, bad) in [("owner", other_owner), ("mint", other_mint), ("delegate", delegated), ("frozen", frozen)] {
                let mut f = swap_fx(kind);
                f.evidence.items.insert(token_account_key(&account), canon(&bad));
                assert_eq!(code(verify_swap(&f, &good_swap(&f))), ErrorCode::UnverifiableTransaction, "{kind:?} {what}");
            }
        }
    }
}

#[test]
fn clmm_tick_array_count_and_repeats_are_bounded() {
    let f = swap_fx(RaydiumPoolKind::Clmm);
    // Zero tick arrays.
    assert_eq!(code(verify_swap(&f, &swap_with(&f, |ix| ix.accounts.truncate(13)))), ErrorCode::UnverifiableTransaction);
    // Exactly the maximum passes; one more is refused.
    let with_ticks = |n: u8| swap_with(&f, |ix| {
        ix.accounts.truncate(13);
        ix.accounts.extend((0..n).map(|i| ([0xc1 + i; 32], false, true)));
    });
    verify_swap(&f, &with_ticks(CLMM_MAX_TICK_ARRAYS as u8)).unwrap();
    assert_eq!(code(verify_swap(&f, &with_ticks(CLMM_MAX_TICK_ARRAYS as u8 + 1))), ErrorCode::UnverifiableTransaction);
    // A tick array slot that repeats the pool account.
    let repeat = swap_with(&f, |ix| ix.accounts[13] = (f.exp.pool, false, true));
    assert_eq!(code(verify_swap(&f, &repeat)), ErrorCode::UnverifiableTransaction);
}
