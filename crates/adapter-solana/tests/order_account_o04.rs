//! The uvm Solana order-account decoder of O04 (0xTheSingularity/uvm#2147),
//! replayed against the program's golden fixtures at uvm `b0c6b44a6`
//! (`tests/fixtures/order_account_b0c6b44`).
//!
//! Expected values come from the fixtures, the public owner test secret
//! (0x11 repeated) and keys derived independently of the decoder. Every
//! refusal changes one field of a fixture that otherwise passes.

use ed25519_dalek::SigningKey;
use oic_adapter_solana::address::*;
use oic_adapter_solana::instruction::*;
use oic_adapter_solana::restricted::order_account::*;
use oic_adapter_solana::restricted::FIXTURE_LIMITS;
use oic_adapter_solana::{compile_legacy_message, InstructionSpec};
use oic_domain_types::*;
use std::collections::BTreeMap;

const K03_02: &str = include_str!("fixtures/order_account_b0c6b44/k03_02_order_v0.txt");
const K03_07: &str = include_str!("fixtures/order_account_b0c6b44/k03_07_messages.txt");

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn arr<const N: usize>(s: &str) -> [u8; N] {
    unhex(s).try_into().unwrap()
}

/// `key=value` of the K03.02 vector.
fn vector(key: &str) -> String {
    K03_02
        .lines()
        .find_map(|l| l.strip_prefix(&format!("{key}=")))
        .unwrap()
        .to_string()
}

/// The message bytes of one K03.07 shape.
fn message(shape: &str) -> Vec<u8> {
    let section = K03_07.split(&format!("[{shape}]\n")).nth(1).unwrap();
    unhex(
        section
            .lines()
            .find_map(|l| l.strip_prefix("message="))
            .unwrap(),
    )
}

/// The ed25519 key of the program tests' `keypair(seed)`.
fn key(seed: u8) -> Pubkey {
    SigningKey::from_bytes(&[seed; 32])
        .verifying_key()
        .to_bytes()
}

fn id(label: &str) -> [u8; 32] {
    let mut out = [0; 32];
    out[..label.len()].copy_from_slice(label.as_bytes());
    out
}

const PROGRAM: Pubkey = [0x0a; 32];
const GENESIS: [u8; 32] = [0x6e; 32];

fn owner() -> [u8; 20] {
    arr(&vector("owner"))
}

fn sysvar(name: &str) -> Pubkey {
    from_base58(name).unwrap()
}

fn binding() -> OrderAccountBinding {
    let account = find_program_address(&[b"account", &owner(), &key(0x31), &key(0x21)], &PROGRAM)
        .unwrap()
        .0;
    OrderAccountBinding {
        program_id: PROGRAM,
        account,
        genesis: GENESIS,
        owner: owner(),
        recovery: key(0x21),
        executor: key(0x22),
        payer: key(0x23),
        nonce_account: key(0x33),
        nonce_authority: key(0x22),
        vault: [0x41; 32],
        mint: key(0x31),
        token_program: TOKEN_PROGRAM_ID,
        executor_epoch: 0,
        nonce_floor: 0,
        admit_fixture_venue: true,
    }
}

fn ev() -> EvidenceBundle {
    EvidenceBundle {
        attestations: Vec::new(),
        chain_profile_id: ChainProfileId::unchecked("solana-devnet-v1"),
        network_id: NetworkId::unchecked("solana-devnet"),
        state: StateReference {
            height: 1_000,
            hash: Bytes(vec![7; 32]),
            commitment: "finalized".into(),
        },
        sources: vec![EvidenceSourceId::unchecked("dev-node")],
        trust_level: EvidenceTrustLevel::DevelopmentSimulator,
        observed_at: UnixSeconds(1_700_000_000),
        max_staleness_seconds: 60,
        verifier_version: "test".into(),
        items: BTreeMap::new(),
    }
}

fn envelope() -> ExecutorEnvelope {
    ExecutorEnvelope::decode(&unhex(&vector("executor_envelope"))).unwrap()
}

/// What the cosigner approved for `order`: its mandate and ExecutorOrder.
fn signed(order: SolanaOrder) -> SignedOrder {
    let b = binding();
    let mandate = order.digest(&b.account, &b.genesis);
    SignedOrder {
        order,
        mandate,
        executor_order_digest: envelope().digest(&mandate, &order.order_id),
    }
}

/// The Open of `shape`: its order, envelope and signature.
fn open_of(bytes: &[u8]) -> (SolanaOrder, ExecutorEnvelope, [u8; 65]) {
    // The Open data is the tag, the order, the envelope and the signature;
    // find it by its tag and order id, then decode it whole.
    let len = 1 + ORDER_LEN + 144 + 65;
    let start = (0..=bytes.len() - len)
        .find(|&i| {
            bytes[i] == OPEN && (bytes[i + 1..i + 3] == *b"o1" || bytes[i + 1..i + 6] == *b"x02-1")
        })
        .unwrap();
    match OrderInstruction::decode(&bytes[start..start + len]).unwrap() {
        OrderInstruction::Open {
            order,
            envelope,
            signature,
        } => (order, envelope, signature),
        other => panic!("{other:?}"),
    }
}

/// The swap order "o1", as `open_with_credit` carries it.
fn swap_order() -> SolanaOrder {
    open_of(&message("open_with_credit")).0
}

/// The lock order "x02-1", as the over-limit `open+lock` carries it.
fn lock_order() -> SolanaOrder {
    open_of(&message("open+lock")).0
}

fn verify(
    bytes: &[u8],
    b: &OrderAccountBinding,
    s: &SignedOrder,
) -> OicResult<VerifiedOrderAction> {
    verify_executor_message(bytes, b, s, &FIXTURE_LIMITS, &ev())
}

fn refusal<T: std::fmt::Debug>(r: OicResult<T>) -> (ErrorCode, String) {
    let e = r.unwrap_err();
    (e.code, e.detail)
}

/// Replace the only occurrence of `old` in `bytes` with `new`.
fn patch(bytes: &[u8], old: &[u8], new: &[u8]) -> Vec<u8> {
    let at: Vec<usize> = (0..=bytes.len() - old.len())
        .filter(|&i| bytes[i..i + old.len()] == *old)
        .collect();
    assert_eq!(at.len(), 1, "pattern occurs {} times", at.len());
    let mut out = bytes.to_vec();
    out[at[0]..at[0] + old.len()].copy_from_slice(new);
    out
}

// ---------------------------------------------------------------------------
// The signed order and its mandate
// ---------------------------------------------------------------------------

#[test]
fn k03_02_vector_rebuilds_the_mandate_the_executor_order_and_the_owner() {
    let order = SolanaOrder::decode(&unhex(&vector("order_bytes"))).unwrap();
    assert_eq!(order.order_id, id("fixture-order"));
    assert_eq!(order.nonce, 1);
    let account: Pubkey = arr(&vector("account"));
    assert_eq!(
        account,
        binding().account,
        "the fixture account is the state PDA of owner, mint and recovery"
    );
    let mandate = order.digest(&account, &arr(&vector("genesis")));
    assert_eq!(mandate, arr::<32>(&vector("digest")));
    let executor_digest = envelope().digest(&mandate, &order.order_id);
    assert_eq!(executor_digest, arr::<32>(&vector("executor_digest")));
    let signature: [u8; 65] = arr(&vector("signature"));
    assert_eq!(
        recover_owner(&executor_digest, &signature).unwrap(),
        owner()
    );

    // The owner is the public test secret 0x11 repeated.
    let secret = k256::ecdsa::SigningKey::from_slice(&[0x11; 32]).unwrap();
    let point = secret.verifying_key().to_encoded_point(false);
    use sha3::Digest;
    assert_eq!(
        sha3::Keccak256::digest(&point.as_bytes()[1..])[12..],
        owner()
    );

    // The nonce is signed: another nonce is another mandate.
    let bumped = SolanaOrder { nonce: 2, ..order };
    assert_ne!(bumped.digest(&account, &arr(&vector("genesis"))), mandate);
    // So are the account and the network.
    assert_ne!(order.digest(&[0xd5; 32], &GENESIS), mandate);
    assert_ne!(order.digest(&account, &[0x6f; 32]), mandate);
}

#[test]
fn each_fixture_open_is_signed_by_the_enrolled_owner() {
    let b = binding();
    for (shape, label) in [("open_with_credit", "o1"), ("open+lock", "x02-1")] {
        let (order, env, signature) = open_of(&message(shape));
        assert_eq!(order.order_id, id(label));
        assert_eq!(env, envelope());
        let digest = env.digest(&order.digest(&b.account, &GENESIS), &order.order_id);
        assert_eq!(
            recover_owner(&digest, &signature).unwrap(),
            owner(),
            "{shape}"
        );
    }
    let o1 = swap_order();
    assert_eq!(
        (o1.nonce, o1.max_in, o1.fee_cap),
        (1, 100_000_000, 2 * 5_000 + 2_000)
    );
    assert_eq!(
        (o1.venue, o1.pool, o1.recipient),
        (FIXTURE_VENUE, [0x51; 32], [0x43; 32])
    );
    assert_eq!(o1.credit, id("synthetic-cctp-message-1"));
    assert_ne!(lock_order().lock_commitment, [0; 32]);
}

#[test]
fn a_mandate_other_than_the_order_digest_is_refused() {
    let b = binding();
    let good = signed(swap_order());
    assert!(verify(&message("open_with_credit"), &b, &good).is_ok());
    // The mandate the signer approved names another nonce, account or network.
    let other_nonce = SolanaOrder {
        nonce: 2,
        ..swap_order()
    };
    for mandate in [
        other_nonce.digest(&b.account, &GENESIS),
        swap_order().digest(&[0xd5; 32], &GENESIS),
        swap_order().digest(&b.account, &[0x6f; 32]),
    ] {
        let s = SignedOrder { mandate, ..good };
        for shape in ["open_with_credit", "swap"] {
            let (code, detail) = refusal(verify(&message(shape), &b, &s));
            assert_eq!(code, ErrorCode::UnverifiableTransaction);
            assert!(detail.contains("mandate"), "{shape}: {detail}");
        }
    }
    // An approved mandate for one order does not open another.
    let s = signed(other_nonce);
    let (_, detail) = refusal(verify(&message("open_with_credit"), &b, &s));
    assert!(detail.contains("another order"), "{detail}");
}

#[test]
fn an_order_below_the_nonce_floor_is_refused_and_one_at_the_floor_passes() {
    for (shape, order) in [
        ("open_with_credit", swap_order()),
        ("swap", swap_order()),
        ("lock", lock_order()),
    ] {
        let mut b = binding();
        b.nonce_floor = order.nonce;
        assert!(
            verify(&message(shape), &b, &signed(order)).is_ok(),
            "{shape} at the floor"
        );
        b.nonce_floor = order.nonce + 1;
        let (code, detail) = refusal(verify(&message(shape), &b, &signed(order)));
        assert_eq!(code, ErrorCode::UnverifiableTransaction);
        assert!(
            detail.contains("below the owner's cancel floor") && detail.contains("7024"),
            "{shape}: {detail}"
        );
    }
}

#[test]
fn another_executor_epoch_is_refused() {
    let mut b = binding();
    b.executor_epoch = 1;
    let (_, detail) = refusal(verify(&message("swap"), &b, &signed(swap_order())));
    assert!(detail.contains("epoch"), "{detail}");
}

// ---------------------------------------------------------------------------
// The three executor actions
// ---------------------------------------------------------------------------

#[test]
fn the_fixture_open_swap_and_lock_verify_against_their_signed_orders() {
    let b = binding();
    let open = verify(&message("open_with_credit"), &b, &signed(swap_order())).unwrap();
    assert!(matches!(open.instruction, OrderInstruction::Open { .. }));
    assert_eq!(open.envelope.durable_nonce, Some(key(0x33)));
    assert_eq!(
        (
            open.envelope.compute_unit_limit,
            open.envelope.priority_fee_lamports
        ),
        (400_000, 2_000)
    );
    let signers: Vec<Pubkey> = open
        .signers
        .unwrap()
        .signers
        .iter()
        .map(|(k, _)| *k)
        .collect();
    assert_eq!(
        signers,
        [key(0x23), key(0x22)],
        "payer, then executor (also the nonce authority)"
    );

    let swap = verify(&message("swap"), &b, &signed(swap_order())).unwrap();
    assert_eq!(
        swap.instruction,
        OrderInstruction::Swap {
            order_id: id("o1"),
            amount_in: 99_800_000
        }
    );

    let lock = verify(&message("lock"), &b, &signed(lock_order())).unwrap();
    let OrderInstruction::Lock { order_id, terms } = lock.instruction else {
        panic!()
    };
    assert_eq!(
        (order_id, terms.provider, terms.units),
        (id("x02-1"), [0x44; 32], 99_800_000)
    );
}

#[test]
fn the_default_binding_refuses_the_fixture_venue() {
    let mut b = binding();
    b.admit_fixture_venue = false;
    for shape in ["open_with_credit", "swap"] {
        let (code, detail) = refusal(verify(&message(shape), &b, &signed(swap_order())));
        assert_eq!(code, ErrorCode::UnsupportedCapability, "{shape}");
        assert!(detail.contains("venue"), "{detail}");
    }
    // A lock-only order names no venue and is unaffected.
    assert!(verify(&message("lock"), &b, &signed(lock_order())).is_ok());
}

#[test]
fn the_over_limit_shapes_are_refused() {
    for shape in ["open_with_credit+swap", "open+lock"] {
        assert!(
            verify(&message(shape), &binding(), &signed(swap_order())).is_err(),
            "{shape}"
        );
    }
}

#[test]
fn an_action_for_another_order_is_refused() {
    let b = binding();
    // The swap of "o1" under the signed lock order, and the reverse.
    assert!(verify(&message("swap"), &b, &signed(lock_order())).is_err());
    assert!(verify(&message("lock"), &b, &signed(swap_order())).is_err());
}

#[test]
fn open_refuses_another_signature_or_executor_order() {
    let b = binding();
    let bytes = message("open_with_credit");
    let (_, _, sig) = open_of(&bytes);
    // Recovery byte outside 27/28.
    let mut bad = sig;
    bad[64] = 29;
    let (_, detail) = refusal(verify(
        &patch(&bytes, &sig, &bad),
        &b,
        &signed(swap_order()),
    ));
    assert!(detail.contains("recovery byte"), "{detail}");
    // The high-s twin of the same signature: s' = n - s, v flipped.
    let n: [u8; 32] = arr("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");
    let mut twin = sig;
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let d = i16::from(n[i]) - i16::from(sig[32 + i]) - borrow;
        twin[32 + i] = d.rem_euclid(256) as u8;
        borrow = i16::from(d < 0);
    }
    twin[64] = if sig[64] == 27 { 28 } else { 27 };
    let (_, detail) = refusal(verify(
        &patch(&bytes, &sig, &twin),
        &b,
        &signed(swap_order()),
    ));
    assert!(detail.contains("high s"), "{detail}");
    // Another owner enrolled.
    let mut other = b.clone();
    other.owner = [0x19; 20];
    let (_, detail) = refusal(verify(&bytes, &other, &signed(swap_order())));
    assert!(detail.contains("enrolled owner"), "{detail}");
    // The cosigner approved an ExecutorOrder with another wallet revision.
    let mut s = signed(swap_order());
    s.executor_order_digest = ExecutorEnvelope {
        wallet_revision: 2,
        ..envelope()
    }
    .digest(&s.mandate, &s.order.order_id);
    let (_, detail) = refusal(verify(&bytes, &b, &s));
    assert!(detail.contains("envelope"), "{detail}");
}

#[test]
fn swap_holds_its_input_to_the_signed_maximum() {
    let b = binding();
    let s = signed(swap_order());
    let bytes = message("swap");
    let sent = 99_800_000u64.to_le_bytes();
    assert!(verify(&patch(&bytes, &sent, &100_000_000u64.to_le_bytes()), &b, &s).is_ok());
    for amount in [100_000_001u64, 0] {
        let (_, detail) = refusal(verify(&patch(&bytes, &sent, &amount.to_le_bytes()), &b, &s));
        assert!(detail.contains("swap input"), "{amount}: {detail}");
    }
}

#[test]
fn unknown_and_unadmitted_tags_are_refused_in_place_of_swap() {
    let b = binding();
    let s = signed(swap_order());
    let bytes = message("swap");
    // Swap's data: length 41, tag 2, then the order id "o1".
    let head = [&[41u8, SWAP][..], b"o1"].concat();
    for tag in [0u8, 4, 5, 6, 7, 8, 9, 12, 255] {
        let r = verify(
            &patch(&bytes, &head, &[&[41u8, tag][..], b"o1"].concat()),
            &b,
            &s,
        );
        assert_eq!(
            r.unwrap_err().code,
            ErrorCode::UnsupportedCapability,
            "tag {tag}"
        );
    }
    // Cancel is a recovery action, never an executor one.
    let r = verify(
        &patch(&bytes, &head, &[&[41u8, CANCEL][..], b"o1"].concat()),
        &b,
        &s,
    );
    assert!(r.is_err());
}

#[test]
fn decode_admits_five_tags_and_refuses_short_or_long_data() {
    let admitted = [OPEN, SWAP, LOCK, CANCEL, CANCEL_BELOW];
    for tag in 0..=255u8 {
        if !admitted.contains(&tag) {
            assert_eq!(
                OrderInstruction::decode(&[tag; 600]).unwrap_err().code,
                ErrorCode::UnsupportedCapability,
                "tag {tag}"
            );
        }
    }
    let swap = [&[SWAP][..], &[7; 32], &5u64.to_le_bytes()].concat();
    assert_eq!(
        OrderInstruction::decode(&swap).unwrap(),
        OrderInstruction::Swap {
            order_id: [7; 32],
            amount_in: 5
        }
    );
    let below = [&[CANCEL_BELOW][..], &9u64.to_le_bytes()].concat();
    assert_eq!(
        OrderInstruction::decode(&below).unwrap(),
        OrderInstruction::CancelBelow { nonce: 9 }
    );
    for data in [
        &swap[..swap.len() - 1],
        &[&swap[..], &[0]].concat()[..],
        &below[..8],
        &[&below[..], &[0]].concat()[..],
        &[][..],
    ] {
        assert_eq!(
            OrderInstruction::decode(data).unwrap_err().code,
            ErrorCode::UnverifiableTransaction
        );
    }
}

#[test]
fn lock_refuses_terms_other_than_the_signed_commitment() {
    let b = binding();
    let bytes = message("lock");
    // The last 32 bytes are the terms' proof key.
    let mut changed = bytes.clone();
    *changed.last_mut().unwrap() ^= 1;
    let (_, detail) = refusal(verify(&changed, &b, &signed(lock_order())));
    assert!(detail.contains("lock commitment"), "{detail}");
}

#[test]
fn a_substituted_bound_account_is_refused() {
    let b = binding();
    // The vault 0x41.. and the recipient 0x43.. are each one static key.
    let open = patch(&message("open_with_credit"), &[0x41; 32], &[0x40; 32]);
    assert!(refusal(verify(&open, &b, &signed(swap_order())))
        .1
        .contains("not the bound account"));
    let swap = patch(&message("swap"), &[0x43; 32], &[0x40; 32]);
    assert!(refusal(verify(&swap, &b, &signed(swap_order())))
        .1
        .contains("not the bound account"));
}

// ---------------------------------------------------------------------------
// D108: shared executor, payer and nonce-authority keys
// ---------------------------------------------------------------------------

fn spec(program_id: Pubkey, accounts: &[(Pubkey, bool, bool)], data: Vec<u8>) -> InstructionSpec {
    InstructionSpec {
        program_id,
        accounts: accounts.to_vec(),
        data,
    }
}

/// The fixture Open recompiled with `payer`, `executor` and `authority`,
/// and with the clock sysvar `clock_writable`.
fn open_with(
    b: &OrderAccountBinding,
    payer: Pubkey,
    executor: Pubkey,
    authority: Pubkey,
    clock_writable: bool,
) -> Vec<u8> {
    let order = swap_order();
    let data = open_ix_data();
    let pda = |seed: &[u8], id: &[u8; 32]| {
        find_program_address(&[seed, &b.account, id], &PROGRAM)
            .unwrap()
            .0
    };
    let accounts = [
        (payer, true, true),
        (executor, true, false),
        (b.account, false, true),
        (pda(b"entitlement", &order.order_id), false, true),
        (b.vault, false, true),
        (
            sysvar("SysvarC1ock11111111111111111111111111111111"),
            false,
            clock_writable,
        ),
        (
            sysvar("SysvarRent111111111111111111111111111111111"),
            false,
            false,
        ),
        (
            sysvar("Sysvar1nstructions1111111111111111111111111"),
            false,
            false,
        ),
        (SYSTEM_PROGRAM_ID, false, false),
        (pda(b"credit", &order.credit), false, true),
    ];
    let specs = [
        spec(
            SYSTEM_PROGRAM_ID,
            &[
                (b.nonce_account, false, true),
                (SYSVAR_RECENT_BLOCKHASHES_ID, false, false),
                (authority, true, false),
            ],
            advance_nonce_account_data(),
        ),
        spec(
            COMPUTE_BUDGET_PROGRAM_ID,
            &[],
            set_compute_unit_limit_data(400_000),
        ),
        spec(PROGRAM, &accounts, data),
    ];
    compile_legacy_message(&payer, &specs, [0x77; 32])
        .unwrap()
        .encode()
}

/// The fixture Open's whole instruction data: tag, order, envelope and
/// signature.
fn open_ix_data() -> Vec<u8> {
    let bytes = message("open_with_credit");
    let len = 1 + ORDER_LEN + 144 + 65;
    let start = (0..=bytes.len() - len)
        .find(|&i| bytes[i] == OPEN && bytes[i + 1..i + 3] == *b"o1")
        .unwrap();
    bytes[start..start + len].to_vec()
}

#[test]
fn one_key_may_be_payer_executor_and_nonce_authority() {
    let k = key(0x22);
    let mut b = binding();
    (b.payer, b.executor, b.nonce_authority) = (k, k, k);
    let bytes = open_with(&b, k, k, k, false);
    let v = verify(&bytes, &b, &signed(swap_order())).unwrap();
    assert_eq!(v.signers.unwrap().signers.len(), 1);
    // Payer and nonce authority shared, executor distinct.
    let mut b = binding();
    b.nonce_authority = b.payer;
    assert!(verify(
        &open_with(&b, b.payer, b.executor, b.payer, false),
        &b,
        &signed(swap_order())
    )
    .is_ok());
}

#[test]
fn a_privilege_the_program_does_not_admit_is_refused() {
    let b = binding();
    assert!(verify(
        &open_with(&b, b.payer, b.executor, b.nonce_authority, false),
        &b,
        &signed(swap_order())
    )
    .is_ok());
    let (_, detail) = refusal(verify(
        &open_with(&b, b.payer, b.executor, b.nonce_authority, true),
        &b,
        &signed(swap_order()),
    ));
    assert!(detail.contains("privileges"), "{detail}");
    // A nonce authority that is not bound is refused.
    let (_, detail) = refusal(verify(
        &open_with(&b, b.payer, b.executor, b.payer, false),
        &b,
        &signed(swap_order()),
    ));
    assert!(detail.contains("another authority"), "{detail}");
    // A signer key may not fill a position that does not sign: the payer as
    // the vault.
    let mut shared = binding();
    shared.vault = shared.payer;
    let (_, detail) = refusal(verify(
        &open_with(&shared, b.payer, b.executor, b.nonce_authority, false),
        &shared,
        &signed(swap_order()),
    ));
    assert!(detail.contains("privileges"), "{detail}");
}

// ---------------------------------------------------------------------------
// The owner's Cancel and CancelBelow (D118)
// ---------------------------------------------------------------------------

fn cancel_message(signer: Pubkey, data: Vec<u8>, below: bool) -> Vec<u8> {
    let b = binding();
    let funder = key(0x24);
    let accounts = if below {
        vec![(signer, true, false), (b.account, false, true)]
    } else {
        let entitlement = find_program_address(&[b"entitlement", &b.account, &id("o1")], &PROGRAM)
            .unwrap()
            .0;
        vec![
            (signer, true, false),
            (funder, true, true),
            (b.account, false, true),
            (entitlement, false, true),
            (
                sysvar("SysvarRent111111111111111111111111111111111"),
                false,
                false,
            ),
            (SYSTEM_PROGRAM_ID, false, false),
        ]
    };
    let specs = [
        spec(
            COMPUTE_BUDGET_PROGRAM_ID,
            &[],
            set_compute_unit_limit_data(10_000),
        ),
        spec(PROGRAM, &accounts, data),
    ];
    compile_legacy_message(&funder, &specs, [0x44; 32])
        .unwrap()
        .encode()
}

#[test]
fn the_recovery_key_cancels_one_order_or_every_order_below_a_nonce() {
    let b = binding();
    let cancel = cancel_message(b.recovery, [&[CANCEL][..], &id("o1")].concat(), false);
    let below = cancel_message(
        b.recovery,
        [&[CANCEL_BELOW][..], &2u64.to_le_bytes()].concat(),
        true,
    );
    let v = verify_owner_cancel(&cancel, &b, &FIXTURE_LIMITS, &ev()).unwrap();
    assert_eq!(
        v.instruction,
        OrderInstruction::Cancel { order_id: id("o1") }
    );
    let v = verify_owner_cancel(&below, &b, &FIXTURE_LIMITS, &ev()).unwrap();
    assert_eq!(v.instruction, OrderInstruction::CancelBelow { nonce: 2 });

    // Another signer than the recovery key.
    let forged = cancel_message(
        b.executor,
        [&[CANCEL_BELOW][..], &2u64.to_le_bytes()].concat(),
        true,
    );
    assert!(
        refusal(verify_owner_cancel(&forged, &b, &FIXTURE_LIMITS, &ev()))
            .1
            .contains("not the bound account")
    );
    // Cancel of another order than its entitlement account names.
    let other = cancel_message(b.recovery, [&[CANCEL][..], &id("o2")].concat(), false);
    assert!(verify_owner_cancel(&other, &b, &FIXTURE_LIMITS, &ev()).is_err());
    // Neither path accepts the other's instruction.
    assert!(verify(&below, &b, &signed(swap_order())).is_err());
    let r = verify_owner_cancel(&message("swap"), &b, &FIXTURE_LIMITS, &ev());
    assert_eq!(r.unwrap_err().code, ErrorCode::UnsupportedCapability);
}

#[test]
fn every_check_needs_rooted_evidence() {
    let mut e = ev();
    e.state.commitment = "confirmed".into();
    let r = verify_executor_message(
        &message("swap"),
        &binding(),
        &signed(swap_order()),
        &FIXTURE_LIMITS,
        &e,
    );
    assert_eq!(r.unwrap_err().code, ErrorCode::StaleEvidence);
    let below = cancel_message(
        binding().recovery,
        [&[CANCEL_BELOW][..], &2u64.to_le_bytes()].concat(),
        true,
    );
    assert_eq!(
        verify_owner_cancel(&below, &binding(), &FIXTURE_LIMITS, &e)
            .unwrap_err()
            .code,
        ErrorCode::StaleEvidence
    );
}

#[test]
fn an_executor_message_spends_its_durable_nonce_not_the_order_nonce() {
    let net = NetworkId::unchecked("solana-devnet");
    // The fixtures advance nonce account keypair(0x33), holding 0x77 repeated.
    let expected = NativeResource::SolanaDurableNonce {
        network_id: net.clone(),
        nonce_account: Bytes(key(0x33).to_vec()),
        nonce_value: Bytes(vec![0x77; 32]),
    };
    for (shape, order) in [
        ("open_with_credit", swap_order()),
        ("swap", swap_order()),
        ("lock", lock_order()),
    ] {
        let v = verify(&message(shape), &binding(), &signed(order)).unwrap();
        assert_eq!(v.native_resource(&net), Some(expected.clone()), "{shape}");
    }
    // A cancel without a durable nonce spends no replay resource.
    let below = cancel_message(
        binding().recovery,
        [&[CANCEL_BELOW][..], &2u64.to_le_bytes()].concat(),
        true,
    );
    let v = verify_owner_cancel(&below, &binding(), &FIXTURE_LIMITS, &ev()).unwrap();
    assert_eq!(v.native_resource(&net), None);
}

#[test]
fn a_nonce_advance_naming_another_sysvar_is_refused_for_orders_and_cancels() {
    let b = binding();
    // A sysvar the fixture does not otherwise carry, so the key stays unique.
    let other = sysvar("SysvarS1otHashes111111111111111111111111111");
    // The fixture swap with the advance's RecentBlockhashes replaced.
    let swap = message("swap");
    assert!(verify(&swap, &b, &signed(swap_order())).is_ok());
    let wrong = patch(&swap, &SYSVAR_RECENT_BLOCKHASHES_ID, &other);
    let (_, detail) = refusal(verify(&wrong, &b, &signed(swap_order())));
    assert!(detail.contains("SysvarRecentB1ockHashes"), "{detail}");
    // An owner CancelBelow behind a nonce advance, paid and advanced by the
    // funder, takes the same check.
    let funder = key(0x24);
    let below = |sysvar_key: Pubkey| {
        let specs = [
            spec(
                SYSTEM_PROGRAM_ID,
                &[
                    (b.nonce_account, false, true),
                    (sysvar_key, false, false),
                    (funder, true, false),
                ],
                advance_nonce_account_data(),
            ),
            spec(
                COMPUTE_BUDGET_PROGRAM_ID,
                &[],
                set_compute_unit_limit_data(10_000),
            ),
            spec(
                PROGRAM,
                &[(b.recovery, true, false), (b.account, false, true)],
                [&[CANCEL_BELOW][..], &2u64.to_le_bytes()].concat(),
            ),
        ];
        compile_legacy_message(&funder, &specs, [0x77; 32])
            .unwrap()
            .encode()
    };
    let v = verify_owner_cancel(
        &below(SYSVAR_RECENT_BLOCKHASHES_ID),
        &b,
        &FIXTURE_LIMITS,
        &ev(),
    )
    .unwrap();
    assert_eq!(v.envelope.durable_nonce, Some(b.nonce_account));
    let (_, detail) = refusal(verify_owner_cancel(
        &below(other),
        &b,
        &FIXTURE_LIMITS,
        &ev(),
    ));
    assert!(detail.contains("SysvarRecentB1ockHashes"), "{detail}");
}
