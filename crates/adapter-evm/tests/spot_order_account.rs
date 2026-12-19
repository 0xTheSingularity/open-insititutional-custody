//! O03.05-O03.07 (0xTheSingularity/uvm#2451, #2452, #2453) under K02's
//! `OrderAccount.executeSwap` (uvm `contracts/evm/src/OrderAccount.sol` at
//! `193e43fb2`), the default `K02Abi`.
//!
//! The mandate encoding is checked against K02's own `cast`-generated
//! vector, which shares no code with this adapter. Every other expected
//! value is written out here from the fixture figures, not taken from the
//! encoder.
//!
//! Verify: `cargo test --locked -p oic-adapter-evm --test spot_order_account`

mod spot_fixtures;

use oic_adapter_evm::evidence::{allowances_key, AllowanceEntry, AllowanceInventory};
use oic_adapter_evm::spot::order_account::*;
use oic_adapter_evm::spot::profile::{K02Abi, SpotPolicy};
use oic_adapter_evm::spot::swap::{decode_exact_input_single, encode_exact_input_single, ExactInputSingle};
use oic_adapter_evm::spot::{SpotEffect, SpotTerms};
use oic_domain_types::*;
use spot_fixtures::*;

type MandateEdit = Box<dyn Fn(&mut Mandate)>;
type CallEdit = Box<dyn Fn(&mut ExactInputSingle)>;

fn h(s: &str) -> [u8; 32] {
    hex::decode(s.trim_start_matches("0x")).unwrap().try_into().unwrap()
}

fn code(s: &Scenario, what: &str) -> ErrorCode {
    s.verify().expect_err(what).code
}

/// Rewrite the venue call through `f`.
fn edit_call(s: &mut Scenario, f: impl FnOnce(&mut ExactInputSingle)) {
    let mut p = decode_exact_input_single(s.venue_call()).unwrap();
    f(&mut p);
    *s.venue_call() = encode_exact_input_single(&p);
}

fn k02_vector() -> (serde_json::Value, Mandate) {
    let v: serde_json::Value = serde_json::from_str(include_str!("vectors/k02_order_account_mandate_v0.json")).unwrap();
    let j = &v["mandate"];
    let a = |k: &str| addr(j[k].as_str().unwrap());
    let n = |k: &str| j[k].as_u64().unwrap();
    let m = Mandate {
        network: n("network"),
        account: addr(v["account"].as_str().unwrap()),
        grant_id: n("grantId"),
        entitlement: h(j["entitlement"].as_str().unwrap()),
        branch: h(j["branch"].as_str().unwrap()),
        order_nonce: n("orderNonce"),
        mapping_digest: h(j["mappingDigest"].as_str().unwrap()),
        router: a("router"),
        spender: a("spender"),
        pool: a("pool"),
        token_in: a("tokenIn"),
        token_out: a("tokenOut"),
        fee: n("fee") as u32,
        recipient: a("recipient"),
        max_in: u128::from(n("maxIn")),
        max_fee: u128::from(n("maxFee")),
        fee_recipient: a("feeRecipient"),
        min_out: u128::from(n("minOut")),
        net_min_out: u128::from(n("netMinOut")),
        max_outside_cost: u128::from(n("maxOutsideCost")),
        deadline: n("deadline"),
    };
    (v, m)
}

#[test]
fn k02_mandate_vector_matches_typehash_domain_digest_and_owner() {
    let (v, m) = k02_vector();
    let field = |k: &str| h(v[k].as_str().unwrap());
    assert_eq!(mandate_typehash(), field("typehash"));
    assert_eq!(domain_separator(v["chainId"].as_u64().unwrap(), &m.account), field("domainSeparator"));
    assert_eq!(m.struct_hash(), field("structHash"));
    assert_eq!(m.digest(), field("digest"));
    let sig = hex::decode(v["signature"].as_str().unwrap().trim_start_matches("0x")).unwrap();
    let owner = addr(v["owner"].as_str().unwrap());
    assert_eq!(recover_mandate_signer(&m, &sig).unwrap(), owner);
    assert_eq!(desk(), owner, "the fixtures sign with K02's public test desk key");
    // K02's floor rule on the vector's figures: 0.032850 + 0.000120 < 0.033.
    assert_eq!(m.output_floor().unwrap(), 33_000_000_000_000_000);

    // Every one of the 21 fields is in the digest: changing any one of
    // them leaves the K02 signature recovering someone other than the owner.
    let edits: Vec<MandateEdit> = vec![
        Box::new(|m| m.network = 8453),
        Box::new(|m| m.account[19] ^= 1),
        Box::new(|m| m.grant_id += 1),
        Box::new(|m| m.entitlement[0] ^= 1),
        Box::new(|m| m.branch[0] ^= 1),
        Box::new(|m| m.order_nonce += 1),
        Box::new(|m| m.mapping_digest[0] ^= 1),
        Box::new(|m| m.router[19] ^= 1),
        Box::new(|m| m.spender[19] ^= 1),
        Box::new(|m| m.pool[19] ^= 1),
        Box::new(|m| m.token_in[19] ^= 1),
        Box::new(|m| m.token_out[19] ^= 1),
        Box::new(|m| m.fee = 3000),
        Box::new(|m| m.recipient[19] ^= 1),
        Box::new(|m| m.max_in += 1),
        Box::new(|m| m.max_fee += 1),
        Box::new(|m| m.fee_recipient[19] ^= 1),
        Box::new(|m| m.min_out += 1),
        Box::new(|m| m.net_min_out += 1),
        Box::new(|m| m.max_outside_cost += 1),
        Box::new(|m| m.deadline += 1),
    ];
    assert_eq!(edits.len(), 21);
    for (i, edit) in edits.iter().enumerate() {
        let mut changed = m.clone();
        edit(&mut changed);
        assert_ne!(changed.digest(), m.digest(), "field {i} is not in the digest");
        assert_ne!(recover_mandate_signer(&changed, &sig).ok(), Some(owner), "field {i}");
    }
}

#[test]
fn signatures_the_account_would_reject_are_refused() {
    let (v, m) = k02_vector();
    let sig = hex::decode(v["signature"].as_str().unwrap().trim_start_matches("0x")).unwrap();
    // 64-byte (EIP-2098) and 66-byte forms: OpenZeppelin v5 takes 65 only.
    assert!(recover_mandate_signer(&m, &sig[..64]).is_err());
    assert!(recover_mandate_signer(&m, &[sig.clone(), vec![0]].concat()).is_err());
    // v as a bare recovery id.
    let mut raw_v = sig.clone();
    raw_v[64] -= 27;
    assert!(recover_mandate_signer(&m, &raw_v).is_err());
    // High s: n - s with the other parity recovers the same key on chain
    // through ecrecover, and OpenZeppelin refuses it; so must we.
    let n = h("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");
    let mut s_hi = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let d = i16::from(n[i]) - i16::from(sig[32 + i]) - borrow;
        s_hi[i] = d.rem_euclid(256) as u8;
        borrow = i16::from(d < 0);
    }
    let mut malleable = sig.clone();
    malleable[32..64].copy_from_slice(&s_hi);
    malleable[64] = if sig[64] == 27 { 28 } else { 27 };
    assert_eq!(recover_mandate_signer(&m, &malleable).unwrap_err().code, ErrorCode::InvalidSignature);
}

#[test]
fn order_account_swaps_pass_on_ethereum_base_and_bnb() {
    let cases = [
        // 99.4 USDC; floor 0.033 WETH (0.03285 + 0.00012 is lower); fee 0.10 USDC.
        (Net::Ethereum, ETH_USDC_WETH_500, 99_400_000u128, 33_000_000_000_000_000u128, 100_000u128),
        (Net::Base, BASE_USDC_WETH_500, 99_400_000, 33_000_000_000_000_000, 100_000),
        // 100 USDT at 18 decimals; floor 0.15 WBNB; fee 0.10 USDT.
        (Net::Bnb, PANCAKE_V3_USDT_WBNB_500, 100 * 10u128.pow(18), 150_000_000_000_000_000, 10u128.pow(17)),
    ];
    for (net, known_pool, amount_in, floor, fee) in cases {
        let s = order_account_scenario(net);
        let v = s.verify().unwrap_or_else(|e| panic!("{net:?}: {e:?}"));
        let SpotEffect::OrderSwap { pool, amount_in: a, min_amount_out, fee: f, mandate_digest } = v.effect else { panic!("{net:?}") };
        // The derived pool is the known mainnet pool, so the profile's
        // factory or deployer and init code hash are right.
        assert_eq!(pool, addr(known_pool), "{net:?}");
        assert_eq!((a, min_amount_out, f), (amount_in, floor, fee), "{net:?}");
        assert_eq!(mandate_digest, s.swap.as_ref().unwrap().mandate.digest());
        let data = encode_execute_swap(s.swap.as_ref().unwrap());
        assert_eq!(data[..4], [0xce, 0x44, 0x78, 0x8b]);
        // 4 + 24 head words + signature (32 + 96) + venue call (32 + 256).
        assert_eq!(data.len(), 4 + 24 * 32 + 128 + 288);
        assert_eq!(&decode_execute_swap(&data).unwrap(), s.swap.as_ref().unwrap());
    }
}

#[test]
fn the_output_floor_is_the_larger_of_the_token_and_net_floors() {
    let mut s = order_account_scenario(Net::Ethereum);
    // 0.0329 + 0.00012 = 0.03302 WETH, above the 0.033 token floor.
    s.oa_terms().net_min_out_units = 32_900_000_000_000_000;
    s.mandate().net_min_out = 32_900_000_000_000_000;
    s.resign();
    assert_eq!(code(&s, "amountOutMinimum at the token floor"), ErrorCode::UnverifiableTransaction);
    edit_call(&mut s, |p| p.amount_out_minimum = 33_020_000_000_000_000);
    let SpotEffect::OrderSwap { min_amount_out, .. } = s.verify().unwrap().effect else { panic!() };
    assert_eq!(min_amount_out, 33_020_000_000_000_000);
}

#[test]
fn each_mandate_field_must_match_the_reservation() {
    let base = order_account_scenario(Net::Ethereum);
    base.verify().unwrap();
    let cases: Vec<(&str, MandateEdit, ErrorCode)> = vec![
        ("network", Box::new(|m| m.network = 8453), ErrorCode::UnverifiableTransaction),
        ("account", Box::new(|m| m.account = [0x0a; 20]), ErrorCode::UnverifiableTransaction),
        ("grant", Box::new(|m| m.grant_id = 2), ErrorCode::UnverifiableTransaction),
        ("deadline", Box::new(|m| m.deadline += 1), ErrorCode::UnverifiableTransaction),
        ("entitlement", Box::new(|m| m.entitlement = [0x53; 32]), ErrorCode::UnverifiableTransaction),
        ("branch", Box::new(|m| m.branch = [0; 32]), ErrorCode::UnverifiableTransaction),
        ("order nonce", Box::new(|m| m.order_nonce = 8), ErrorCode::UnverifiableTransaction),
        ("router", Box::new(|m| m.router = addr(BASE_SWAP_ROUTER02)), ErrorCode::UnverifiableTransaction),
        ("spender", Box::new(|m| m.spender = [0x66; 20]), ErrorCode::UnverifiableTransaction),
        ("reversed", Box::new(|m| std::mem::swap(&mut m.token_in, &mut m.token_out)), ErrorCode::UnverifiableTransaction),
        ("fee tier", Box::new(|m| m.fee = 3000), ErrorCode::UnverifiableTransaction),
        ("mapping digest", Box::new(|m| m.mapping_digest = [0; 32]), ErrorCode::UnverifiableTransaction),
        ("pool not in the venue record", Box::new(|m| m.pool = [0x77; 20]), ErrorCode::ScopeMismatch),
        ("third-party recipient", Box::new(|m| m.recipient = [0x99; 20]), ErrorCode::UnverifiableTransaction),
        ("maxIn above the reservation", Box::new(|m| m.max_in += 1), ErrorCode::UnverifiableTransaction),
        ("minOut", Box::new(|m| m.min_out -= 1), ErrorCode::UnverifiableTransaction),
        ("netMinOut", Box::new(|m| m.net_min_out += 1), ErrorCode::UnverifiableTransaction),
        ("maxOutsideCost", Box::new(|m| m.max_outside_cost += 1), ErrorCode::UnverifiableTransaction),
        ("maxFee", Box::new(|m| m.max_fee += 1), ErrorCode::UnverifiableTransaction),
        ("fee recipient", Box::new(|m| m.fee_recipient = [0x98; 20]), ErrorCode::UnverifiableTransaction),
    ];
    for (what, edit, want) in cases {
        // Re-signed by the real desk key: refused on the field itself.
        let mut s = base.clone();
        edit(s.mandate());
        s.resign();
        assert_eq!(code(&s, what), want, "{what}");
        // Not re-signed: refused, whatever the field.
        let mut unsigned = base.clone();
        edit(unsigned.mandate());
        assert!(unsigned.verify().is_err(), "{what} unsigned");
    }

    let mut unsigned = base.clone();
    unsigned.mandate().max_in -= 1;
    assert_eq!(code(&unsigned, "edited after signing"), ErrorCode::InvalidSignature);

    let mut other_key = base.clone();
    let digest = other_key.mandate().digest();
    other_key.swap.as_mut().unwrap().signature = signature_bytes(&sign(&executor_sk(Net::Ethereum), &digest));
    assert_eq!(code(&other_key, "signed by the executor"), ErrorCode::InvalidSignature);
}

#[test]
fn routes_must_be_constructor_venues_with_the_derived_pool() {
    // A route the account was not constructed with.
    let mut s = order_account_scenario(Net::Ethereum);
    s.enrolled[0].order_account.as_mut().unwrap().venues[0].mapping_digest = Hash32([0x11; 32]);
    repin(&mut s);
    assert_eq!(code(&s, "unenrolled route"), ErrorCode::ScopeMismatch);

    // An enrolled route whose pool is not the CREATE2 pool of its tokens.
    let mut s = order_account_scenario(Net::Ethereum);
    s.enrolled[0].order_account.as_mut().unwrap().venues[0].pool = Bytes(vec![0x77; 20]);
    repin(&mut s);
    s.mandate().pool = [0x77; 20];
    s.resign();
    assert_eq!(code(&s, "wrong pool"), ErrorCode::UnverifiableTransaction);

    // The derived pool without code at the evidence block.
    let mut s = order_account_scenario(Net::Ethereum);
    s.evidence.items.insert(oic_adapter_evm::evidence::code_key(&addr(ETH_USDC_WETH_500)), Bytes(oic_adapter_evm::evidence::EMPTY_CODE_HASH.to_vec()));
    assert_eq!(code(&s, "pool without code"), ErrorCode::UnverifiableTransaction);
}

#[test]
fn the_enrolled_destination_may_receive_and_nobody_else() {
    let mut s = order_account_scenario(Net::Base);
    let dest = destination(Net::Base);
    s.mandate().recipient = dest;
    s.resign();
    edit_call(&mut s, |p| p.recipient = dest);
    if let SpotTerms::Swap { recipient, .. } = &mut s.order.terms {
        *recipient = dest;
    }
    s.verify().expect("proceeds to the enrolled destination");

    let third = [0x99; 20];
    s.mandate().recipient = third;
    s.resign();
    edit_call(&mut s, |p| p.recipient = third);
    if let SpotTerms::Swap { recipient, .. } = &mut s.order.terms {
        *recipient = third;
    }
    assert_eq!(code(&s, "signed third-party recipient"), ErrorCode::UnverifiableTransaction);
}

#[test]
fn venue_calls_the_account_would_revert_are_refused() {
    let base = order_account_scenario(Net::Ethereum);
    let cases: Vec<(&str, CallEdit)> = vec![
        ("tokenIn", Box::new(|p| p.token_in = addr(ETH_WETH))),
        ("tokenOut", Box::new(|p| p.token_out = addr(ETH_USDC))),
        ("fee tier", Box::new(|p| p.fee = 3000)),
        ("recipient", Box::new(|p| p.recipient = [0x99; 20])),
        ("min out below the floor", Box::new(|p| p.amount_out_minimum -= 1)),
        ("price limit", Box::new(|p| p.sqrt_price_limit[31] = 1)),
        ("zero input", Box::new(|p| p.amount_in = 0)),
        ("input above maxIn", Box::new(|p| p.amount_in += 1)),
        // The account accepts any input up to maxIn; the reservation is exact.
        ("input below the reservation", Box::new(|p| p.amount_in -= 1)),
    ];
    for (what, edit) in cases {
        let mut s = base.clone();
        edit_call(&mut s, edit);
        assert_eq!(code(&s, what), ErrorCode::UnverifiableTransaction, "{what}");
    }

    let mut appended = base.clone();
    appended.venue_call().push(0);
    assert!(appended.verify().is_err(), "trailing byte on the venue call");

    let mut selector = base.clone();
    selector.venue_call()[0] ^= 1;
    assert!(selector.verify().is_err(), "another router function");

    // EXACT_MIN_OUT: a stricter minimum only under the matching switch.
    let mut stricter = base.clone();
    edit_call(&mut stricter, |p| p.amount_out_minimum += 1);
    assert_eq!(code(&stricter, "stricter min out"), ErrorCode::UnverifiableTransaction);
    stricter.policy = SpotPolicy { allow_stricter_min_out: true, ..SpotPolicy::default() };
    stricter.verify().expect("EXACT_MIN_OUT = false");
}

#[test]
fn the_outer_fee_is_the_reserved_one_within_max_fee() {
    let base = order_account_scenario(Net::Ethereum);
    let mut more = base.clone();
    more.swap.as_mut().unwrap().fee += 1;
    assert_eq!(code(&more, "fee above the reserved one"), ErrorCode::UnverifiableTransaction);

    // A reservation whose fee exceeds its own ceiling.
    let mut over = base.clone();
    over.oa_terms().fee_units = 150_001;
    over.swap.as_mut().unwrap().fee = 150_001;
    assert_eq!(code(&over, "fee above maxFee"), ErrorCode::UnverifiableTransaction);

    // maxFee = 0 disables the fee per order.
    let mut none = base.clone();
    none.oa_terms().fee_units = 0;
    none.oa_terms().max_fee_units = 0;
    none.mandate().max_fee = 0;
    none.resign();
    none.swap.as_mut().unwrap().fee = 0;
    let SpotEffect::OrderSwap { fee, .. } = none.verify().unwrap().effect else { panic!() };
    assert_eq!(fee, 0);
}

#[test]
fn a_starting_allowance_is_refused_under_every_policy() {
    let mut s = order_account_scenario(Net::Ethereum);
    let funded = Net::Ethereum.funded();
    let inv = AllowanceInventory {
        owner: Bytes(funded.to_vec()),
        as_of_height: 2000,
        as_of_hash: Bytes(vec![9; 32]),
        entries: vec![AllowanceEntry { token: Bytes(addr(ETH_USDC).to_vec()), spender: Bytes(addr(ETH_SWAP_ROUTER02).to_vec()), amount: Bytes([1u8; 32].to_vec()), permit2: false }],
    };
    s.evidence.items.insert(allowances_key(&funded), Bytes(oic_canonical_encoding::canonical_bytes(&inv).unwrap()));
    assert!(s.verify().is_err());
    // The account reverts on any starting allowance, so the legacy flag
    // does not relax it here.
    s.policy.allow_starting_allowance = true;
    assert!(s.verify().is_err());
}

#[test]
fn the_switch_selects_exactly_one_abi() {
    // OrderAccount calldata under the legacy switch, and the reverse.
    let mut oa = order_account_scenario(Net::Ethereum);
    oa.policy.k02_abi = K02Abi::LegacyExecuteBatch;
    assert_eq!(code(&oa, "executeSwap under the legacy switch"), ErrorCode::UnsupportedCapability);
    let mut legacy = uniswap_scenario(Net::Ethereum);
    legacy.policy.k02_abi = K02Abi::OrderAccountExecuteSwap;
    assert!(legacy.verify().is_err());

    // OrderAccount makes no PancakeSwap v2 or CCTP call: those actions
    // need the legacy switch.
    let mut v2 = pancake_scenario();
    v2.policy = SpotPolicy::default();
    let e = v2.verify().unwrap_err();
    assert_eq!(e.code, ErrorCode::UnsupportedCapability);
    assert!(e.detail.contains("LegacyExecuteBatch"), "{}", e.detail);
    assert_eq!(SpotPolicy::default().k02_abi, K02Abi::OrderAccountExecuteSwap);
}

#[test]
fn appended_account_calldata_is_refused() {
    let s = order_account_scenario(Net::Ethereum);
    let mut data = encode_execute_swap(s.swap.as_ref().unwrap());
    data.push(0);
    assert_eq!(decode_execute_swap(&data).unwrap_err().code, ErrorCode::UnverifiableTransaction);
}

/// The Foundry project re-encodes this calldata with solc's ABI encoder and
/// recovers its signer (`contracts/test/OrderAccountCalldata.t.sol`).
#[test]
fn the_foundry_calldata_vector_matches_the_encoder() {
    let s = order_account_scenario(Net::Ethereum);
    let call = s.swap.as_ref().unwrap();
    let m = &call.mandate;
    let hx = |b: &[u8]| format!("0x{}", hex::encode(b));
    let vector = serde_json::json!({
        "note": "O03 executeSwap calldata for the Ethereum OrderAccount fixture (0xTheSingularity/uvm#2451). Synthetic; desk key keccak256(\"k02-desk\"). Regenerate: O03_WRITE_VECTORS=1 cargo test --locked -p oic-adapter-evm --test spot_order_account",
        "chainId": m.network,
        "account": hx(&m.account),
        "owner": hx(&desk()),
        "digest": hx(&m.digest()),
        "floor": m.output_floor().unwrap().to_string(),
        "calldata": hx(&encode_execute_swap(call)),
    });
    let text = serde_json::to_string_pretty(&vector).unwrap() + "\n";
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../contracts/test/vectors/o03_order_account_execute_swap.json");
    if std::env::var_os("O03_WRITE_VECTORS").is_some() {
        std::fs::create_dir_all(std::path::Path::new(path).parent().unwrap()).unwrap();
        std::fs::write(path, &text).unwrap();
    }
    assert_eq!(std::fs::read_to_string(path).expect("vector file; see tests/vectors/README.md"), text);
}
