//! O03.05-O03.07 (0xTheSingularity/uvm#2451, #2452, #2453) under K02's
//! `OrderAccount` (uvm `contracts/evm/src/OrderAccount.sol` at `a9eff9757`),
//! the default `K02Abi`: `executeSwap` on venue kinds 0 to 3, `executeBurn`
//! and `executeDeposit` (D47, D75).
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
        venue_kind: n("venueKind") as u8,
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

    // Every one of the 22 fields is in the digest: changing any one of
    // them leaves the K02 signature recovering someone other than the owner.
    let edits: Vec<MandateEdit> = vec![
        Box::new(|m| m.network = 8453),
        Box::new(|m| m.account[19] ^= 1),
        Box::new(|m| m.grant_id += 1),
        Box::new(|m| m.entitlement[0] ^= 1),
        Box::new(|m| m.branch[0] ^= 1),
        Box::new(|m| m.order_nonce += 1),
        Box::new(|m| m.venue_kind = 2),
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
    assert_eq!(edits.len(), 22);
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
        assert_eq!(data[..4], [0x16, 0x66, 0x93, 0xd4]);
        // 4 + 25 head words + signature (32 + 96) + venue call (32 + 256).
        assert_eq!(data.len(), 4 + 25 * 32 + 128 + 288);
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

    // D63: K02 now requires amountOutMinimum == floor with no switch, so a
    // stricter minimum is refused even when the legacy flag admits one.
    let mut stricter = base.clone();
    edit_call(&mut stricter, |p| p.amount_out_minimum += 1);
    assert_eq!(code(&stricter, "stricter min out"), ErrorCode::UnverifiableTransaction);
    stricter.policy = SpotPolicy { allow_stricter_min_out: true, ..SpotPolicy::default() };
    assert_eq!(code(&stricter, "stricter min out, legacy flag on"), ErrorCode::UnverifiableTransaction);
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
    assert!(e.detail.contains("LegacyExecuteBatch") && e.detail.contains("D75"), "{}", e.detail);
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

// ---------------------------------------------------------------- K02 a9eff9757 vectors

fn hexv(v: &serde_json::Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap()
}

fn vector_burn(v: &serde_json::Value) -> BurnMandate {
    let (m, b) = (&v["mandate"], &v["burn"]);
    BurnMandate {
        network: m["network"].as_u64().unwrap(),
        account: addr(v["account"].as_str().unwrap()),
        grant_id: m["grantId"].as_u64().unwrap(),
        entitlement: h(m["entitlement"].as_str().unwrap()),
        branch: h(m["branch"].as_str().unwrap()),
        order_nonce: b["orderNonce"].as_u64().unwrap(),
        messenger: addr(b["messenger"].as_str().unwrap()),
        burn_token: addr(b["burnToken"].as_str().unwrap()),
        amount: u128::from(b["amount"].as_u64().unwrap()),
        destination_domain: b["destinationDomain"].as_u64().unwrap() as u32,
        mint_recipient: h(b["mintRecipient"].as_str().unwrap()),
        destination_caller: h(b["destinationCaller"].as_str().unwrap()),
        max_fee: u128::from(b["maxFee"].as_u64().unwrap()),
        min_finality_threshold: b["minFinalityThreshold"].as_u64().unwrap() as u32,
        deadline: m["deadline"].as_u64().unwrap(),
    }
}

fn vector_deposit(v: &serde_json::Value) -> (DepositMandate, Vec<u8>) {
    let (m, d) = (&v["mandate"], &v["deposit"]);
    let dm = DepositMandate {
        network: m["network"].as_u64().unwrap(),
        account: addr(v["account"].as_str().unwrap()),
        grant_id: m["grantId"].as_u64().unwrap(),
        entitlement: h(m["entitlement"].as_str().unwrap()),
        branch: h(m["branch"].as_str().unwrap()),
        order_nonce: d["orderNonce"].as_u64().unwrap(),
        portal: addr(d["portal"].as_str().unwrap()),
        to: addr(d["to"].as_str().unwrap()),
        value: u128::from(d["value"].as_u64().unwrap()),
        gas_limit: d["gasLimit"].as_u64().unwrap(),
        data_hash: h(d["dataHash"].as_str().unwrap()),
        deadline: m["deadline"].as_u64().unwrap(),
    };
    (dm, hexv(&d["data"]))
}

#[test]
fn k02_burn_and_deposit_mandates_match_the_vector() {
    let (v, _) = k02_vector();
    let owner = addr(v["owner"].as_str().unwrap());
    let b = vector_burn(&v);
    let bv = &v["burn"];
    assert_eq!(oic_adapter_evm::address::keccak256(BURN_MANDATE_TYPE.as_bytes()), h(bv["typehash"].as_str().unwrap()));
    assert_eq!(b.struct_hash(), h(bv["structHash"].as_str().unwrap()));
    assert_eq!(b.digest(), h(bv["digest"].as_str().unwrap()));
    assert_eq!(recover_signer(&b.digest(), &hexv(&bv["signature"])).unwrap(), owner);

    let (d, data) = vector_deposit(&v);
    let dv = &v["deposit"];
    assert_eq!(oic_adapter_evm::address::keccak256(&data), d.data_hash);
    assert_eq!(oic_adapter_evm::address::keccak256(DEPOSIT_MANDATE_TYPE.as_bytes()), h(dv["typehash"].as_str().unwrap()));
    assert_eq!(d.struct_hash(), h(dv["structHash"].as_str().unwrap()));
    assert_eq!(d.digest(), h(dv["digest"].as_str().unwrap()));
    assert_eq!(recover_signer(&d.digest(), &hexv(&dv["signature"])).unwrap(), owner);

    // The calls the account builds from these mandates, byte for byte.
    assert_eq!(burn_call(&b), hexv(&v["calls"]["depositForBurn"]));
    assert_eq!(deposit_call(&d, &data), hexv(&v["calls"]["depositTransaction"]));

    // The three outer calls round-trip and expose one header shape.
    let burn = ExecuteBurn { mandate: b.clone(), signature: hexv(&bv["signature"]) };
    let enc = encode_execute_burn(&burn);
    assert_eq!(enc[..4], [0xbe, 0x74, 0x66, 0xa9]);
    assert_eq!(decode_execute_burn(&enc).unwrap(), burn);
    assert_eq!(decode_header(&enc).unwrap(), b.header());
    let dep = ExecuteDeposit { mandate: d.clone(), signature: hexv(&dv["signature"]), data };
    let enc = encode_execute_deposit(&dep);
    assert_eq!(enc[..4], [0xde, 0xa3, 0xd6, 0xc6]);
    assert_eq!(decode_execute_deposit(&enc).unwrap(), dep);
    assert!(decode_execute_deposit(&[enc.clone(), vec![0]].concat()).is_err(), "trailing byte");
    assert_eq!(decode_execute_burn(&enc).unwrap_err().code, ErrorCode::UnsupportedCapability, "deposit sent as burn");
}

#[test]
fn route_ids_match_cast() {
    // `cast keccak $(cast abi-encode ...)` over the vector's routes.
    let (v, m) = k02_vector();
    assert_eq!(m.venue_id(), h("0xae8f136f2de3c4d9280175bf139fb0b201fb3b627f1db5ba5dcfc152e4c81499"));
    assert_eq!(vector_burn(&v).route_id(), h("0xa4f5ff229052c5bdbaffca73430ce7259c49f0ee380596231b1150527feb01da"));
    assert_eq!(vector_deposit(&v).0.route_id(), h("0x3af6ff430065f65d1813337ce77d758e8f122431fde18e44c0291a65ce6bdcc9"));
}

#[test]
fn every_venue_kind_builds_and_accepts_the_vector_call() {
    let (v, base) = k02_vector();
    let calls = &v["calls"];
    let floor = base.output_floor().unwrap();
    let amount_in = u128::from(calls["amountIn"].as_u64().unwrap());
    for (kind, name) in [(KIND_SWAP_ROUTER, "swapRouter"), (KIND_SWAP_ROUTER_02, "swapRouter02"), (KIND_UNIVERSAL_ROUTER, "universalRouter"), (KIND_AERODROME, "aerodrome")] {
        let mut m = base.clone();
        m.venue_kind = kind;
        if kind == KIND_AERODROME {
            m.fee = 0; // volatile; `pool` carries the factory
        }
        let want = hexv(&calls[name]);
        assert_eq!(venue_call(&m, floor, amount_in).unwrap(), want, "{name}");
        let s = check_venue_call(&m, floor, &want).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(s.amount_in, amount_in);
        // A one-unit-lower floor and a trailing byte are refused.
        assert!(check_venue_call(&m, floor, &venue_call(&m, floor - 1, amount_in).unwrap()).is_err(), "{name} floor");
        assert!(check_venue_call(&m, floor, &[want.clone(), vec![0]].concat()).is_err(), "{name} trailing");
        // Another kind's call for the same mandate is refused.
        let mut other = m.clone();
        other.venue_kind = (kind + 1) % 4;
        other.fee = if other.venue_kind == KIND_AERODROME { 0 } else { 500 };
        assert!(check_venue_call(&other, floor, &want).is_err(), "{name} under kind {}", other.venue_kind);
    }
    // Universal Router: payerIsUser = true (Permit2) is refused.
    let mut m = base.clone();
    m.venue_kind = KIND_UNIVERSAL_ROUTER;
    let mut s = oic_adapter_evm::spot::routers::decode_router_call(oic_adapter_evm::spot::routers::RouterFamily::UniversalRouter, &hexv(&calls["universalRouter"])).unwrap();
    s.payer_is_user = true;
    let permit2 = oic_adapter_evm::spot::routers::encode_router_call(&s).unwrap();
    let e = check_venue_call(&m, floor, &permit2).unwrap_err();
    assert!(e.detail.contains("payerIsUser"), "{}", e.detail);
    // Aerodrome stable flag outside 0 or 1.
    let mut m = base.clone();
    m.venue_kind = KIND_AERODROME;
    m.fee = 2;
    assert!(venue_call(&m, floor, amount_in).is_err());
}

/// The Ethereum OrderAccount scenario moved to another venue kind.
fn ethereum_kind(kind: u8, family: oic_adapter_evm::spot::routers::RouterFamily, router: &str) -> Scenario {
    let mut s = order_account_scenario(Net::Ethereum);
    let p = &mut s.enrolled[0];
    p.router_family = Some(family);
    if let oic_adapter_evm::spot::profile::VenueDeployment::UniswapV3 { router: r, .. } = &mut p.venue {
        *r = Bytes(addr(router).to_vec());
    }
    let rec = p.order_account.as_mut().unwrap();
    rec.venues[0].kind = kind;
    rec.venues[0].router = Bytes(addr(router).to_vec());
    rec.venues[0].spender = Bytes(addr(router).to_vec());
    repin(&mut s);
    let m = s.mandate();
    m.venue_kind = kind;
    m.router = addr(router);
    m.spender = addr(router);
    let floor = m.output_floor().unwrap();
    let call = venue_call(m, floor, m.max_in).unwrap();
    *s.venue_call() = call;
    s.resign();
    s
}

#[test]
fn swaprouter_and_universal_router_kinds_verify_end_to_end() {
    use oic_adapter_evm::spot::routers::RouterFamily as F;
    for (kind, family, router) in [(KIND_SWAP_ROUTER, F::UniswapSwapRouter, ETH_SWAP_ROUTER_V1), (KIND_UNIVERSAL_ROUTER, F::UniversalRouter, ETH_UNIVERSAL_ROUTER)] {
        let s = ethereum_kind(kind, family, router);
        let SpotEffect::OrderSwap { pool, .. } = s.verify().unwrap_or_else(|e| panic!("kind {kind}: {e:?}")).effect else { panic!() };
        assert_eq!(pool, addr(ETH_USDC_WETH_500));
        // The mandate's kind must be the profile's.
        let mut wrong = s.clone();
        wrong.mandate().venue_kind = KIND_SWAP_ROUTER_02;
        wrong.resign();
        assert!(wrong.verify().is_err(), "kind {kind} mandate under another kind");
        // A router deadline one second later.
        let mut later = s.clone();
        let mut m = later.mandate().clone();
        m.deadline += 1;
        *later.venue_call() = venue_call(&m, m.output_floor().unwrap(), m.max_in).unwrap();
        assert_eq!(code(&later, "router deadline"), ErrorCode::UnverifiableTransaction, "kind {kind}");
    }
    // Universal Router with payerIsUser = true.
    let mut s = ethereum_kind(KIND_UNIVERSAL_ROUTER, F::UniversalRouter, ETH_UNIVERSAL_ROUTER);
    let mut r = oic_adapter_evm::spot::routers::decode_router_call(F::UniversalRouter, s.venue_call()).unwrap();
    r.payer_is_user = true;
    *s.venue_call() = oic_adapter_evm::spot::routers::encode_router_call(&r).unwrap();
    assert_eq!(code(&s, "payerIsUser"), ErrorCode::UnverifiableTransaction);
    // A PancakeSwap v2 profile never reaches K02 (D75).
    let mut v2 = order_account_scenario(Net::Ethereum);
    v2.enrolled[0].router_family = Some(F::UniswapV2Router02);
    repin(&mut v2);
    assert_eq!(code(&v2, "v2 family"), ErrorCode::UnsupportedCapability);
}

#[test]
fn aerodrome_kind_verifies_on_base() {
    use oic_adapter_evm::spot::profile::{SpotActionKind, VenueDeployment};
    let mut s = order_account_scenario(Net::Base);
    let p = &mut s.enrolled[0];
    p.actions = vec![SpotActionKind::AerodromeExactTokensForTokens];
    p.router_family = Some(oic_adapter_evm::spot::routers::RouterFamily::AerodromeRouter);
    p.venue = VenueDeployment::Aerodrome {
        router: Bytes(addr(AERODROME_ROUTER).to_vec()),
        factory: Bytes(addr(AERODROME_FACTORY).to_vec()),
        pool_implementation: Bytes(addr(AERODROME_POOL_IMPL).to_vec()),
        stable: false,
    };
    let v = &mut p.order_account.as_mut().unwrap().venues[0];
    v.kind = KIND_AERODROME;
    v.router = Bytes(addr(AERODROME_ROUTER).to_vec());
    v.spender = v.router.clone();
    v.pool = Bytes(addr(AERODROME_FACTORY).to_vec());
    v.fee = 0;
    repin(&mut s);
    s.order.action = SpotActionKind::AerodromeExactTokensForTokens;
    if let SpotTerms::Swap { fee_tier, .. } = &mut s.order.terms {
        *fee_tier = 0;
    }
    let m = s.mandate();
    m.venue_kind = KIND_AERODROME;
    m.router = addr(AERODROME_ROUTER);
    m.spender = m.router;
    m.pool = addr(AERODROME_FACTORY);
    m.fee = 0;
    let call = venue_call(m, m.output_floor().unwrap(), m.max_in).unwrap();
    *s.venue_call() = call;
    s.resign();
    let SpotEffect::OrderSwap { pool, .. } = s.verify().unwrap().effect else { panic!() };
    assert_eq!(pool, addr(AERODROME_USDC_WETH_VOLATILE));

    // The stable pool is another route.
    let mut stable = s.clone();
    stable.mandate().fee = 1;
    stable.resign();
    assert!(stable.verify().is_err());
    // An Aerodrome mandate under a Uniswap action kind.
    let mut action = s.clone();
    action.order.action = SpotActionKind::UniswapV3ExactInputSingle;
    action.enrolled[0].actions = vec![SpotActionKind::UniswapV3ExactInputSingle];
    repin(&mut action);
    assert_eq!(code(&action, "action"), ErrorCode::UnsupportedCapability);
}

#[test]
fn k02_burn_verifies_and_refuses_each_change() {
    let base = order_account_burn_scenario();
    let v = base.verify().unwrap();
    let SpotEffect::OrderBurn { burn, mandate_digest } = v.effect else { panic!() };
    assert_eq!((burn.amount, burn.mint_recipient, burn.destination_caller), (99_400_000, [0x27; 32], RELAY));
    assert_eq!(mandate_digest, base.burn.as_ref().unwrap().mandate.digest());

    type BurnEdit = Box<dyn Fn(&mut BurnMandate)>;
    let cases: Vec<(&str, BurnEdit, ErrorCode)> = vec![
        ("amount", Box::new(|m| m.amount += 1), ErrorCode::UnverifiableTransaction),
        ("entitlement", Box::new(|m| m.entitlement = [0x53; 32]), ErrorCode::UnverifiableTransaction),
        ("network", Box::new(|m| m.network = 1), ErrorCode::UnverifiableTransaction),
        ("burn token", Box::new(|m| m.burn_token = addr(BASE_USDBC)), ErrorCode::UnverifiableTransaction),
        // Route fields: refused as unenrolled routes before the call checks.
        ("mint recipient", Box::new(|m| m.mint_recipient = [0x28; 32]), ErrorCode::ScopeMismatch),
        ("zero caller", Box::new(|m| m.destination_caller = [0; 32]), ErrorCode::ScopeMismatch),
        ("domain", Box::new(|m| m.destination_domain = 6), ErrorCode::ScopeMismatch),
        ("messenger", Box::new(|m| m.messenger = [0x28; 20]), ErrorCode::ScopeMismatch),
        // Outside the route: the order's burn terms.
        ("max fee above the ceiling", Box::new(|m| m.max_fee = BURN_MAX_FEE + 1), ErrorCode::UnverifiableTransaction),
        ("finality threshold", Box::new(|m| m.min_finality_threshold = 2000), ErrorCode::UnverifiableTransaction),
    ];
    for (what, edit, want) in cases {
        let mut s = base.clone();
        edit(s.burn_mandate());
        s.resign();
        assert_eq!(code(&s, what), want, "{what}");
    }
    let mut unsigned = base.clone();
    unsigned.burn_mandate().amount -= 1;
    assert_eq!(code(&unsigned, "edited after signing"), ErrorCode::InvalidSignature);

    // The account reverts on a starting allowance to the messenger.
    let mut allowance = base.clone();
    let funded = Net::Base.funded();
    let inv = AllowanceInventory {
        owner: Bytes(funded.to_vec()),
        as_of_height: 2000,
        as_of_hash: Bytes(vec![9; 32]),
        entries: vec![AllowanceEntry { token: Bytes(addr(BASE_USDC).to_vec()), spender: Bytes(addr(TOKEN_MESSENGER_V2).to_vec()), amount: Bytes([1u8; 32].to_vec()), permit2: false }],
    };
    allowance.evidence.items.insert(allowances_key(&funded), Bytes(oic_canonical_encoding::canonical_bytes(&inv).unwrap()));
    assert!(allowance.verify().is_err());

    // executeBurn under the legacy switch is not a legacy batch.
    let mut legacy = base.clone();
    legacy.policy.k02_abi = K02Abi::LegacyExecuteBatch;
    assert_eq!(code(&legacy, "legacy switch"), ErrorCode::UnsupportedCapability);
}

#[test]
fn k02_deposit_verifies_the_alias_lane_and_refuses_each_change() {
    use oic_adapter_evm::spot::fallback::*;
    use oic_adapter_evm::spot::profile::{OrderAccountDeployment, OrderAccountPortalRoute, SpotActionKind};
    let base_s = order_account_scenario(Net::Base);
    let base_record = base_s.enrolled[0].order_account.clone().unwrap();
    let payload = encode_execute_swap(base_s.swap.as_ref().unwrap());
    let deposit_lane = [0x53; 32];
    let lane = |l, id| LaneReservation { lane: l, reservation_id: Hash32(id), parent: Hash32([0x50; 32]), fee_budget: Amount(10u128.pow(16)) };
    let plan = FallbackPlan {
        parent: Hash32([0x50; 32]),
        principal_units: Amount(99_400_000),
        lanes: vec![lane(Lane::Direct, RESERVATION), lane(Lane::NonceBurn, [0x51; 32]), lane(Lane::OperationDeposit, deposit_lane)],
        base_executor: Bytes(executor(Net::Base).to_vec()),
        base_chain_id: 8453,
        disputed_nonce: NONCE,
        base_funded_contract: Bytes(Net::Base.funded().to_vec()),
        l1_funded_contract: Bytes(Net::Ethereum.funded().to_vec()),
        authorized_payload: Bytes(payload.clone()),
        deadline: DEADLINE,
        deposit_gas_limit: 300_000,
    };
    let mut l1 = spot_profile(Net::Ethereum, SpotActionKind::OpPortalDeposit);
    l1.order_account = Some(OrderAccountDeployment {
        owner: Bytes(desk().to_vec()),
        destination: Bytes(destination(Net::Ethereum).to_vec()),
        l1_counterpart: None,
        venues: vec![],
        burns: vec![],
        portals: vec![OrderAccountPortalRoute { portal: Bytes(addr(BASE_PORTAL_ON_L1).to_vec()), to: Bytes(Net::Base.funded().to_vec()) }],
    });
    let refs = DepositRefs { grant_id: GRANT_ID, branch: BRANCH, order_nonce: 9 };
    let mandate = DepositMandate {
        network: 1,
        account: Net::Ethereum.funded(),
        grant_id: GRANT_ID,
        entitlement: deposit_lane,
        branch: BRANCH,
        order_nonce: 9,
        portal: addr(BASE_PORTAL_ON_L1),
        to: Net::Base.funded(),
        value: 0,
        gas_limit: 300_000,
        data_hash: oic_adapter_evm::address::keccak256(&payload),
        deadline: DEADLINE,
    };
    let build = |m: &DepositMandate, data: &[u8]| {
        let sig = signature_bytes(&sign(&desk_sk(), &m.digest()));
        encode_execute_deposit(&ExecuteDeposit { mandate: m.clone(), signature: sig, data: data.to_vec() })
    };
    let ok = verify_k02_deposit(&build(&mandate, &payload), &l1, &base_record, &plan, &refs).unwrap();
    assert_eq!(deposit_call(&ok.mandate, &ok.data)[..4], [0xe9, 0xe0, 0x5c, 0x42]);
    // The Base account admits exactly this alias (D76).
    assert_eq!(effective_base_caller(&plan).unwrap(), apply_l1_to_l2_alias(&Net::Ethereum.funded()));

    let check = |m: &DepositMandate, data: &[u8], what: &str| verify_k02_deposit(&build(m, data), &l1, &base_record, &plan, &refs).expect_err(what).code;
    assert_eq!(check(&DepositMandate { value: 1, ..mandate.clone() }, &payload, "value"), ErrorCode::UnverifiableTransaction);
    assert_eq!(check(&DepositMandate { to: [0x0b; 20], ..mandate.clone() }, &payload, "target"), ErrorCode::UnverifiableTransaction);
    assert_eq!(check(&DepositMandate { gas_limit: 300_001, ..mandate.clone() }, &payload, "gas"), ErrorCode::UnverifiableTransaction);
    assert_eq!(check(&DepositMandate { entitlement: RESERVATION, ..mandate.clone() }, &payload, "direct lane id"), ErrorCode::UnverifiableTransaction);
    assert_eq!(check(&DepositMandate { data_hash: [0; 32], ..mandate.clone() }, &payload, "data hash"), ErrorCode::UnverifiableTransaction);
    assert_eq!(check(&DepositMandate { portal: [0x0a; 20], ..mandate.clone() }, &payload, "portal"), ErrorCode::UnverifiableTransaction);
    let mut other = payload.clone();
    *other.last_mut().unwrap() ^= 1;
    let other_hash = DepositMandate { data_hash: oic_adapter_evm::address::keccak256(&other), ..mandate.clone() };
    assert!(verify_k02_deposit(&build(&other_hash, &other), &l1, &base_record, &plan, &refs).is_err(), "other payload");
    // A Base account that does not admit the alias would revert the deposit.
    let no_alias = OrderAccountDeployment { l1_counterpart: None, ..base_record.clone() };
    assert_eq!(verify_k02_deposit(&build(&mandate, &payload), &l1, &no_alias, &plan, &refs).unwrap_err().code, ErrorCode::ScopeMismatch);
    // An unenrolled portal route.
    let mut l1_none = l1.clone();
    l1_none.order_account.as_mut().unwrap().portals.clear();
    assert_eq!(verify_k02_deposit(&build(&mandate, &payload), &l1_none, &base_record, &plan, &refs).unwrap_err().code, ErrorCode::ScopeMismatch);
    // Signed by the executor instead of the desk.
    let sig = signature_bytes(&sign(&executor_sk(Net::Ethereum), &mandate.digest()));
    let bad = encode_execute_deposit(&ExecuteDeposit { mandate: mandate.clone(), signature: sig, data: payload.clone() });
    assert_eq!(verify_k02_deposit(&bad, &l1, &base_record, &plan, &refs).unwrap_err().code, ErrorCode::InvalidSignature);
}

/// K02 `fcda29af9`: a kind-3 mandate's fee is the stable flag. The vector's
/// `calls.aerodromeMandate` block (fee 0, pool = factory) builds the
/// vector's Aerodrome call; any fee above 1 is no route (`BadVenue`).
#[test]
fn aerodrome_mandate_block_and_fee_above_one() {
    let (v, base) = k02_vector();
    let block = &v["calls"]["aerodromeMandate"];
    let mut m = base.clone();
    m.venue_kind = block["venueKind"].as_u64().unwrap() as u8;
    m.fee = block["fee"].as_u64().unwrap() as u32;
    m.pool = addr(block["pool"].as_str().unwrap());
    assert_eq!(m.venue_kind, KIND_AERODROME);
    let floor = m.output_floor().unwrap();
    let amount_in = u128::from(v["calls"]["amountIn"].as_u64().unwrap());
    let call = hexv(&v["calls"]["aerodrome"]);
    assert_eq!(venue_call(&m, floor, amount_in).unwrap(), call);
    check_venue_call(&m, floor, &call).unwrap();
    // fee 1 (stable) is a route; fee 2 and 500 are not.
    m.fee = 1;
    venue_call(&m, floor, amount_in).unwrap();
    for fee in [2, 500] {
        m.fee = fee;
        assert_eq!(venue_call(&m, floor, amount_in).unwrap_err().code, ErrorCode::ScopeMismatch, "fee {fee}");
        assert_eq!(check_venue_call(&m, floor, &call).unwrap_err().code, ErrorCode::ScopeMismatch, "fee {fee}");
        assert_eq!(check_aerodrome_fee(&m).unwrap_err().code, ErrorCode::ScopeMismatch);
    }
    // Other kinds use fee as a fee tier and are not affected.
    m.venue_kind = KIND_SWAP_ROUTER_02;
    m.fee = 500;
    check_aerodrome_fee(&m).unwrap();
}

/// K02 07d7634fc reverts `NonCanonicalCalldata()` on all three entry points
/// unless the calldata is the canonical encoding; the adapter refuses the
/// same inputs before signing.
#[test]
fn non_canonical_outer_calldata_is_refused_for_all_three_calls() {
    let (v, _) = k02_vector();
    let swap = encode_execute_swap(order_account_scenario(Net::Ethereum).swap.as_ref().unwrap());
    let burn = encode_execute_burn(&ExecuteBurn { mandate: vector_burn(&v), signature: hexv(&v["burn"]["signature"]) });
    let (dm, data) = vector_deposit(&v);
    let deposit = encode_execute_deposit(&ExecuteDeposit { mandate: dm, signature: hexv(&v["deposit"]["signature"]), data });
    type Decode = fn(&[u8]) -> bool;
    let cases: [(&str, Vec<u8>, Decode); 3] = [
        ("executeSwap", swap, |d| decode_execute_swap(d).is_ok()),
        ("executeBurn", burn, |d| decode_execute_burn(d).is_ok()),
        ("executeDeposit", deposit, |d| decode_execute_deposit(d).is_ok()),
    ];
    for (what, good, ok) in cases {
        assert!(ok(&good), "{what} canonical");
        assert!(decode_header(&good).is_ok());
        let trailing = [good.clone(), vec![0]].concat();
        assert!(!ok(&trailing) && decode_header(&trailing).is_err(), "{what} trailing byte");
        // The last byte is padding after the final dynamic `bytes` argument.
        let mut dirty = good.clone();
        *dirty.last_mut().unwrap() = 1;
        assert!(!ok(&dirty) && decode_header(&dirty).is_err(), "{what} dirty padding");
        // A non-standard offset for the signature (head word after the mandate).
        let sig_off_word = 4 + 32 * match what { "executeSwap" => 22, "executeBurn" => 15, _ => 12 };
        let mut offset = good.clone();
        offset[sig_off_word + 31] = offset[sig_off_word + 31].wrapping_add(32);
        assert!(!ok(&offset), "{what} shifted offset");
    }
    // End to end: the swap scenario's outer transaction with a trailing byte.
    let s = order_account_scenario(Net::Ethereum);
    let mut tx = s.tx.clone();
    tx.data = [encode_execute_swap(s.swap.as_ref().unwrap()), vec![0]].concat();
    let bytes = oic_adapter_evm::tx::EvmTx::Type2(tx).encode_unsigned();
    let e = oic_adapter_evm::spot::verify_spot_action(&bytes, &s.chain, &s.enrolled, &s.key, &s.manifest, &s.order, &s.evidence, &s.policy).unwrap_err();
    assert_eq!(e.code, ErrorCode::UnverifiableTransaction);
}
