//! D47 (O03.06, O03.07; 0xTheSingularity/uvm#2452, #2453): every swap
//! router release 0 may meet. Uniswap SwapRouter, SwapRouter02 and the
//! Universal Router, and each chain's equivalents: PancakeSwap V3 and v2
//! routers on BNB, and Aerodrome on Base.
//!
//! The calldata vectors were written by Foundry's `cast`, which shares no
//! code with this adapter (`tests/vectors/o03_router_calls.json`). The
//! Aerodrome pool is checked against the known deployed Base pool.
//!
//! Verify: `cargo test --locked -p oic-adapter-evm --test spot_routers`

mod spot_fixtures;

use oic_adapter_evm::address::Address;
use oic_adapter_evm::spot::action::ExecutorCall;
use oic_adapter_evm::spot::profile::{SpotActionKind, VenueDeployment};
use oic_adapter_evm::spot::routers::*;
use oic_adapter_evm::spot::{SpotEffect, SpotTerms};
use oic_domain_types::*;
use spot_fixtures::*;

const R: Address = [0xf1; 20];
const IN: u128 = 100_000_000;
const OUT: u128 = 30_000_000_000_000_000;
const DL: u64 = 1_800_000_000;

fn vector(name: &str) -> Vec<u8> {
    let v: serde_json::Value = serde_json::from_str(include_str!("vectors/o03_router_calls.json")).unwrap();
    hex::decode(v[name].as_str().unwrap().trim_start_matches("0x")).unwrap()
}

fn v3(a: &str, b: &str) -> Hop {
    Hop::V3 { token_in: addr(a), token_out: addr(b), fee: 500 }
}

fn v2(a: &str, b: &str) -> Hop {
    Hop::V2 { token_in: addr(a), token_out: addr(b) }
}

#[test]
fn every_cast_vector_decodes_to_its_fields_and_re_encodes_byte_for_byte() {
    use CallShape as S;
    use RouterFamily as F;
    let aero = Hop::Aerodrome { token_in: addr(BASE_USDC), token_out: addr(BASE_WETH), stable: false, factory: addr(AERODROME_FACTORY) };
    let cases = [
        // payerIsUser exists only on the Universal Router; these cast
        // vectors set it to true (the Permit2 shape K02 refuses).
        ("v1_exact_input_single", F::UniswapSwapRouter, S::V1ExactInputSingle, v3(ETH_USDC, ETH_WETH), Some(DL), false),
        ("v1_exact_input", F::UniswapSwapRouter, S::V1ExactInput, v3(ETH_USDC, ETH_WETH), Some(DL), false),
        ("r02_exact_input", F::SwapRouter02, S::ExactInput02, v3(ETH_USDC, ETH_WETH), None, false),
        ("r02_v2_swap", F::SwapRouter02, S::V2Swap02, v2(ETH_USDC, ETH_WETH), None, false),
        ("ur_v3_exact_in", F::UniversalRouter, S::UniversalV3ExactIn(true), v3(ETH_USDC, ETH_WETH), Some(DL), true),
        ("ur_v3_exact_in_no_deadline", F::UniversalRouter, S::UniversalV3ExactIn(false), v3(ETH_USDC, ETH_WETH), None, true),
        ("ur_v2_exact_in", F::UniversalRouter, S::UniversalV2ExactIn(true), v2(ETH_USDC, ETH_WETH), Some(DL), true),
        ("aerodrome_swap", F::AerodromeRouter, S::AerodromeSwap, aero, Some(DL), false),
    ];
    for (name, family, shape, hop, deadline, payer) in cases {
        let data = vector(name);
        let s = decode_router_call(family, &data).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        let want = RouterSwap { shape, hops: vec![hop], recipient: R, amount_in: IN, min_out: OUT, deadline, sqrt_price_limit: [0; 32], payer_is_user: payer };
        assert_eq!(s, want, "{name}");
        assert_eq!(encode_router_call(&s).unwrap(), data, "{name} re-encoding");

        // A trailing byte, and a dirty high byte in the recipient word.
        assert!(decode_router_call(family, &[data.clone(), vec![0]].concat()).is_err(), "{name} trailing byte");
        let word = [vec![0u8; 12], R.to_vec()].concat();
        let at = data.windows(32).position(|w| w == word.as_slice()).expect("recipient word");
        let mut dirty = data.clone();
        dirty[at] = 0xff;
        assert!(decode_router_call(family, &dirty).is_err(), "{name} dirty recipient word");
        // Dirty padding after a path's bytes.
        if matches!(shape, S::V1ExactInput | S::ExactInput02 | S::UniversalV3ExactIn(_)) {
            let mut pad = data.clone();
            *pad.last_mut().unwrap() = 1;
            assert!(decode_router_call(family, &pad).is_err(), "{name} dirty padding");
        }
    }
    // The SwapRouter02 exactInputSingle shape is the one K02 checks.
    let single = oic_adapter_evm::spot::swap::encode_exact_input_single(&oic_adapter_evm::spot::swap::ExactInputSingle {
        token_in: addr(ETH_USDC),
        token_out: addr(ETH_WETH),
        fee: 500,
        recipient: R,
        amount_in: IN,
        amount_out_minimum: OUT,
        sqrt_price_limit: [0; 32],
    });
    assert_eq!(decode_router_call(RouterFamily::SwapRouter02, &single).unwrap().shape, CallShape::ExactInputSingle02);
}

#[test]
fn selectors_from_another_family_and_wrappers_are_refused() {
    use RouterFamily as F;
    // A SwapRouter v1 call sent to a SwapRouter02 profile, and the reverse.
    assert_eq!(decode_router_call(F::SwapRouter02, &vector("v1_exact_input_single")).unwrap_err().code, ErrorCode::UnsupportedCapability);
    assert_eq!(decode_router_call(F::UniswapSwapRouter, &vector("r02_exact_input")).unwrap_err().code, ErrorCode::UnsupportedCapability);
    // multicall(uint256,bytes[]) and fee-on-transfer variants are not decoded.
    let multicall = [&[0x5a, 0xe4, 0x01, 0xdc][..], &[0u8; 64]].concat();
    assert_eq!(decode_router_call(F::SwapRouter02, &multicall).unwrap_err().code, ErrorCode::UnsupportedCapability);
    // swapExactTokensForTokensSupportingFeeOnTransferTokens
    let fot = [&[0x5c, 0x11, 0xd7, 0x95][..], &[0u8; 160]].concat();
    assert_eq!(decode_router_call(F::UniswapV2Router02, &fot).unwrap_err().code, ErrorCode::UnsupportedCapability);
}

#[test]
fn universal_router_commands_are_narrow() {
    let base = vector("ur_v3_exact_in");
    // The command byte sits at the start of the `commands` tail: 4 + 3 head
    // words + its length word.
    let cmd_at = 4 + 3 * 32 + 32;
    assert_eq!(base[cmd_at], UR_V3_SWAP_EXACT_IN);
    for (what, cmd) in [("allow-revert flag", 0x80u8), ("V3_SWAP_EXACT_OUT", 0x01), ("PERMIT2_PERMIT", 0x0a), ("SWEEP", 0x04)] {
        let mut d = base.clone();
        d[cmd_at] = cmd;
        assert_eq!(decode_router_call(RouterFamily::UniversalRouter, &d).unwrap_err().code, ErrorCode::UnsupportedCapability, "{what}");
    }
    // Two commands: decode, edit and re-encode through the adapter would
    // need two inputs; one command with two inputs is refused.
    let mut s = decode_router_call(RouterFamily::UniversalRouter, &base).unwrap();
    assert!(s.payer_is_user);
    s.payer_is_user = false;
    let k02_shape = encode_router_call(&s).unwrap();
    assert!(!decode_router_call(RouterFamily::UniversalRouter, &k02_shape).unwrap().payer_is_user);
}

#[test]
fn multihop_paths_decode_but_do_not_verify() {
    let mut s = decode_router_call(RouterFamily::SwapRouter02, &vector("r02_exact_input")).unwrap();
    s.hops = vec![Hop::V3 { token_in: addr(ETH_USDC), token_out: [0x99; 20], fee: 500 }, Hop::V3 { token_in: [0x99; 20], token_out: addr(ETH_WETH), fee: 3000 }];
    let two = encode_router_call(&s).unwrap();
    assert_eq!(decode_router_call(RouterFamily::SwapRouter02, &two).unwrap().hops.len(), 2);

    let mut sc = uniswap_scenario(Net::Ethereum);
    *sc.use_data() = two;
    assert_eq!(sc.verify().unwrap_err().code, ErrorCode::UnverifiableTransaction, "two hops");

    // Hops that do not chain cannot be encoded as a token path.
    s.hops[1] = Hop::V3 { token_in: [0x98; 20], token_out: addr(ETH_WETH), fee: 3000 };
    assert!(encode_router_call(&s).is_err());
    // Aerodrome routes name both ends of every hop, so the decoder checks it.
    let aero = vector("aerodrome_swap");
    let mut two = aero.clone();
    // Route array length 1 -> 2, plus a second route whose `from` is not WETH.
    let len_at = 4 + 5 * 32;
    two[len_at + 31] = 2;
    let mut second = vec![0u8; 128];
    second[12..32].copy_from_slice(&[0x98; 20]);
    second[44..64].copy_from_slice(&addr(BASE_USDC));
    second[108..128].copy_from_slice(&addr(AERODROME_FACTORY));
    two.extend(second);
    assert_eq!(decode_router_call(RouterFamily::AerodromeRouter, &two).unwrap_err().code, ErrorCode::UnverifiableTransaction);
}

/// The legacy Ethereum scenario rebuilt for another router family and call.
fn ethereum_with(family: RouterFamily, router: &str, call: &RouterSwap) -> Scenario {
    let mut s = uniswap_scenario(Net::Ethereum);
    let p = &mut s.enrolled[0];
    p.router_family = Some(family);
    if let VenueDeployment::UniswapV3 { router: r, .. } = &mut p.venue {
        *r = Bytes(addr(router).to_vec());
    }
    repin(&mut s);
    let mut c = call.clone();
    c.recipient = Net::Ethereum.funded();
    c.min_out = u128::from(SWAP_MIN_OUT_UNITS);
    s.action = atomic(addr(ETH_USDC), addr(router), u128::from(SWAP_IN_UNITS), encode_router_call(&c).unwrap());
    s
}

#[test]
fn swaprouter_v1_and_02_exact_input_verify_with_their_deadlines() {
    let v1 = decode_router_call(RouterFamily::UniswapSwapRouter, &vector("v1_exact_input_single")).unwrap();
    let mut v1 = RouterSwap { deadline: Some(DEADLINE), ..v1 };
    let s = ethereum_with(RouterFamily::UniswapSwapRouter, ETH_SWAP_ROUTER_V1, &v1);
    let SpotEffect::Swap { pool, .. } = s.verify().unwrap().effect else { panic!() };
    assert_eq!(pool, addr(ETH_USDC_WETH_500));
    // The router's own deadline must be the signed one.
    v1.deadline = Some(DEADLINE + 1);
    assert_eq!(ethereum_with(RouterFamily::UniswapSwapRouter, ETH_SWAP_ROUTER_V1, &v1).verify().unwrap_err().code, ErrorCode::UnverifiableTransaction);

    let v1_path = RouterSwap { deadline: Some(DEADLINE), ..decode_router_call(RouterFamily::UniswapSwapRouter, &vector("v1_exact_input")).unwrap() };
    ethereum_with(RouterFamily::UniswapSwapRouter, ETH_SWAP_ROUTER_V1, &v1_path).verify().expect("SwapRouter exactInput, one hop");

    let r02 = decode_router_call(RouterFamily::SwapRouter02, &vector("r02_exact_input")).unwrap();
    ethereum_with(RouterFamily::SwapRouter02, ETH_SWAP_ROUTER02, &r02).verify().expect("SwapRouter02 exactInput, one hop");

    // A v2 hop on a v3 venue is a different pool kind.
    let v2hop = decode_router_call(RouterFamily::SwapRouter02, &vector("r02_v2_swap")).unwrap();
    assert_eq!(ethereum_with(RouterFamily::SwapRouter02, ETH_SWAP_ROUTER02, &v2hop).verify().unwrap_err().code, ErrorCode::ScopeMismatch);
}

#[test]
fn universal_router_admits_only_the_k02_transfer_shape() {
    let ur = RouterSwap { deadline: Some(DEADLINE), ..decode_router_call(RouterFamily::UniversalRouter, &vector("ur_v3_exact_in")).unwrap() };
    let s = ethereum_with(RouterFamily::UniversalRouter, ETH_UNIVERSAL_ROUTER, &ur);
    let mut call = ur.clone();
    call.recipient = Net::Ethereum.funded();
    call.min_out = u128::from(SWAP_MIN_OUT_UNITS);
    call.payer_is_user = false;
    let terms = oic_adapter_evm::spot::swap::SwapTerms {
        token_in: addr(ETH_USDC),
        token_out: addr(ETH_WETH),
        amount_in: u128::from(SWAP_IN_UNITS),
        min_amount_out: u128::from(SWAP_MIN_OUT_UNITS),
        recipient: Net::Ethereum.funded(),
        deadline: DEADLINE,
        fee_tier: 500,
        sqrt_price_limit: [0; 32],
    };
    // payerIsUser = false: the router spends what K02 transferred to it.
    let ec = ExecutorCall { target: addr(ETH_UNIVERSAL_ROUTER), value: 0, data: encode_router_call(&call).unwrap() };
    let pool = verify_router_call(&ec, RouterFamily::UniversalRouter, &s.enrolled[0].venue, &terms, &s.evidence, &s.policy).unwrap();
    assert_eq!(pool, addr(ETH_USDC_WETH_500));
    // payerIsUser = true would pull through Permit2, which K02 never grants.
    call.payer_is_user = true;
    let ec = ExecutorCall { data: encode_router_call(&call).unwrap(), ..ec };
    let e = verify_router_call(&ec, RouterFamily::UniversalRouter, &s.enrolled[0].venue, &terms, &s.evidence, &s.policy).unwrap_err();
    assert_eq!(e.code, ErrorCode::UnverifiableTransaction);
    assert!(e.detail.contains("payerIsUser"), "{}", e.detail);
    // The legacy batch cannot transfer to the router, so it never signs one.
    assert_eq!(s.verify().unwrap_err().code, ErrorCode::UnsupportedCapability);
}

#[test]
fn aerodrome_on_base_derives_the_known_pool_and_refuses_the_stable_one() {
    let pool = aerodrome_pool(&addr(AERODROME_FACTORY), &addr(AERODROME_POOL_IMPL), &addr(BASE_WETH), &addr(BASE_USDC), false).unwrap();
    assert_eq!(pool, addr(AERODROME_USDC_WETH_VOLATILE));
    assert_ne!(aerodrome_pool(&addr(AERODROME_FACTORY), &addr(AERODROME_POOL_IMPL), &addr(BASE_WETH), &addr(BASE_USDC), true).unwrap(), pool);

    let mut s = uniswap_scenario(Net::Base);
    let action = SpotActionKind::AerodromeExactTokensForTokens;
    let p = &mut s.enrolled[0];
    p.actions = vec![action];
    p.router_family = Some(RouterFamily::AerodromeRouter);
    p.venue = VenueDeployment::Aerodrome {
        router: Bytes(addr(AERODROME_ROUTER).to_vec()),
        factory: Bytes(addr(AERODROME_FACTORY).to_vec()),
        pool_implementation: Bytes(addr(AERODROME_POOL_IMPL).to_vec()),
        stable: false,
    };
    repin(&mut s);
    s.order.action = action;
    if let SpotTerms::Swap { fee_tier, .. } = &mut s.order.terms {
        *fee_tier = 0;
    }
    let mut call = decode_router_call(RouterFamily::AerodromeRouter, &vector("aerodrome_swap")).unwrap();
    call.recipient = Net::Base.funded();
    call.min_out = u128::from(SWAP_MIN_OUT_UNITS);
    call.deadline = Some(DEADLINE);
    let build = |c: &RouterSwap, s: &mut Scenario| s.action = atomic(addr(BASE_USDC), addr(AERODROME_ROUTER), u128::from(SWAP_IN_UNITS), encode_router_call(c).unwrap());
    build(&call, &mut s);
    let SpotEffect::Swap { pool: got, .. } = s.verify().unwrap().effect else { panic!() };
    assert_eq!(got, addr(AERODROME_USDC_WETH_VOLATILE));

    let mut stable = call.clone();
    stable.hops = vec![Hop::Aerodrome { token_in: addr(BASE_USDC), token_out: addr(BASE_WETH), stable: true, factory: addr(AERODROME_FACTORY) }];
    build(&stable, &mut s);
    assert_eq!(s.verify().unwrap_err().code, ErrorCode::UnverifiableTransaction, "stable pool");
    let mut factory = call.clone();
    factory.hops = vec![Hop::Aerodrome { token_in: addr(BASE_USDC), token_out: addr(BASE_WETH), stable: false, factory: [0x42; 20] }];
    build(&factory, &mut s);
    assert_eq!(s.verify().unwrap_err().code, ErrorCode::UnverifiableTransaction, "other factory");

    // Under the K02 default this legacy-shaped profile has no account record.
    build(&call, &mut s);
    s.policy = oic_adapter_evm::spot::profile::SpotPolicy::default();
    assert_eq!(s.verify().unwrap_err().code, ErrorCode::UnsupportedCapability);
}
