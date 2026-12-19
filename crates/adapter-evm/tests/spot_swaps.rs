//! O03.06 (0xTheSingularity/uvm#2452) Ethereum and Base Uniswap v3 swaps
//! and O03.07 (0xTheSingularity/uvm#2453) BNB PancakeSwap v2 swaps.
//!
//! Verify: `cargo test --locked -p oic-adapter-evm --test spot_swaps`

mod spot_fixtures;

use oic_adapter_evm::spot::profile::SpotActionKind;
use oic_adapter_evm::spot::swap::*;
use oic_adapter_evm::spot::{SpotEffect, SpotTerms};
use oic_domain_types::*;
use spot_fixtures::*;

fn code(s: &Scenario) -> ErrorCode {
    s.verify().unwrap_err().code
}

fn h(s: &str) -> [u8; 32] {
    h32(s).0
}

#[test]
fn factories_reproduce_the_known_mainnet_pools() {
    // Independent pins: the pool addresses are the deployed ones, not values
    // produced by this code.
    let eth = uniswap_v3_pool(&addr(ETH_V3_FACTORY), &h(UNISWAP_V3_POOL_INIT_CODE_HASH), &addr(ETH_USDC), &addr(ETH_WETH), 500).unwrap();
    assert_eq!(eth, addr(ETH_USDC_WETH_500));
    let base = uniswap_v3_pool(&addr(BASE_V3_FACTORY), &h(UNISWAP_V3_POOL_INIT_CODE_HASH), &addr(BASE_WETH), &addr(BASE_USDC), 500).unwrap();
    assert_eq!(base, addr(BASE_USDC_WETH_500));
    let pair = uniswap_v2_pair(&addr(PANCAKE_V2_FACTORY), &h(PANCAKE_V2_PAIR_INIT_CODE_HASH), &addr(BNB_WBNB), &addr(BNB_USDT)).unwrap();
    assert_eq!(pair, addr(PANCAKE_WBNB_USDT));
    // Same family, distinct deployments: the Ethereum factory does not yield the Base pool.
    assert_ne!(uniswap_v3_pool(&addr(ETH_V3_FACTORY), &h(UNISWAP_V3_POOL_INIT_CODE_HASH), &addr(BASE_WETH), &addr(BASE_USDC), 500).unwrap(), base);
}

#[test]
fn each_isolated_fixture_is_accepted() {
    for (net, pool) in [(Net::Ethereum, ETH_USDC_WETH_500), (Net::Base, BASE_USDC_WETH_500)] {
        let v = uniswap_scenario(net).verify().unwrap_or_else(|e| panic!("{net:?}: {e}"));
        assert_eq!(v.effect, SpotEffect::Swap { pool: addr(pool), amount_in: u128::from(SWAP_IN_UNITS), min_amount_out: u128::from(SWAP_MIN_OUT_UNITS) });
        assert_eq!(v.nonce, NONCE);
    }
    let v = pancake_scenario().verify().unwrap();
    assert_eq!(v.effect, SpotEffect::Swap { pool: addr(PANCAKE_WBNB_USDT), amount_in: u128::from(BNB_IN_UNITS), min_amount_out: BNB_MIN_OUT_NATIVE });
}

#[test]
fn ethereum_and_base_mutations_fail_before_signing() {
    for net in [Net::Ethereum, Net::Base] {
        let s = uniswap_scenario(net);
        let p = decode_exact_input_single(&s.action.calls[1].data).unwrap();
        let with = |f: &dyn Fn(&mut ExactInputSingle)| {
            let mut s = s.clone();
            let mut q = p.clone();
            f(&mut q);
            *s.use_data() = encode_exact_input_single(&q);
            s
        };
        assert_eq!(code(&with(&|q| q.amount_out_minimum -= 1)), ErrorCode::UnverifiableTransaction, "{net:?} floor minus one");
        assert_eq!(code(&with(&|q| q.amount_out_minimum += 1)), ErrorCode::UnverifiableTransaction, "{net:?} floor plus one under the default policy");
        assert_eq!(code(&with(&|q| q.recipient = [0x77; 20])), ErrorCode::UnverifiableTransaction, "{net:?} recipient");
        assert_eq!(code(&with(&|q| q.fee = 3000)), ErrorCode::UnverifiableTransaction, "{net:?} fee tier");
        assert_eq!(code(&with(&|q| std::mem::swap(&mut q.token_in, &mut q.token_out))), ErrorCode::UnverifiableTransaction, "{net:?} reversed");
        assert_eq!(code(&with(&|q| q.amount_in += 1)), ErrorCode::UnverifiableTransaction, "{net:?} exact input");
        assert_eq!(code(&with(&|q| q.sqrt_price_limit[31] = 1)), ErrorCode::UnverifiableTransaction, "{net:?} price limit");

        // Extend expiry by one second.
        let mut later = s.clone();
        later.action.deadline += 1;
        assert_eq!(code(&later), ErrorCode::UnverifiableTransaction, "{net:?} deadline");

        // Exchange router deployments between the networks.
        let other = if net == Net::Ethereum { BASE_SWAP_ROUTER02 } else { ETH_SWAP_ROUTER02 };
        let mut swapped = s.clone();
        swapped.action.calls[1].target = addr(other);
        assert_eq!(code(&swapped), ErrorCode::UnverifiableTransaction, "{net:?} swapped router");
        let mut both = s.clone();
        both.action.calls[0].data = oic_adapter_evm::spot::action::encode_approve(&addr(other), u128::from(SWAP_IN_UNITS));
        both.action.calls[1].target = addr(other);
        both.action.calls[2].data = oic_adapter_evm::spot::action::encode_approve(&addr(other), 0);
        assert_eq!(code(&both), ErrorCode::UnverifiableTransaction, "{net:?} swapped router and spender");
        // The profile from the other network is refused for this chain.
        let mut cross = s.clone();
        let other_net = if net == Net::Ethereum { Net::Base } else { Net::Ethereum };
        cross.enrolled = vec![spot_profile(other_net, SpotActionKind::UniswapV3ExactInputSingle)];
        cross.order.profile_ref = Some(profile_ref(&cross.enrolled[0]));
        assert!(cross.verify().is_err(), "{net:?} cross-network profile");

        // Stale pool evidence: the derived pool has no code item.
        let pool = if net == Net::Ethereum { ETH_USDC_WETH_500 } else { BASE_USDC_WETH_500 };
        let mut stale = s.clone();
        stale.evidence.items.remove(&oic_adapter_evm::evidence::code_key(&addr(pool)));
        assert_eq!(code(&stale), ErrorCode::StaleEvidence, "{net:?} pool evidence");
        let mut empty = s.clone();
        empty.evidence.items.insert(oic_adapter_evm::evidence::code_key(&addr(pool)), Bytes(oic_adapter_evm::evidence::EMPTY_CODE_HASH.to_vec()));
        assert_eq!(code(&empty), ErrorCode::UnverifiableTransaction, "{net:?} no pool");

        // A trailing byte on the router call (an appended nested instruction).
        let mut nested = s.clone();
        nested.use_data().push(0);
        assert_eq!(code(&nested), ErrorCode::UnverifiableTransaction, "{net:?} nested bytes");
        // A multicall wrapper instead of the exact method.
        let mut multicall = s.clone();
        *multicall.use_data() = [&[0x5a, 0xe4, 0x01, 0xdc][..], &[0u8; 64]].concat();
        assert_eq!(code(&multicall), ErrorCode::UnsupportedCapability, "{net:?} multicall");
    }

    // Substitute bridged Base USDC for the native input.
    let s = uniswap_scenario(Net::Base);
    let p = decode_exact_input_single(&s.action.calls[1].data).unwrap();
    let mut bridged = s.clone();
    *bridged.use_data() = encode_exact_input_single(&ExactInputSingle { token_in: addr(BASE_USDBC), ..p });
    assert_eq!(code(&bridged), ErrorCode::UnverifiableTransaction, "USDbC in calldata");
}

#[test]
fn a_stricter_floor_is_admitted_only_by_the_policy_switch() {
    let s = uniswap_scenario(Net::Ethereum);
    let p = decode_exact_input_single(&s.action.calls[1].data).unwrap();
    let mut stricter = s.clone();
    *stricter.use_data() = encode_exact_input_single(&ExactInputSingle { amount_out_minimum: p.amount_out_minimum + 1, ..p.clone() });
    assert!(stricter.verify().is_err());
    stricter.policy.allow_stricter_min_out = true;
    stricter.verify().expect("policy admits a higher floor");
    let mut weaker = stricter.clone();
    *weaker.use_data() = encode_exact_input_single(&ExactInputSingle { amount_out_minimum: p.amount_out_minimum - 1, ..p });
    assert_eq!(code(&weaker), ErrorCode::UnverifiableTransaction, "a weaker floor never passes");
}

#[test]
fn bnb_refusal_matrix() {
    let s = pancake_scenario();
    let p = decode_swap_exact_tokens_for_tokens(&s.action.calls[1].data).unwrap();
    let with = |f: &dyn Fn(&mut SwapExactTokensForTokens)| {
        let mut s = s.clone();
        let mut q = p.clone();
        f(&mut q);
        *s.use_data() = encode_swap_exact_tokens_for_tokens(&q);
        s
    };
    assert_eq!(code(&with(&|q| q.path.reverse())), ErrorCode::UnverifiableTransaction, "reversed path");
    assert_eq!(code(&with(&|q| q.path.insert(1, addr(BASE_WETH)))), ErrorCode::UnverifiableTransaction, "unapproved intermediate");
    assert_eq!(code(&with(&|q| q.to = [0x77; 20])), ErrorCode::UnverifiableTransaction, "recipient");
    assert_eq!(code(&with(&|q| q.deadline += 1)), ErrorCode::UnverifiableTransaction, "router deadline extended");
    assert_eq!(code(&with(&|q| q.amount_out_min -= 1)), ErrorCode::UnverifiableTransaction, "floor minus one");
    assert_eq!(code(&with(&|q| q.amount_in -= 1)), ErrorCode::UnverifiableTransaction, "input");

    // Unverified six-decimal assumption: the order assumes 6 decimals for BSC-USD.
    let mut six = s.clone();
    if let SpotTerms::Swap { output, .. } = &mut six.order.terms {
        output.decimals = 6;
    }
    assert_eq!(code(&six), ErrorCode::ScopeMismatch, "order assumes 6 decimals");
    // A manifest that claims 6 decimals disagrees with the token's evidence.
    let mut m6 = s.clone();
    for e in m6.manifest.entries.iter_mut().filter(|e| e.contract.as_slice() == addr(BNB_USDT)) {
        e.decimals = 6;
    }
    m6.order.manifest_digest = m6.manifest.digest().unwrap();
    if let SpotTerms::Swap { output, .. } = &mut m6.order.terms {
        output.decimals = 6;
    }
    assert_eq!(code(&m6), ErrorCode::ScopeMismatch, "manifest 6 vs evidence 18");
    // Output contract must be the verified 0x55d398326f99059ff775485246999027b3197955.
    assert_eq!(hex::encode(addr(BNB_USDT)), "55d398326f99059ff775485246999027b3197955");

    // Moving either copy of the deadline is refused.
    let mut moved = s.clone();
    moved.action.deadline -= 1;
    assert_eq!(code(&moved), ErrorCode::UnverifiableTransaction, "K02 deadline changed");
    // An expired deadline, consistent everywhere, is refused against the evidence time.
    let past = s.evidence.observed_at.0;
    let mut expired = with(&|q| q.deadline = past);
    expired.action.deadline = past;
    expired.order.deadline = past;
    assert_eq!(code(&expired), ErrorCode::StaleEvidence, "expired deadline");
    let mut live = with(&|q| q.deadline = past + 1);
    live.action.deadline = past + 1;
    live.order.deadline = past + 1;
    live.verify().expect("one second after the evidence time is still live");

    // WBNB-only gas inventory: the executor has no native BNB.
    let mut wbnb_only = s.clone();
    wbnb_only.evidence.items.insert(oic_adapter_evm::spot::envelope::native_balance_key(&executor(Net::Bnb)), Bytes(0u128.to_be_bytes().to_vec()));
    assert_eq!(code(&wbnb_only), ErrorCode::UnverifiableTransaction, "WBNB cannot pay gas");

    // Ethereum and Base qualification grants no BNB authority.
    let mut borrowed = s.clone();
    borrowed.enrolled = vec![spot_profile(Net::Ethereum, SpotActionKind::UniswapV3ExactInputSingle)];
    borrowed.order.profile_ref = Some(profile_ref(&borrowed.enrolled[0]));
    assert!(borrowed.verify().is_err());
}
