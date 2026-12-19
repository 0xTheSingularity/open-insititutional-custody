//! O03.04 (0xTheSingularity/uvm#2450): exact UTH asset resolution.
//!
//! Verify: `cargo test --locked -p oic-adapter-evm --test spot_assets`

mod spot_fixtures;

use oic_adapter_evm::spot::assets::*;
use oic_domain_types::*;
use spot_fixtures::*;

fn base_usdc() -> AssetExpectation {
    want(Net::Base, BASE_USDC, Representation::Native, "uth:usdc", 6)
}

#[test]
fn native_base_usdc_resolves_and_the_same_symbol_substitute_does_not() {
    let m = manifest();
    let d = m.digest().unwrap();
    let e = resolve(&m, &d, &base_usdc()).unwrap();
    assert_eq!(e.contract.as_slice(), addr(BASE_USDC));
    assert_eq!(e.representation, Representation::Native);

    // USDbC maps to the same UTH mint and has the same decimals, but it is a
    // bridged representation: an order for native USDC cannot use it.
    let substitute = AssetExpectation { contract: addr(BASE_USDBC), ..base_usdc() };
    assert_eq!(resolve(&m, &d, &substitute).unwrap_err().code, ErrorCode::ScopeMismatch);
}

#[test]
fn each_identity_field_mutated_independently_is_refused() {
    let m = manifest();
    let d = m.digest().unwrap();
    let cases: Vec<(&str, AssetExpectation, ErrorCode)> = vec![
        ("network", AssetExpectation { network_id: Net::Ethereum.network_id(), ..base_usdc() }, ErrorCode::StaleEvidence),
        ("address", AssetExpectation { contract: [0x77; 20], ..base_usdc() }, ErrorCode::StaleEvidence),
        ("mint", AssetExpectation { uth_mint: "uth:usdt".into(), ..base_usdc() }, ErrorCode::ScopeMismatch),
        ("generation", AssetExpectation { generation: GENERATION + 1, ..base_usdc() }, ErrorCode::ScopeMismatch),
        ("decimals", AssetExpectation { decimals: 18, ..base_usdc() }, ErrorCode::ScopeMismatch),
        ("representation", AssetExpectation { representation: Representation::Bridged { bridge: "x".into() }, ..base_usdc() }, ErrorCode::ScopeMismatch),
    ];
    for (what, w, code) in cases {
        assert_eq!(resolve(&m, &d, &w).unwrap_err().code, code, "{what}");
    }

    // Manifest-side mutations: a later mapping cannot reinterpret the order.
    let mut later = m.clone();
    later.entries[2].decimals = 18;
    assert_eq!(resolve(&later, &d, &base_usdc()).unwrap_err().code, ErrorCode::ScopeMismatch, "changed decimals under the old digest");
    let ld = later.digest().unwrap();
    assert_eq!(resolve(&later, &ld, &base_usdc()).unwrap_err().code, ErrorCode::ScopeMismatch, "changed decimals under its own digest");

    let mut gen = m.clone();
    gen.entries[2].generation = GENERATION + 1;
    let gd = gen.digest().unwrap();
    assert_eq!(resolve(&gen, &gd, &base_usdc()).unwrap_err().code, ErrorCode::ScopeMismatch, "entry of another generation");

    let mut ambiguous = m.clone();
    ambiguous.entries.push(ambiguous.entries[2].clone());
    let ad = ambiguous.digest().unwrap();
    assert_eq!(resolve(&ambiguous, &ad, &base_usdc()).unwrap_err().code, ErrorCode::ScopeMismatch, "ambiguous");

    let mut future = m.clone();
    future.schema_version = 2;
    let fd = future.digest().unwrap();
    assert_eq!(resolve(&future, &fd, &base_usdc()).unwrap_err().code, ErrorCode::UnsupportedCapability, "schema");
}

#[test]
fn amounts_round_trip_exactly_and_refuse_zero_fraction_and_overflow() {
    let m = manifest();
    let usdc = resolve(&m, &m.digest().unwrap(), &base_usdc()).unwrap().clone();
    // Same scale: identity, including the top of the reservation range.
    for units in [1u64, 200_000_000, u64::MAX] {
        let native = uth_to_native(units, &usdc).unwrap();
        assert_eq!(native, u128::from(units));
        assert_eq!(native_to_uth(native, &usdc).unwrap(), units);
    }
    assert_eq!(uth_to_native(0, &usdc).unwrap_err().code, ErrorCode::InvalidRequest);
    assert_eq!(native_to_uth(0, &usdc).unwrap_err().code, ErrorCode::InvalidRequest);
    // One above the supported reservation range.
    let above = u128::from(u64::MAX) + 1;
    assert_eq!(native_to_uth(above, &usdc).unwrap_err().code, ErrorCode::UnverifiableTransaction);

    // BSC-USD: 18 native decimals over a 6-decimal UTH unit.
    let usdt = m.entries.iter().find(|e| e.contract.as_slice() == addr(BNB_USDT)).unwrap().clone();
    let scale = 10u128.pow(12);
    for units in [1u64, 300_000_000, u64::MAX] {
        let native = uth_to_native(units, &usdt).unwrap();
        assert_eq!(native, u128::from(units) * scale, "independent product");
        assert_eq!(native_to_uth(native, &usdt).unwrap(), units);
    }
    assert_eq!(native_to_uth(scale + 1, &usdt).unwrap_err().code, ErrorCode::UnverifiableTransaction, "fraction of a UTH unit");
    assert_eq!(native_to_uth((u128::from(u64::MAX) + 1) * scale, &usdt).unwrap_err().code, ErrorCode::UnverifiableTransaction);

    // Fewer native decimals than UTH decimals: exact division only.
    let coarse = UthAssetEntry { decimals: 2, uth_decimals: 6, ..usdc.clone() };
    assert_eq!(uth_to_native(10_000, &coarse).unwrap(), 1);
    assert_eq!(uth_to_native(10_001, &coarse).unwrap_err().code, ErrorCode::UnverifiableTransaction);
    // Overflow of the scale itself.
    let huge = UthAssetEntry { decimals: 60, uth_decimals: 0, ..usdc.clone() };
    assert_eq!(uth_to_native(1, &huge).unwrap_err().code, ErrorCode::UnverifiableTransaction);
    let wide = UthAssetEntry { decimals: 38, uth_decimals: 0, ..usdc };
    assert_eq!(uth_to_native(u64::MAX, &wide).unwrap_err().code, ErrorCode::UnverifiableTransaction);
}

#[test]
fn a_spot_order_refuses_a_bridged_input_and_a_zero_input() {
    let s = uniswap_scenario(Net::Base);
    s.verify().expect("native Base USDC fixture");
    let mut bridged = s.clone();
    bridged.order.input = AssetExpectation { contract: addr(BASE_USDBC), ..s.order.input.clone() };
    bridged.action.calls[0].target = addr(BASE_USDBC);
    bridged.action.calls[2].target = addr(BASE_USDBC);
    assert_eq!(bridged.verify().unwrap_err().code, ErrorCode::ScopeMismatch);
    let mut zero = s.clone();
    zero.order.input_units = 0;
    assert_eq!(zero.verify().unwrap_err().code, ErrorCode::InvalidRequest);
}
