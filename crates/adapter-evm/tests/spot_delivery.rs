//! O03.09 (0xTheSingularity/uvm#2455): paired Ethereum delivery for the
//! proposed X02 solver fixture (synthetic vectors only).
//!
//! Verify: `cargo test --locked -p oic-adapter-evm --test spot_delivery`

mod spot_fixtures;

use oic_adapter_evm::spot::delivery::*;
use oic_adapter_evm::spot::profile::SpotPolicy;
use oic_domain_types::*;
use spot_fixtures::*;

const USDC_UNITS: u128 = 99_400_000;
const GAS_WEI: u128 = 120_000_000_000_000;
const CUTOFF: u64 = 1_800_000_000;
const PAYER: [u8; 20] = [0xab; 20];
const FUNDED: [u8; 20] = [0xf1; 20];

fn claim() -> DeliveryClaim {
    DeliveryClaim {
        claim_id: Hash32([0xc1; 32]),
        provider: Bytes(b"solver-fixture".to_vec()),
        source_lock_commitment: Hash32([0x5c; 32]),
        funded_account: Bytes(FUNDED.to_vec()),
        payer: Bytes(PAYER.to_vec()),
        usdc: Bytes(addr(ETH_USDC).to_vec()),
        usdc_units: Amount(USDC_UNITS),
        gas_wei: Amount(GAS_WEI),
        cutoff: CUTOFF,
    }
}

fn usdc(id: u8, amount: u128) -> CreditEvidence {
    CreditEvidence {
        event_id: Hash32([id; 32]),
        claim_id: Hash32([0xc1; 32]),
        payer: Bytes(PAYER.to_vec()),
        token: Bytes(addr(ETH_USDC).to_vec()),
        asset: CreditAsset::Usdc,
        amount,
        at: CUTOFF - 100,
        finalized: true,
    }
}

fn gas(id: u8, amount: u128) -> CreditEvidence {
    CreditEvidence { token: Bytes(vec![]), asset: CreditAsset::GasEth, amount, ..usdc(id, 0) }
}

fn release(id: u8, usdc_delta: u128, gas_delta: u128) -> ReleaseEvidence {
    ReleaseEvidence { event_id: Hash32([id; 32]), claim_id: Hash32([0xc1; 32]), funded_account: Bytes(FUNDED.to_vec()), usdc_delta, gas_delta, at: CUTOFF - 10, finalized: true }
}

fn p() -> SpotPolicy {
    SpotPolicy::default()
}

#[test]
fn each_arrival_order_completes_once_and_nothing_is_spendable_before() {
    for usdc_first in [true, false] {
        let mut r = ClaimRecord::new(claim());
        let (first, second) = if usdc_first { (usdc(1, USDC_UNITS), gas(2, GAS_WEI)) } else { (gas(2, GAS_WEI), usdc(1, USDC_UNITS)) };
        let mid = r.stage(&first, &p()).unwrap();
        assert_eq!(mid, if usdc_first { ClaimState::GasPending } else { ClaimState::DeliveryPartial });
        assert_eq!(r.spendable(), (0, 0), "partial staging stays provider inventory");
        assert_eq!(r.stage(&second, &p()).unwrap(), ClaimState::Staged);
        assert_eq!(r.spendable(), (0, 0), "staged but not released");
        assert_eq!(r.release(&release(3, USDC_UNITS, GAS_WEI)).unwrap(), ClaimState::Complete);
        assert_eq!(r.spendable(), (99_400_000, 120_000_000_000_000));
        // One eligible result: a second release is refused.
        assert_eq!(r.release(&release(4, USDC_UNITS, GAS_WEI)).unwrap_err().code, ErrorCode::ResourceConflict);
        let settlement = SourceSettlement { source_lock_commitment: Hash32([0x5c; 32]), finalized: true };
        assert_eq!(authorize_successor_swap(&r, &settlement).unwrap(), Hash32([0xc1; 32]));
    }
}

#[test]
fn one_wei_short_wrong_payer_and_duplicates_are_refused() {
    let mut r = ClaimRecord::new(claim());
    r.stage(&usdc(1, USDC_UNITS), &p()).unwrap();
    let before = r.clone();
    // One wei short: refused, nothing staged.
    assert_eq!(r.stage(&gas(2, GAS_WEI - 1), &p()).unwrap_err().code, ErrorCode::UnverifiableTransaction);
    assert_eq!(r, before);
    // A funded wrong payer: refused even though it could pay.
    let wrong = CreditEvidence { payer: Bytes(vec![0xcd; 20]), ..gas(3, GAS_WEI) };
    assert_eq!(r.stage(&wrong, &p()).unwrap_err().code, ErrorCode::ScopeMismatch);
    // Duplicate delivery: the same event, and a second USDC credit.
    assert_eq!(r.stage(&usdc(1, USDC_UNITS), &p()).unwrap_err().code, ErrorCode::ResourceConflict);
    assert_eq!(r.stage(&usdc(4, USDC_UNITS), &p()).unwrap_err().code, ErrorCode::ResourceConflict);
    // Gas credit as a token, or USDC from another token.
    assert!(r.stage(&CreditEvidence { token: Bytes(addr(ETH_WETH).to_vec()), ..gas(5, GAS_WEI) }, &p()).is_err());
    assert_eq!(r, before, "every refusal leaves the record unchanged");
    // Release while gas is missing: refused, despite large existing balances
    // (balances are not an input; only claim deltas count).
    assert_eq!(r.release(&release(6, USDC_UNITS, GAS_WEI)).unwrap_err().code, ErrorCode::UnverifiableTransaction);
    r.stage(&gas(2, GAS_WEI), &p()).unwrap();
    // A release whose gas delta is one wei short is refused.
    assert_eq!(r.release(&release(7, USDC_UNITS, GAS_WEI - 1)).unwrap_err().code, ErrorCode::UnverifiableTransaction);
    assert_eq!(r.release(&ReleaseEvidence { funded_account: Bytes(vec![0x01; 20]), ..release(8, USDC_UNITS, GAS_WEI) }).unwrap_err().code, ErrorCode::ScopeMismatch);
    assert_eq!(r.spendable(), (0, 0));
    r.release(&release(9, USDC_UNITS, GAS_WEI)).unwrap();
    assert_eq!(r.spendable(), (USDC_UNITS, GAS_WEI));
}

#[test]
fn split_credits_need_the_policy_switch() {
    let mut r = ClaimRecord::new(claim());
    assert!(r.stage(&gas(1, GAS_WEI / 2), &p()).is_err());
    let split = SpotPolicy { allow_split_delivery_credits: true, ..p() };
    assert_eq!(r.stage(&gas(1, GAS_WEI / 2), &split).unwrap(), ClaimState::Open);
    assert_eq!(r.stage(&gas(2, GAS_WEI / 2), &split).unwrap(), ClaimState::DeliveryPartial);
    assert!(r.stage(&gas(3, 1), &split).is_err(), "over-delivery refused");
}

#[test]
fn expiry_closes_the_claim_and_restart_replays_by_identity() {
    // Expiry before completion: only refund remains; no late credit stages.
    let mut r = ClaimRecord::new(claim());
    r.stage(&usdc(1, USDC_UNITS), &p()).unwrap();
    assert_eq!(r.expire(CUTOFF), ClaimState::GasPending, "at the cutoff the claim is still open");
    assert_eq!(r.expire(CUTOFF + 1), ClaimState::Expired);
    assert!(r.stage(&gas(2, GAS_WEI), &p()).is_err());
    assert_eq!(r.spendable(), (0, 0));
    let late = ClaimRecord::new(claim());
    let mut late2 = late.clone();
    assert_eq!(late2.stage(&CreditEvidence { at: CUTOFF + 1, ..gas(2, GAS_WEI) }, &p()).unwrap_err().code, ErrorCode::StaleEvidence);
    assert_eq!(late2.stage(&CreditEvidence { finalized: false, ..gas(2, GAS_WEI) }, &p()).unwrap_err().code, ErrorCode::StaleEvidence);
    assert_eq!(late2.stage(&CreditEvidence { claim_id: Hash32([0xc2; 32]), ..gas(2, GAS_WEI) }, &p()).unwrap_err().code, ErrorCode::ScopeMismatch);

    // Restart mid-claim: persist, restore, replay every event.
    let mut r = ClaimRecord::new(claim());
    r.stage(&usdc(1, USDC_UNITS), &p()).unwrap();
    let restored = ClaimRecord::from_bytes(&r.to_bytes().unwrap()).unwrap();
    assert_eq!(restored, r);
    let mut r = restored;
    assert_eq!(r.stage(&usdc(1, USDC_UNITS), &p()).unwrap_err().code, ErrorCode::ResourceConflict, "replayed event");
    r.stage(&gas(2, GAS_WEI), &p()).unwrap();
    r.release(&release(3, USDC_UNITS, GAS_WEI)).unwrap();
    let mut done = ClaimRecord::from_bytes(&r.to_bytes().unwrap()).unwrap();
    assert_eq!(done.spendable(), (USDC_UNITS, GAS_WEI));
    assert!(done.release(&release(3, USDC_UNITS, GAS_WEI)).is_err(), "settled entitlement is never reopened");
    assert_eq!(done.expire(CUTOFF + 1), ClaimState::Complete);

    // Another schema version is refused.
    let mut v2 = r.clone();
    v2.schema_version = 2;
    assert_eq!(ClaimRecord::from_bytes(&oic_canonical_encoding::canonical_bytes(&v2).unwrap()).unwrap_err().code, ErrorCode::UnsupportedCapability);

    // The successor swap needs a complete claim and the same, final source lock.
    let pending = ClaimRecord::new(claim());
    let ok = SourceSettlement { source_lock_commitment: Hash32([0x5c; 32]), finalized: true };
    assert!(authorize_successor_swap(&pending, &ok).is_err());
    assert!(authorize_successor_swap(&r, &SourceSettlement { finalized: false, ..ok.clone() }).is_err());
    assert!(authorize_successor_swap(&r, &SourceSettlement { source_lock_commitment: Hash32([0; 32]), ..ok }).is_err());
}
