//! Stricter policy for mainnet assets: a default rule to provision with and
//! a floor no later policy may go below.
//!
//! **Not audited; never use with real funds.** Mainnet stays refused by the
//! local stack's compiled gate until the specialist cryptography review;
//! these rules only decide what a mainnet policy looks like once it opens.
//!
//! How to use: provision each mainnet asset with [`mainnet_default_rule`]
//! and set the bundle's `privilege_expansion_delay_seconds` to at least
//! [`MAINNET_MIN_EXPANSION_DELAY_SECONDS`]. Before accepting a policy
//! proposal, call [`mainnet_floor_violations`] with the deployment's
//! mainnet assets and refuse the proposal when it returns anything. The
//! floor: every rule that can match a mainnet asset needs at least two
//! approvers who are not the proposer, a named destination allowlist, a
//! rolling limit over at most 24 hours, and a third approver for amounts
//! above a tenth of its per-operation limit.
//!
//! Verify: `cargo test -p oic-policy-kernel mainnet`.

use oic_domain_types::*;

/// Minimum approvals for any mainnet transfer.
pub const MAINNET_MIN_APPROVALS: u8 = 2;
/// Minimum delay before a widening configuration change applies.
pub const MAINNET_MIN_EXPANSION_DELAY_SECONDS: u64 = 86_400;

/// The default rule for one mainnet asset: `unit` is one whole token in
/// base units (`10^decimals`). Two approvers (never the proposer) up to one
/// token, three above it; at most ten tokens per operation and twenty per
/// 24 hours; only the listed `destinations`.
pub fn mainnet_default_rule(asset: &Asset, vault: VaultId, destinations: Vec<DestinationId>, max_native_fee: Amount) -> OicResult<PolicyRule> {
    let unit = 10u128.checked_pow(u32::from(asset.decimals)).ok_or_else(|| OicError::invalid_request("asset decimals overflow base units"))?;
    let units = |n: u128| unit.checked_mul(n).map(Amount).ok_or_else(|| OicError::invalid_request("asset limits overflow base units"));
    Ok(PolicyRule {
        rule_id: format!("mainnet-{}", asset.asset_id),
        vaults: vec![vault],
        assets: vec![asset.asset_id.clone()],
        destinations,
        purposes: vec![OperationPurpose::Settlement],
        max_amount_per_operation: units(10)?,
        max_native_fee_per_operation: max_native_fee,
        rolling_limits: vec![ExposureLimit { window_seconds: 86_400, max_outflow_base_units: units(20)? }],
        required_approvals: MAINNET_MIN_APPROVALS,
        approval_roles: vec![ApprovalRole::TreasuryApprover],
        exclude_proposer: true,
        operating_window: None,
        vault_tiers: vec![],
        rolling_native_fee_limits: vec![],
        allowed_authenticator_aaguids: vec![],
        approval_tiers: vec![ApprovalTier { above_base_units: units(1)?, required_approvals: MAINNET_MIN_APPROVALS + 1 }],
        cosigner: None,
    })
}

/// Why `bundle` is weaker than the mainnet floor for `mainnet_assets`, one
/// line per problem naming the rule; empty when it meets the floor. A rule
/// with an empty `assets` list matches every asset, mainnet ones included.
pub fn mainnet_floor_violations(bundle: &PolicyBundle, mainnet_assets: &[AssetId]) -> Vec<String> {
    let mut out = Vec::new();
    if mainnet_assets.is_empty() {
        return out;
    }
    if bundle.privilege_expansion_delay_seconds < MAINNET_MIN_EXPANSION_DELAY_SECONDS {
        out.push(format!("policy: widening changes must wait at least {MAINNET_MIN_EXPANSION_DELAY_SECONDS} s on mainnet"));
    }
    for rule in &bundle.rules {
        if !(rule.assets.is_empty() || rule.assets.iter().any(|a| mainnet_assets.contains(a))) {
            continue;
        }
        let id = &rule.rule_id;
        if rule.required_approvals < MAINNET_MIN_APPROVALS {
            out.push(format!("{id}: mainnet transfers need at least {MAINNET_MIN_APPROVALS} approvers"));
        }
        if !rule.exclude_proposer {
            out.push(format!("{id}: the proposer must not count as an approver on mainnet"));
        }
        if rule.destinations.is_empty() {
            out.push(format!("{id}: mainnet transfers go only to listed destinations"));
        }
        // A zero window never counts settled transfers, so it limits nothing.
        if !rule.rolling_limits.iter().any(|l| l.window_seconds > 0 && l.window_seconds <= 86_400) {
            out.push(format!("{id}: mainnet needs a rolling limit over at most 24 hours"));
        }
        let tenth = Amount(rule.max_amount_per_operation.0 / 10);
        if rule.required_approvals_for(Amount(tenth.0.saturating_add(1))) <= MAINNET_MIN_APPROVALS {
            out.push(format!("{id}: mainnet transfers above a tenth of the per-operation limit need a third approver"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asset(decimals: u8) -> Asset {
        Asset {
            asset_id: AssetId::unchecked("usdc-mainnet"),
            network_id: NetworkId::unchecked("ethereum-mainnet"),
            asset: AssetKind::Erc20 { contract: Bytes(vec![1; 20]) },
            decimals,
            symbol: "USDC".into(),
            behavior: AssetBehaviorProfile::Standard,
        }
    }

    fn bundle(rules: Vec<PolicyRule>, delay: u64) -> PolicyBundle {
        PolicyBundle {
            policy_id: PolicyId::unchecked("p"),
            policy_epoch: Epoch(1),
            institution_id: InstitutionId::unchecked("i"),
            environment_id: EnvironmentId::unchecked("e"),
            rules,
            denied_destinations: vec![],
            denied_assets: vec![],
            max_evidence_age_seconds: 60,
            allowlist_version: 1,
            activation_epoch: Epoch(1),
            privilege_expansion_delay_seconds: delay,
            administrative_signatures: vec![],
            screening: vec![],
        }
    }

    #[test]
    fn mainnet_default_rule_meets_the_floor_and_needs_three_approvers_above_one_token() {
        let a = asset(6);
        let rule = mainnet_default_rule(&a, VaultId::unchecked("v"), vec![DestinationId::unchecked("d")], Amount(1)).unwrap();
        assert_eq!((rule.required_approvals_for(Amount(1_000_000)), rule.required_approvals_for(Amount(1_000_001))), (2, 3));
        assert_eq!(rule.max_amount_per_operation, Amount(10_000_000));
        let ids = [a.asset_id.clone()];
        assert_eq!(mainnet_floor_violations(&bundle(vec![rule.clone()], MAINNET_MIN_EXPANSION_DELAY_SECONDS), &ids), Vec::<String>::new());
        // The same rule on a testnet-only deployment is not checked at all.
        let mut weak = rule;
        weak.required_approvals = 1;
        assert!(mainnet_floor_violations(&bundle(vec![weak], 0), &[]).is_empty());
    }

    #[test]
    fn mainnet_floor_refuses_each_weakening() {
        let a = asset(6);
        let ids = [a.asset_id.clone()];
        let base = mainnet_default_rule(&a, VaultId::unchecked("v"), vec![DestinationId::unchecked("d")], Amount(1)).unwrap();
        type Weaken = fn(&mut PolicyRule);
        let cases: [(&str, Weaken); 6] = [
            ("2 approvers", |r| r.required_approvals = 1),
            ("proposer", |r| r.exclude_proposer = false),
            ("listed destinations", |r| r.destinations.clear()),
            ("rolling limit", |r| r.rolling_limits.clear()),
            ("rolling limit", |r| r.rolling_limits[0].window_seconds = 0),
            ("third approver", |r| r.approval_tiers.clear()),
        ];
        for (needle, weaken) in cases {
            let mut rule = base.clone();
            weaken(&mut rule);
            let v = mainnet_floor_violations(&bundle(vec![rule], MAINNET_MIN_EXPANSION_DELAY_SECONDS), &ids);
            assert!(v.len() == 1 && v[0].contains(needle), "{needle}: {v:?}");
        }
        // A rule with no asset list matches mainnet assets too.
        let mut any = base.clone();
        any.assets.clear();
        any.required_approvals = 1;
        assert_eq!(mainnet_floor_violations(&bundle(vec![any], MAINNET_MIN_EXPANSION_DELAY_SECONDS), &ids).len(), 1);
        assert!(mainnet_floor_violations(&bundle(vec![base], 0), &ids)[0].contains("wait at least"));
    }
}
