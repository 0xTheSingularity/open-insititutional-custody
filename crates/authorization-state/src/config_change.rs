//! Before/after diffs for privileged configuration changes (RFC 0001 §4.2).
//!
//! A policy or destination change is classified as *widening* (it grants
//! more: a new rule, a higher limit, fewer approvals, a removed denial, a new
//! beneficiary) or *narrowing* (everything else). The authority activates a
//! narrowing policy immediately and holds a widening one for the active
//! policy's `privilege_expansion_delay_seconds`
//! ([`crate::Authority::propose_policy`]); the API applies the same rule to
//! destinations.
//!
//! How to use: call [`policy_diff`] with the active bundle (or `None`) and
//! the proposed one, or [`destination_diff`] with the newest enrolled version
//! (or `None`) and the proposed version, then read
//! [`ConfigDiff::direction`]. Each [`DiffEntry`] names the changed field path,
//! its before and after value, and whether that entry alone widens.
//!
//! ```
//! use oic_authorization_state::{policy_diff, ChangeDirection};
//! # use oic_domain_types::*;
//! # let rule = PolicyRule { rule_id: "r".into(), vaults: vec![], assets: vec![], destinations: vec![],
//! #     purposes: vec![], max_amount_per_operation: Amount(100), max_native_fee_per_operation: Amount(10),
//! #     rolling_limits: vec![], required_approvals: 2, approval_roles: vec![], exclude_proposer: true,
//! #     operating_window: None, vault_tiers: vec![], rolling_native_fee_limits: vec![],
//! #     allowed_authenticator_aaguids: vec![], approval_tiers: vec![], cosigner: None };
//! # let before = PolicyBundle { policy_id: PolicyId::unchecked("p"), policy_epoch: Epoch(1),
//! #     institution_id: InstitutionId::unchecked("i"), environment_id: EnvironmentId::unchecked("e"),
//! #     rules: vec![rule], denied_destinations: vec![], denied_assets: vec![], max_evidence_age_seconds: 60,
//! #     allowlist_version: 1, activation_epoch: Epoch(1), privilege_expansion_delay_seconds: 0, screening: vec![],
//! #     administrative_signatures: vec![] };
//! let mut after = before.clone();
//! after.policy_epoch = Epoch(2);
//! after.rules[0].required_approvals = 1; // fewer approvals: widening
//! let diff = policy_diff(Some(&before), &after);
//! assert_eq!(diff.direction, ChangeDirection::Widening);
//! assert_eq!(diff.entries[0].path, "rules[r].required_approvals");
//! ```

use oic_domain_types::*;
use serde::{Deserialize, Serialize};
use std::fmt::Debug;

/// Whether a configuration change grants more than the configuration it replaces.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeDirection {
    /// Removes or restricts capability; may activate immediately.
    Narrowing,
    /// Adds capability; subject to the privilege-expansion delay.
    Widening,
}

/// One changed field of a configuration object.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffEntry {
    /// Field path, such as `rules[r-ops].max_amount_per_operation` or `address`.
    pub path: String,
    /// Display form of the old value; `None` when the field or object is new.
    pub before: Option<String>,
    /// Display form of the new value; `None` when the field or object is removed.
    pub after: Option<String>,
    /// True when this entry alone grants more capability.
    pub widens: bool,
}

/// The before/after diff of one configuration change and its overall direction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigDiff {
    /// One entry per changed setting.
    pub entries: Vec<DiffEntry>,
    /// `Widening` when any entry widens.
    pub direction: ChangeDirection,
}

impl ConfigDiff {
    /// A diff of `entries`; `Widening` when any entry widens. Other crates
    /// that diff their own configuration objects (such as the signer's trust
    /// configuration) build their diffs with it.
    pub fn from_entries(entries: Vec<DiffEntry>) -> Self {
        let direction = if entries.iter().any(|e| e.widens) { ChangeDirection::Widening } else { ChangeDirection::Narrowing };
        ConfigDiff { entries, direction }
    }
}

fn show<T: Debug>(v: &T) -> String {
    format!("{v:?}")
}

fn push<T: Debug + PartialEq>(out: &mut Vec<DiffEntry>, path: String, before: &T, after: &T, widens: bool) {
    if before != after {
        out.push(DiffEntry { path, before: Some(show(before)), after: Some(show(after)), widens });
    }
}

/// An "empty matches everything" scope list widens when it becomes empty or
/// gains an element it did not list before.
fn scope_widens<T: PartialEq>(before: &[T], after: &[T]) -> bool {
    !before.is_empty() && (after.is_empty() || after.iter().any(|a| !before.contains(a)))
}

/// A limit list widens when some old limit has no new limit over the same
/// window that is at least as strict.
fn limits_widen(before: &[ExposureLimit], after: &[ExposureLimit]) -> bool {
    before.iter().any(|b| !after.iter().any(|a| a.window_seconds == b.window_seconds && a.max_outflow_base_units <= b.max_outflow_base_units))
}

/// Approval tiers widen when some amount needs fewer approvals after the
/// change. The requirement only steps up just above a threshold, so checking
/// zero and one past every threshold of either rule covers every amount.
fn tiers_widen(b: &PolicyRule, a: &PolicyRule) -> bool {
    let steps = b.approval_tiers.iter().chain(&a.approval_tiers).map(|t| Amount(t.above_base_units.0.saturating_add(1)));
    std::iter::once(Amount::ZERO).chain(steps).any(|amount| a.required_approvals_for(amount) < b.required_approvals_for(amount))
}

/// Screening widens when a vault stops being screened, or loses a denied
/// address or a provider.
fn screening_widens(before: &[VaultScreening], after: &[VaultScreening]) -> bool {
    before.iter().any(|b| match after.iter().find(|a| a.vault_id == b.vault_id) {
        None => true,
        Some(a) => b.denied_addresses.iter().any(|d| !a.denied_addresses.contains(d)) || b.providers.iter().any(|p| !a.providers.contains(p)),
    })
}

fn rule_diff(out: &mut Vec<DiffEntry>, b: &PolicyRule, a: &PolicyRule) {
    let p = |f: &str| format!("rules[{}].{f}", a.rule_id);
    push(out, p("vaults"), &b.vaults, &a.vaults, scope_widens(&b.vaults, &a.vaults));
    push(out, p("vault_tiers"), &b.vault_tiers, &a.vault_tiers, scope_widens(&b.vault_tiers, &a.vault_tiers));
    push(out, p("assets"), &b.assets, &a.assets, scope_widens(&b.assets, &a.assets));
    push(out, p("destinations"), &b.destinations, &a.destinations, scope_widens(&b.destinations, &a.destinations));
    push(out, p("purposes"), &b.purposes, &a.purposes, scope_widens(&b.purposes, &a.purposes));
    push(out, p("max_amount_per_operation"), &b.max_amount_per_operation, &a.max_amount_per_operation, a.max_amount_per_operation > b.max_amount_per_operation);
    push(
        out,
        p("max_native_fee_per_operation"),
        &b.max_native_fee_per_operation,
        &a.max_native_fee_per_operation,
        a.max_native_fee_per_operation > b.max_native_fee_per_operation,
    );
    push(out, p("rolling_limits"), &b.rolling_limits, &a.rolling_limits, limits_widen(&b.rolling_limits, &a.rolling_limits));
    push(
        out,
        p("rolling_native_fee_limits"),
        &b.rolling_native_fee_limits,
        &a.rolling_native_fee_limits,
        limits_widen(&b.rolling_native_fee_limits, &a.rolling_native_fee_limits),
    );
    push(out, p("required_approvals"), &b.required_approvals, &a.required_approvals, a.required_approvals < b.required_approvals);
    push(out, p("approval_tiers"), &b.approval_tiers, &a.approval_tiers, tiers_widen(b, a));
    // Dropping or swapping the co-signer removes an independent check.
    push(out, p("cosigner"), &b.cosigner, &a.cosigner, b.cosigner.is_some());
    push(out, p("approval_roles"), &b.approval_roles, &a.approval_roles, a.approval_roles.iter().any(|r| !b.approval_roles.contains(r)));
    push(
        out,
        p("allowed_authenticator_aaguids"),
        &b.allowed_authenticator_aaguids,
        &a.allowed_authenticator_aaguids,
        scope_widens(&b.allowed_authenticator_aaguids, &a.allowed_authenticator_aaguids),
    );
    push(out, p("exclude_proposer"), &b.exclude_proposer, &a.exclude_proposer, b.exclude_proposer && !a.exclude_proposer);
    // Adding a window narrows; removing or moving one may open new hours.
    push(out, p("operating_window"), &b.operating_window, &a.operating_window, b.operating_window.is_some());
}

/// Diff a proposed policy bundle against the active one (`None` before the
/// first activation, where every rule is new and so widening).
///
/// Rules are matched by `rule_id`. A new rule widens. A removed rule narrows
/// only when no surviving rule came after it: the kernel applies the first
/// matching rule, so removing a rule that shadowed a later, broader one lets
/// that one match instead, and that removal widens. A change in the relative
/// order of surviving rules widens for the same reason. Removed hard denials, weaker screening, a longer
/// evidence age, a shorter expansion delay, and a different `policy_id` also
/// widen. Epochs, `allowlist_version`, and signatures are not compared.
pub fn policy_diff(before: Option<&PolicyBundle>, after: &PolicyBundle) -> ConfigDiff {
    let mut out = Vec::new();
    let empty = Vec::new();
    let before_rules = before.map(|b| &b.rules).unwrap_or(&empty);
    if let Some(b) = before {
        push(&mut out, "policy_id".into(), &b.policy_id, &after.policy_id, true);
        push(
            &mut out,
            "denied_destinations".into(),
            &b.denied_destinations,
            &after.denied_destinations,
            b.denied_destinations.iter().any(|d| !after.denied_destinations.contains(d)),
        );
        push(&mut out, "denied_assets".into(), &b.denied_assets, &after.denied_assets, b.denied_assets.iter().any(|d| !after.denied_assets.contains(d)));
        push(
            &mut out,
            "max_evidence_age_seconds".into(),
            &b.max_evidence_age_seconds,
            &after.max_evidence_age_seconds,
            after.max_evidence_age_seconds > b.max_evidence_age_seconds,
        );
        push(
            &mut out,
            "privilege_expansion_delay_seconds".into(),
            &b.privilege_expansion_delay_seconds,
            &after.privilege_expansion_delay_seconds,
            after.privilege_expansion_delay_seconds < b.privilege_expansion_delay_seconds,
        );
        push(&mut out, "screening".into(), &b.screening, &after.screening, screening_widens(&b.screening, &after.screening));
    }
    let kept_before: Vec<&str> = before_rules.iter().map(|r| r.rule_id.as_str()).filter(|id| after.rules.iter().any(|a| a.rule_id == *id)).collect();
    let kept_after: Vec<&str> = after.rules.iter().map(|r| r.rule_id.as_str()).filter(|id| before_rules.iter().any(|b| b.rule_id == *id)).collect();
    push(&mut out, "rules.order".into(), &kept_before, &kept_after, true);
    for a in &after.rules {
        match before_rules.iter().find(|b| b.rule_id == a.rule_id) {
            Some(b) => rule_diff(&mut out, b, a),
            None => out.push(DiffEntry { path: format!("rules[{}]", a.rule_id), before: None, after: Some(show(a)), widens: true }),
        }
    }
    for (i, b) in before_rules.iter().enumerate().filter(|(_, b)| !after.rules.iter().any(|a| a.rule_id == b.rule_id)) {
        let shadowed_later = before_rules[i + 1..].iter().any(|later| kept_before.contains(&later.rule_id.as_str()));
        out.push(DiffEntry { path: format!("rules[{}]", b.rule_id), before: Some(show(b)), after: None, widens: shadowed_later });
    }
    ConfigDiff::from_entries(out)
}

/// Diff a proposed destination version against the newest enrolled version
/// of the same `destination_id` (`None` for a new beneficiary, which widens).
///
/// A different network or address is a new beneficiary and widens, as does
/// an asset list that becomes unrestricted or gains an asset. Display name
/// and verification evidence changes are recorded and do not widen.
pub fn destination_diff(before: Option<&CounterpartyDestination>, after: &CounterpartyDestination) -> ConfigDiff {
    let Some(b) = before else {
        return ConfigDiff::from_entries(vec![DiffEntry {
            path: format!("destinations[{}]", after.destination_id),
            before: None,
            after: Some(format!("{} {} on {}", after.display_name, after.address_display, after.network_id)),
            widens: true,
        }]);
    };
    let mut out = Vec::new();
    push(&mut out, "network_id".into(), &b.network_id, &after.network_id, true);
    push(&mut out, "address".into(), &b.address_display, &after.address_display, true);
    if b.address != after.address && b.address_display == after.address_display {
        push(&mut out, "address_bytes".into(), &b.address, &after.address, true);
    }
    push(&mut out, "allowed_assets".into(), &b.allowed_assets, &after.allowed_assets, scope_widens(&b.allowed_assets, &after.allowed_assets));
    push(&mut out, "display_name".into(), &b.display_name, &after.display_name, false);
    push(&mut out, "verification_evidence".into(), &b.verification_evidence, &after.verification_evidence, false);
    ConfigDiff::from_entries(out)
}

/// Diff a proposed material enrollment against the one in force.
///
/// Each hash set (assets, wallets, vaults, keys, destinations) is compared
/// separately: every added hash is one widening entry (the signer will sign
/// for a record it refused before), every removed hash one narrowing entry
/// (a revocation). Epochs and signatures are not compared.
pub fn material_enrollment_diff(before: &MaterialEnrollment, after: &MaterialEnrollment) -> ConfigDiff {
    let mut out = Vec::new();
    let sets = [
        ("assets", &before.assets, &after.assets),
        ("wallets", &before.wallets, &after.wallets),
        ("vaults", &before.vaults, &after.vaults),
        ("keys", &before.keys, &after.keys),
        ("destinations", &before.destinations, &after.destinations),
    ];
    for (name, b, a) in sets {
        for h in a.difference(b) {
            out.push(DiffEntry { path: format!("{name}[{}]", h.to_hex()), before: None, after: Some("enrolled".into()), widens: true });
        }
        for h in b.difference(a) {
            out.push(DiffEntry { path: format!("{name}[{}]", h.to_hex()), before: Some("enrolled".into()), after: None, widens: false });
        }
    }
    ConfigDiff::from_entries(out)
}

/// Diff a proposed administrative roster against the one in force.
///
/// Keys are matched by credential id: a new credential or a changed key
/// widens (someone gains administrative authority), a removed credential
/// narrows. A lower `admin_quorum` widens, a higher one narrows. Epochs, the
/// predecessor hash and signatures are not compared.
pub fn admin_roster_diff(before: &oic_policy_kernel::AdminRoster, after: &oic_policy_kernel::AdminRoster) -> ConfigDiff {
    let hex = |k: &ed25519_dalek::VerifyingKey| k.to_bytes().iter().map(|b| format!("{b:02x}")).collect::<String>();
    let mut out = Vec::new();
    for (id, a) in &after.admin_keys {
        let path = format!("admin_keys[{id}]");
        match before.admin_keys.iter().find(|(b, _)| b == id) {
            None => out.push(DiffEntry { path, before: None, after: Some(hex(a)), widens: true }),
            Some((_, b)) if b != a => out.push(DiffEntry { path, before: Some(hex(b)), after: Some(hex(a)), widens: true }),
            Some(_) => {}
        }
    }
    for (id, b) in before.admin_keys.iter().filter(|(id, _)| !after.admin_keys.iter().any(|(a, _)| a == id)) {
        out.push(DiffEntry { path: format!("admin_keys[{id}]"), before: Some(hex(b)), after: None, widens: false });
    }
    if before.admin_quorum != after.admin_quorum {
        out.push(DiffEntry {
            path: "admin_quorum".into(),
            before: Some(before.admin_quorum.to_string()),
            after: Some(after.admin_quorum.to_string()),
            widens: after.admin_quorum < before.admin_quorum,
        });
    }
    ConfigDiff::from_entries(out)
}
