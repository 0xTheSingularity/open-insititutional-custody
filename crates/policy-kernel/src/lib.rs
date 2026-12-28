//! # oic-policy-kernel
//!
//! The pinned, deterministic policy enforcement kernel (RFC 0001 §4.1).
//!
//! * Pure: no I/O, no clock, no floating point, no randomness. Time enters only
//!   through [`FreshnessContext`]; global exposure enters only through the
//!   authority-supplied [`ExposureView`].
//! * Fail closed: any configuration mismatch, missing data, stale evidence or
//!   arithmetic overflow produces `Deny`.
//! * Hard denials dominate: they are evaluated before any rule is consulted,
//!   so no rule can override them.
//! * Bounded: every allocation is bounded by the size of the inputs; grant
//!   lists longer than [`MAX_GRANTS`] are rejected outright.
//!
//! Outputs are `Allow`, `Deny`, or `RequireApprovals` with stable
//! [`ReasonCode`]s.
//!
//! ## How to use it
//!
//! 1. Authenticate the inputs first: [`verify_policy_admin_signatures`] for
//!    the policy, [`verify_destination_admin_signatures`] for the destination,
//!    and [`verify_grants`] for the approval grants. The kernel checks
//!    binding and limits, not signatures.
//! 2. Recompute the commitments with [`policy_hash`], [`intent_hash`], and
//!    [`preview_hash`], decode the candidate with the pinned adapter, and get
//!    an [`ExposureView`] from the authorization-state authority.
//! 3. Fill a [`PolicyInput`] and call [`evaluate`]. Sign only on
//!    [`Decision::Allow`]; on `RequireApprovals` collect more grants; on
//!    `Deny` stop and show the [`ReasonCode`]s.
//! 4. To explain which rule applies without deciding, call [`match_rule`].
//!
//! Evaluation order: configuration binding, then hard denials, then rule
//! selection and limits, then approvals. The first three stages return `Deny`
//! with that stage's reasons only; the approvals stage returns `Allow` or
//! `RequireApprovals`.
//!
//! The unit tests in `src/tests.rs` show each rule, for example
//! `baseline_allows`, `hard_denial_dominates_permissive_rule`,
//! `evidence_freshness_boundaries`, `rolling_limit_boundary`,
//! `grant_binding_failures`, `bounded_template_grants`, and the property tests
//! `evaluation_is_deterministic`, `denied_destination_always_denies`, and
//! `allow_implies_limits_respected`.

mod admin_records;
mod approvals;
mod hashing;
mod mainnet;
mod roster;

pub use admin_records::*;
pub use approvals::*;
pub use hashing::*;
pub use mainnet::*;
pub use roster::*;

use oic_domain_types::*;
use serde::{Deserialize, Serialize};

/// Upper bound on the number of grants the kernel will examine.
pub const MAX_GRANTS: usize = 64;

/// Seconds in one UTC day; operating windows are seconds-of-day.
pub const SECONDS_PER_DAY: u64 = 86_400;

/// Everything the kernel needs to decide one candidate. All references are
/// authenticated by the caller (signatures over grants, policy, evidence);
/// the kernel checks binding, scope, freshness, and limits.
#[derive(Clone, Debug)]
pub struct PolicyInput<'a> {
    /// The vault's policy bundle, already quorum-verified by the caller.
    pub policy: &'a PolicyBundle,
    /// Caller-computed `policy_hash(policy)`; recomputed and compared.
    pub policy_hash: Hash32,
    /// The authority's current policy epoch.
    pub expected_policy_epoch: Epoch,
    /// The intent being executed.
    pub intent: &'a Intent,
    /// Caller-computed `intent_hash(intent)`; recomputed and compared.
    pub intent_hash: Hash32,
    /// What the pinned adapter decoded and verified from the candidate bytes.
    pub verified: &'a VerifiedOperation,
    /// Already signature-verified by the caller.
    pub grants: &'a [ApprovalGrant],
    /// The registry destination the intent names.
    pub destination: &'a CounterpartyDestination,
    /// The registry asset the intent names.
    pub asset: &'a Asset,
    /// The intent's vault.
    pub vault: &'a Vault,
    /// The chain evidence the candidate was built against.
    pub evidence: &'a EvidenceBundle,
    /// The caller's clock, the only way time enters the kernel.
    pub freshness: FreshnessContext,
    /// Global exposure from the authorization-state authority.
    pub exposure: &'a ExposureView,
    /// The candidate being evaluated.
    pub candidate_id: &'a CandidateId,
    /// That candidate's revision.
    pub candidate_revision: u32,
    /// [`preview_hash`] of the candidate, which exact-candidate grants must name.
    pub preview_hash: Hash32,
}

/// Global exposure per (asset, window) as supplied by the authorization-state
/// authority for the intent's vault.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExposureView {
    /// Asset outflow exposure, one entry per (asset, window) a matched rule's
    /// rolling limits name; a missing entry denies with `MISSING_EXPOSURE_DATA`.
    pub windows: Vec<WindowExposure>,
    /// Native-fee exposure per (fee network, window), one entry for every
    /// window in a matched rule's `rolling_native_fee_limits`. The
    /// authorization-state authority fills it from its `NativeFee` budgets
    /// (`Authority::policy_exposure_view`); a missing entry denies with
    /// `MISSING_NATIVE_FEE_EXPOSURE_DATA`. Omitted from encodings when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub native_fee_windows: Vec<NativeFeeWindowExposure>,
}

/// Settled and outstanding native-unit fees for one vault on one fee
/// network over one rolling window.
///
/// How to use: build one per `(network_id, window_seconds)` a rule's
/// `rolling_native_fee_limits` names and push it onto
/// [`ExposureView::native_fee_windows`]; the kernel adds this operation's
/// maximum fee to `settled + outstanding` and compares the total with the
/// limit. See `rolling_native_fee_limit_counts_settled_and_outstanding` in
/// this crate's tests.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeFeeWindowExposure {
    /// The fee network.
    pub network_id: NetworkId,
    /// Length of the rolling window.
    pub window_seconds: u64,
    /// Fees of finalized operations settled inside the window.
    pub settled: Amount,
    /// Maximum fees of reserved or issued operations; never expires by time.
    pub outstanding: Amount,
}

/// Settled and outstanding outflow of one asset for one vault over one rolling
/// window. Build one per `(asset_id, window_seconds)` a rule's rolling limits
/// name; see `rolling_limit_boundary` and
/// `a36_outstanding_counted_after_settled_window_resets` in `src/tests.rs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowExposure {
    /// The asset.
    pub asset_id: AssetId,
    /// Length of the rolling window.
    pub window_seconds: u64,
    /// Finalized debits whose settlement time falls inside the window.
    pub settled: Amount,
    /// Potential debits from reserved/issued operations; never expires by time.
    pub outstanding: Amount,
}

impl ExposureView {
    /// The exposure for `asset_id` over `window_seconds`, if supplied.
    pub fn find(&self, asset_id: &AssetId, window_seconds: u64) -> Option<&WindowExposure> {
        self.windows.iter().find(|w| &w.asset_id == asset_id && w.window_seconds == window_seconds)
    }
    /// The native-fee exposure for `network_id` over `window_seconds`, if supplied.
    pub fn find_native_fee(&self, network_id: &NetworkId, window_seconds: u64) -> Option<&NativeFeeWindowExposure> {
        self.native_fee_windows.iter().find(|w| &w.network_id == network_id && w.window_seconds == window_seconds)
    }
}

/// Stable reason codes. Serialized names are part of the public API.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ReasonCode {
    // configuration binding
    /// The policy epoch is not the authority's current epoch.
    PolicyEpochMismatch,
    /// The policy's activation epoch is after the authority's current epoch.
    PolicyNotActive,
    /// The supplied policy hash does not recompute.
    PolicyHashMismatch,
    /// The vault names another policy.
    PolicyIdMismatch,
    /// The supplied intent hash does not recompute.
    IntentHashMismatch,
    /// Policy, intent, and vault are in different environments.
    EnvironmentMismatch,
    /// Policy, intent, and vault belong to different institutions.
    InstitutionMismatch,
    /// The vault is not the intent's vault.
    VaultMismatch,
    // hard denials
    /// The destination is on the policy's deny list.
    DeniedDestination,
    /// The asset is on the policy's deny list.
    DeniedAsset,
    /// The registry destination is not the one the intent names.
    DestinationIdMismatch,
    /// The destination's allowed assets exclude this asset.
    DestinationNotRegisteredForAsset,
    /// The destination version differs from the intent's.
    DestinationVersionMismatch,
    /// The destination activates after the current policy epoch.
    DestinationNotActive,
    /// The destination is on another network.
    DestinationNetworkMismatch,
    /// The registry asset is not the one the intent names.
    AssetIdMismatch,
    /// The asset is on another network.
    AssetNetworkMismatch,
    /// The asset's behavior profile is `Nonstandard`.
    AssetNonstandard,
    /// The decoded asset differs from the registry asset.
    AssetKindMismatch,
    /// The evidence is from another network.
    EvidenceNetworkMismatch,
    /// The evidence is older than the allowed age.
    EvidenceStale,
    /// The evidence is timestamped after the caller's clock.
    EvidenceFromFuture,
    /// The evidence trust level is not allowed in this environment.
    EvidenceTrustInsufficient,
    /// The decoded recipient is not the destination address.
    RecipientMismatch,
    /// The decoded amount differs from the intent's amount.
    AmountMismatch,
    /// The decoded native value transfer does not match the intent.
    NativeValueMismatch,
    /// The decoded maximum fee exceeds the intent's fee constraint.
    FeeExceedsIntentConstraint,
    /// The operation shape is not supported, such as zero allowed payments.
    UnsupportedOperation,
    /// More than [`MAX_GRANTS`] grants were supplied.
    TooManyGrants,
    // rule requirements
    /// No rule matches the vault, tier, asset, destination, and purpose.
    NoMatchingRule,
    /// A rule matched the scope but not the intent's purpose.
    PurposeNotPermitted,
    /// The amount exceeds the rule's per-operation limit.
    AmountExceedsRule,
    /// The fee exceeds the rule's per-operation fee limit.
    FeeExceedsRule,
    /// The caller's clock is outside the rule's operating window.
    OutsideOperatingWindow,
    /// Settled plus outstanding plus this operation exceeds rule `rule_id`'s
    /// rolling limit over `window_seconds`.
    RollingLimitExceeded { rule_id: String, window_seconds: u64 },
    /// The [`ExposureView`] has no entry for `asset_id` over `window_seconds`.
    MissingExposureData { asset_id: AssetId, window_seconds: u64 },
    /// Native fees on `network_id` would exceed rule `rule_id`'s rolling fee limit
    /// over `window_seconds`.
    RollingNativeFeeLimitExceeded { rule_id: String, network_id: NetworkId, window_seconds: u64 },
    /// The [`ExposureView`] has no native-fee entry for `network_id` over
    /// `window_seconds`.
    MissingNativeFeeExposureData { network_id: NetworkId, window_seconds: u64 },
    /// Adding exposures overflowed.
    ExposureOverflow,
    /// The rule needs no approvals but does not list the `Automated` role.
    AutomatedApprovalNotPermitted,
    // grants
    /// A grant's expiry is at or before now (expiry is exclusive).
    GrantExpired,
    /// A grant is issued after now.
    GrantNotYetValid,
    /// A grant names another institution, environment, or vault, or its scope
/// does not cover this candidate or template.
    GrantScopeMismatch,
    /// A grant names another intent or intent hash.
    GrantWrongIntent,
    /// A grant names another policy or policy epoch.
    GrantWrongPolicyEpoch,
    /// A grant's role is not one the rule accepts.
    GrantRoleNotPermitted,
    /// The rule excludes the proposer and the proposer approved.
    GrantProposerIsApprover,
    /// One credential approved more than once; it counts once.
    DuplicateApprover,
    /// Fewer valid approvals than the rule requires.
    InsufficientApprovals,
    /// The rule names a co-signer (`PolicyRule::cosigner`) and no valid grant
    /// from it is present. Signers refuse until the co-signer approves.
    CosignerApprovalMissing,
    /// The destination address is on the vault's screening deny-list
    /// (`PolicyBundle::screening`).
    ScreeningDeniedAddress,
}

/// The kernel's verdict for one candidate. Only `Allow` permits signing; act on
/// it with [`Decision::is_allow`] and show [`Decision::reasons`] otherwise.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    /// Permitted under rule `rule_id`.
    Allow { rule_id: String },
    /// Refused for `reasons`; no approval can change this.
    Deny { reasons: Vec<ReasonCode> },
    /// Rule `rule_id` needs `required` approvals from `roles`; `satisfied` were
    /// valid. `reasons` lists why other grants did not count, then
    /// `InsufficientApprovals`.
    RequireApprovals { rule_id: String, required: u8, satisfied: u8, roles: Vec<ApprovalRole>, reasons: Vec<ReasonCode> },
}

impl Decision {
    /// Whether this is [`Decision::Allow`].
    pub fn is_allow(&self) -> bool {
        matches!(self, Decision::Allow { .. })
    }
    /// The reason codes; empty for `Allow`.
    pub fn reasons(&self) -> &[ReasonCode] {
        match self {
            Decision::Allow { .. } => &[],
            Decision::Deny { reasons } | Decision::RequireApprovals { reasons, .. } => reasons,
        }
    }
}

/// Evaluate one candidate. Deterministic: equal inputs always give equal output.
///
/// It returns no error; every problem becomes a [`Decision::Deny`] or
/// [`Decision::RequireApprovals`] with [`ReasonCode`]s. See the crate how-to.
pub fn evaluate(input: &PolicyInput) -> Decision {
    let binding = check_binding(input);
    if !binding.is_empty() {
        return Decision::Deny { reasons: binding };
    }
    let hard = check_hard_denials(input);
    if !hard.is_empty() {
        return Decision::Deny { reasons: hard };
    }
    let rule = match select_rule(input) {
        Ok(rule) => rule,
        Err(reasons) => return Decision::Deny { reasons },
    };
    let rule_reasons = check_rule(input, rule);
    if !rule_reasons.is_empty() {
        return Decision::Deny { reasons: rule_reasons };
    }
    evaluate_approvals(input, rule)
}

fn intent_transfer(intent: &Intent) -> (&AssetId, Amount, &DestinationId, u32) {
    match &intent.operation {
        IntentOperation::AssetTransfer { asset_id, amount_base_units, destination_id, destination_version } => {
            (asset_id, *amount_base_units, destination_id, *destination_version)
        }
    }
}

/// Stage 1: the policy, intent, and vault must describe the same security
/// domain and the policy must be the authority's current epoch.
fn check_binding(input: &PolicyInput) -> Vec<ReasonCode> {
    let mut r = Vec::new();
    let p = input.policy;
    if p.policy_epoch != input.expected_policy_epoch {
        r.push(ReasonCode::PolicyEpochMismatch);
    }
    if p.activation_epoch > input.expected_policy_epoch {
        r.push(ReasonCode::PolicyNotActive);
    }
    match policy_hash(p) {
        Ok(h) if h == input.policy_hash => {}
        _ => r.push(ReasonCode::PolicyHashMismatch),
    }
    match intent_hash(input.intent) {
        Ok(h) if h == input.intent_hash => {}
        _ => r.push(ReasonCode::IntentHashMismatch),
    }
    if p.institution_id != input.intent.institution_id || p.institution_id != input.vault.institution_id {
        r.push(ReasonCode::InstitutionMismatch);
    }
    if p.environment_id != input.intent.environment_id || p.environment_id != input.vault.environment_id {
        r.push(ReasonCode::EnvironmentMismatch);
    }
    if input.intent.vault_id != input.vault.vault_id {
        r.push(ReasonCode::VaultMismatch);
    }
    if input.vault.policy_id != p.policy_id {
        r.push(ReasonCode::PolicyIdMismatch);
    }
    r
}

/// Environments in which evidence from one uncross-checked provider is
/// acceptable (RFC 0001 §12.3 asks for independent providers to
/// cross-check). Every other environment id, including `mainnet`,
/// `production`, and any id this list does not name, fails closed with
/// `EvidenceTrustInsufficient` for `SingleProvider` evidence; use a
/// validating node or `oic_service_builder::CrossCheckedEvidence` there.
pub const SINGLE_PROVIDER_ENVIRONMENTS: &[&str] = &["dev", "test", "testnet"];

/// Evidence trust is bounded by environment: the in-process simulator is
/// acceptable only in `dev`, and a single uncross-checked provider only in
/// [`SINGLE_PROVIDER_ENVIRONMENTS`]. Validating nodes and cross-checked
/// providers are acceptable everywhere. Test: `evidence_trust_by_environment`.
fn trust_sufficient(level: EvidenceTrustLevel, env: &EnvironmentId) -> bool {
    match level {
        EvidenceTrustLevel::ValidatingNode | EvidenceTrustLevel::TrustedProviderCrossChecked => true,
        EvidenceTrustLevel::SingleProvider => SINGLE_PROVIDER_ENVIRONMENTS.contains(&env.as_str()),
        EvidenceTrustLevel::DevelopmentSimulator => env.as_str() == "dev",
    }
}

/// Stage 2: denials no rule can override.
fn check_hard_denials(input: &PolicyInput) -> Vec<ReasonCode> {
    let mut r = Vec::new();
    let p = input.policy;
    let (asset_id, amount, destination_id, destination_version) = intent_transfer(input.intent);
    let decoded = &input.verified.decoded;
    let network = decoded.network_id();

    if input.grants.len() > MAX_GRANTS {
        r.push(ReasonCode::TooManyGrants);
    }
    if input.intent.constraints.maximum_successful_payments == 0 {
        r.push(ReasonCode::UnsupportedOperation);
    }
    if &input.asset.asset_id != asset_id {
        r.push(ReasonCode::AssetIdMismatch);
    }
    if &input.destination.destination_id != destination_id {
        r.push(ReasonCode::DestinationIdMismatch);
    }
    // A cancellation pays no one (RFC 0001 §12.2): the deny-lists and
    // screening that stop money reaching a destination do not stop the
    // transaction that keeps it from moving.
    let cancellation = decoded.is_cancellation();
    if !cancellation && p.denied_destinations.iter().any(|d| d == destination_id || d == &input.destination.destination_id) {
        r.push(ReasonCode::DeniedDestination);
    }
    if !cancellation && p.denied_assets.iter().any(|a| a == asset_id || a == &input.asset.asset_id) {
        r.push(ReasonCode::DeniedAsset);
    }
    // Screening deny-list: chain-native bytes on the destination's network,
    // checked against both the registry record and the decoded recipient.
    if let Some(screening) = p.screening_for(&input.intent.vault_id).filter(|_| !cancellation) {
        let denied = |address: &Bytes| screening.denied_addresses.iter().any(|d| &d.network_id == network && &d.address == address);
        if denied(&input.destination.address) || denied(decoded.recipient()) {
            r.push(ReasonCode::ScreeningDeniedAddress);
        }
    }
    if &input.destination.network_id != network {
        r.push(ReasonCode::DestinationNetworkMismatch);
    }
    if &input.asset.network_id != network {
        r.push(ReasonCode::AssetNetworkMismatch);
    }
    if &input.evidence.network_id != network {
        r.push(ReasonCode::EvidenceNetworkMismatch);
    }
    if input.destination.activation_epoch > input.expected_policy_epoch {
        r.push(ReasonCode::DestinationNotActive);
    }
    if !input.destination.allowed_assets.is_empty() && !input.destination.allowed_assets.contains(asset_id) {
        r.push(ReasonCode::DestinationNotRegisteredForAsset);
    }
    if input.destination.version != destination_version {
        r.push(ReasonCode::DestinationVersionMismatch);
    }
    if input.asset.behavior == AssetBehaviorProfile::Nonstandard {
        r.push(ReasonCode::AssetNonstandard);
    }

    // Evidence freshness: the tighter of policy and evidence bounds applies.
    let now = input.freshness.now.0;
    let max_age = p.max_evidence_age_seconds.min(input.evidence.max_staleness_seconds);
    let observed = input.evidence.observed_at.0;
    if observed > now {
        r.push(ReasonCode::EvidenceFromFuture);
    } else if now - observed > max_age {
        r.push(ReasonCode::EvidenceStale);
    }
    if !trust_sufficient(input.evidence.trust_level, &p.environment_id) {
        r.push(ReasonCode::EvidenceTrustInsufficient);
    }

    if decoded.max_native_fee() > input.intent.constraints.max_network_fee_base_units {
        r.push(ReasonCode::FeeExceedsIntentConstraint);
    }
    // A cancellation moves nothing: it must not claim any outflow, and the
    // transfer-matching checks below do not apply to it.
    if cancellation {
        if input.verified.claims.asset_outflows.iter().any(|o| !o.amount_base_units.is_zero()) {
            r.push(ReasonCode::AmountMismatch);
        }
        return r;
    }
    // The verified operation must be exactly the intent.
    if decoded.recipient() != &input.destination.address {
        r.push(ReasonCode::RecipientMismatch);
    }
    if decoded.amount() != amount {
        r.push(ReasonCode::AmountMismatch);
    }
    if decoded.asset() != &input.asset.asset {
        r.push(ReasonCode::AssetKindMismatch);
    }
    let DecodedOperation::DirectTransfer { native_value_base_units, .. } = decoded else {
        r.push(ReasonCode::UnsupportedOperation);
        return r;
    };
    let native_ok = match decoded.asset() {
        AssetKind::Native => *native_value_base_units == decoded.amount(),
        AssetKind::Erc20 { .. } => native_value_base_units.is_zero(),
        // SPL native movement (ATA rent) is bounded by the adapter's max fee.
        AssetKind::SplToken { .. } => true,
    };
    if !native_ok {
        r.push(ReasonCode::NativeValueMismatch);
    }
    r
}

fn matches_list<T: PartialEq>(list: &[T], v: &T) -> bool {
    list.is_empty() || list.contains(v)
}

/// First rule (in bundle order) whose vault/asset/destination/purpose scope
/// matches. Empty lists match anything.
fn select_rule<'p>(input: &PolicyInput<'p>) -> Result<&'p PolicyRule, Vec<ReasonCode>> {
    match_rule(input.policy, input.vault, input.intent)
}

/// The rule [`evaluate`] would consult for `intent` in `vault`: the first
/// rule (in bundle order) whose vault, vault tier, asset, destination, and
/// purpose scope matches, with the same reasons on failure. Performs no binding, hard
/// denial, limit, or approval check; callers use it to explain what a policy
/// requires (e.g. which approvals are still missing), never to decide.
pub fn match_rule<'p>(policy: &'p PolicyBundle, vault: &Vault, intent: &Intent) -> Result<&'p PolicyRule, Vec<ReasonCode>> {
    let (asset_id, _, destination_id, _) = intent_transfer(intent);
    let mut purpose_blocked = false;
    for rule in &policy.rules {
        let scope = matches_list(&rule.vaults, &vault.vault_id)
            && matches_list(&rule.vault_tiers, &vault.tier)
            && matches_list(&rule.assets, asset_id)
            && matches_list(&rule.destinations, destination_id);
        if !scope {
            continue;
        }
        if matches_list(&rule.purposes, &intent.purpose) {
            return Ok(rule);
        }
        purpose_blocked = true;
    }
    let mut r = vec![ReasonCode::NoMatchingRule];
    if purpose_blocked {
        r.push(ReasonCode::PurposeNotPermitted);
    }
    Err(r)
}

/// Whether `now` lies in the half-open operating window `[start, end)`
/// (seconds-of-day UTC). `start > end` wraps midnight. `start == end` and
/// out-of-range bounds are treated as an empty window (fail closed).
pub fn within_operating_window(window: Option<(u32, u32)>, now: UnixSeconds) -> bool {
    let Some((start, end)) = window else { return true };
    let (start, end) = (u64::from(start), u64::from(end));
    if start >= SECONDS_PER_DAY || end > SECONDS_PER_DAY || start == end {
        return false;
    }
    let sod = now.0 % SECONDS_PER_DAY;
    if start < end {
        start <= sod && sod < end
    } else {
        sod >= start || sod < end
    }
}

/// This operation's worst-case outflow for `asset_id`: the larger of the
/// verified amount and the sum of the adapter's claimed outflows.
fn operation_outflow(input: &PolicyInput, asset_id: &AssetId) -> Option<Amount> {
    let mut claimed = Amount::ZERO;
    for o in &input.verified.claims.asset_outflows {
        if &o.asset_id == asset_id {
            claimed = claimed.checked_add(o.amount_base_units)?;
        }
    }
    Some(claimed.max(input.verified.decoded.amount()))
}

/// This operation's worst-case native fee per fee network: the adapter's
/// claimed fees per network, and on the asset's network at least the decoded
/// maximum fee. `None` amounts mean arithmetic overflow.
fn operation_native_fees(input: &PolicyInput) -> std::collections::BTreeMap<NetworkId, Option<Amount>> {
    let mut fees: std::collections::BTreeMap<NetworkId, Option<Amount>> = std::collections::BTreeMap::new();
    for f in &input.verified.claims.native_fees {
        let entry = fees.entry(f.network_id.clone()).or_insert(Some(Amount::ZERO));
        *entry = entry.and_then(|a| a.checked_add(f.amount_base_units));
    }
    let decoded = input.verified.decoded.max_native_fee();
    let entry = fees.entry(input.asset.network_id.clone()).or_insert(Some(Amount::ZERO));
    *entry = entry.map(|a| a.max(decoded));
    fees
}

fn check_rule(input: &PolicyInput, rule: &PolicyRule) -> Vec<ReasonCode> {
    let mut r = Vec::new();
    let (asset_id, amount, _, _) = intent_transfer(input.intent);
    // A cancellation is held to the rule's fee, window and approval terms;
    // it moves none of the intent's amount.
    if amount > rule.max_amount_per_operation && !input.verified.decoded.is_cancellation() {
        r.push(ReasonCode::AmountExceedsRule);
    }
    if input.verified.decoded.max_native_fee() > rule.max_native_fee_per_operation {
        r.push(ReasonCode::FeeExceedsRule);
    }
    if !within_operating_window(rule.operating_window, input.freshness.now) {
        r.push(ReasonCode::OutsideOperatingWindow);
    }
    let outflow = operation_outflow(input, asset_id);
    for limit in &rule.rolling_limits {
        let Some(w) = input.exposure.find(asset_id, limit.window_seconds) else {
            r.push(ReasonCode::MissingExposureData { asset_id: asset_id.clone(), window_seconds: limit.window_seconds });
            continue;
        };
        let total = outflow.and_then(|o| w.settled.checked_add(w.outstanding)?.checked_add(o));
        match total {
            None => r.push(ReasonCode::ExposureOverflow),
            Some(t) if t > limit.max_outflow_base_units => {
                r.push(ReasonCode::RollingLimitExceeded { rule_id: rule.rule_id.clone(), window_seconds: limit.window_seconds })
            }
            Some(_) => {}
        }
    }
    for limit in &rule.rolling_native_fee_limits {
        for (network_id, fee) in operation_native_fees(input) {
            let Some(w) = input.exposure.find_native_fee(&network_id, limit.window_seconds) else {
                r.push(ReasonCode::MissingNativeFeeExposureData { network_id, window_seconds: limit.window_seconds });
                continue;
            };
            match fee.and_then(|f| w.settled.checked_add(w.outstanding)?.checked_add(f)) {
                None => r.push(ReasonCode::ExposureOverflow),
                Some(t) if t > limit.max_outflow_base_units => r.push(ReasonCode::RollingNativeFeeLimitExceeded {
                    rule_id: rule.rule_id.clone(),
                    network_id,
                    window_seconds: limit.window_seconds,
                }),
                Some(_) => {}
            }
        }
    }
    if outflow.is_some_and(|o| rule.required_approvals_for(o) == 0) && !rule.approval_roles.contains(&ApprovalRole::Automated) {
        r.push(ReasonCode::AutomatedApprovalNotPermitted);
    }
    r
}

/// Validate one grant against the intent, candidate, and rule. Returns the
/// first failing reason, in a fixed check order.
fn check_grant(input: &PolicyInput, rule: &PolicyRule, g: &ApprovalGrantBody, cosigner: bool) -> Result<(), ReasonCode> {
    let intent = input.intent;
    let (asset_id, amount, destination_id, destination_version) = intent_transfer(intent);
    let now = input.freshness.now;
    if g.intent_id != intent.intent_id || g.intent_hash != input.intent_hash {
        return Err(ReasonCode::GrantWrongIntent);
    }
    if g.institution_id != intent.institution_id || g.environment_id != intent.environment_id || g.vault_id != intent.vault_id {
        return Err(ReasonCode::GrantScopeMismatch);
    }
    if g.policy_id != input.policy.policy_id || g.policy_epoch != input.policy.policy_epoch {
        return Err(ReasonCode::GrantWrongPolicyEpoch);
    }
    if g.issued_at > now {
        return Err(ReasonCode::GrantNotYetValid);
    }
    if now >= g.expires_at {
        return Err(ReasonCode::GrantExpired);
    }
    let decoded = &input.verified.decoded;
    // A cancellation is approved only by an exact grant over its own
    // preview, in either approval mode: a bounded transfer template never
    // covers it (RFC 0001 §9.4).
    let exact_mode = intent.constraints.approval_mode == ApprovalMode::ExactCandidate || decoded.is_cancellation();
    let scope_ok = match (&g.scope, intent.constraints.approval_mode) {
        (GrantScope::ExactCandidate { candidate_id, candidate_revision, preview_hash }, _) if exact_mode => {
            candidate_id == input.candidate_id && *candidate_revision == input.candidate_revision && *preview_hash == input.preview_hash
        }
        (GrantScope::BoundedDirectTransfer { .. }, _) if decoded.is_cancellation() => false,
        (GrantScope::BoundedDirectTransfer { template: t }, ApprovalMode::BoundedDirectTransfer) => {
            t.chain_wallet_id == intent.chain_wallet_id
                && &t.network_id == decoded.network_id()
                && &t.asset_id == asset_id
                && t.amount_base_units == amount
                && &t.destination_id == destination_id
                && t.destination_version == destination_version
                && t.destination_address == input.destination.address
                && t.max_native_fee_base_units >= decoded.max_native_fee()
                && t.maximum_successful_payments >= 1
        }
        _ => false,
    };
    if !scope_ok {
        return Err(ReasonCode::GrantScopeMismatch);
    }
    // The co-signer is an enrolled `Automated` credential; the rule's
    // human approval roles do not apply to it.
    let role_ok = if cosigner { g.approver_role == ApprovalRole::Automated } else { rule.approval_roles.contains(&g.approver_role) };
    if !role_ok {
        return Err(ReasonCode::GrantRoleNotPermitted);
    }
    if rule.exclude_proposer && g.approver_credential_id == intent.proposer_credential_id {
        return Err(ReasonCode::GrantProposerIsApprover);
    }
    Ok(())
}

/// Approvals are counted against [`PolicyRule::required_approvals_for`] the
/// operation's worst-case outflow, so an amount above a tier's threshold
/// needs that tier's quorum. `check_rule` already denied an overflowing
/// outflow, so `None` cannot reach here; it is treated as the largest amount.
/// A rule's co-signer (`PolicyRule::cosigner`) must also have a valid grant;
/// it never counts toward the quorum.
fn evaluate_approvals(input: &PolicyInput, rule: &PolicyRule) -> Decision {
    let (asset_id, ..) = intent_transfer(input.intent);
    let required = rule.required_approvals_for(operation_outflow(input, asset_id).unwrap_or(Amount(u128::MAX)));
    if required == 0 && rule.cosigner.is_none() {
        // Preapproved automatic path (role `Automated`, checked in `check_rule`).
        return Decision::Allow { rule_id: rule.rule_id.clone() };
    }
    let mut reasons = Vec::new();
    let mut counted: Vec<&CredentialId> = Vec::with_capacity(input.grants.len().min(MAX_GRANTS));
    let mut cosigned = rule.cosigner.is_none();
    for grant in input.grants.iter().take(MAX_GRANTS) {
        let g = &grant.body;
        let is_cosigner = rule.cosigner.as_ref() == Some(&g.approver_credential_id);
        match check_grant(input, rule, g, is_cosigner) {
            Err(reason) => reasons.push(reason),
            Ok(()) if is_cosigner => cosigned = true,
            Ok(()) if counted.contains(&&g.approver_credential_id) => reasons.push(ReasonCode::DuplicateApprover),
            Ok(()) => counted.push(&g.approver_credential_id),
        }
    }
    let satisfied = u8::try_from(counted.len()).unwrap_or(u8::MAX);
    if satisfied >= required && cosigned {
        return Decision::Allow { rule_id: rule.rule_id.clone() };
    }
    if satisfied < required {
        reasons.push(ReasonCode::InsufficientApprovals);
    }
    if !cosigned {
        reasons.push(ReasonCode::CosignerApprovalMissing);
    }
    Decision::RequireApprovals { rule_id: rule.rule_id.clone(), required, satisfied, roles: rule.approval_roles.clone(), reasons }
}

#[cfg(test)]
mod tests;
