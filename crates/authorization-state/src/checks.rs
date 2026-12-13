//! Pre-sign checks the D1 authority orders before approvals count:
//! transaction screening verdicts and automated co-signer outcomes.
//!
//! How to use: the API screens an intent's destination (the vault's
//! deny-list, then every provider the active policy names for the vault) and
//! records the result with `Authority::record_check` as a [`CheckVerdict`] of
//! kind [`CheckKind::Screening`]. From then on `Authority::approve` and
//! `Authority::reserve` refuse, with `PolicyDenied`, an intent in a screened
//! vault that has no `Pass` verdict for the vault's current screening
//! configuration ([`screening_config_hash`]). A `Fail` verdict of either kind
//! is final: it cannot be replaced, and the intent can no longer be approved
//! or reserved. An `Unavailable` verdict (provider timeout, bad response,
//! missing provider configuration) refuses too, but a later check may replace
//! it. Every recorded verdict is an [`AuthorityEvent::CheckRecorded`], which
//! `oic_audit::AuthorityAuditSink` writes to the signed audit log as
//! `authority.check_recorded`. Not audited; never use with real funds.
//!
//! Verify: `cargo test -p oic-authorization-state --test checks`.

use crate::{AuthorityConfig, AuthorityEvent, AuthorityState};
use oic_canonical_encoding::domain_hash;
use oic_domain_types::*;
use oic_policy_kernel::intent_hash;
use serde::{Deserialize, Serialize};

/// Domain tag of [`screening_config_hash`].
pub const SCREENING_CONFIG_DOMAIN: &str = "OIC/SCREENING_CONFIG/v1";
/// Domain tag of [`cosigner_config_hash`].
pub const COSIGNER_CONFIG_DOMAIN: &str = "OIC/COSIGNER_CONFIG/v1";
/// Longest [`CheckVerdict::detail`] the authority records, in bytes.
pub const MAX_CHECK_DETAIL: usize = 512;

/// Which pre-sign check a verdict is for.
///
/// How to use: `Screening` for destination screening, `Cosigner` for an
/// automated co-signer's decision.
///
/// Verify: `cargo test -p oic-authorization-state --test checks`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckKind {
    /// Deny-list and screening providers for the intent's destination.
    Screening,
    /// An automated co-signer named by the matched rule.
    Cosigner,
}

/// The result of one check.
///
/// How to use: `Pass` only when every source allowed; `Fail` when any source
/// refused (final); `Unavailable` when a source could not answer, which
/// refuses like `Fail` but may be replaced by a later check.
///
/// Verify: `cargo test -p oic-authorization-state --test checks provider_timeout_fails_closed`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckOutcome {
    /// Every source allowed the operation.
    Pass,
    /// A source refused the operation. Final.
    Fail,
    /// A source did not answer usably; the check failed closed.
    Unavailable,
}

/// A verdict to record with `Authority::record_check`.
///
/// How to use: set `config_hash` to [`screening_config_hash`] of the vault's
/// entry in `PolicyBundle::screening` (screening) or [`cosigner_config_hash`]
/// of the rule's co-signer (co-signer), so a verdict made under one
/// configuration never satisfies another. Put the provider names and
/// reasons in `detail` (at most [`MAX_CHECK_DETAIL`] bytes); it is copied into
/// the audit log.
///
/// Verify: `cargo test -p oic-authorization-state --test checks`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckVerdict {
    /// Which check.
    pub kind: CheckKind,
    /// Its result.
    pub outcome: CheckOutcome,
    /// The configuration the check ran under.
    pub config_hash: Hash32,
    /// Human-readable sources and reasons.
    pub detail: String,
}

/// A verdict the authority ordered.
///
/// How to use: read them with `Authority::checks`.
///
/// Verify: `cargo test -p oic-authorization-state --test checks`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordedCheck {
    /// The verdict.
    pub verdict: CheckVerdict,
    /// Authority time it was recorded.
    pub recorded_at: UnixSeconds,
    /// Commit sequence it was recorded at.
    pub commit_sequence: u64,
}

/// `SHA256("OIC/SCREENING_CONFIG/v1" || CanonicalEncode(entry))`.
///
/// How to use: bind a screening verdict to the vault entry it was made under.
///
/// Verify: `cargo test -p oic-authorization-state --test checks screening_verdict_is_bound_to_its_configuration`.
pub fn screening_config_hash(entry: &VaultScreening) -> OicResult<Hash32> {
    domain_hash(SCREENING_CONFIG_DOMAIN, entry)
}

/// `SHA256("OIC/COSIGNER_CONFIG/v1" || CanonicalEncode(credential_id))`.
///
/// How to use: bind a co-signer verdict to the co-signer credential a rule
/// names in `PolicyRule::cosigner`.
///
/// Verify: `cargo test -p oic-authorization-state --test checks cosigner_reject_refuses`.
pub fn cosigner_config_hash(credential_id: &CredentialId) -> OicResult<Hash32> {
    domain_hash(COSIGNER_CONFIG_DOMAIN, credential_id)
}

pub(crate) fn record_check(
    config: &AuthorityConfig,
    state: &mut AuthorityState,
    intent: &Intent,
    verdict: CheckVerdict,
    now: UnixSeconds,
) -> OicResult<(u64, AuthorityEvent)> {
    let registered = state.intents.get(&intent.intent_id).ok_or_else(|| OicError::new(ErrorCode::NotFound, "intent not registered"))?;
    if intent_hash(intent)? != registered.intent_hash
        || intent.vault_id != registered.vault_id
        || intent.institution_id != config.institution_id
        || intent.environment_id != config.environment_id
    {
        return Err(OicError::scope("check is not bound to the registered intent"));
    }
    if verdict.detail.len() > MAX_CHECK_DETAIL {
        return Err(OicError::invalid_request("check detail is longer than 512 bytes"));
    }
    let policy = state.policy.as_ref().ok_or_else(|| OicError::new(ErrorCode::StalePolicy, "no active policy"))?;
    let current = match verdict.kind {
        CheckKind::Screening => match policy.screening_for(&intent.vault_id) {
            Some(entry) => screening_config_hash(entry)? == verdict.config_hash,
            None => false,
        },
        CheckKind::Cosigner => {
            let mut found = false;
            for c in policy.rules.iter().filter_map(|r| r.cosigner.as_ref()) {
                found |= cosigner_config_hash(c)? == verdict.config_hash;
            }
            found
        }
    };
    if !current {
        return Err(OicError::new(ErrorCode::StalePolicy, "check configuration is not in the active policy"));
    }
    let previous = state.checks.get(&intent.intent_id).and_then(|c| c.get(&verdict.kind));
    if previous.is_some_and(|p| p.verdict.outcome == CheckOutcome::Fail) {
        return Err(OicError::new(ErrorCode::Conflict, "a failed check is final"));
    }
    // A slower concurrent screening that timed out must not undo a Pass a
    // dispatch may already rely on; a Fail still overrides it.
    if verdict.outcome == CheckOutcome::Unavailable
        && previous.is_some_and(|p| p.verdict.outcome == CheckOutcome::Pass && p.verdict.config_hash == verdict.config_hash)
    {
        return Err(OicError::new(ErrorCode::Conflict, "check already passed under this configuration"));
    }
    state.commit_sequence = state.commit_sequence.checked_add(1).ok_or_else(|| OicError::internal("commit sequence exhausted"))?;
    let seq = state.commit_sequence;
    let event = AuthorityEvent::CheckRecorded {
        intent_id: intent.intent_id.clone(),
        kind: verdict.kind,
        outcome: verdict.outcome,
        detail: verdict.detail.clone(),
        commit_sequence: seq,
    };
    state.checks.entry(intent.intent_id.clone()).or_default().insert(verdict.kind, RecordedCheck { verdict, recorded_at: now, commit_sequence: seq });
    Ok((seq, event))
}

/// Refuse an intent with a final failed check, or in a screened vault without
/// a passing screening verdict for the current configuration. Called before
/// an approval is recorded and before a reservation.
///
/// With `screened` false the screening verdicts are not consulted, only a
/// failed co-signer check refuses: for a cancellation, which pays no one
/// and only keeps an earlier signed payment from moving (RFC 0001 §12.2).
pub(crate) fn require_checks(state: &AuthorityState, policy: &PolicyBundle, intent_id: &IntentId, vault_id: &VaultId, screened: bool) -> OicResult<()> {
    let recorded = state.checks.get(intent_id);
    let counts = |kind: &CheckKind| screened || *kind != CheckKind::Screening;
    if let Some(failed) = recorded.into_iter().flat_map(|c| c.values()).find(|c| c.verdict.outcome == CheckOutcome::Fail && counts(&c.verdict.kind)) {
        let what = match failed.verdict.kind {
            CheckKind::Screening => "screening refused the destination",
            CheckKind::Cosigner => "the co-signer rejected the operation",
        };
        return Err(OicError::policy_denied(format!("{what}: {}", failed.verdict.detail)));
    }
    if let Some(entry) = policy.screening_for(vault_id).filter(|_| screened) {
        let hash = screening_config_hash(entry)?;
        match recorded.and_then(|c| c.get(&CheckKind::Screening)) {
            Some(c) if c.verdict.outcome == CheckOutcome::Pass && c.verdict.config_hash == hash => {}
            Some(c) if c.verdict.config_hash == hash => {
                return Err(OicError::policy_denied(format!("screening did not pass ({:?}): {}", c.verdict.outcome, c.verdict.detail)));
            }
            _ => return Err(OicError::policy_denied("screening verdict required for this vault's current screening configuration")),
        }
    }
    Ok(())
}
