//! Pre-sign transaction screening and the automated co-signer callback.
//! Not audited; never use with real funds.
//!
//! How to screen: put a `VaultScreening` entry for the vault in the signed
//! policy (`PolicyBundle::screening`), then give the API each provider's
//! endpoint through the environment, never through the repository:
//! `OIC_SCREENING_<NAME>_URL` (https, or http on loopback) and optionally
//! `OIC_SCREENING_<NAME>_TOKEN`, where `<NAME>` is the provider name
//! uppercased with `-` as `_`. [`Api::create`] then screens each new intent:
//! the vault's deny-list first, then every provider with a POST of a
//! [`ScreeningRequest`]; a provider answers a [`ScreeningResponse`]. Any
//! `deny` records a final `Fail` verdict; a timeout, non-2xx status, bad body
//! or missing endpoint records `Unavailable`. Both refuse: the D1 authority
//! counts no approval and reserves nothing until a `Pass` is recorded.
//! `POST /v1/intents/{id}/screening` screens again after `Unavailable`;
//! `GET /v1/intents/{id}/checks` lists the recorded verdicts. Every verdict
//! is an `authority.check_recorded` audit event.
//!
//! How to require a co-signer: enroll an Ed25519 approval credential with
//! role `Automated` (admin quorum), name it in `PolicyRule::cosigner`, and set
//! `OIC_COSIGNER_<ID>_URL` (and optionally `OIC_COSIGNER_<ID>_TOKEN`) for it.
//! At submit the API POSTs a [`CosignerRequest`]; the callback answers a
//! [`CosignerResponse`]: `approve` with an exact-candidate `ApprovalGrant`
//! signed by the enrolled key, or `reject` with a reason signed over
//! [`cosigner_reject_hash`]. The API records the grant through the normal
//! approval path, or records a final `Fail` verdict for a reject signed by the enrolled key.
//! A timeout, unverifiable answer or missing endpoint refuses the submit with
//! `ApprovalRequired`; nothing is signed without the co-signer's grant, and
//! every signer re-checks it.
//!
//! Verify: `cargo test -p oic-service-api --test checks`.

use crate::*;
use oic_authorization_state::{cosigner_config_hash, screening_config_hash, CheckKind, CheckOutcome, CheckVerdict, RecordedCheck};
use oic_canonical_encoding::domain_hash;
use std::time::Duration;

/// Domain tag of [`cosigner_reject_hash`].
pub const COSIGNER_REJECT_DOMAIN: &str = "OIC/COSIGNER_REJECT/v1";

/// One configured HTTP endpoint: a screening provider or a co-signer.
///
/// How to use: build them with [`PreSignChecks::from_env`]; tests may fill
/// [`PreSignChecks::screening`] and [`PreSignChecks::cosigners`] directly.
///
/// Verify: `cargo test -p oic-service-api --test checks`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckEndpoint {
    /// `https://` URL, or `http://` on a loopback host.
    pub url: String,
    /// Sent as `Authorization: Bearer <token>` when set.
    pub token: Option<String>,
}

/// Sends one check request. [`HttpCheckTransport`] does it over HTTP; tests
/// may substitute their own.
///
/// How to use: return the status and body, or an error when no response
/// arrived in time. The API maps every error to a fail-closed verdict.
///
/// Verify: `cargo test -p oic-service-api --test checks http_provider_timeout_fails_closed`.
pub trait CheckTransport: Send + Sync {
    /// POST `body` as JSON to `endpoint`.
    fn post(&self, endpoint: &CheckEndpoint, body: &[u8]) -> OicResult<(u16, Vec<u8>)>;
}

/// Blocking HTTP transport with a per-request timeout and no redirects.
///
/// How to use: `HttpCheckTransport { timeout: Duration::from_secs(5) }`. Call
/// it only from a blocking thread; every API route already runs there.
///
/// Verify: `cargo test -p oic-service-api --test checks http_provider_timeout_fails_closed`.
pub struct HttpCheckTransport {
    /// Whole-request timeout; past it the check fails closed.
    pub timeout: Duration,
}

impl CheckTransport for HttpCheckTransport {
    fn post(&self, endpoint: &CheckEndpoint, body: &[u8]) -> OicResult<(u16, Vec<u8>)> {
        let unavailable = |e: reqwest::Error| OicError::new(ErrorCode::AuthorityUnavailable, format!("check endpoint: {e}"));
        let client = reqwest::blocking::Client::builder().timeout(self.timeout).redirect(reqwest::redirect::Policy::none()).build().map_err(unavailable)?;
        let mut req = client.post(&endpoint.url).header("content-type", "application/json").body(body.to_vec());
        if let Some(token) = &endpoint.token {
            req = req.bearer_auth(token);
        }
        let response = req.send().map_err(unavailable)?;
        let status = response.status().as_u16();
        // Read at most one byte past the limit, so an oversized answer fails
        // closed without being buffered whole.
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut std::io::Read::take(response, 65_537), &mut bytes)
            .map_err(|e| OicError::new(ErrorCode::AuthorityUnavailable, format!("check endpoint: {e}")))?;
        if bytes.len() > 65_536 {
            return Err(OicError::new(ErrorCode::AuthorityUnavailable, "check response larger than 64 KiB"));
        }
        Ok((status, bytes))
    }
}

/// Screening providers and co-signer callbacks the API may call.
///
/// How to use: `PreSignChecks::from_env()?` at startup, or
/// `PreSignChecks::default()` for none (a screened vault or a rule with a
/// co-signer then fails closed). Put it in [`Api::checks`].
///
/// Verify: `cargo test -p oic-service-api --test checks`.
pub struct PreSignChecks {
    /// Provider name to endpoint.
    pub screening: BTreeMap<String, CheckEndpoint>,
    /// Co-signer credential id to callback endpoint.
    pub cosigners: BTreeMap<CredentialId, CheckEndpoint>,
    /// How requests are sent.
    pub transport: Arc<dyn CheckTransport>,
}

impl Default for PreSignChecks {
    fn default() -> Self {
        PreSignChecks { screening: BTreeMap::new(), cosigners: BTreeMap::new(), transport: Arc::new(HttpCheckTransport { timeout: Duration::from_secs(5) }) }
    }
}

impl PreSignChecks {
    /// Read endpoints from the environment: every `OIC_SCREENING_<NAME>_URL`
    /// and `OIC_COSIGNER_<ID>_URL`, each with an optional `_TOKEN`, and
    /// `OIC_CHECK_TIMEOUT_MS` (default 5000). The provider name and the
    /// co-signer id are the `<NAME>`/`<ID>` part lowercased with `_` as `-`,
    /// so `OIC_COSIGNER_RISK_ENGINE_URL` serves credential `risk-engine`.
    /// Refuses a URL that is not https (http only on loopback) with
    /// `InvalidRequest`.
    ///
    /// Verify: `cargo test -p oic-service-api --test checks`.
    pub fn from_env() -> OicResult<Self> {
        Self::from_vars(std::env::vars())
    }

    /// [`Self::from_env`] over an explicit variable list.
    ///
    /// How to use: pass `std::env::vars()` or a test's own pairs.
    ///
    /// Verify: `cargo test -p oic-service-api --test checks endpoints_come_from_environment_variables`.
    pub fn from_vars(vars: impl IntoIterator<Item = (String, String)>) -> OicResult<Self> {
        let vars: BTreeMap<String, String> = vars.into_iter().collect();
        let mut out = PreSignChecks::default();
        if let Some(ms) = vars.get("OIC_CHECK_TIMEOUT_MS") {
            let ms: u64 = ms.parse().map_err(|_| OicError::invalid_request("OIC_CHECK_TIMEOUT_MS must be milliseconds"))?;
            out.transport = Arc::new(HttpCheckTransport { timeout: Duration::from_millis(ms) });
        }
        for (key, url) in &vars {
            for (prefix, cosigner) in [("OIC_SCREENING_", false), ("OIC_COSIGNER_", true)] {
                let Some(name) = key.strip_prefix(prefix).and_then(|k| k.strip_suffix("_URL")) else { continue };
                if !crate::webhooks::valid_url(url) {
                    return Err(OicError::invalid_request(format!("{key} must be an https URL (http only on loopback)")));
                }
                let endpoint = CheckEndpoint { url: url.clone(), token: vars.get(&format!("{prefix}{name}_TOKEN")).cloned() };
                let id = name.to_ascii_lowercase().replace('_', "-");
                if cosigner {
                    out.cosigners.insert(CredentialId::new(id).ok_or_else(|| OicError::invalid_request(format!("{key}: invalid credential id")))?, endpoint);
                } else {
                    out.screening.insert(id, endpoint);
                }
            }
        }
        Ok(out)
    }

    fn call<Req: Serialize, Resp: serde::de::DeserializeOwned>(&self, endpoint: &CheckEndpoint, request: &Req) -> Result<Resp, String> {
        let body = serde_json::to_vec(request).map_err(|e| format!("encode: {e}"))?;
        let (status, bytes) = self.transport.post(endpoint, &body).map_err(|e| e.detail)?;
        if !(200..300).contains(&status) {
            return Err(format!("HTTP {status}"));
        }
        serde_json::from_slice(&bytes).map_err(|e| format!("invalid response: {e}"))
    }
}

/// Body the API POSTs to a screening provider.
///
/// How to use: screen `network_id` + `address` (chain-native bytes as
/// `0x` hex; `address_display` is the adapter's human form) and answer a
/// [`ScreeningResponse`].
///
/// Verify: `cargo test -p oic-service-api --test checks http_screening_deny_refuses`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScreeningRequest {
    /// The intent being screened.
    pub intent_id: IntentId,
    /// Its vault.
    pub vault_id: VaultId,
    /// The destination's network.
    pub network_id: NetworkId,
    /// Chain-native destination address.
    pub address: Bytes,
    /// Human form of the address.
    pub address_display: String,
    /// Asset moved.
    pub asset_id: AssetId,
    /// Amount in base units.
    pub amount_base_units: Amount,
}

/// A screening provider's answer.
///
/// How to use: `{"decision":"allow"}` or `{"decision":"deny","reason":"OFAC SDN"}`.
///
/// Verify: `cargo test -p oic-service-api --test checks http_screening_deny_refuses`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ScreeningResponse {
    /// `allow` or `deny`.
    pub decision: ScreeningDecision,
    /// Why, shown in the audit log.
    #[serde(default)]
    pub reason: String,
}

/// See [`ScreeningResponse`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScreeningDecision {
    /// The destination may be paid.
    Allow,
    /// The destination must not be paid.
    Deny,
}

/// Body the API POSTs to a co-signer callback.
///
/// How to use: decide from `package` (the same approval package a human
/// approver reviews) and answer a [`CosignerResponse`]. An approving grant
/// has role `Automated`, is signed by the co-signer's enrolled key, and has
/// the scope the intent's approval mode needs: `GrantScope::ExactCandidate {
/// candidate_id, candidate_revision, preview_hash }` from this request, or
/// `GrantScope::BoundedDirectTransfer { template }` with `template` when it
/// is present. `oic_client::cosigner_approve` picks the right one.
///
/// Verify: `cargo test -p oic-service-api --test checks http_cosigner_approve_lets_submit_sign`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CosignerRequest {
    /// The co-signer credential the rule names.
    pub cosigner: CredentialId,
    /// The rule that requires it.
    pub rule_id: String,
    /// `oic_policy_kernel::intent_hash` of the intent.
    pub intent_hash: Hash32,
    /// The candidate to approve.
    pub candidate_id: CandidateId,
    /// Its revision.
    pub candidate_revision: u32,
    /// Its preview hash.
    pub preview_hash: Hash32,
    /// Everything the candidate was built from.
    pub package: ApprovalPackage,
    /// The builder's bounded template for a `BoundedDirectTransfer` intent;
    /// absent for an exact-candidate intent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template: Option<BoundedTransferTemplate>,
}

/// A co-signer's answer.
///
/// How to use: `{"decision":"approve","grant":{...}}` or
/// `{"decision":"reject","reason":"...","signature":"0x..."}` where
/// `signature` is the co-signer's Ed25519 signature over
/// [`cosigner_reject_hash`].
///
/// Verify: `cargo test -p oic-service-api --test checks http_cosigner_reject_refuses`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum CosignerResponse {
    /// Approve with a signed grant.
    Approve {
        /// The co-signer's exact-candidate grant.
        grant: Box<ApprovalGrant>,
    },
    /// Reject, signed.
    Reject {
        /// Why; at most 256 bytes, copied into the audit log.
        reason: String,
        /// Ed25519 signature over [`cosigner_reject_hash`].
        signature: Bytes,
    },
}

/// `SHA256("OIC/COSIGNER_REJECT/v1" || CanonicalEncode((cosigner, intent_id, intent_hash, reason)))`.
///
/// How to use: a co-signer signs this to reject; the API verifies it against
/// the co-signer's enrolled key before it records a final rejection.
///
/// Verify: `cargo test -p oic-service-api --test checks http_cosigner_reject_refuses`.
pub fn cosigner_reject_hash(cosigner: &CredentialId, intent_id: &IntentId, intent_hash: &Hash32, reason: &str) -> OicResult<Hash32> {
    domain_hash(COSIGNER_REJECT_DOMAIN, &(cosigner, intent_id, intent_hash, reason))
}

fn truncate(mut s: String) -> String {
    if s.len() > 200 {
        let mut end = 200;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
    s
}

impl<S: AuthorityStore> Api<S> {
    /// Verdicts recorded for an intent (`GET /v1/intents/{id}/checks`, read).
    ///
    /// How to use: show them next to the approvals.
    ///
    /// Verify: `cargo test -p oic-service-api --test checks`.
    pub fn checks(&self, principal: &ApiCredential, id: &IntentId) -> OicResult<Vec<RecordedCheck>> {
        self.get(principal, id, Scope::Read)?;
        self.coordinator.authority().checks(id)
    }

    /// Screen an intent again (`POST /v1/intents/{id}/screening`, propose).
    ///
    /// How to use: call it after an `Unavailable` verdict once the provider
    /// is reachable. Returns the recorded verdicts, or `PolicyDenied` when
    /// screening does not pass.
    ///
    /// Verify: `cargo test -p oic-service-api --test checks http_provider_timeout_fails_closed`.
    pub fn rescreen(&self, principal: &ApiCredential, id: &IntentId) -> OicResult<Vec<RecordedCheck>> {
        let record = self.get(principal, id, Scope::Propose)?;
        self.screen(&record)?;
        self.coordinator.authority().checks(id)
    }

    /// Screen `record`'s destination when its vault is screened, unless a
    /// verdict for the current configuration already passed. Records the
    /// verdict at the authority and returns `PolicyDenied` unless it passed.
    pub(crate) fn screen(&self, record: &IntentRecord) -> OicResult<()> {
        let authority = self.coordinator.authority();
        let Some(policy) = authority.active_policy()? else { return Ok(()) };
        let Some(entry) = policy.screening_for(&record.intent.vault_id) else { return Ok(()) };
        let config_hash = screening_config_hash(entry)?;
        let id = &record.intent.intent_id;
        let previous = authority.checks(id)?.into_iter().find(|c| c.verdict.kind == CheckKind::Screening && c.verdict.config_hash == config_hash);
        match previous.map(|c| c.verdict) {
            Some(v) if v.outcome == CheckOutcome::Pass => return Ok(()),
            Some(v) if v.outcome == CheckOutcome::Fail => return Err(OicError::policy_denied(format!("screening refused the destination: {}", v.detail))),
            _ => {}
        }
        let d = &record.built.package.destination;
        let IntentOperation::AssetTransfer { asset_id, amount_base_units, .. } = &record.intent.operation;
        let (outcome, detail) = if entry.denied_addresses.iter().any(|a| a.network_id == d.network_id && a.address == d.address) {
            (CheckOutcome::Fail, "deny-list: destination is on the vault's screening deny-list".to_string())
        } else {
            let request = ScreeningRequest {
                intent_id: id.clone(),
                vault_id: record.intent.vault_id.clone(),
                network_id: d.network_id.clone(),
                address: d.address.clone(),
                address_display: d.address_display.clone(),
                asset_id: asset_id.clone(),
                amount_base_units: *amount_base_units,
            };
            let mut outcome = CheckOutcome::Pass;
            let mut notes = vec![];
            for name in &entry.providers {
                let answer = match self.checks.screening.get(name) {
                    None => Err("no endpoint configured".to_string()),
                    Some(endpoint) => self.checks.call::<_, ScreeningResponse>(endpoint, &request),
                };
                match answer {
                    Ok(ScreeningResponse { decision: ScreeningDecision::Allow, .. }) => notes.push(format!("{name}: allow")),
                    Ok(ScreeningResponse { decision: ScreeningDecision::Deny, reason }) => {
                        outcome = CheckOutcome::Fail;
                        notes.push(format!("{name}: deny {}", truncate(reason)));
                        break;
                    }
                    Err(e) => {
                        outcome = CheckOutcome::Unavailable;
                        notes.push(format!("{name}: unavailable {}", truncate(e)));
                    }
                }
            }
            if notes.is_empty() {
                notes.push("deny-list: clear".into());
            }
            (outcome, notes.join("; "))
        };
        let detail = truncate(detail);
        let (outcome, detail) = match authority.record_check(&record.intent, CheckVerdict { kind: CheckKind::Screening, outcome, config_hash, detail: detail.clone() }) {
            Ok(_) => (outcome, detail),
            // A concurrent screening recorded first (a final Fail, or a Pass
            // that an Unavailable may not undo): report the stored verdict.
            Err(e) if e.code == ErrorCode::Conflict => {
                let stored = authority.checks(id)?.into_iter().find(|c| c.verdict.kind == CheckKind::Screening && c.verdict.config_hash == config_hash).ok_or(e)?;
                (stored.verdict.outcome, stored.verdict.detail)
            }
            Err(e) => return Err(e),
        };
        match outcome {
            CheckOutcome::Pass => Ok(()),
            CheckOutcome::Fail => Err(OicError::policy_denied(format!("screening refused the destination: {detail}"))),
            CheckOutcome::Unavailable => Err(OicError::policy_denied(format!("screening unavailable, failing closed: {detail}"))),
        }
    }

    /// Ask the matched rule's co-signer to decide when its grant is missing.
    /// Returns the record with the co-signer's grant recorded, or an error:
    /// `PolicyDenied` for a correctly signed reject, `ApprovalRequired` when the
    /// callback did not give a usable answer.
    pub(crate) fn cosign(&self, record: IntentRecord) -> OicResult<IntentRecord> {
        let p = &record.built.package;
        let Ok(rule) = oic_policy_kernel::match_rule(&p.policy, &p.vault, &record.intent) else { return Ok(record) };
        let Some(cosigner) = rule.cosigner.clone() else { return Ok(record) };
        if record.approvals.iter().any(|g| g.body.approver_credential_id == cosigner) {
            return Ok(record);
        }
        let authority = self.coordinator.authority();
        // A grant is usable only when its scope names this candidate (or its
        // bounded template): after a replacement or cancellation the
        // co-signer's grant for an earlier candidate does not carry over.
        let scope_ok = |scope: &GrantScope| match (scope, &record.built.template) {
            (GrantScope::ExactCandidate { candidate_id, candidate_revision, preview_hash }, None) => {
                *candidate_id == record.built.candidate.candidate_id
                    && *candidate_revision == record.built.candidate.candidate_revision
                    && *preview_hash == record.built.preview_hash
            }
            (GrantScope::BoundedDirectTransfer { template }, Some(expected)) => template == expected,
            _ => false,
        };
        // D1 may hold the co-signer's grant for this candidate although the
        // API store lost its write (a crash after `approve`); recover it
        // rather than ask again, since a fresh answer would conflict with the
        // recorded one.
        let ordered = authority
            .recorded_approvals(&record.intent.intent_id)?
            .into_iter()
            .find(|r| r.grant.body.approver_credential_id == cosigner && scope_ok(&r.grant.body.scope));
        if let Some(ordered) = ordered {
            if let Ok(recovered) = self.record_grant(record.clone(), ordered.grant) {
                return Ok(recovered);
            }
        }
        if let Some(failed) = authority.checks(&record.intent.intent_id)?.into_iter().find(|c| c.verdict.kind == CheckKind::Cosigner && c.verdict.outcome == CheckOutcome::Fail) {
            return Err(OicError::policy_denied(format!("the co-signer rejected the operation: {}", failed.verdict.detail)));
        }
        let credential = authority
            .approval_credentials()?
            .unwrap_or_default()
            .into_iter()
            .find(|c| c.credential_id == cosigner && c.role == ApprovalRole::Automated)
            .ok_or_else(|| OicError::new(ErrorCode::ApprovalRequired, format!("co-signer {cosigner} is not an enrolled Automated approval credential")))?;
        let intent_hash = intent_hash(&record.intent)?;
        let request = CosignerRequest {
            cosigner: cosigner.clone(),
            rule_id: rule.rule_id.clone(),
            intent_hash,
            candidate_id: record.built.candidate.candidate_id.clone(),
            candidate_revision: record.built.candidate.candidate_revision,
            preview_hash: record.built.preview_hash,
            package: p.clone(),
            template: record.built.template.clone(),
        };
        let config_hash = cosigner_config_hash(&cosigner)?;
        let unavailable = |why: String| -> OicResult<IntentRecord> {
            let detail = truncate(format!("{cosigner}: unavailable {why}"));
            authority.record_check(&record.intent, CheckVerdict { kind: CheckKind::Cosigner, outcome: CheckOutcome::Unavailable, config_hash, detail: detail.clone() })?;
            Err(OicError::new(ErrorCode::ApprovalRequired, format!("co-signer did not approve, failing closed: {detail}")))
        };
        let answer = match self.checks.cosigners.get(&cosigner) {
            None => Err("no callback configured".to_string()),
            Some(endpoint) => self.checks.call::<_, CosignerResponse>(endpoint, &request),
        };
        match answer {
            Err(e) => unavailable(e),
            Ok(CosignerResponse::Approve { grant }) => {
                if grant.body.approver_credential_id != cosigner || grant.body.approver_role != ApprovalRole::Automated {
                    return unavailable("grant is not the co-signer's Automated grant".into());
                }
                // A grant for another candidate or template would be recorded
                // at D1 and then block every corrected answer, so it is
                // refused before recording.
                if !scope_ok(&grant.body.scope) {
                    return unavailable("grant is not scoped to this candidate".into());
                }
                match self.record_grant(record.clone(), *grant) {
                    Ok(updated) => Ok(updated),
                    Err(e) => unavailable(format!("grant refused: {}", e.detail)),
                }
            }
            Ok(CosignerResponse::Reject { reason, signature }) => {
                let oic_policy_kernel::ApproverKey::Ed25519(key) = credential.verifying_key else {
                    return unavailable("co-signer key is not Ed25519".into());
                };
                let hash = cosigner_reject_hash(&cosigner, &record.intent.intent_id, &intent_hash, &reason)?;
                let signature = SignatureBytes { scheme: SchemeId::Ed25519Pure, bytes: signature };
                let signature_ok = reason.len() <= 256
                    && oic_policy_kernel::ed25519_signature(&signature).is_ok_and(|s| key.verify_strict(&hash.0, &s).is_ok());
                if !signature_ok {
                    return unavailable("reject signature does not verify".into());
                }
                let detail = truncate(format!("{cosigner}: reject {reason}"));
                authority.record_check(&record.intent, CheckVerdict { kind: CheckKind::Cosigner, outcome: CheckOutcome::Fail, config_hash, detail: detail.clone() })?;
                Err(OicError::policy_denied(format!("the co-signer rejected the operation: {detail}")))
            }
        }
    }
}
