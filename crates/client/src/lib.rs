//! # oic-client
//!
//! A thin blocking Rust client for the OIC custody API (`services/api`), built
//! on the API's own request and response types, plus helpers a co-signer
//! callback uses to sign its answers. Not audited; never use with real funds.
//! Mainnet stays refused by the server unless `mainnet_enabled` is on.
//!
//! How to use it:
//!
//! ```no_run
//! use oic_client::Client;
//! use oic_domain_types::IntentId;
//! # fn main() -> oic_domain_types::OicResult<()> {
//! let oic = Client::new("http://127.0.0.1:8787", "bearer-token")?;
//! let wallet = oic.wallet("wallet-evm")?;
//! let id = IntentId::unchecked("invoice-42");
//! // After create_transfer and an approver's grant:
//! let signed = oic.submit(&id)?;
//! # let _ = (wallet, signed); Ok(()) }
//! ```
//!
//! Every non-2xx answer becomes the server's [`OicError`] (its `code` and
//! `detail`), so callers match on `ErrorCode::ApprovalRequired` or
//! `ErrorCode::PolicyDenied` exactly as the server reports them. The client
//! holds a bearer token only and never signs a transaction.
//!
//! A co-signer callback answers with [`cosigner_approve`] (an `Automated`
//! grant for the exact candidate or the bounded template) or [`cosigner_reject`] (a signed reject), both from the
//! [`CosignerRequest`] the API sent and the co-signer's enrolled key.
//!
//! Verify: `cargo test -p oic-client`.

use ed25519_dalek::{Signer as _, SigningKey};
use oic_authorization_state::RecordedCheck;
use oic_domain_types::*;
pub use oic_service_api::{cosigner_reject_hash, CosignerRequest, CosignerResponse, IntentRecord, ScreeningRequest, ScreeningResponse, WebhookRequest};
use serde::{de::DeserializeOwned, Serialize};
use std::time::Duration;

/// Blocking client for one API origin and one bearer token.
///
/// How to use: `Client::new(base_url, token)?`, then call one method per
/// route. Each method documents its route and the scope its token needs.
///
/// Verify: `cargo test -p oic-client`.
pub struct Client {
    base_url: String,
    token: String,
    http: reqwest::blocking::Client,
}

fn unavailable(e: reqwest::Error) -> OicError {
    OicError::new(ErrorCode::AuthorityUnavailable, format!("custody API: {e}"))
}

/// `.` and `..` are valid identifiers, but URL parsers resolve them (even
/// percent-encoded) as dot segments, so a route built from one would miss.
fn refuse_dot_segment(id: &str) -> OicResult<()> {
    if id == "." || id == ".." {
        return Err(OicError::invalid_request(format!("identifier `{id}` cannot be used in an API route")));
    }
    Ok(())
}

/// Percent-encode one path segment.
fn seg(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

impl Client {
    /// A client with a 30-second request timeout that follows no redirects.
    ///
    /// How to use: pass the API origin, such as `https://custody.example` or,
    /// for local development only, `http://127.0.0.1:8787`, and the bearer
    /// token whose scopes cover the calls you make. A plain `http://` origin
    /// other than `localhost`, `127.0.0.1` or `[::1]` is refused so the token
    /// never crosses a network in cleartext.
    ///
    /// Verify: `cargo test -p oic-client`.
    pub fn new(base_url: &str, token: &str) -> OicResult<Self> {
        let origin = reqwest::Url::parse(base_url).map_err(|e| OicError::invalid_request(format!("API origin: {e}")))?;
        let local = matches!(origin.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
        if !origin.username().is_empty() || origin.password().is_some() || !(origin.scheme() == "https" || origin.scheme() == "http" && local) {
            return Err(OicError::invalid_request("API origin must be https://, or http:// on localhost, 127.0.0.1 or [::1], without userinfo"));
        }
        let http = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(unavailable)?;
        Ok(Client { base_url: base_url.trim_end_matches('/').to_string(), token: token.to_string(), http })
    }

    fn call<T: DeserializeOwned>(&self, method: reqwest::Method, path: &str, body: Option<&impl Serialize>, key: Option<&str>) -> OicResult<T> {
        for segment in path.split('?').next().unwrap_or_default().split('/') {
            refuse_dot_segment(segment)?;
        }
        let mut req = self.http.request(method, format!("{}{path}", self.base_url)).bearer_auth(&self.token);
        if let Some(body) = body {
            req = req.json(body);
        }
        if let Some(key) = key {
            req = req.header("idempotency-key", key);
        }
        let response = req.send().map_err(unavailable)?;
        let status = response.status();
        let bytes = response.bytes().map_err(unavailable)?;
        if !status.is_success() {
            return Err(serde_json::from_slice::<OicError>(&bytes)
                .unwrap_or_else(|_| OicError::new(ErrorCode::Internal, format!("HTTP {status}: {}", String::from_utf8_lossy(&bytes)))));
        }
        serde_json::from_slice(&bytes).map_err(|e| OicError::internal(format!("unexpected response: {e}")))
    }

    fn get<T: DeserializeOwned>(&self, path: &str) -> OicResult<T> {
        self.call(reqwest::Method::GET, path, None::<&()>, None)
    }

    fn post<T: DeserializeOwned>(&self, path: &str, body: Option<&impl Serialize>) -> OicResult<T> {
        self.call(reqwest::Method::POST, path, body, None)
    }

    /// `POST /v1/vaults` (administer): create a vault.
    pub fn create_vault(&self, vault: &Vault) -> OicResult<Vault> {
        self.post("/v1/vaults", Some(vault))
    }

    /// `GET /v1/wallets/{id}` (read): one chain-native address.
    pub fn wallet(&self, chain_wallet_id: &str) -> OicResult<ChainWallet> {
        self.get(&format!("/v1/wallets/{}", seg(chain_wallet_id)))
    }

    /// `GET /v1/wallets/{id}/balances` (read): reconciled holdings per asset.
    pub fn balances(&self, chain_wallet_id: &str) -> OicResult<serde_json::Value> {
        self.get(&format!("/v1/wallets/{}/balances", seg(chain_wallet_id)))
    }

    /// `POST /v1/intents` (propose): build a transfer of a native coin, an
    /// ERC-20, an SPL token or any other adapter's asset. The same intent
    /// and key return the same candidate.
    pub fn create_transfer(&self, intent: &Intent, idempotency_key: &str) -> OicResult<IntentRecord> {
        refuse_dot_segment(intent.intent_id.as_str())?;
        self.call(reqwest::Method::POST, "/v1/intents", Some(intent), Some(idempotency_key))
    }

    /// `GET /v1/intents/{id}` (read).
    pub fn transfer(&self, intent_id: &IntentId) -> OicResult<IntentRecord> {
        self.get(&format!("/v1/intents/{}", seg(intent_id.as_str())))
    }

    /// `GET /v1/intents/{id}/preview` (read): the package an approver reviews.
    pub fn preview(&self, intent_id: &IntentId) -> OicResult<ApprovalPackage> {
        self.get(&format!("/v1/intents/{}/preview", seg(intent_id.as_str())))
    }

    /// `POST /v1/intents/{id}/approvals` (approve): record a signed grant.
    pub fn approve(&self, intent_id: &IntentId, grant: &ApprovalGrant) -> OicResult<IntentRecord> {
        self.post(&format!("/v1/intents/{}/approvals", seg(intent_id.as_str())), Some(grant))
    }

    /// `GET /v1/intents/{id}/checks` (read): screening and co-signer verdicts.
    pub fn checks(&self, intent_id: &IntentId) -> OicResult<Vec<RecordedCheck>> {
        self.get(&format!("/v1/intents/{}/checks", seg(intent_id.as_str())))
    }

    /// `POST /v1/intents/{id}/screening` (propose): screen again after `unavailable`.
    pub fn rescreen(&self, intent_id: &IntentId) -> OicResult<Vec<RecordedCheck>> {
        self.post(&format!("/v1/intents/{}/screening", seg(intent_id.as_str())), None::<&()>)
    }

    /// `POST /v1/intents/{id}/submit` (submit): sign and broadcast once every check passes.
    pub fn submit(&self, intent_id: &IntentId) -> OicResult<IntentRecord> {
        self.post(&format!("/v1/intents/{}/submit", seg(intent_id.as_str())), None::<&()>)
    }

    /// `POST /v1/intents/{id}/cancel` (propose).
    pub fn cancel(&self, intent_id: &IntentId) -> OicResult<IntentRecord> {
        self.post(&format!("/v1/intents/{}/cancel", seg(intent_id.as_str())), None::<&()>)
    }

    /// `POST /v1/operations/{family}/refresh` (broadcast or submit): poll chain evidence once.
    pub fn refresh(&self, family: &OperationFamilyId) -> OicResult<LifecycleState> {
        self.post(&format!("/v1/operations/{}/refresh", seg(family.as_str())), None::<&()>)
    }

    /// `POST /v1/webhooks` (audit on every vault).
    pub fn subscribe_webhook(&self, request: &WebhookRequest) -> OicResult<WebhookSubscription> {
        self.post("/v1/webhooks", Some(request))
    }

    /// `GET /v1/events?after=&limit=` (read on every vault): signed events in order.
    pub fn events(&self, after: u64, limit: usize) -> OicResult<Vec<LifecycleEvent>> {
        self.get(&format!("/v1/events?after={after}&limit={limit}"))
    }

    /// `GET /v1/export` (read on every vault): operations and a signed authority checkpoint.
    pub fn export_audit(&self) -> OicResult<serde_json::Value> {
        self.get("/v1/export")
    }
}

/// Approve a [`CosignerRequest`]: a grant with role `Automated`, valid from
/// `now` for `ttl_seconds`, signed by `key`. Its scope follows the intent's
/// approval mode: the request's bounded template when it has one, else the
/// exact candidate.
///
/// How to use: decide from `request.package` first; answer
/// `CosignerResponse::Approve { grant }` as JSON.
///
/// Verify: `cargo test -p oic-client cosigner_answers_verify_against_the_enrolled_key`.
pub fn cosigner_approve(request: &CosignerRequest, key: &SigningKey, grant_id: &str, now: UnixSeconds, ttl_seconds: u64) -> OicResult<CosignerResponse> {
    let i = &request.package.intent;
    if ttl_seconds == 0 {
        return Err(OicError::invalid_request("grant lifetime must be at least one second"));
    }
    let expires = now.0.checked_add(ttl_seconds).ok_or_else(|| OicError::invalid_request("grant expiry overflows"))?;
    let grant = oic_approval_verifier::sign_grant(
        key,
        ApprovalGrantBody {
            grant_id: GrantId::new(grant_id).ok_or_else(|| OicError::invalid_request("grant id"))?,
            institution_id: i.institution_id.clone(),
            environment_id: i.environment_id.clone(),
            vault_id: i.vault_id.clone(),
            intent_id: i.intent_id.clone(),
            intent_hash: request.intent_hash,
            policy_id: request.package.policy.policy_id.clone(),
            policy_epoch: request.package.policy.policy_epoch,
            scope: match &request.template {
                Some(template) => GrantScope::BoundedDirectTransfer { template: template.clone() },
                None => GrantScope::ExactCandidate {
                    candidate_id: request.candidate_id.clone(),
                    candidate_revision: request.candidate_revision,
                    preview_hash: request.preview_hash,
                },
            },
            approver_credential_id: request.cosigner.clone(),
            approver_role: ApprovalRole::Automated,
            issued_at: now,
            expires_at: UnixSeconds(expires),
        },
    )?;
    Ok(CosignerResponse::Approve { grant: Box::new(grant) })
}

/// Reject a [`CosignerRequest`] with `reason` (at most 256 bytes), signed by
/// `key` over [`cosigner_reject_hash`].
///
/// How to use: answer the returned `CosignerResponse::Reject` as JSON; the
/// API verifies it and records a final rejection.
///
/// Verify: `cargo test -p oic-client cosigner_answers_verify_against_the_enrolled_key`.
pub fn cosigner_reject(request: &CosignerRequest, key: &SigningKey, reason: &str) -> OicResult<CosignerResponse> {
    if reason.len() > 256 {
        return Err(OicError::invalid_request("reject reason is longer than 256 bytes"));
    }
    let hash = cosigner_reject_hash(&request.cosigner, &request.package.intent.intent_id, &request.intent_hash, reason)?;
    Ok(CosignerResponse::Reject { reason: reason.to_string(), signature: Bytes(key.sign(&hash.0).to_bytes().to_vec()) })
}
