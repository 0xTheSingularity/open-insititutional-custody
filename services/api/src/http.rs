use crate::*;
use axum::{
    extract::{rejection::BytesRejection, DefaultBodyLimit, Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde_json::json;

pub struct HttpError(StatusCode, OicError);
impl From<OicError> for HttpError {
    /// Map a domain error to its HTTP status while preserving the error body.
    fn from(error: OicError) -> Self {
        let status = match error.code {
            ErrorCode::NotFound => StatusCode::NOT_FOUND,
            ErrorCode::ScopeMismatch | ErrorCode::InvalidSignature => StatusCode::FORBIDDEN,
            ErrorCode::InvalidRequest
            | ErrorCode::UnsupportedCapability
            | ErrorCode::UnverifiableTransaction => StatusCode::BAD_REQUEST,
            ErrorCode::AuthorityUnavailable | ErrorCode::RecoveryRequired => {
                StatusCode::SERVICE_UNAVAILABLE
            }
            ErrorCode::Internal => StatusCode::INTERNAL_SERVER_ERROR,
            _ => StatusCode::CONFLICT,
        };
        Self(status, error)
    }
}
impl IntoResponse for HttpError {
    /// Serialize the domain error as JSON with its assigned HTTP status.
    fn into_response(self) -> Response {
        (self.0, Json(self.1)).into_response()
    }
}

/// Authenticate a bearer token with the exact `Bearer ` header-value prefix.
/// Missing, malformed, and unknown credentials all become HTTP 401. The
/// lookup can read the API store (governed credentials), so it runs off the
/// async worker.
async fn principal<S: AuthorityStore + 'static>(
    api: &Arc<Api<S>>,
    headers: &HeaderMap,
) -> Result<ApiCredential, HttpError> {
    let unauthorized = || HttpError(StatusCode::UNAUTHORIZED, OicError::scope("bearer credential required"));
    let token = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or_else(unauthorized)?
        .to_string();
    let api = api.clone();
    tokio::task::spawn_blocking(move || api.authenticate(&token).ok())
        .await
        .ok()
        .flatten()
        .ok_or_else(unauthorized)
}

/// Reject a caller whose credential holds `scope` on no vault at all, before
/// the request body is parsed. An under-scoped caller then receives HTTP 403
/// whether or not the body is well-formed, so parse success is not an oracle.
/// The full vault-specific check still runs inside the domain call.
async fn require_scope<S: AuthorityStore + 'static>(
    api: &Arc<Api<S>>,
    p: &ApiCredential,
    scope: Scope,
) -> Result<(), HttpError> {
    // The rostered credential or an active governed one (credentials.rs),
    // rechecked now so a revoked or expired governed credential fails here;
    // off the async worker, as it can read the API store.
    let (api, token_hash) = (api.clone(), p.token_hash);
    let current = tokio::task::spawn_blocking(move || api.credential(&token_hash))
        .await
        .map_err(|_| HttpError::from(OicError::internal("API worker stopped")))??;
    let held = current.is_some_and(|c| {
        c.credential_id == p.credential_id && c.scopes.iter().any(|s| s.grants(scope))
    });
    if held {
        Ok(())
    } else {
        Err(HttpError::from(OicError::scope(
            "credential lacks the requested scope",
        )))
    }
}

/// Parse a JSON body only after authentication and the scope gate have passed.
/// The extractor hands the handler raw bytes, so no deserialization work runs
/// for a caller the gate rejects, and every body-derived response (unreadable,
/// oversize, malformed, unknown field) comes after authorization.
fn parse_json<T: serde::de::DeserializeOwned>(
    what: &str,
    headers: &HeaderMap,
    body: Result<axum::body::Bytes, BytesRejection>,
) -> Result<T, HttpError> {
    let json = headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|essence| essence.trim().ends_with("json"));
    if !json {
        return Err(HttpError::from(OicError::invalid_request(format!(
            "{what} body must be application/json"
        ))));
    }
    let bytes = body.map_err(|e| {
        OicError::invalid_request(format!("unreadable {what} body: {}", e.body_text()))
    })?;
    serde_json::from_slice(&bytes).map_err(|e| {
        HttpError::from(OicError::invalid_request(format!("invalid {what} JSON: {e}")))
    })
}

/// Run synchronous custody work off the async worker and return JSON.
/// Domain errors retain their HTTP mapping; a stopped worker becomes HTTP 500.
/// A worker failure does not establish whether the operation took effect.
async fn blocking<T: Serialize + Send + 'static>(
    f: impl FnOnce() -> OicResult<T> + Send + 'static,
) -> Result<Json<T>, HttpError> {
    let result = tokio::task::spawn_blocking(f).await.map_err(|_| {
        HttpError::from(OicError::internal(
            "API worker stopped; inspect operation before retrying",
        ))
    })?;
    Ok(Json(result?))
}

/// All routes are authenticated. No CORS wildcard or unauthenticated signing,
/// enrollment, key import, administrative update, or arbitrary-tx endpoint.
/// The `/v1/users` routes never accept a user share: they take `A_u` with its
/// proof, a passkey, and the device's public round messages and share.
pub fn router<S: AuthorityStore + 'static>(api: Arc<Api<S>>) -> Router {
    Router::new()
        .route("/v1/intents", post(create::<S>))
        .route("/v1/intents/{id}", get(intent::<S>))
        .route("/v1/intents/{id}/preview", get(preview::<S>))
        .route("/v1/intents/{id}/approvals", post(approve::<S>))
        .route("/v1/intents/{id}/submit", post(submit::<S>))
        .route("/v1/intents/{id}/cancel", post(cancel::<S>))
        .route("/v1/intents/{id}/replacement", post(replace::<S>))
        .route("/v1/intents/{id}/cancellation", post(cancellation::<S>))
        .route("/v1/intents/{id}/checks", get(intent_checks::<S>))
        .route("/v1/intents/{id}/screening", post(rescreen::<S>))
        .route("/v1/operations/{id}", get(operation::<S>))
        .route("/v1/operations/{id}/refresh", post(refresh::<S>))
        .route("/v1/operations/{id}/evidence", get(evidence::<S>))
        .route("/v1/operations/{id}/rebroadcast", post(rebroadcast::<S>))
        .route("/v1/operations/{id}/sources", get(sources::<S>))
        .route("/v1/wallets/{id}", get(wallet::<S>))
        .route("/v1/wallets/{id}/balances", get(balances::<S>))
        .route("/v1/wallets/{id}/chain-balances", get(chain_balances::<S>))
        .route("/v1/assets", get(assets::<S>))
        .route("/v1/assets/lookup", post(lookup_token::<S>))
        .route("/v1/assets/proposals", post(propose_asset::<S>))
        .route("/v1/material-enrollment", get(material_enrollment::<S>))
        .route("/v1/material-enrollment/proposals", post(propose_enrollment_resign::<S>))
        .route("/v1/signer-trust/resign", post(propose_signer_trust_resign::<S>))
        .route("/v1/policies/resign", post(propose_policy_resign::<S>))
        .route("/v1/destinations/resign", post(propose_destination_resign::<S>))
        .route("/v1/events", get(events::<S>))
        .route("/v1/export", get(export::<S>))
        .route("/v1/vaults", post(create_vault::<S>))
        .route("/v1/vaults/{id}/wallets", post(enroll_wallet::<S>))
        .route("/v1/vaults/{id}/freeze", post(freeze_vault::<S>))
        .route("/v1/vaults/{id}/unfreeze", post(unfreeze_vault::<S>))
        .route("/v1/halt", post(halt::<S>))
        .route("/v1/halt/lift", post(lift_halt::<S>))
        .route("/v1/freezes", get(freezes::<S>))
        .route("/v1/destinations/proposals", post(propose_destination::<S>))
        .route("/v1/policies/proposals", post(propose_policy::<S>))
        .route("/v1/recovery-ceremonies/proposals", post(propose_recovery::<S>))
        .route("/v1/recovery-ceremonies/{id}/enrollment", post(propose_key_enrollment::<S>))
        .route("/v1/approval-credentials", get(approver_passkeys::<S>))
        .route("/v1/approval-credentials/enrollments", post(propose_approver_enrollment::<S>))
        .route("/v1/approval-credentials/retirements", post(propose_approver_retirement::<S>))
        .route("/v1/admin-roster", get(admin_roster::<S>))
        .route("/v1/admin-roster/proposals", get(admin_roster_proposals::<S>).post(propose_admin_roster::<S>))
        .route("/v1/signer-trust", get(signer_trust::<S>))
        .route("/v1/signer-trust/proposals", get(signer_trust_proposals::<S>).post(propose_signer_trust::<S>))
        .route("/v1/api-credentials", get(api_credentials::<S>))
        .route("/v1/api-credentials/proposals", post(propose_api_credential::<S>))
        .route("/v1/api-credentials/{id}/revocations", post(revoke_api_credential::<S>))
        .route("/v1/signers", get(signers::<S>))
        .route("/v1/recovery-drills", get(recovery_drills::<S>))
        .route("/v1/recovery-drills", post(record_drill::<S>))
        .route("/v1/configuration-proposals/{id}", get(configuration_proposal::<S>))
        .route("/v1/configuration-proposals/{id}/approvals", post(approve_configuration::<S>))
        .route("/v1/configuration-proposals/{id}/activate", post(activate_configuration::<S>))
        .route("/v1/reconciliation/corrections", post(correct_journal::<S>))
        .route("/v1/reconciliation/reanchor", post(propose_reanchor::<S>))
        .route("/v1/webhooks", post(subscribe_webhook::<S>))
        .route("/v1/webhooks", get(webhooks::<S>))
        .route("/v1/webhooks/{id}", get(webhook::<S>))
        .route("/v1/users", post(enroll_user::<S>))
        .route("/v1/users/{id}", get(enrolled_user::<S>))
        .route("/v1/users/{id}/passkeys", post(register_passkey::<S>))
        .route("/v1/users/{id}/sessions", get(user_sessions::<S>))
        .route("/v1/users/{id}/sessions/{session}", post(answer_user_session::<S>))
        .route("/v1/user-networks/{id}", get(user_network::<S>))
        .route("/v1/users/{id}/rotations", post(rotate_user::<S>))
        .route("/v1/users/{id}/rotations/complete", post(complete_user_rotation::<S>))
        .route("/v1/users/{id}/rotations/cancel", post(cancel_user_rotation::<S>))
        .route("/v1/users/{id}/network-delegation", post(delegate_user_to_network::<S>))
        .route("/v1/users/{id}/recoveries", post(request_user_recovery::<S>))
        .route("/v1/users/{id}/recoveries/cancel", post(cancel_user_recovery::<S>))
        .route("/v1/users/{id}/recoveries/complete", post(complete_user_recovery::<S>))
        .route("/v1/users/{id}/escrow/requests", post(request_user_escrow::<S>))
        .route("/v1/users/{id}/escrow/requests/cancel", post(cancel_user_escrow::<S>))
        .route("/v1/users/{id}/escrow/requests/complete", post(complete_user_escrow::<S>))
        .route("/v1/users/{id}/escrow/withdraw", post(withdraw_user_escrow::<S>))
        .route("/v1/users/{id}/agent", post(grant_user_agent::<S>))
        .route("/v1/users/{id}/agent/change", post(change_user_agent::<S>))
        .layer(DefaultBodyLimit::max(1_048_576))
        .with_state(api)
}

/// Shared shape of every authenticated JSON-body POST: authenticate, reject a
/// credential that holds `scope` on no vault before parsing (HTTP 403 whatever
/// the body), parse `B`, then run `f` off the async worker. `f` repeats the
/// vault-specific scope check inside the domain call.
async fn post_body<S, B, R>(
    api: Arc<Api<S>>,
    headers: HeaderMap,
    body: Result<axum::body::Bytes, BytesRejection>,
    scope: Scope,
    what: &str,
    f: impl FnOnce(&Api<S>, &ApiCredential, B) -> OicResult<R> + Send + 'static,
) -> Result<Json<R>, HttpError>
where
    S: AuthorityStore + 'static,
    B: serde::de::DeserializeOwned + Send + 'static,
    R: Serialize + Send + 'static,
{
    let p = principal(&api, &headers).await?;
    require_scope(&api, &p, scope).await?;
    let parsed: B = parse_json(what, &headers, body)?;
    blocking(move || f(&api, &p, parsed)).await
}

type JsonBody = Result<axum::body::Bytes, BytesRejection>;

/// `POST /v1/vaults` (administer on every vault): create a vault.
async fn create_vault<S: AuthorityStore + 'static>(State(api): State<Arc<Api<S>>>, headers: HeaderMap, body: JsonBody) -> Result<Json<Vault>, HttpError> {
    post_body(api, headers, body, Scope::Administer, "vault", |a, p, v| a.create_vault(p, v)).await
}
/// `POST /v1/vaults/{id}/wallets` (administer on the vault): propose enrolling a wallet.
async fn enroll_wallet<S: AuthorityStore + 'static>(
    State(api): State<Arc<Api<S>>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: JsonBody,
) -> Result<Json<ConfigurationProposal>, HttpError> {
    post_body(api, headers, body, Scope::Administer, "wallet enrollment", move |a, p, r: WalletEnrollmentRequest| {
        a.enroll_wallet(p, &VaultId::unchecked(id), r.wallet, r.key)
    })
    .await
}
/// `POST /v1/vaults/{id}/freeze` (recover on the vault, plus a responder signature).
async fn freeze_vault<S: AuthorityStore + 'static>(
    State(api): State<Arc<Api<S>>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: JsonBody,
) -> Result<Json<FreezeReceipt>, HttpError> {
    post_body(api, headers, body, Scope::Recover, "freeze", move |a, p, r| a.freeze_vault(p, &VaultId::unchecked(id), r)).await
}
/// `POST /v1/vaults/{id}/unfreeze` (administer on the vault, plus the admin quorum).
async fn unfreeze_vault<S: AuthorityStore + 'static>(
    State(api): State<Arc<Api<S>>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: JsonBody,
) -> Result<Json<u64>, HttpError> {
    post_body(api, headers, body, Scope::Administer, "unfreeze", move |a, p, r: UnfreezeRequest| {
        a.unfreeze(p, oic_authorization_state::FreezeScope::Vault { vault_id: VaultId::unchecked(id) }, r.signatures)
    })
    .await
}
/// `POST /v1/halt` (recover on every vault, plus a responder signature): global freeze.
async fn halt<S: AuthorityStore + 'static>(State(api): State<Arc<Api<S>>>, headers: HeaderMap, body: JsonBody) -> Result<Json<FreezeReceipt>, HttpError> {
    post_body(api, headers, body, Scope::Recover, "halt", |a, p, r| a.halt(p, r)).await
}
/// `POST /v1/halt/lift` (administer on every vault, plus the admin quorum).
async fn lift_halt<S: AuthorityStore + 'static>(State(api): State<Arc<Api<S>>>, headers: HeaderMap, body: JsonBody) -> Result<Json<u64>, HttpError> {
    post_body(api, headers, body, Scope::Administer, "unfreeze", |a, p, r: UnfreezeRequest| {
        a.unfreeze(p, oic_authorization_state::FreezeScope::Global, r.signatures)
    })
    .await
}
/// `POST /v1/destinations/proposals` (administer on every vault).
async fn propose_destination<S: AuthorityStore + 'static>(
    State(api): State<Arc<Api<S>>>,
    headers: HeaderMap,
    body: JsonBody,
) -> Result<Json<ConfigurationProposal>, HttpError> {
    post_body(api, headers, body, Scope::Administer, "destination", |a, p, d| a.propose_destination(p, d)).await
}
/// `GET /v1/assets` (read on any vault): enrolled and proposed assets.
async fn assets<S: AuthorityStore + 'static>(State(api): State<Arc<Api<S>>>, headers: HeaderMap) -> Result<Json<Vec<AssetEntry>>, HttpError> {
    let p = principal(&api, &headers).await?;
    blocking(move || api.list_assets(&p)).await
}
/// `POST /v1/assets/lookup` (administer on every vault): read a token from chain.
async fn lookup_token<S: AuthorityStore + 'static>(State(api): State<Arc<Api<S>>>, headers: HeaderMap, body: JsonBody) -> Result<Json<TokenLookup>, HttpError> {
    post_body(api, headers, body, Scope::Administer, "token address", |a, p, r| a.lookup_token(p, r)).await
}
/// `POST /v1/assets/proposals` (administer on every vault): propose enrolling a token.
async fn propose_asset<S: AuthorityStore + 'static>(State(api): State<Arc<Api<S>>>, headers: HeaderMap, body: JsonBody) -> Result<Json<ConfigurationProposal>, HttpError> {
    post_body(api, headers, body, Scope::Administer, "token address", |a, p, r| a.propose_asset(p, r)).await
}
/// `POST /v1/material-enrollment/proposals` (administer on every vault):
/// collect more signatures on the enrollment in force.
async fn propose_enrollment_resign<S: AuthorityStore + 'static>(State(api): State<Arc<Api<S>>>, headers: HeaderMap, body: JsonBody) -> Result<Json<ConfigurationProposal>, HttpError> {
    post_body(api, headers, body, Scope::Administer, "enrollment re-signing", |a, p, r| a.propose_enrollment_resign(p, r)).await
}
/// `POST /v1/reconciliation/reanchor` (administer on every vault): propose
/// restarting a stuck chain scan at a recent finalized block.
async fn propose_reanchor<S: AuthorityStore + 'static>(State(api): State<Arc<Api<S>>>, headers: HeaderMap, body: JsonBody) -> Result<Json<ConfigurationProposal>, HttpError> {
    post_body(api, headers, body, Scope::Administer, "re-anchor", |a, p, r| a.propose_reanchor(p, r)).await
}
/// `POST /v1/signer-trust/resign` (administer on every vault): collect more
/// signatures on the signer trust configuration in force.
async fn propose_signer_trust_resign<S: AuthorityStore + 'static>(State(api): State<Arc<Api<S>>>, headers: HeaderMap, body: JsonBody) -> Result<Json<ConfigurationProposal>, HttpError> {
    post_body(api, headers, body, Scope::Administer, "signer trust re-signing", |a, p, r| a.propose_signer_trust_resign(p, r)).await
}
/// `GET /v1/material-enrollment` (administer on every vault): the newest signed enrollment.
async fn material_enrollment<S: AuthorityStore + 'static>(State(api): State<Arc<Api<S>>>, headers: HeaderMap) -> Result<Json<MaterialEnrollment>, HttpError> {
    let p = principal(&api, &headers).await?;
    blocking(move || {
        api.authorize_institution(&p, Scope::Administer)?;
        api.material_enrollment()
    })
    .await
}
/// `GET /v1/wallets/{id}/chain-balances` (read on the wallet's vault): balances read from chain now.
async fn chain_balances<S: AuthorityStore + 'static>(State(api): State<Arc<Api<S>>>, headers: HeaderMap, Path(id): Path<String>) -> Result<Json<serde_json::Value>, HttpError> {
    let p = principal(&api, &headers).await?;
    blocking(move || api.chain_balances(&p, &ChainWalletId::unchecked(id))).await
}
/// `GET /v1/approval-credentials` (read): the passkeys that can approve now.
async fn approver_passkeys<S: AuthorityStore + 'static>(State(api): State<Arc<Api<S>>>, headers: HeaderMap) -> Result<Json<Vec<crate::ApproverPasskey>>, HttpError> {
    let p = principal(&api, &headers).await?;
    require_scope(&api, &p, Scope::Read).await?;
    blocking(move || api.approver_passkeys(&p)).await
}
/// `POST /v1/approval-credentials/enrollments` (administer on every vault):
/// the proposals that let one more passkey approve.
async fn propose_approver_enrollment<S: AuthorityStore + 'static>(
    State(api): State<Arc<Api<S>>>,
    headers: HeaderMap,
    body: JsonBody,
) -> Result<Json<Vec<ConfigurationProposal>>, HttpError> {
    post_body(api, headers, body, Scope::Administer, "enrollment", |a, p, r| a.propose_approver_enrollment(p, r)).await
}
/// `POST /v1/approval-credentials/retirements` (administer on every vault):
/// one proposal per active approval credential of `person_id`.
async fn propose_approver_retirement<S: AuthorityStore + 'static>(
    State(api): State<Arc<Api<S>>>,
    headers: HeaderMap,
    body: JsonBody,
) -> Result<Json<Vec<ConfigurationProposal>>, HttpError> {
    post_body(api, headers, body, Scope::Administer, "retirement", |a, p, r| a.propose_approver_retirement(p, r)).await
}
/// `POST /v1/destinations/resign` (administer on every vault): collect more
/// administrator signatures on an enrolled destination version.
async fn propose_destination_resign<S: AuthorityStore + 'static>(State(api): State<Arc<Api<S>>>, headers: HeaderMap, body: JsonBody) -> Result<Json<ConfigurationProposal>, HttpError> {
    post_body(api, headers, body, Scope::Administer, "destination re-signing", |a, p, r| a.propose_destination_resign(p, r)).await
}
/// `POST /v1/policies/resign` (administer on every vault): collect more
/// administrator signatures on the active policy.
async fn propose_policy_resign<S: AuthorityStore + 'static>(State(api): State<Arc<Api<S>>>, headers: HeaderMap, body: JsonBody) -> Result<Json<ConfigurationProposal>, HttpError> {
    post_body(api, headers, body, Scope::Administer, "policy re-signing", |a, p, r| a.propose_policy_resign(p, r)).await
}
/// `POST /v1/policies/proposals` (administer on every vault).
async fn propose_policy<S: AuthorityStore + 'static>(
    State(api): State<Arc<Api<S>>>,
    headers: HeaderMap,
    body: JsonBody,
) -> Result<Json<ConfigurationProposal>, HttpError> {
    post_body(api, headers, body, Scope::Administer, "policy", |a, p, b| a.propose_policy(p, b)).await
}
/// `POST /v1/recovery-ceremonies/proposals` (recover on every vault using the key).
async fn propose_recovery<S: AuthorityStore + 'static>(
    State(api): State<Arc<Api<S>>>,
    headers: HeaderMap,
    body: JsonBody,
) -> Result<Json<ConfigurationProposal>, HttpError> {
    post_body(api, headers, body, Scope::Recover, "recovery ceremony", |a, p, c| a.propose_recovery_ceremony(p, c)).await
}
/// `POST /v1/recovery-ceremonies/{id}/enrollment` (recover on every vault using the key).
async fn propose_key_enrollment<S: AuthorityStore + 'static>(
    State(api): State<Arc<Api<S>>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<ConfigurationProposal>, HttpError> {
    let p = principal(&api, &headers).await?;
    require_scope(&api, &p, Scope::Recover).await?;
    blocking(move || api.propose_key_enrollment(&p, &id)).await
}
/// `GET /v1/admin-roster` (read on every vault): the admin roster in force,
/// the authority's scheduled one and the pending proposals.
async fn admin_roster<S: AuthorityStore + 'static>(State(api): State<Arc<Api<S>>>, headers: HeaderMap) -> Result<Json<AdminRosterStatus>, HttpError> {
    let p = principal(&api, &headers).await?;
    blocking(move || api.admin_roster(&p)).await
}
/// `GET /v1/admin-roster/proposals` (read on every vault): every roster proposal.
async fn admin_roster_proposals<S: AuthorityStore + 'static>(State(api): State<Arc<Api<S>>>, headers: HeaderMap) -> Result<Json<Vec<ConfigurationProposal>>, HttpError> {
    let p = principal(&api, &headers).await?;
    blocking(move || api.admin_roster_proposals(&p)).await
}
/// `POST /v1/admin-roster/proposals` (administer on every vault): propose the
/// next admin roster, unsigned.
async fn propose_admin_roster<S: AuthorityStore + 'static>(
    State(api): State<Arc<Api<S>>>,
    headers: HeaderMap,
    body: JsonBody,
) -> Result<Json<ConfigurationProposal>, HttpError> {
    post_body(api, headers, body, Scope::Administer, "admin roster", |a, p, r| a.propose_admin_roster(p, r)).await
}
/// `GET /v1/signer-trust` (read on every vault): the signer trust
/// configuration in force and its pending proposals.
async fn signer_trust<S: AuthorityStore + 'static>(State(api): State<Arc<Api<S>>>, headers: HeaderMap) -> Result<Json<SignerTrustStatus>, HttpError> {
    let p = principal(&api, &headers).await?;
    blocking(move || api.signer_trust(&p)).await
}
/// `GET /v1/signer-trust/proposals` (read on every vault): every signer trust proposal.
async fn signer_trust_proposals<S: AuthorityStore + 'static>(State(api): State<Arc<Api<S>>>, headers: HeaderMap) -> Result<Json<Vec<ConfigurationProposal>>, HttpError> {
    let p = principal(&api, &headers).await?;
    blocking(move || api.signer_trust_proposals(&p)).await
}
/// `POST /v1/signer-trust/proposals` (administer on every vault): propose the
/// next signer trust configuration, unsigned.
async fn propose_signer_trust<S: AuthorityStore + 'static>(
    State(api): State<Arc<Api<S>>>,
    headers: HeaderMap,
    body: JsonBody,
) -> Result<Json<ConfigurationProposal>, HttpError> {
    post_body(api, headers, body, Scope::Administer, "signer trust configuration", |a, p, c| a.propose_signer_trust(p, c)).await
}
/// `GET /v1/api-credentials` (administer or audit on every vault): the
/// credential inventory, without tokens or token hashes.
async fn api_credentials<S: AuthorityStore + 'static>(State(api): State<Arc<Api<S>>>, headers: HeaderMap) -> Result<Json<Vec<CredentialView>>, HttpError> {
    let p = principal(&api, &headers).await?;
    blocking(move || api.api_credentials(&p)).await
}
/// `POST /v1/api-credentials/proposals` (administer on every vault): propose
/// a governed, expiring credential from the SHA-256 of a caller-generated token.
async fn propose_api_credential<S: AuthorityStore + 'static>(State(api): State<Arc<Api<S>>>, headers: HeaderMap, body: JsonBody) -> Result<Json<ConfigurationProposal>, HttpError> {
    post_body(api, headers, body, Scope::Administer, "API credential", |a, p, r| a.propose_api_credential(p, r)).await
}
/// `POST /v1/api-credentials/{id}/revocations` (administer on every vault):
/// propose revoking a governed credential; it applies at the admin quorum.
async fn revoke_api_credential<S: AuthorityStore + 'static>(
    State(api): State<Arc<Api<S>>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: JsonBody,
) -> Result<Json<ConfigurationProposal>, HttpError> {
    post_body(api, headers, body, Scope::Administer, "credential revocation", move |a, p, r| a.propose_api_credential_revocation(p, &CredentialId::new(id).ok_or_else(|| OicError::invalid_request("credential id"))?, r)).await
}
/// `GET /v1/signers` (read on every vault): each signer as its domain
/// reports it, with its domain-local halt.
async fn signers<S: AuthorityStore + 'static>(State(api): State<Arc<Api<S>>>, headers: HeaderMap) -> Result<Json<SignerRoster>, HttpError> {
    let p = principal(&api, &headers).await?;
    blocking(move || api.signer_roster(&p)).await
}
/// `GET /v1/recovery-drills` (read on every vault): recorded drills and
/// whether each is stale.
async fn recovery_drills<S: AuthorityStore + 'static>(State(api): State<Arc<Api<S>>>, headers: HeaderMap) -> Result<Json<Vec<DrillView>>, HttpError> {
    let p = principal(&api, &headers).await?;
    blocking(move || api.recovery_drills(&p)).await
}
/// `POST /v1/recovery-drills` (recover on the transfer's vault): record a
/// drill from a finalized transfer signed without a halted participant.
async fn record_drill<S: AuthorityStore + 'static>(State(api): State<Arc<Api<S>>>, headers: HeaderMap, body: JsonBody) -> Result<Json<RecoveryDrill>, HttpError> {
    post_body(api, headers, body, Scope::Recover, "recovery drill", |a, p, r| a.record_drill(p, r)).await
}
/// `GET /v1/configuration-proposals/{id}` (read on the governed vaults).
async fn configuration_proposal<S: AuthorityStore + 'static>(
    State(api): State<Arc<Api<S>>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<ConfigurationProposal>, HttpError> {
    let p = principal(&api, &headers).await?;
    blocking(move || api.configuration_proposal(&p, &id)).await
}
/// `POST /v1/configuration-proposals/{id}/approvals` (administer; body is one admin signature).
async fn approve_configuration<S: AuthorityStore + 'static>(
    State(api): State<Arc<Api<S>>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: JsonBody,
) -> Result<Json<ConfigurationProposal>, HttpError> {
    post_body(api, headers, body, Scope::Administer, "administrative signature", move |a, p, s| a.approve_configuration(p, &id, s)).await
}
/// `POST /v1/configuration-proposals/{id}/activate` (administer): apply a due scheduled change.
async fn activate_configuration<S: AuthorityStore + 'static>(
    State(api): State<Arc<Api<S>>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<ConfigurationProposal>, HttpError> {
    let p = principal(&api, &headers).await?;
    require_scope(&api, &p, Scope::Administer).await?;
    blocking(move || api.activate_configuration(&p, &id)).await
}
/// `POST /v1/reconciliation/corrections` (reconcile on the wallet's vault).
async fn correct_journal<S: AuthorityStore + 'static>(
    State(api): State<Arc<Api<S>>>,
    headers: HeaderMap,
    body: JsonBody,
) -> Result<Json<JournalEntryId>, HttpError> {
    post_body(api, headers, body, Scope::Reconcile, "journal correction", |a, p, r| a.correct_journal(p, r)).await
}
/// `POST /v1/webhooks` (audit on every vault): subscribe to signed events.
async fn subscribe_webhook<S: AuthorityStore + 'static>(
    State(api): State<Arc<Api<S>>>,
    headers: HeaderMap,
    body: JsonBody,
) -> Result<Json<WebhookSubscription>, HttpError> {
    post_body(api, headers, body, Scope::Audit, "webhook", |a, p, r| a.subscribe_webhook(p, r)).await
}
/// `GET /v1/webhooks` (audit on every vault): every subscription with its
/// cursor and delivery health.
async fn webhooks<S: AuthorityStore + 'static>(State(api): State<Arc<Api<S>>>, headers: HeaderMap) -> Result<Json<Vec<WebhookView>>, HttpError> {
    let p = principal(&api, &headers).await?;
    blocking(move || api.webhooks(&p)).await
}
/// `GET /v1/freezes` (read on a vault): freezes in force the caller may see.
async fn freezes<S: AuthorityStore + 'static>(State(api): State<Arc<Api<S>>>, headers: HeaderMap) -> Result<Json<Vec<FreezeView>>, HttpError> {
    let p = principal(&api, &headers).await?;
    blocking(move || api.freezes(&p)).await
}
/// `GET /v1/webhooks/{id}` (audit on every vault): a subscription and its cursor.
async fn webhook<S: AuthorityStore + 'static>(
    State(api): State<Arc<Api<S>>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<WebhookSubscription>, HttpError> {
    let p = principal(&api, &headers).await?;
    blocking(move || api.webhook(&p, &id)).await
}
/// `POST /v1/users` (manage_users or administer on every vault): enroll a super wallet
/// user share; the body's proof of knowledge is checked first.
async fn enroll_user<S: AuthorityStore + 'static>(State(api): State<Arc<Api<S>>>, headers: HeaderMap, body: JsonBody) -> Result<Json<EnrolledUser>, HttpError> {
    post_body(api, headers, body, Scope::ManageUsers, "user enrollment", |a, p, r| a.enroll_user(p, r)).await
}
/// `GET /v1/users/{root}` (read on every vault).
async fn enrolled_user<S: AuthorityStore + 'static>(
    State(api): State<Arc<Api<S>>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<EnrolledUser>, HttpError> {
    let p = principal(&api, &headers).await?;
    blocking(move || api.enrolled_user(&p, &id)).await
}
/// `POST /v1/users/{root}/passkeys` (manage_users or administer on every vault): register the approval passkey.
async fn register_passkey<S: AuthorityStore + 'static>(
    State(api): State<Arc<Api<S>>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: JsonBody,
) -> Result<Json<EnrolledUser>, HttpError> {
    post_body(api, headers, body, Scope::ManageUsers, "passkey", move |a, p, r| a.register_passkey(p, &id, r)).await
}
/// `GET /v1/users/{root}/sessions` (submit): steps waiting for the user's device.
async fn user_sessions<S: AuthorityStore + 'static>(
    State(api): State<Arc<Api<S>>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Vec<PendingUserStep>>, HttpError> {
    let p = principal(&api, &headers).await?;
    require_scope(&api, &p, Scope::Submit).await?;
    blocking(move || api.user_sessions(&p, &id)).await
}
/// `POST /v1/users/{root}/sessions/{session}` (submit on the wallet's vault): the device's answer.
async fn answer_user_session<S: AuthorityStore + 'static>(
    State(api): State<Arc<Api<S>>>,
    headers: HeaderMap,
    Path((id, session)): Path<(String, String)>,
    body: JsonBody,
) -> Result<Json<()>, HttpError> {
    post_body(api, headers, body, Scope::Submit, "user session reply", move |a, p, r| a.answer_user_session(p, &id, &session, r)).await
}
/// `GET /v1/user-networks/{network_key_id}` (read, manage_users or
/// administer on every vault): committee, threshold and validator identity
/// keys for dealing before enrollment.
///
/// Verify: `cargo test -p oic-service-api --test http_flow manage_users`
async fn user_network<S: AuthorityStore + 'static>(
    State(api): State<Arc<Api<S>>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<UserNetwork>, HttpError> {
    let p = principal(&api, &headers).await?;
    blocking(move || api.user_network(&p, &id)).await
}

/// One `POST /v1/users/{root}/...` lifecycle route: manage_users or administer on every
/// vault, a JSON body, the validators' common `UserKeyView` as the reply.
macro_rules! user_lifecycle_route {
    ($(#[$doc:meta])* $name:ident, $what:literal) => {
        $(#[$doc])*
        async fn $name<S: AuthorityStore + 'static>(
            State(api): State<Arc<Api<S>>>,
            headers: HeaderMap,
            Path(id): Path<String>,
            body: JsonBody,
        ) -> Result<Json<oic_crypto_provider_frost_ed25519::user_share::UserKeyView>, HttpError> {
            post_body(api, headers, body, Scope::ManageUsers, $what, move |a, p, r| a.$name(p, &id, r)).await
        }
    };
}
user_lifecycle_route!(
    /// `POST /v1/users/{root}/rotations` `{deal}`: a sealed rotation deal.
    rotate_user, "user rotation");
user_lifecycle_route!(
    /// `POST /v1/users/{root}/rotations/complete` `{}`: apply a held rotation.
    complete_user_rotation, "rotation completion");
user_lifecycle_route!(
    /// `POST /v1/users/{root}/rotations/cancel` `{signature}`: the current share cancels a held rotation.
    cancel_user_rotation, "rotation cancellation");
user_lifecycle_route!(
    /// `POST /v1/users/{root}/network-delegation` `{deal}`: a sealed delegation deal.
    delegate_user_to_network, "network delegation");
user_lifecycle_route!(
    /// `POST /v1/users/{root}/recoveries` `{proof}`: the backup requests a recovery.
    request_user_recovery, "backup recovery request");
user_lifecycle_route!(
    /// `POST /v1/users/{root}/recoveries/cancel` `{signature}`: the primary cancels it.
    cancel_user_recovery, "backup recovery cancellation");
user_lifecycle_route!(
    /// `POST /v1/users/{root}/recoveries/complete` `{mask}`: unseal after the delay.
    complete_user_recovery, "backup recovery completion");
user_lifecycle_route!(
    /// `POST /v1/users/{root}/escrow/requests` `{signature}`: the escrow holder's request.
    request_user_escrow, "escrow request");
user_lifecycle_route!(
    /// `POST /v1/users/{root}/escrow/requests/cancel` `{signature}`: the user cancels it.
    cancel_user_escrow, "escrow cancellation");
user_lifecycle_route!(
    /// `POST /v1/users/{root}/escrow/requests/complete` `{}`: complete after the delay.
    complete_user_escrow, "escrow completion");
user_lifecycle_route!(
    /// `POST /v1/users/{root}/escrow/withdraw` `{signature}`: withdraw the consent.
    withdraw_user_escrow, "escrow withdrawal");
user_lifecycle_route!(
    /// `POST /v1/users/{root}/agent` `{capability, signature}`: grant an agent capability.
    grant_user_agent, "agent capability");
user_lifecycle_route!(
    /// `POST /v1/users/{root}/agent/change` `{change, signature}`: lower or revoke it.
    change_user_agent, "agent capability change");

/// `GET /v1/wallets/{id}` (read on the wallet's vault): the wallet, including
/// an API enrollment that is not yet active (`active: false`).
async fn wallet<S: AuthorityStore + 'static>(
    State(api): State<Arc<Api<S>>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<ChainWallet>, HttpError> {
    let p = principal(&api, &headers).await?;
    blocking(move || {
        let (wallet, _) = api.wallet(&ChainWalletId::unchecked(id))?;
        api.authorize(&p, &wallet.vault_id, Scope::Read)?;
        Ok(wallet)
    })
    .await
}

/// Create an intent using a required Idempotency-Key header and propose access.
async fn create<S: AuthorityStore + 'static>(
    State(api): State<Arc<Api<S>>>,
    headers: HeaderMap,
    body: Result<axum::body::Bytes, BytesRejection>,
) -> Result<Json<IntentRecord>, HttpError> {
    let p = principal(&api, &headers).await?;
    require_scope(&api, &p, Scope::Propose).await?;
    let intent: Intent = parse_json("intent", &headers, body)?;
    let key = headers
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| HttpError::from(OicError::invalid_request("Idempotency-Key required")))?
        .to_string();
    blocking(move || api.create(&p, intent, &key)).await
}
/// Return the stored intent record with read access to its vault.
async fn intent<S: AuthorityStore + 'static>(
    State(api): State<Arc<Api<S>>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<IntentRecord>, HttpError> {
    let p = principal(&api, &headers).await?;
    blocking(move || api.get(&p, &IntentId::unchecked(id), Scope::Read)).await
}
/// Return the approval package with read access to its vault. An unsigned
/// bounded transfer's package is rebuilt first when its evidence is aging
/// (see [`Api::freshen`]), so an approver can review it at any time that day.
async fn preview<S: AuthorityStore + 'static>(
    State(api): State<Arc<Api<S>>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<ApprovalPackage>, HttpError> {
    let p = principal(&api, &headers).await?;
    blocking(move || {
        let id = IntentId::unchecked(id);
        match api.freshen(api.get(&p, &id, Scope::Read)?) {
            Ok(record) => Ok(record.built.package),
            // Another reader or a submit changed the record first; use theirs.
            Err(e) if e.code == ErrorCode::Conflict || e.code == ErrorCode::ResourceConflict => {
                Ok(api.get(&p, &id, Scope::Read)?.built.package)
            }
            Err(e) => Err(e),
        }
    })
    .await
}
/// `GET /v1/intents/{id}/checks` (read): recorded screening and co-signer verdicts.
async fn intent_checks<S: AuthorityStore + 'static>(
    State(api): State<Arc<Api<S>>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Vec<oic_authorization_state::RecordedCheck>>, HttpError> {
    let p = principal(&api, &headers).await?;
    blocking(move || api.checks(&p, &IntentId::unchecked(id))).await
}
/// `POST /v1/intents/{id}/screening` (propose): screen again after `Unavailable`.
async fn rescreen<S: AuthorityStore + 'static>(
    State(api): State<Arc<Api<S>>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Vec<oic_authorization_state::RecordedCheck>>, HttpError> {
    let p = principal(&api, &headers).await?;
    require_scope(&api, &p, Scope::Propose).await?;
    blocking(move || api.rescreen(&p, &IntentId::unchecked(id))).await
}
/// Accept a signed approval grant using the authenticated approver identity.
async fn approve<S: AuthorityStore + 'static>(
    State(api): State<Arc<Api<S>>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Result<axum::body::Bytes, BytesRejection>,
) -> Result<Json<IntentRecord>, HttpError> {
    let p = principal(&api, &headers).await?;
    require_scope(&api, &p, Scope::Approve).await?;
    let grant: ApprovalGrant = parse_json("approval", &headers, body)?;
    blocking(move || api.approve(&p, &IntentId::unchecked(id), grant)).await
}
/// Dispatch or retry an intent through the API submission path with submit access.
async fn submit<S: AuthorityStore + 'static>(
    State(api): State<Arc<Api<S>>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<IntentRecord>, HttpError> {
    let p = principal(&api, &headers).await?;
    blocking(move || api.submit(&p, &IntentId::unchecked(id))).await
}
/// Cancel an intent before dispatch using propose access to its vault.
async fn cancel<S: AuthorityStore + 'static>(
    State(api): State<Arc<Api<S>>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<IntentRecord>, HttpError> {
    let p = principal(&api, &headers).await?;
    blocking(move || api.cancel(&p, &IntentId::unchecked(id))).await
}

/// Build a higher-fee replacement of a signed intent's candidate with
/// propose access; approve and submit it like a first candidate.
async fn replace<S: AuthorityStore + 'static>(
    State(api): State<Arc<Api<S>>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<IntentRecord>, HttpError> {
    let p = principal(&api, &headers).await?;
    blocking(move || api.replace(&p, &IntentId::unchecked(id))).await
}

/// Build a cancellation of a signed intent's candidate with propose
/// access; approve and submit it like a first candidate.
async fn cancellation<S: AuthorityStore + 'static>(
    State(api): State<Arc<Api<S>>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<IntentRecord>, HttpError> {
    let p = principal(&api, &headers).await?;
    blocking(move || api.cancellation(&p, &IntentId::unchecked(id))).await
}

/// Resolve an operation family and require the requested access to its vault.
fn operation_scope<S: AuthorityStore>(
    api: &Api<S>,
    p: &ApiCredential,
    id: &str,
    scope: Scope,
) -> OicResult<OperationFamilyId> {
    let id = OperationFamilyId::unchecked(id);
    let vault = api
        .coordinator
        .authority()
        .store()
        .read(|s| s.families.get(&id).map(|f| f.vault_id.clone()))?
        .ok_or_else(|| missing("operation"))?;
    api.authorize(p, &vault, scope)?;
    Ok(id)
}
/// Return lifecycle, coordinator issuance, and broadcast evidence with read access.
async fn operation<S: AuthorityStore + 'static>(
    State(api): State<Arc<Api<S>>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, HttpError> {
    let p = principal(&api, &headers).await?;
    blocking(move || {
        let id = operation_scope(&api, &p, &id, Scope::Read)?;
        Ok(json!({ "operation_family_id": id, "lifecycle": api.lifecycle(&id)?, "issuance": api.coordinator.store().operation(&id), "submission": api.broadcaster.record(&id)? }))
    }).await
}
/// Poll chain evidence with broadcast access (a submit credential also
/// qualifies) and publish the updated operation state.
/// An absent intake record skips publication; other lookup and publication
/// errors propagate.
async fn refresh<S: AuthorityStore + 'static>(
    State(api): State<Arc<Api<S>>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<LifecycleState>, HttpError> {
    let p = principal(&api, &headers).await?;
    blocking(move || {
        let id = operation_scope(&api, &p, &id, Scope::Broadcast)?;
        let state = api.broadcaster.poll(&id)?;
        let intent = api
            .coordinator
            .authority()
            .store()
            .read(|s| s.families[&id].intent_id.clone())?;
        match api.store.get(&intent) {
            Ok(record) => api.publish_operation(&record)?,
            Err(e) if e.code == ErrorCode::NotFound => (),
            Err(e) => return Err(e),
        }
        Ok(state)
    })
    .await
}
/// Hand the family's recorded signed bytes to the chain again with broadcast
/// access (`Broadcaster::rebroadcast`): the identical transaction, never a
/// new signature. Refused with `Conflict` after a cancel request or once the
/// outcome is final, and `IssuanceUncertain` while sources disagree. Returns
/// the submission record with the new attempt and publishes the operation.
async fn rebroadcast<S: AuthorityStore + 'static>(
    State(api): State<Arc<Api<S>>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<oic_service_broadcaster::SubmissionRecord>, HttpError> {
    let p = principal(&api, &headers).await?;
    require_scope(&api, &p, Scope::Broadcast).await?;
    blocking(move || {
        let id = operation_scope(&api, &p, &id, Scope::Broadcast)?;
        let record = api.broadcaster.rebroadcast(&id)?;
        let intent = api.coordinator.authority().store().read(|s| s.families[&id].intent_id.clone())?;
        match api.store.get(&intent) {
            Ok(r) => api.publish_operation(&r)?,
            Err(e) if e.code == ErrorCode::NotFound => (),
            Err(e) => return Err(e),
        }
        Ok(record)
    })
    .await
}
/// What each configured evidence source reports about the operation's
/// transaction, with read access (`Broadcaster::source_views`). Read-only:
/// it never feeds the authority.
async fn sources<S: AuthorityStore + 'static>(
    State(api): State<Arc<Api<S>>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<oic_service_broadcaster::SourceReport>, HttpError> {
    let p = principal(&api, &headers).await?;
    blocking(move || {
        let id = operation_scope(&api, &p, &id, Scope::Read)?;
        api.broadcaster.source_views(&id)
    })
    .await
}
/// Return an operation's persisted intent and issuance evidence with read access.
async fn evidence<S: AuthorityStore + 'static>(
    State(api): State<Arc<Api<S>>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<IntentRecord>, HttpError> {
    let p = principal(&api, &headers).await?;
    blocking(move || {
        let id = operation_scope(&api, &p, &id, Scope::Read)?;
        let intent = api
            .coordinator
            .authority()
            .store()
            .read(|s| s.families[&id].intent_id.clone())?;
        api.get(&p, &intent, Scope::Read)
    })
    .await
}

/// Return journal holdings after active reservations and the indexing cursor
/// for a wallet with read access; these balances do not represent policy allowance.
async fn balances<S: AuthorityStore + 'static>(
    State(api): State<Arc<Api<S>>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, HttpError> {
    let p = principal(&api, &headers).await?;
    blocking(move || {
        // Catalog and API-enrolled wallets alike (see Api::wallet).
        let (wallet, _) = api.wallet(&ChainWalletId::unchecked(id))?;
        api.authorize(&p, &wallet.vault_id, Scope::Read)?;
        let data = api.reconciler.export()?;
        let native = data.assets.values().filter(|a| a.asset == AssetKind::Native).map(|a| (a.network_id.clone(), a.asset_id.clone())).collect();
        let wallets = api.wallets()?;
        let reserved = oic_service_reconciler::outstanding_reservations(api.coordinator.authority().store().as_ref(), &wallets, &native)?;
        let balances: Vec<_> = data.assets.values().filter(|a| a.network_id == wallet.network_id).map(|a| api.reconciler.holdings(&wallet.chain_wallet_id, &a.asset_id, reserved.get(&(wallet.chain_wallet_id.clone(), a.asset_id.clone())).copied().unwrap_or_default())).collect::<OicResult<_>>()?;
        Ok(json!({ "chain_wallet_id": wallet.chain_wallet_id, "balances": balances, "cursor": data.cursors.get(&wallet.chain_profile_id) }))
    }).await
}

/// Require read access to every vault represented in an institution-wide
/// response, not only the current catalog: the reconciler and authority stores
/// can retain records for a vault a partial or stale catalog omits. An empty
/// vault set is rejected with `ScopeMismatch`.
fn institution_read<S: AuthorityStore>(api: &Api<S>, p: &ApiCredential) -> OicResult<()> {
    let mut vaults: std::collections::BTreeSet<VaultId> =
        api.catalog.vaults.keys().cloned().collect();
    let data = api.reconciler.export()?;
    vaults.extend(data.enrollments.values().map(|e| e.address.vault_id.clone()));
    vaults.extend(data.journal.iter().map(|e| e.body.vault_id.clone()));
    vaults.extend(data.workflows.values().map(|w| w.vault_id.clone()));
    vaults.extend(
        api.coordinator
            .authority()
            .store()
            .read(|s| {
                s.families
                    .values()
                    .map(|f| f.vault_id.clone())
                    .collect::<Vec<_>>()
            })?,
    );
    if vaults.is_empty() {
        return Err(OicError::scope("institution has no enrolled vaults"));
    }
    for vault in &vaults {
        api.authorize(p, vault, Scope::Read)?;
    }
    Ok(())
}
#[derive(Deserialize)]
struct Replay {
    #[serde(default)]
    after: u64,
    #[serde(default = "default_limit")]
    limit: usize,
}
/// Use 100 events per replay page when the query omits a limit.
fn default_limit() -> usize {
    100
}
/// Replay signed events after the exclusive sequence cursor, requiring read
/// access to every catalog vault. Invalid queries or limits return HTTP 400.
async fn events<S: AuthorityStore + 'static>(
    State(api): State<Arc<Api<S>>>,
    headers: HeaderMap,
    replay: Result<Query<Replay>, axum::extract::rejection::QueryRejection>,
) -> Result<Json<Vec<LifecycleEvent>>, HttpError> {
    let p = principal(&api, &headers).await?;
    let Query(replay) =
        replay.map_err(|_| OicError::invalid_request("invalid event cursor or limit"))?;
    blocking(move || {
        institution_read(&api, &p)?;
        api.reconciler.events_since(replay.after, replay.limit)
    })
    .await
}
/// Return operational records and an authority checkpoint with read access
/// to every catalog vault; checkpoint and export errors propagate.
async fn export<S: AuthorityStore + 'static>(
    State(api): State<Arc<Api<S>>>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, HttpError> {
    let p = principal(&api, &headers).await?;
    blocking(move || { institution_read(&api, &p)?; Ok(json!({ "schema_version": 1, "operations": api.reconciler.export()?, "authority": api.coordinator.authority().checkpoint()? })) }).await
}
