//! HTTP routes of the local stack: the API router plus `/local/v1/*`.
//!
//! Catalog, intents and status need a bearer with read scope on the vault;
//! `/local/v1/controls` needs the separate simulator operator bearer.
//! Errors map to 403 (scope/signature), 400 (invalid request), 404, 409
//! (conflict, policy, approval, frozen) or 503 (everything else), with the
//! `OicError` as the JSON body.
use crate::*;
use oic_authorization_state::FreezeScope;
use axum::{
    extract::{DefaultBodyLimit, Path, Request, State},
    http::{HeaderMap, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};

struct HttpError(StatusCode, OicError);
impl From<OicError> for HttpError {
    fn from(e: OicError) -> Self {
        let status = match e.code {
            ErrorCode::ScopeMismatch | ErrorCode::InvalidSignature => StatusCode::FORBIDDEN,
            ErrorCode::InvalidRequest => StatusCode::BAD_REQUEST,
            ErrorCode::NotFound => StatusCode::NOT_FOUND,
            ErrorCode::Conflict
            | ErrorCode::ResourceConflict
            | ErrorCode::PolicyDenied
            | ErrorCode::StalePolicy
            | ErrorCode::ApprovalRequired
            | ErrorCode::Frozen => StatusCode::CONFLICT,
            _ => StatusCode::SERVICE_UNAVAILABLE,
        };
        Self(status, e)
    }
}
impl IntoResponse for HttpError {
    fn into_response(self) -> Response {
        (self.0, Json(self.1)).into_response()
    }
}
fn bearer(h: &HeaderMap) -> Result<&str, HttpError> {
    h.get("authorization")
        .and_then(|h| h.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or_else(|| HttpError(StatusCode::UNAUTHORIZED, OicError::scope("bearer required")))
}
fn read_scope(s: &Stack, h: &HeaderMap) -> Result<(), HttpError> {
    let p = s
        .api
        .authenticate(bearer(h)?)
        .map_err(|e| HttpError(StatusCode::UNAUTHORIZED, e))?;
    s.api.authorize(&p, &vault_id(), Scope::Read)?;
    Ok(())
}

pub(crate) fn router(stack: Arc<Stack>) -> Router {
    let extensions = Router::new()
        .route("/local/v1/catalog", get(catalog))
        .route("/local/v1/intents", get(intents))
        .route("/local/v1/status", get(status))
        .route("/local/v1/controls", post(control))
        .route("/local/v1/vaults", post(create_vault))
        .route("/local/v1/admin-people", get(admin_people).post(set_admin_people))
        .route("/local/v1/admin-changes", get(admin_changes))
        .route("/local/v1/admin-changes/{id}", get(admin_change))
        .route("/local/v1/admin-changes/{id}/signatures", post(sign_admin_change))
        .route("/local/v1/configuration-proposals/{id}/approve", post(approve_proposal))
        .route("/local/v1/reanchors/{id}/approve", post(approve_reanchor))
        .route("/local/v1/cases/{id}/correct", post(correct_case))
        .route("/local/v1/vaults/{id}/freeze", post(freeze_vault))
        .route("/local/v1/vaults/{id}/unfreeze", post(unfreeze_vault))
        .route("/local/v1/halt", post(halt))
        .route("/local/v1/halt/lift", post(lift_halt))
        .route("/local/v1/signers/{participant}/halt", post(halt_signer))
        .route("/local/v1/signers/{participant}/resume", post(resume_signer))
        .route("/local/v1/users/{root}/wallet", post(crate::users::enroll_wallet))
        .with_state(stack.clone());
    oic_service_api::router(stack.api.clone())
        .merge(extensions)
        .layer(DefaultBodyLimit::max(1_048_576))
        .layer(middleware::from_fn_with_state(stack, tick))
}
async fn tick(State(s): State<Arc<Stack>>, request: Request, next: Next) -> Response {
    if let Err(e) = s.chains.tick(s.api.clock.now()) {
        return HttpError::from(e).into_response();
    }
    let response = next.run(request).await;
    // A request may have met a signer trust proposal's quorum, and time may
    // have made a scheduled change due. A signer that refuses a change keeps
    // the configuration in force, which the catalog reports.
    let stack = s.clone();
    if let Err(e) = tokio::task::spawn_blocking(move || stack.sync_signer_trust()).await.unwrap_or_else(|e| Err(io(e))) {
        eprintln!("oic-local-stack: handing signer trust changes to the signers: {e}");
    }
    let stack = s.clone();
    if let Err(e) = tokio::task::spawn_blocking(move || stack.sync_admin_people()).await.unwrap_or_else(|e| Err(io(e))) {
        eprintln!("oic-local-stack: moving the administrators to people: {e}");
    }
    response
}
async fn catalog(State(s): State<Arc<Stack>>, h: HeaderMap) -> Result<Json<Value>, HttpError> {
    read_scope(&s, &h)?;
    // A change that fell due since the last request goes in force before
    // the catalog reports what the signers hold.
    let stack = s.clone();
    if let Err(e) = tokio::task::spawn_blocking(move || stack.sync_signer_trust()).await.unwrap_or_else(|e| Err(io(e))) {
        eprintln!("oic-local-stack: handing signer trust changes to the signers: {e}");
    }
    Ok(Json(s.catalog()?))
}
async fn intents(
    State(s): State<Arc<Stack>>,
    h: HeaderMap,
) -> Result<Json<Vec<IntentId>>, HttpError> {
    read_scope(&s, &h)?;
    Ok(Json(
        s.api
            .coordinator
            .authority()
            .store()
            .read(|st| st.intents.keys().cloned().collect())?,
    ))
}
async fn status(State(s): State<Arc<Stack>>, h: HeaderMap) -> Result<Json<Value>, HttpError> {
    read_scope(&s, &h)?;
    let result = tokio::task::spawn_blocking(move || s.status())
        .await
        .map_err(io)??;
    Ok(Json(result))
}
async fn control(
    State(s): State<Arc<Stack>>,
    h: HeaderMap,
    body: Result<Json<Control>, axum::extract::rejection::JsonRejection>,
) -> Result<Json<Value>, HttpError> {
    if oic_canonical_encoding::sha256(bearer(&h)?.as_bytes()) != s.operator_hash {
        return Err(HttpError(
            StatusCode::FORBIDDEN,
            OicError::scope("separate local simulator operator credential required"),
        ));
    }
    let Json(control) =
        body.map_err(|_| OicError::invalid_request("invalid local control JSON"))?;
    let unscanned = matches!(control.action, Action::ReceiveUnscanned { .. } | Action::AdvanceUnscanned { .. });
    if (unscanned || control.action == Action::LoseNextSubmissionAck) && !s.faults {
        return Err(OicError::invalid_request(
            "fault injection is disabled; start with --enable-faults",
        )
        .into());
    }
    let result = tokio::task::spawn_blocking(move || {
        let outcome = s.chains.control(control, s.api.clock.now())?;
        let status = if unscanned { Value::Null } else { s.sync()? };
        Ok::<_, OicError>(json!({"outcome":outcome,"status":status}))
    })
    .await
    .map_err(io)??;
    Ok(Json(result))
}

/// `POST /local/v1/signers/{participant}/halt` with `{"reason":...}` and the
/// operator bearer, standing in for that signer's domain operator: a
/// DEVELOPMENT domain-local halt (see `signers.rs`). It is not a freeze.
async fn halt_signer(
    State(s): State<Arc<Stack>>,
    h: HeaderMap,
    Path(participant): Path<String>,
    b: Result<Json<Reason>, axum::extract::rejection::JsonRejection>,
) -> Result<Json<oic_service_api::SignerStatus>, HttpError> {
    domain_halt(s, &h, participant, true, body(b)?.reason).await
}

/// `POST /local/v1/signers/{participant}/resume`: as `halt_signer`, resuming.
async fn resume_signer(
    State(s): State<Arc<Stack>>,
    h: HeaderMap,
    Path(participant): Path<String>,
    b: Result<Json<Reason>, axum::extract::rejection::JsonRejection>,
) -> Result<Json<oic_service_api::SignerStatus>, HttpError> {
    domain_halt(s, &h, participant, false, body(b)?.reason).await
}

async fn domain_halt(s: Arc<Stack>, h: &HeaderMap, participant: String, halted: bool, reason: String) -> Result<Json<oic_service_api::SignerStatus>, HttpError> {
    if oic_canonical_encoding::sha256(bearer(h)?.as_bytes()) != s.operator_hash {
        return Err(HttpError(StatusCode::FORBIDDEN, OicError::scope("the signer's domain operator credential is required")));
    }
    let participant = ParticipantId::new(participant).ok_or_else(|| OicError::invalid_request("participant id"))?;
    let status = tokio::task::spawn_blocking(move || s.local_signers.set_halt(&participant, halted, "local-operator", &reason, s.api.clock.now()))
        .await
        .map_err(io)??;
    Ok(Json(status))
}

// ---------------------------------------------------------------------------
// DEVELOPMENT-ONLY governance helpers. Each route authenticates an API
// bearer, signs exactly the object it submits with the install's development
// admin or freeze-responder key (dev_admin.rs), and then calls the same
// oic-service-api method the public /v1 route uses, so every scope, quorum,
// and delay check still applies. None accepts a caller-chosen hash.
// ---------------------------------------------------------------------------

/// Run `f` with the authenticated principal and the development keys on a
/// blocking thread. 401 without a valid bearer; 409 `CONFLICT` when the
/// install predates the development keys.
async fn governed<T: serde::Serialize + Send + 'static>(
    s: Arc<Stack>,
    h: &HeaderMap,
    f: impl FnOnce(&Stack, &ApiCredential, &dev_admin::DevelopmentAdminKeys) -> OicResult<T> + Send + 'static,
) -> Result<Json<T>, HttpError> {
    let p = s.api.authenticate(bearer(h)?).map_err(|e| HttpError(StatusCode::UNAUTHORIZED, e))?;
    let out = tokio::task::spawn_blocking(move || {
        let keys = s.dev_admin.as_ref().ok_or_else(|| {
            OicError::new(ErrorCode::Conflict, "this install has no development admin keys; bootstrap a new install to use local governance helpers")
        })?;
        f(&s, &p, keys)
    })
    .await
    .map_err(io)??;
    Ok(Json(out))
}

fn body<T: serde::de::DeserializeOwned>(b: Result<Json<T>, axum::extract::rejection::JsonRejection>) -> Result<T, HttpError> {
    b.map(|Json(v)| v).map_err(|e| OicError::invalid_request(format!("invalid JSON body: {e}")).into())
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ApproveAs {
    credential_id: CredentialId,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Reason {
    reason: String,
}
/// The freeze a lift was approved for: its ordered commit point.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct LiftOf {
    at_commit_sequence: u64,
}

/// Run `f` with the authenticated principal on a blocking thread.
async fn as_principal<T: serde::Serialize + Send + 'static>(
    s: Arc<Stack>,
    h: &HeaderMap,
    f: impl FnOnce(&Stack, &ApiCredential) -> OicResult<T> + Send + 'static,
) -> Result<Json<T>, HttpError> {
    let p = s.api.authenticate(bearer(h)?).map_err(|e| HttpError(StatusCode::UNAUTHORIZED, e))?;
    Ok(Json(tokio::task::spawn_blocking(move || f(&s, &p)).await.map_err(io)??))
}

/// `GET /local/v1/admin-people` (read on every vault): whether people sign
/// administrative changes, and who the administrators are.
async fn admin_people(State(s): State<Arc<Stack>>, h: HeaderMap) -> Result<Json<Value>, HttpError> {
    as_principal(s, &h, |s, p| {
        let roster = s.api.admin_roster(p)?.current;
        Ok(json!({"server_signs": s.server_signs()?, "admin_quorum": roster.admin_quorum, "admin_keys": roster.admin_keys}))
    })
    .await
}

/// `POST /local/v1/admin-people` (administer on every vault): see `admin_people.rs`.
async fn set_admin_people(
    State(s): State<Arc<Stack>>,
    h: HeaderMap,
    b: Result<Json<crate::admin_people::People>, axum::extract::rejection::JsonRejection>,
) -> Result<Json<Vec<Value>>, HttpError> {
    let people = body(b)?;
    as_principal(s, &h, move |s, p| {
        s.set_admin_people(p, people)?;
        // The signers learn a new roster before anyone is asked to sign
        // under it, and the next step follows at once.
        s.sync_signer_trust()?;
        s.sync_admin_people()?;
        s.admin_changes(p)
    })
    .await
}

/// `GET /local/v1/admin-changes` (read on every vault).
async fn admin_changes(State(s): State<Arc<Stack>>, h: HeaderMap) -> Result<Json<Vec<Value>>, HttpError> {
    as_principal(s, &h, |s, p| s.admin_changes(p)).await
}

/// `GET /local/v1/admin-changes/{id}` (read on every vault).
async fn admin_change(State(s): State<Arc<Stack>>, h: HeaderMap, Path(id): Path<String>) -> Result<Json<Value>, HttpError> {
    as_principal(s, &h, move |s, p| s.admin_change(p, &id)).await
}

/// `POST /local/v1/admin-changes/{id}/signatures` (administer on every
/// vault): one administrator's `CredentialSignature`.
async fn sign_admin_change(
    State(s): State<Arc<Stack>>,
    h: HeaderMap,
    Path(id): Path<String>,
    b: Result<Json<CredentialSignature>, axum::extract::rejection::JsonRejection>,
) -> Result<Json<Value>, HttpError> {
    let signature = body(b)?;
    as_principal(s, &h, move |s, p| s.sign_admin_change(p, &id, signature)).await
}

/// `POST /local/v1/vaults` (administer on every vault): provision the
/// caller's credential for the new vault id, then create it with
/// `POST /v1/vaults` semantics.
async fn create_vault(
    State(s): State<Arc<Stack>>,
    h: HeaderMap,
    b: Result<Json<Vault>, axum::extract::rejection::JsonRejection>,
) -> Result<Json<Vault>, HttpError> {
    let vault = body(b)?;
    governed(s, &h, move |s, p, _| {
        s.api.authorize_institution(p, Scope::Administer)?;
        s.api.provision_vault(&p.credential_id, &vault.vault_id)?;
        s.api.create_vault(p, vault)
    })
    .await
}

/// `POST /local/v1/configuration-proposals/{id}/approve` with
/// `{"credential_id":"local-admin-1"}`: that development admin signs the
/// proposal's `signed_hash` and the signature goes through
/// `POST /v1/configuration-proposals/{id}/approvals` semantics.
async fn approve_proposal(
    State(s): State<Arc<Stack>>,
    h: HeaderMap,
    Path(id): Path<String>,
    b: Result<Json<ApproveAs>, axum::extract::rejection::JsonRejection>,
) -> Result<Json<oic_service_api::ConfigurationProposal>, HttpError> {
    let who = body(b)?;
    governed(s, &h, move |s, p, keys| {
        let proposal = s.api.configuration_proposal(p, &id)?;
        if matches!(proposal.change, oic_service_api::ConfigurationChange::Reanchor { .. }) {
            return Err(OicError::invalid_request("approve a re-anchor through /local/v1/reanchors/{id}/approve, typing its reason and amounts"));
        }
        if !s.server_signs()? {
            return Err(OicError::new(ErrorCode::Conflict, "people hold the administrator keys: sign this change on the approver page"));
        }
        let signature = keys.admin_sign(&who.credential_id, &proposal.signed_hash)?;
        s.api.approve_configuration(p, &id, signature)
    })
    .await
}

/// Which side of a difference is larger, as the operator was shown it.
#[derive(Clone, Copy, serde::Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
enum ChainHas {
    More,
    Less,
}

/// An amount the operator typed, for one wallet and asset.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Difference {
    chain_wallet_id: ChainWalletId,
    asset_id: AssetId,
    chain_has: ChainHas,
    amount: Amount,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ApproveReanchor {
    reason: String,
    /// Every row whose chain and journal balances differ.
    differences: Vec<Difference>,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Correct {
    reason: String,
    chain_has: ChainHas,
    amount: Amount,
}

/// `POST /local/v1/reanchors/{id}/approve`: sign a re-anchor proposal with
/// the development administrators, only when the operator typed back its
/// reason and every difference it leaves (administer on every vault).
async fn approve_reanchor(
    State(s): State<Arc<Stack>>,
    h: HeaderMap,
    Path(id): Path<String>,
    b: Result<Json<ApproveReanchor>, axum::extract::rejection::JsonRejection>,
) -> Result<Json<oic_service_api::ConfigurationProposal>, HttpError> {
    let typed = body(b)?;
    governed(s, &h, move |s, p, keys| {
        let mut proposal = s.api.configuration_proposal(p, &id)?;
        let oic_service_api::ConfigurationChange::Reanchor { reanchor } = &proposal.change else {
            return Err(OicError::invalid_request("not a re-anchor proposal"));
        };
        let expected: std::collections::BTreeSet<_> = reanchor
            .balances
            .iter()
            .filter(|b| b.chain_balance != b.journal_balance)
            .map(|b| {
                let side = if b.chain_balance > b.journal_balance { ChainHas::More } else { ChainHas::Less };
                (b.chain_wallet_id.clone(), b.asset_id.clone(), side, b.chain_balance.0.abs_diff(b.journal_balance.0))
            })
            .collect();
        let given = typed.differences.into_iter().map(|d| (d.chain_wallet_id, d.asset_id, d.chain_has, d.amount.0)).collect();
        if typed.reason != reanchor.reason || expected != given {
            return Err(OicError::invalid_request("the typed reason or amounts do not match the proposal; nothing was signed"));
        }
        // The people read the same reason and amounts where they sign.
        if !s.server_signs()? {
            return Ok(proposal);
        }
        let roster = s.api.coordinator.authority().admin_roster()?;
        for signature in keys.roster_sign(&roster, &proposal.signed_hash)? {
            if proposal.state != oic_service_api::ProposalState::PendingApprovals {
                break;
            }
            proposal = s.api.approve_configuration(p, &id, signature)?;
        }
        // Quorum already collected but the endpoint failed: try again.
        if proposal.state == oic_service_api::ProposalState::PendingApprovals {
            proposal = s.api.activate_configuration(p, &id)?;
        }
        Ok(proposal)
    })
    .await
}

/// `POST /local/v1/cases/{id}/correct`: returns the journal entry id, or the
/// request to sign once people hold the administrator keys. Sign the journal correction for an
/// open difference case with the development administrators, only when the
/// operator typed its exact amount (administer on the vault). The
/// reconciler checks the quorum, case and checkpoint as for any correction.
async fn correct_case(
    State(s): State<Arc<Stack>>,
    h: HeaderMap,
    Path(id): Path<String>,
    b: Result<Json<Correct>, axum::extract::rejection::JsonRejection>,
) -> Result<Json<Value>, HttpError> {
    let typed = body(b)?;
    governed(s, &h, move |s, p, keys| {
        s.api.authorize(p, &vault_id(), oic_service_api::Scope::Administer)?;
        let export = s.api.reconciler.export()?;
        let missing = || OicError::new(ErrorCode::NotFound, "no difference case with this id");
        let case = export.cases.get(&CaseId::unchecked(id)).ok_or_else(missing)?;
        let (Some(checkpoint_id), Some(wallet), Some(asset)) = (&case.checkpoint_id, &case.chain_wallet_id, &case.asset_id) else {
            return Err(missing());
        };
        let balance = export
            .checkpoints
            .iter()
            .find(|c| &c.body.checkpoint_id == checkpoint_id)
            .and_then(|c| c.body.balances.iter().find(|b| &b.chain_wallet_id == wallet && &b.asset_id == asset))
            .ok_or_else(missing)?;
        let (negative, difference) = balance.difference();
        let side = if negative { ChainHas::Less } else { ChainHas::More };
        if typed.amount != difference || typed.chain_has != side {
            return Err(OicError::invalid_request("the typed amount or direction is not this case's difference; nothing was signed"));
        }
        let config = s.api.coordinator.authority().config().clone();
        let correction = oic_service_reconciler::JournalCorrection {
            institution_id: config.institution_id,
            environment_id: config.environment_id,
            case_id: case.case_id.clone(),
            checkpoint_id: checkpoint_id.clone(),
            chain_wallet_id: wallet.clone(),
            asset_id: asset.clone(),
            side: if negative { EntrySide::Debit } else { EntrySide::Credit },
            amount: difference,
            reason: typed.reason,
        };
        if !s.server_signs()? {
            return serde_json::to_value(s.request_signatures(crate::admin_people::Act::Correction { correction })?).map_err(io);
        }
        let roster = s.api.coordinator.authority().admin_roster()?;
        let signatures = keys.roster_sign(&roster, &correction.hash()?)?;
        let entry = s.api.reconciler.resolve_difference(&correction, &signatures, s.api.coordinator.authority(), s.api.clock.now())?;
        serde_json::to_value(entry).map_err(io)
    })
    .await
}

fn freeze_with(s: &Stack, p: &ApiCredential, keys: &dev_admin::DevelopmentAdminKeys, scope: FreezeScope, reason: String) -> OicResult<oic_service_api::FreezeReceipt> {
    let (by, _) = keys.responder();
    let (_, signature) = keys.responder_sign(&s.api.freeze_proposal(scope.clone(), &by, &reason).hash()?);
    let request = oic_service_api::FreezeRequest { by, reason, signature };
    match scope {
        FreezeScope::Vault { vault_id } => s.api.freeze_vault(p, &vault_id, request),
        FreezeScope::Global => s.api.halt(p, request),
    }
}

/// Sign and apply the lift of exactly the freeze committed at `approved`.
/// A freeze renewed since the approval has another commit point and is
/// refused, so approvals for an older freeze never lift a newer one. Returns
/// the commit sequence, or the request to sign once people hold the keys.
fn unfreeze_with(s: &Stack, p: &ApiCredential, keys: &dev_admin::DevelopmentAdminKeys, scope: FreezeScope, approved: u64) -> OicResult<Value> {
    let authority = s.api.coordinator.authority();
    let record = authority.freeze_record(&scope)?.ok_or_else(|| OicError::new(ErrorCode::NotFound, "scope is not frozen"))?;
    if record.at_commit_sequence != approved {
        return Err(OicError::new(
            ErrorCode::Conflict,
            format!("the freeze in force was committed at {}, not at the approved {approved}", record.at_commit_sequence),
        ));
    }
    let proposal = oic_authorization_state::UnfreezeProposal::new(inst(), s.provisioned.environment_id.clone(), scope.clone(), record.at_commit_sequence);
    if !s.server_signs()? {
        let vaults = if let FreezeScope::Vault { vault_id } = &scope { s.api.authorize(p, vault_id, Scope::Administer) } else { s.api.authorize_institution(p, Scope::Administer) };
        vaults?;
        return serde_json::to_value(s.request_signatures(crate::admin_people::Act::Unfreeze { proposal })?).map_err(io);
    }
    let roster = s.api.coordinator.authority().admin_roster()?;
    Ok(s.api.unfreeze(p, scope, keys.roster_sign(&roster, &proposal.hash()?)?)?.into())
}

/// `POST /local/v1/vaults/{id}/freeze` with `{"reason":...}` (recover on the vault).
async fn freeze_vault(
    State(s): State<Arc<Stack>>,
    h: HeaderMap,
    Path(id): Path<String>,
    b: Result<Json<Reason>, axum::extract::rejection::JsonRejection>,
) -> Result<Json<oic_service_api::FreezeReceipt>, HttpError> {
    let Reason { reason } = body(b)?;
    governed(s, &h, move |s, p, keys| freeze_with(s, p, keys, FreezeScope::Vault { vault_id: VaultId::unchecked(id) }, reason)).await
}

/// `POST /local/v1/halt` with `{"reason":...}` (recover on every vault): global freeze.
async fn halt(
    State(s): State<Arc<Stack>>,
    h: HeaderMap,
    b: Result<Json<Reason>, axum::extract::rejection::JsonRejection>,
) -> Result<Json<oic_service_api::FreezeReceipt>, HttpError> {
    let Reason { reason } = body(b)?;
    governed(s, &h, move |s, p, keys| freeze_with(s, p, keys, FreezeScope::Global, reason)).await
}

/// `POST /local/v1/vaults/{id}/unfreeze` with `{"at_commit_sequence":n}`
/// (administer on the vault): the development admin quorum signs the
/// `UnfreezeProposal` of the freeze committed at `n`, and nothing else.
async fn unfreeze_vault(
    State(s): State<Arc<Stack>>,
    h: HeaderMap,
    Path(id): Path<String>,
    b: Result<Json<LiftOf>, axum::extract::rejection::JsonRejection>,
) -> Result<Json<Value>, HttpError> {
    let LiftOf { at_commit_sequence } = body(b)?;
    governed(s, &h, move |s, p, keys| unfreeze_with(s, p, keys, FreezeScope::Vault { vault_id: VaultId::unchecked(id) }, at_commit_sequence)).await
}

/// `POST /local/v1/halt/lift` with `{"at_commit_sequence":n}` (administer on every vault).
async fn lift_halt(
    State(s): State<Arc<Stack>>,
    h: HeaderMap,
    b: Result<Json<LiftOf>, axum::extract::rejection::JsonRejection>,
) -> Result<Json<Value>, HttpError> {
    let LiftOf { at_commit_sequence } = body(b)?;
    governed(s, &h, move |s, p, keys| unfreeze_with(s, p, keys, FreezeScope::Global, at_commit_sequence)).await
}
