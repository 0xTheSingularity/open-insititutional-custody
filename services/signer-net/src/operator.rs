//! D1 operator node API (RFC 0003 §13.2): health, metrics, roster view,
//! session status, local emergency halt, journal export, gateway intake, and
//! attestation reads for one node.
//!
//! What it is for: an operator, the RFC 0001 API, or a monitoring system
//! reads a node's state and halts its signer-core without a shell on the
//! host. The D2 approval and finalized-log routes live in [`crate::http`].
//!
//! How to use it:
//!
//! 1. Before handing the transport to [`crate::Bridge::new`], take
//!    `transport.stats_reader()`.
//! 2. Build [`OperatorApi::new`] with that reader, the node's signed
//!    journal, and the SHA-256 of each operator bearer token (32 to 512 ASCII
//!    characters; generate them outside this router).
//! 3. On a signer, add [`OperatorApi::with_signer_core`] (the same
//!    `ipc::Client` the bridge uses). On a gateway, add
//!    [`OperatorApi::with_content`] with its [`ContentStore`] (the same
//!    `Arc` given to [`crate::Bridge::with_content`]). To accept roster
//!    proposals, add [`OperatorApi::with_admins`] with the admin trust the
//!    node validated its roster with.
//! 4. Serve [`OperatorApi::router`] behind operator mTLS, never on the P2P
//!    port. Every route needs `Authorization: Bearer <token>`; anything else
//!    is 401. A route whose backing piece is not configured answers 404.
//!
//! Routes:
//!
//! | Route | Answer |
//! |---|---|
//! | `GET /v1/node/health` | [`Health`] as JSON |
//! | `GET /v1/node/metrics` | Prometheus text: Commonware registry, transport counters, core and gateway counters |
//! | `GET /v1/node/roster` | active signed roster, its hash, converged and blocked peers |
//! | `POST /v1/node/roster/proposals` | body: next `RosterBody` JSON; 200 `{"roster_hash", "body"}` for the admins to sign; a refusal by [`oic_membership::validate_roster_proposal`] is 400 (malformed, epoch, links, fencing) or 403 (scope) |
//! | `GET /v1/node/sessions/{signer_session_id}` | `oic_service_signer_core::SessionSummary`, 404 if the core holds no such session |
//! | `POST /v1/node/halt` | body: `SignedHalt` JSON; 200 `{"halted": bool}` once durable |
//! | `GET /v1/node/audit/export?after={sequence}&limit={n}` | signed checkpoint plus up to `n` (≤ 256) journal events after `sequence` |
//! | `POST /v1/node/requests` | body: [`IntakeRequest`]; 201 with the [`crate::content::IntakeReceipt`] |
//! | `GET /v1/node/requests/{candidate_hash}/attestations` | stored attestations for that candidate |
//!
//! Errors are `{code, message}` JSON with no Class C or S content. The test
//! `services/signer-net/tests/operator.rs` exercises every route.

use crate::content::{ContentStore, IntakeRequest};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use oic_audit::AuditLog;
use oic_canonical_encoding::sha256;
use oic_domain_types::*;
use oic_membership::{AdminTrust, RosterBody, roster_hash, validate_roster_proposal};
use oic_node::{StatsReader, TransportStats};
use oic_service_signer_core::{CoreStatus, SignedHalt, ipc};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, sync::Arc};

const MAX_EXPORT: usize = 256;

/// `GET /v1/node/health` body.
#[derive(Clone, Debug, Serialize)]
pub struct Health {
    /// This node's roster id.
    pub node_id: NodeId,
    /// The active roster epoch.
    pub roster_epoch: u64,
    /// Hash of the active roster body.
    pub roster_hash: Hash32,
    /// Transport counters from the stats reader.
    pub transport: TransportStats,
    /// Present on a signer: what its signer-core reports, including `halted`.
    pub signer_core: Option<CoreStatus>,
    /// Present on a gateway: attestation disagreements since start (N22).
    pub attestation_disagreements: Option<u64>,
    /// `(sequence, event_hash)` of this node's journal head.
    pub journal_head: Option<(u64, Hash32)>,
}

/// See the module documentation.
pub struct OperatorApi {
    stats: StatsReader,
    journal: Arc<dyn AuditLog>,
    tokens: BTreeSet<Hash32>,
    core: Option<ipc::Client>,
    content: Option<Arc<ContentStore>>,
    admins: Option<AdminTrust>,
}

struct ApiError(StatusCode, ErrorCode);

impl From<OicError> for ApiError {
    fn from(error: OicError) -> Self {
        let status = match error.code {
            ErrorCode::NotFound => StatusCode::NOT_FOUND,
            ErrorCode::InvalidSignature | ErrorCode::ScopeMismatch | ErrorCode::PeerNotAdmitted | ErrorCode::PolicyDenied => StatusCode::FORBIDDEN,
            ErrorCode::InvalidRequest | ErrorCode::UnsupportedCapability => StatusCode::BAD_REQUEST,
            ErrorCode::AuthorityUnavailable | ErrorCode::RecoveryRequired => StatusCode::SERVICE_UNAVAILABLE,
            _ => StatusCode::CONFLICT,
        };
        Self(status, error.code)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(OicError::new(self.1, "node operator request refused"))).into_response()
    }
}

fn not_configured() -> ApiError {
    ApiError(StatusCode::NOT_FOUND, ErrorCode::NotFound)
}

impl OperatorApi {
    /// Refuses (`InvalidRequest`) an empty token list or a hash of the empty string.
    pub fn new(stats: StatsReader, journal: Arc<dyn AuditLog>, token_hashes: Vec<Hash32>) -> OicResult<Self> {
        if token_hashes.is_empty() || token_hashes.iter().any(|h| *h == Hash32::ZERO || *h == sha256(b"")) {
            return Err(OicError::invalid_request("operator API needs at least one non-empty token hash"));
        }
        Ok(Self { stats, journal, tokens: token_hashes.into_iter().collect(), core: None, content: None, admins: None })
    }

    /// Serve health, metrics, sessions, and halt from this signer-core.
    pub fn with_signer_core(mut self, core: ipc::Client) -> Self {
        self.core = Some(core);
        self
    }

    /// Serve gateway intake and attestation reads from this store.
    pub fn with_content(mut self, content: Arc<ContentStore>) -> Self {
        self.content = Some(content);
        self
    }

    /// Accept `POST /v1/node/roster/proposals`, checked against this admin
    /// trust and the node's active roster. Without it the route answers 404.
    ///
    /// The route never signs or applies anything: it returns the body's
    /// `roster_hash` for the admin quorum to sign offline, and journals
    /// `roster.proposed` with that hash. The signed roster then goes to the
    /// authority committee for ordering. `services/signer-net/tests/operator.rs`
    /// shows an accepted and a refused proposal.
    pub fn with_admins(mut self, admins: AdminTrust) -> Self {
        self.admins = Some(admins);
        self
    }

    /// The axum router with every operator route and a 1 MiB body limit.
    /// Each route needs `Authorization: Bearer <token>` matching one of the
    /// configured digests.
    pub fn router(self) -> Router {
        Router::new()
            .route("/v1/node/health", get(health))
            .route("/v1/node/metrics", get(metrics))
            .route("/v1/node/roster", get(roster))
            .route("/v1/node/roster/proposals", post(propose_roster))
            .route("/v1/node/sessions/{signer_session_id}", get(session))
            .route("/v1/node/halt", post(halt))
            .route("/v1/node/audit/export", get(export))
            .route("/v1/node/requests", post(intake))
            .route("/v1/node/requests/{candidate_hash}/attestations", get(attestations))
            .layer(DefaultBodyLimit::max(1024 * 1024))
            .with_state(Arc::new(self))
    }

    fn authorize(&self, headers: &HeaderMap) -> Result<(), ApiError> {
        let mut values = headers.get_all(header::AUTHORIZATION).iter();
        let token = values.next().and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer "));
        match token {
            Some(token) if values.next().is_none() && (32..=512).contains(&token.len()) && token.is_ascii() && self.tokens.contains(&sha256(token.as_bytes())) => {
                Ok(())
            }
            _ => Err(ApiError(StatusCode::UNAUTHORIZED, ErrorCode::ScopeMismatch)),
        }
    }

    async fn core_call<T: Send + 'static>(&self, call: impl FnOnce(ipc::Client) -> OicResult<T> + Send + 'static) -> Result<T, ApiError> {
        let core = self.core.clone().ok_or_else(not_configured)?;
        Ok(tokio::task::spawn_blocking(move || call(core)).await.map_err(|_| ApiError(StatusCode::SERVICE_UNAVAILABLE, ErrorCode::AuthorityUnavailable))??)
    }
}

async fn health(State(api): State<Arc<OperatorApi>>, headers: HeaderMap) -> Result<Response, ApiError> {
    api.authorize(&headers)?;
    let signer_core = match api.core {
        Some(_) => Some(api.core_call(|core| core.status()).await?),
        None => None,
    };
    let roster = api.stats.roster();
    Ok(Json(Health {
        node_id: api.stats.node_id().clone(),
        roster_epoch: roster.body.roster_epoch,
        roster_hash: roster_hash(&roster.body)?,
        transport: api.stats.stats(),
        signer_core,
        attestation_disagreements: api.content.as_ref().map(|c| c.attestation_disagreements()),
        journal_head: api.journal.head()?,
    })
    .into_response())
}

async fn metrics(State(api): State<Arc<OperatorApi>>, headers: HeaderMap) -> Result<Response, ApiError> {
    api.authorize(&headers)?;
    let mut text = api.stats.metrics();
    let mut gauge = |name: &str, kind: &str, help: &str, value: u64| {
        text.push_str(&format!("# HELP oic_{name} {help}\n# TYPE oic_{name} {kind}\noic_{name} {value}\n"));
    };
    if api.core.is_some() {
        let status = api.core_call(|core| core.status()).await?;
        gauge("signer_halted", "gauge", "1 while the local emergency halt is in force", status.halted as u64);
        gauge("signer_open_sessions", "gauge", "signing sessions without an outcome", status.open_sessions);
        gauge("signer_sessions_aborted_total", "counter", "signing sessions aborted since start", status.sessions_aborted);
        gauge("signer_opens_rejected_total", "counter", "refused session opens since start", status.opens_rejected);
    }
    if let Some(content) = &api.content {
        gauge("attestation_disagreements_total", "counter", "verifiers disagreeing on identical inputs since start", content.attestation_disagreements());
    }
    Ok(([(header::CONTENT_TYPE, "text/plain; version=0.0.4")], text).into_response())
}

async fn roster(State(api): State<Arc<OperatorApi>>, headers: HeaderMap) -> Result<Response, ApiError> {
    api.authorize(&headers)?;
    let roster = api.stats.roster();
    let stats = api.stats.stats();
    Ok(Json(serde_json::json!({
        "roster_hash": roster_hash(&roster.body)?,
        "roster": roster,
        "converged_peers": stats.converged_peers,
        "blocked_peers": stats.blocked_peers,
    }))
    .into_response())
}

async fn propose_roster(State(api): State<Arc<OperatorApi>>, headers: HeaderMap, body: axum::body::Bytes) -> Result<Response, ApiError> {
    api.authorize(&headers)?;
    let admins = api.admins.as_ref().ok_or_else(not_configured)?;
    let body: RosterBody = serde_json::from_slice(&body).map_err(|_| ApiError(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest))?;
    validate_roster_proposal(&body, admins, api.stats.roster())?;
    let hash = roster_hash(&body)?;
    let commitments = [("roster_hash".to_string(), hash)].into_iter().collect();
    api.journal
        .append(api.stats.node_id().as_str(), "roster.proposed", commitments, Epoch(body.roster_epoch), "unsigned roster proposal validated")
        .map_err(|_| ApiError(StatusCode::SERVICE_UNAVAILABLE, ErrorCode::RecoveryRequired))?;
    Ok(Json(serde_json::json!({ "roster_hash": hash, "body": body })).into_response())
}

async fn session(State(api): State<Arc<OperatorApi>>, headers: HeaderMap, Path(id): Path<String>) -> Result<Response, ApiError> {
    api.authorize(&headers)?;
    let id = SigningSessionId::new(id).ok_or(ApiError(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest))?;
    let summary = api.core_call(move |core| core.session(&id)).await?.ok_or_else(not_configured)?;
    Ok(Json(summary).into_response())
}

async fn halt(State(api): State<Arc<OperatorApi>>, headers: HeaderMap, body: axum::body::Bytes) -> Result<Response, ApiError> {
    api.authorize(&headers)?;
    if api.core.is_none() {
        return Err(not_configured());
    }
    let command: SignedHalt = serde_json::from_slice(&body).map_err(|_| ApiError(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest))?;
    let halted = command.body.halted;
    api.core_call(move |core| core.halt(command)).await?;
    Ok(Json(serde_json::json!({ "halted": halted })).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExportQuery {
    #[serde(default)]
    after: u64,
    limit: Option<usize>,
}

async fn export(
    State(api): State<Arc<OperatorApi>>,
    headers: HeaderMap,
    query: Result<Query<ExportQuery>, axum::extract::rejection::QueryRejection>,
) -> Result<Response, ApiError> {
    api.authorize(&headers)?;
    let Query(query) = query.map_err(|_| ApiError(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest))?;
    let limit = query.limit.unwrap_or(MAX_EXPORT).min(MAX_EXPORT);
    let checkpoint = api.journal.checkpoint()?;
    let events = api.journal.events_since(query.after, limit)?;
    Ok(Json(serde_json::json!({ "checkpoint": checkpoint, "events": events })).into_response())
}

async fn intake(State(api): State<Arc<OperatorApi>>, headers: HeaderMap, body: axum::body::Bytes) -> Result<Response, ApiError> {
    api.authorize(&headers)?;
    let content = api.content.clone().ok_or_else(not_configured)?;
    let request: IntakeRequest = serde_json::from_slice(&body).map_err(|_| ApiError(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest))?;
    let receipt = tokio::task::spawn_blocking(move || content.put_request(&request))
        .await
        .map_err(|_| ApiError(StatusCode::SERVICE_UNAVAILABLE, ErrorCode::AuthorityUnavailable))??;
    Ok((StatusCode::CREATED, Json(receipt)).into_response())
}

async fn attestations(State(api): State<Arc<OperatorApi>>, headers: HeaderMap, Path(hash): Path<String>) -> Result<Response, ApiError> {
    api.authorize(&headers)?;
    let content = api.content.clone().ok_or_else(not_configured)?;
    let hash = Hash32::from_hex(&hash).ok_or(ApiError(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest))?;
    if content.candidate(hash)?.is_none() {
        return Err(not_configured());
    }
    Ok(Json(content.attestations(hash)?).into_response())
}
