//! The browser approver's origin: a second loopback listener, separate from
//! the console's origin, that serves the `oic-approval-web` bundle and
//! forwards a fixed set of custody calls with the installation's bearers. Not audited; never use with real funds.
//!
//! How to use it: build the bundle with
//! `scripts/local-stack/build-approval-web.sh DIR`, then start the stack with
//! `--approver-listen 127.0.0.1:8788 --approver-web DIR`. The console links
//! to `http://127.0.0.1:8788/#intent=ID`. The page:
//! - loads `/install/trust.json` (the installation's trust roots) and
//!   `/install/key.json` (the encrypted approver key; it is decrypted only
//!   in the page, with the passphrase typed there);
//! - reads `/api/intents/{id}/preview` and posts the signed grant to
//!   `/api/intents/{id}/approvals`, which this listener forwards to the
//!   stack's `/v1/intents/{id}/...` with the approval bearer;
//! - reads `/api/approval-credentials`, the enrolled passkeys, so the
//!   browser can ask for the right one;
//! - for `#change=ID`, an administrator's signature: reads
//!   `/api/admin/roster` and `/api/admin/changes/{id}`, and posts the
//!   signature to `/api/admin/changes/{id}/signatures`. These use the
//!   administrator bearer, which cannot sign anything itself, and answer 404
//!   on an installation without one.
//!
//! Every reply carries a strict Content-Security-Policy (own scripts and
//! wasm only, no frames, no third-party connections) and
//! `Cross-Origin-Resource-Policy: same-origin`, so a console page cannot
//! read the key file, the trust roots or a package. Every request must name
//! this listener in `Host` (`127.0.0.1:PORT`, `localhost:PORT`, or the
//! `--approver-public-origin` host), which refuses DNS rebinding, and a
//! POST must carry one of those origins in `Origin`.
//!
//! Limit: in this development setup the stack's own installation serves the
//! trust roots. A production approver pins them out of band.
//!
//! Verify: cargo test -p oic-service-local-stack --test approver_origin.
use axum::{
    body::Bytes,
    extract::{Path, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Router,
};
use std::path::PathBuf;
use std::sync::Arc;

/// Content-Security-Policy of every approver reply.
pub const CSP: &str = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; font-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/// Where the approver origin reads its files and forwards its calls.
pub struct ApproverOrigin {
    /// The built bundle (index.html, app.js, style.css, fonts/, pkg/).
    pub web: PathBuf,
    /// The installation directory holding `handoff/` and `independent/`.
    pub install: PathBuf,
    /// The custody API, such as `http://127.0.0.1:8787`.
    pub stack: String,
    /// This listener's own origin, such as `http://127.0.0.1:8788`.
    pub origin: String,
    /// Another origin that reaches this listener through a forwarding
    /// proxy, such as an Amp portal or a Codespaces forwarded port.
    pub public_origin: Option<String>,
}

struct Shared {
    o: ApproverOrigin,
    /// Origins whose host may appear in `Host` and that may POST.
    origins: Vec<String>,
    bearer: String,
    /// Bearer of `handoff/administrator.json`, when the install has one.
    administrator: Option<String>,
    http: reqwest::Client,
}

const FILES: &[(&str, &str, &str)] = &[
    ("/", "index.html", "text/html; charset=utf-8"),
    ("/app.js", "app.js", "text/javascript; charset=utf-8"),
    ("/style.css", "style.css", "text/css; charset=utf-8"),
    ("/fonts/geist.woff2", "fonts/geist.woff2", "font/woff2"),
    ("/fonts/geist-mono.woff2", "fonts/geist-mono.woff2", "font/woff2"),
    ("/pkg/oic_approval_web.js", "pkg/oic_approval_web.js", "text/javascript; charset=utf-8"),
    ("/pkg/oic_approval_web_bg.wasm", "pkg/oic_approval_web_bg.wasm", "application/wasm"),
];

/// Build the approver router. Reads the approval bearer from
/// `install/handoff/approval.json` once; fails if it is missing.
pub fn router(o: ApproverOrigin) -> Result<Router, Box<dyn std::error::Error + Send + Sync>> {
    let approval: serde_json::Value =
        serde_json::from_slice(&std::fs::read(o.install.join("handoff/approval.json"))?)?;
    let bearer = approval["token"].as_str().ok_or("approval.json has no token")?.to_string();
    let administrator = match std::fs::read(o.install.join("handoff/administrator.json")) {
        Ok(file) => {
            let file: serde_json::Value = serde_json::from_slice(&file)?;
            Some(file["token"].as_str().ok_or("administrator.json has no token")?.to_string())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };
    let port = o.origin.rsplit(':').next().unwrap_or_default().to_string();
    let mut origins = vec![o.origin.clone(), format!("http://localhost:{port}"), format!("http://127.0.0.1:{port}")];
    origins.extend(o.public_origin.iter().map(|p| p.trim_end_matches('/').to_string()));
    let shared = Arc::new(Shared { o, origins, bearer, administrator, http: reqwest::Client::new() });
    let mut r = Router::new();
    for (route, file, mime) in FILES {
        let (file, mime) = (*file, *mime);
        r = r.route(route, get(move |State(s): State<Arc<Shared>>| async move { serve(s.o.web.join(file), mime).await }));
    }
    Ok(r.route("/install/trust.json", get(trust))
        .route("/install/key.json", get(|State(s): State<Arc<Shared>>| async move { serve(s.o.install.join("independent/approver.json"), "application/json").await }))
        .route("/api/approval-credentials", get(|State(s): State<Arc<Shared>>| async move { forward(&s, s.http.get(format!("{}/v1/approval-credentials", s.o.stack))).await }))
        .route("/api/admin/roster", get(|State(s): State<Arc<Shared>>| async move { administer(&s, s.http.get(format!("{}/local/v1/admin-people", s.o.stack))).await }))
        .route("/api/admin/changes", get(|State(s): State<Arc<Shared>>| async move { administer(&s, s.http.get(format!("{}/local/v1/admin-changes", s.o.stack))).await }))
        .route("/api/admin/changes/{id}", get(change))
        .route("/api/admin/changes/{id}/signatures", post(sign_change))
        .route("/api/intents/{id}/preview", get(preview))
        .route("/api/intents/{id}/approvals", post(approve))
        .fallback(|| async { plain(StatusCode::NOT_FOUND, "Not found") })
        .layer(axum::middleware::from_fn_with_state(shared.clone(), known_host))
        .layer(axum::middleware::map_response(harden))
        .with_state(shared))
}

/// Refuse a request whose `Host` is not one of this listener's origins: a
/// page on another name that rebinds to 127.0.0.1 gets nothing.
async fn known_host(State(s): State<Arc<Shared>>, req: axum::extract::Request, next: axum::middleware::Next) -> Response {
    let host = req.headers().get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or_default();
    if s.origins.iter().any(|o| o.split_once("://").map(|(_, h)| h) == Some(host)) {
        next.run(req).await
    } else {
        plain(StatusCode::MISDIRECTED_REQUEST, "Unknown Host: open the approver at http://127.0.0.1:8788/ or its configured public origin")
    }
}

async fn harden(mut r: Response) -> Response {
    let h = r.headers_mut();
    for (k, v) in [
        ("content-security-policy", CSP),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "no-referrer"),
        ("cache-control", "no-store"),
        ("cross-origin-opener-policy", "same-origin"),
        ("cross-origin-resource-policy", "same-origin"),
        ("x-frame-options", "DENY"),
    ] {
        h.insert(k, HeaderValue::from_static(v));
    }
    r
}

fn plain(status: StatusCode, msg: &str) -> Response {
    (status, [(header::CONTENT_TYPE, "text/plain; charset=utf-8")], msg.to_string()).into_response()
}

async fn serve(path: PathBuf, mime: &'static str) -> Response {
    match tokio::fs::read(&path).await {
        Ok(bytes) => ([(header::CONTENT_TYPE, mime)], bytes).into_response(),
        Err(_) => plain(StatusCode::NOT_FOUND, "Not built: run scripts/local-stack/build-approval-web.sh"),
    }
}

/// Refuse an ID that is not 1-100 characters of `[A-Za-z0-9._:-]`.
fn bad_id(id: &str) -> Option<Response> {
    let ok = !id.is_empty() && id.len() <= 100 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b));
    (!ok).then(|| plain(StatusCode::BAD_REQUEST, "Invalid ID"))
}

async fn forward(s: &Shared, req: reqwest::RequestBuilder) -> Response {
    forward_as(&s.bearer, req).await
}

async fn administer(s: &Shared, req: reqwest::RequestBuilder) -> Response {
    match &s.administrator {
        Some(bearer) => forward_as(bearer, req).await,
        None => plain(StatusCode::NOT_FOUND, "This installation has no administrator credential"),
    }
}

async fn forward_as(bearer: &str, req: reqwest::RequestBuilder) -> Response {
    match req.bearer_auth(bearer).send().await {
        Ok(r) => {
            let status = StatusCode::from_u16(r.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
            match r.bytes().await {
                Ok(b) => (status, [(header::CONTENT_TYPE, "application/json")], b).into_response(),
                Err(_) => plain(StatusCode::BAD_GATEWAY, "Custody API reply was cut off; reload the intent before retrying"),
            }
        }
        Err(_) => plain(StatusCode::BAD_GATEWAY, "Custody API unreachable; is oic-local-stack running?"),
    }
}

async fn preview(State(s): State<Arc<Shared>>, Path(id): Path<String>) -> Response {
    if let Some(r) = bad_id(&id) {
        return r;
    }
    forward(&s, s.http.get(format!("{}/v1/intents/{id}/preview", s.o.stack))).await
}

/// The installation's trust roots, with the administrators in force: once
/// people take over, the ones bootstrap wrote no longer sign anything.
async fn trust(State(s): State<Arc<Shared>>) -> Response {
    let path = s.o.install.join("handoff/trust.json");
    let Some(bearer) = &s.administrator else {
        return serve(path, "application/json").await;
    };
    let roots = async {
        let mut roots: serde_json::Value = serde_json::from_slice(&tokio::fs::read(&path).await?)?;
        let reply = s.http.get(format!("{}/v1/admin-roster", s.o.stack)).bearer_auth(bearer).send().await?.error_for_status()?;
        let status: oic_service_api::AdminRosterStatus = serde_json::from_slice(&reply.bytes().await?)?;
        let keys = status.current.admin_keys.iter().map(|(id, key)| {
            let mut entry = serde_json::json!({"credential_id": id, "public_key_hex": key.public_key_hex()});
            if let oic_policy_kernel::AdminKey::Passkey(key) = key {
                entry["passkey"] = serde_json::json!(key);
            }
            entry
        });
        roots["admin_keys"] = keys.collect();
        roots["admin_quorum"] = status.current.admin_quorum.into();
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(roots)
    };
    match roots.await {
        Ok(roots) => axum::Json(roots).into_response(),
        Err(_) => plain(StatusCode::BAD_GATEWAY, "Custody API unreachable; is oic-local-stack running?"),
    }
}

async fn change(State(s): State<Arc<Shared>>, Path(id): Path<String>) -> Response {
    if let Some(r) = bad_id(&id) {
        return r;
    }
    administer(&s, s.http.get(format!("{}/local/v1/admin-changes/{id}", s.o.stack))).await
}

/// Refuse a post that did not come from this page or is oversized.
fn refuse_post(s: &Shared, id: &str, h: &HeaderMap, body: &Bytes) -> Option<Response> {
    if let Some(r) = bad_id(id) {
        return Some(r);
    }
    if !h.get(header::ORIGIN).and_then(|v| v.to_str().ok()).is_some_and(|o| s.origins.iter().any(|a| a == o)) {
        return Some(plain(StatusCode::FORBIDDEN, "Approvals are accepted only from the approver page itself"));
    }
    (body.len() > 64 * 1024).then(|| plain(StatusCode::PAYLOAD_TOO_LARGE, "Signature too large"))
}

async fn sign_change(State(s): State<Arc<Shared>>, Path(id): Path<String>, h: HeaderMap, body: Bytes) -> Response {
    if let Some(r) = refuse_post(&s, &id, &h, &body) {
        return r;
    }
    let req = s.http.post(format!("{}/local/v1/admin-changes/{id}/signatures", s.o.stack)).header("content-type", "application/json").body(body);
    administer(&s, req).await
}

async fn approve(State(s): State<Arc<Shared>>, Path(id): Path<String>, h: HeaderMap, body: Bytes) -> Response {
    if let Some(r) = refuse_post(&s, &id, &h, &body) {
        return r;
    }
    let req = s.http.post(format!("{}/v1/intents/{id}/approvals", s.o.stack)).header("content-type", "application/json").body(body);
    forward(&s, req).await
}
