//! The browser approver's origin: a second loopback listener, separate from
//! the console's origin, that serves the `oic-approval-web` bundle and
//! forwards exactly two custody calls with the installation's approval
//! bearer. Not audited; never use with real funds.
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
//!   stack's `/v1/intents/{id}/...` with the approval bearer.
//!
//! Every reply carries a strict Content-Security-Policy (own scripts and
//! wasm only, no frames, no third-party connections) and
//! `Cross-Origin-Resource-Policy: same-origin`, so a console page cannot
//! read the key file, the trust roots or a package. A POST must carry this
//! listener's own `Origin`.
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
pub const CSP: &str = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/// Where the approver origin reads its files and forwards its calls.
pub struct ApproverOrigin {
    /// The built bundle (index.html, app.js, style.css, pkg/).
    pub web: PathBuf,
    /// The installation directory holding `handoff/` and `independent/`.
    pub install: PathBuf,
    /// The custody API, such as `http://127.0.0.1:8787`.
    pub stack: String,
    /// This listener's own origin, such as `http://127.0.0.1:8788`.
    pub origin: String,
}

struct Shared {
    o: ApproverOrigin,
    bearer: String,
    http: reqwest::Client,
}

const FILES: &[(&str, &str, &str)] = &[
    ("/", "index.html", "text/html; charset=utf-8"),
    ("/app.js", "app.js", "text/javascript; charset=utf-8"),
    ("/style.css", "style.css", "text/css; charset=utf-8"),
    ("/pkg/oic_approval_web.js", "pkg/oic_approval_web.js", "text/javascript; charset=utf-8"),
    ("/pkg/oic_approval_web_bg.wasm", "pkg/oic_approval_web_bg.wasm", "application/wasm"),
];

/// Build the approver router. Reads the approval bearer from
/// `install/handoff/approval.json` once; fails if it is missing.
pub fn router(o: ApproverOrigin) -> Result<Router, Box<dyn std::error::Error + Send + Sync>> {
    let approval: serde_json::Value =
        serde_json::from_slice(&std::fs::read(o.install.join("handoff/approval.json"))?)?;
    let bearer = approval["token"].as_str().ok_or("approval.json has no token")?.to_string();
    let shared = Arc::new(Shared { o, bearer, http: reqwest::Client::new() });
    let mut r = Router::new();
    for (route, file, mime) in FILES {
        let (file, mime) = (*file, *mime);
        r = r.route(route, get(move |State(s): State<Arc<Shared>>| async move { serve(s.o.web.join(file), mime).await }));
    }
    Ok(r.route("/install/trust.json", get(|State(s): State<Arc<Shared>>| async move { serve(s.o.install.join("handoff/trust.json"), "application/json").await }))
        .route("/install/key.json", get(|State(s): State<Arc<Shared>>| async move { serve(s.o.install.join("independent/approver.json"), "application/json").await }))
        .route("/api/intents/{id}/preview", get(preview))
        .route("/api/intents/{id}/approvals", post(approve))
        .fallback(|| async { plain(StatusCode::NOT_FOUND, "Not found") })
        .layer(axum::middleware::map_response(harden))
        .with_state(shared))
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

/// Refuse an intent ID that is not 1-100 characters of `[A-Za-z0-9._:-]`.
fn bad_intent_id(id: &str) -> Option<Response> {
    let ok = !id.is_empty() && id.len() <= 100 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b));
    (!ok).then(|| plain(StatusCode::BAD_REQUEST, "Invalid intent ID"))
}

async fn forward(s: &Shared, req: reqwest::RequestBuilder) -> Response {
    match req.bearer_auth(&s.bearer).send().await {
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
    if let Some(r) = bad_intent_id(&id) {
        return r;
    }
    forward(&s, s.http.get(format!("{}/v1/intents/{id}/preview", s.o.stack))).await
}

async fn approve(State(s): State<Arc<Shared>>, Path(id): Path<String>, h: HeaderMap, body: Bytes) -> Response {
    if let Some(r) = bad_intent_id(&id) {
        return r;
    }
    if h.get(header::ORIGIN).and_then(|v| v.to_str().ok()) != Some(s.o.origin.as_str()) {
        return plain(StatusCode::FORBIDDEN, "Approvals are accepted only from the approver page itself");
    }
    if body.len() > 64 * 1024 {
        return plain(StatusCode::PAYLOAD_TOO_LARGE, "Grant too large");
    }
    let req = s.http.post(format!("{}/v1/intents/{id}/approvals", s.o.stack)).header("content-type", "application/json").body(body);
    forward(&s, req).await
}
