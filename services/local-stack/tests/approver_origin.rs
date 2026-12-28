//! How the browser approver's origin refuses other hosts and other origins.
//! Not audited; never use with real funds.
//!
//! Verify: cargo test -p oic-service-local-stack --test approver_origin
use axum::body::Body;
use axum::http::{Request, StatusCode};
use oic_service_local_stack::approver::{router, ApproverOrigin, CSP};
use tower::ServiceExt;

fn approver(public_origin: Option<&str>) -> (axum::Router, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let (install, web) = (dir.path().join("install"), dir.path().join("web"));
    for d in [install.join("handoff"), install.join("independent"), web.clone()] {
        std::fs::create_dir_all(d).unwrap();
    }
    std::fs::write(install.join("handoff/approval.json"), r#"{"token":"approval-bearer"}"#).unwrap();
    std::fs::write(install.join("handoff/administrator.json"), r#"{"token":"administrator-bearer"}"#).unwrap();
    std::fs::write(install.join("independent/approver.json"), "{}").unwrap();
    std::fs::write(web.join("index.html"), "<!doctype html>").unwrap();
    let r = router(ApproverOrigin {
        web,
        install,
        // Nothing listens here: a forwarded call answers 502, never 403.
        stack: "http://127.0.0.1:9".into(),
        origin: "http://127.0.0.1:8788".into(),
        public_origin: public_origin.map(str::to_string),
    })
    .unwrap();
    (r, dir)
}

async fn send(r: &axum::Router, method: &str, path: &str, host: &str, origin: Option<&str>) -> (StatusCode, Option<String>) {
    let mut req = Request::builder().method(method).uri(path).header("host", host);
    if let Some(o) = origin {
        req = req.header("origin", o);
    }
    let res = r.clone().oneshot(req.body(Body::from("{}")).unwrap()).await.unwrap();
    (res.status(), res.headers().get("content-security-policy").map(|v| v.to_str().unwrap().to_string()))
}

#[tokio::test]
async fn loopback_hosts_are_served_with_the_strict_policy() {
    let (r, _dir) = approver(None);
    for host in ["127.0.0.1:8788", "localhost:8788"] {
        let (status, csp) = send(&r, "GET", "/", host, None).await;
        assert_eq!(status, StatusCode::OK, "{host}");
        assert_eq!(csp.as_deref(), Some(CSP));
    }
}

#[tokio::test]
async fn a_rebound_host_gets_nothing() {
    let (r, _dir) = approver(None);
    for path in ["/", "/install/key.json", "/api/approval-credentials", "/api/intents/i-1/preview"] {
        let (status, csp) = send(&r, "GET", path, "attacker.example:8788", None).await;
        assert_eq!(status, StatusCode::MISDIRECTED_REQUEST, "{path}");
        assert_eq!(csp.as_deref(), Some(CSP), "refusals carry the policy too");
    }
    // Another port on loopback is another origin.
    assert_eq!(send(&r, "GET", "/", "127.0.0.1:4174", None).await.0, StatusCode::MISDIRECTED_REQUEST);
}

#[tokio::test]
async fn approvals_need_the_approver_origin() {
    let (r, _dir) = approver(None);
    for origin in [None, Some("http://127.0.0.1:4174"), Some("null")] {
        let (status, _) = send(&r, "POST", "/api/intents/i-1/approvals", "127.0.0.1:8788", origin).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{origin:?}");
    }
    let (status, _) = send(&r, "POST", "/api/intents/i-1/approvals", "127.0.0.1:8788", Some("http://127.0.0.1:8788")).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "the approver's own origin is forwarded");
}

#[tokio::test]
async fn administrator_signatures_need_the_approver_origin() {
    let (r, _dir) = approver(None);
    let path = "/api/admin/changes/cfg-1/signatures";
    for origin in [None, Some("http://127.0.0.1:4174"), Some("null")] {
        assert_eq!(send(&r, "POST", path, "127.0.0.1:8788", origin).await.0, StatusCode::FORBIDDEN, "{origin:?}");
    }
    assert_eq!(send(&r, "POST", path, "127.0.0.1:8788", Some("http://127.0.0.1:8788")).await.0, StatusCode::BAD_GATEWAY, "forwarded");
    assert_eq!(send(&r, "GET", "/api/admin/changes/a%2Fb", "127.0.0.1:8788", None).await.0, StatusCode::BAD_REQUEST);
    // The bearer reaches nothing beyond the listed calls.
    assert_eq!(send(&r, "POST", "/api/admin/changes/cfg-1/activate", "127.0.0.1:8788", Some("http://127.0.0.1:8788")).await.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_configured_public_origin_is_accepted_and_nothing_else() {
    let (r, _dir) = approver(Some("https://approver.example.dev/"));
    assert_eq!(send(&r, "GET", "/", "approver.example.dev", None).await.0, StatusCode::OK);
    let (status, _) = send(&r, "POST", "/api/intents/i-1/approvals", "approver.example.dev", Some("https://approver.example.dev")).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "forwarded to the stack");
    let (status, _) = send(&r, "POST", "/api/intents/i-1/approvals", "approver.example.dev", Some("http://approver.example.dev")).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "scheme is part of the origin");
    assert_eq!(send(&r, "GET", "/", "other.example.dev", None).await.0, StatusCode::MISDIRECTED_REQUEST);
}
