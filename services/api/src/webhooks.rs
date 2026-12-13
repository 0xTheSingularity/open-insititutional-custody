//! Signed, sequenced, at-least-once webhook delivery (RFC 0001 §13.3).
//!
//! How to use: an `audit` credential with access to every vault registers a
//! subscription with `POST /v1/webhooks` (body: [`WebhookRequest`]). The
//! deployment then calls [`Api::deliver_webhooks`] periodically (for example
//! from a timer task through `tokio::task::spawn_blocking`) with an
//! [`HttpWebhookTransport`]. Each call POSTs, in sequence order, every
//! signed [`LifecycleEvent`] after the subscription's
//! `acknowledged_sequence` whose kind it selected, one event per request
//! body, and advances the cursor after each 2xx response. A failure stops
//! that subscription's delivery for this call, so the next call retries the
//! same event: consumers must deduplicate on `body.sequence` and fill gaps
//! from `GET /v1/events?after=` . Each request carries `OIC-Event-Sequence`
//! and `OIC-Signing-Key-Id` headers; verify the event signature against the
//! independently pinned event key, never against the headers. See the
//! `webhooks_deliver_signed_events_in_order_and_retry` test in
//! `tests/governance.rs`.

use crate::*;

/// Body of `POST /v1/webhooks`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookRequest {
    /// Subscriber id, 1 to 128 visible ASCII characters.
    pub subscription_id: WebhookSubscriptionId,
    /// `https://` endpoint; `http://` is accepted only for loopback hosts.
    pub url: String,
    /// Event kinds to deliver, by their snake_case name such as
    /// `operation_state_changed`; empty delivers every kind.
    pub kinds: Vec<String>,
    /// Deliver events strictly after this sequence (0 delivers history).
    #[serde(default)]
    pub after_sequence: u64,
}

/// Sends one webhook request; implemented by [`HttpWebhookTransport`] and by
/// test doubles. Returns the HTTP status, or an error when no response arrived.
pub trait WebhookTransport {
    /// POST `body` with `headers` to `url`; only a 2xx status advances the
    /// cursor.
    fn post(&self, url: &str, headers: &[(&str, String)], body: &[u8]) -> OicResult<u16>;
}

/// Blocking HTTPS transport. Call it only from a blocking thread (for
/// example inside `tokio::task::spawn_blocking`), never directly on an async
/// worker. Redirects are not followed, so an endpoint cannot bounce events
/// to another host.
pub struct HttpWebhookTransport {
    client: reqwest::blocking::Client,
}

impl HttpWebhookTransport {
    /// Build a client with the given per-request timeout.
    pub fn new(timeout: std::time::Duration) -> OicResult<Self> {
        let client = reqwest::blocking::Client::builder()
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| OicError::internal(format!("webhook client: {e}")))?;
        Ok(Self { client })
    }
}

impl WebhookTransport for HttpWebhookTransport {
    fn post(&self, url: &str, headers: &[(&str, String)], body: &[u8]) -> OicResult<u16> {
        let mut req = self.client.post(url).header("content-type", "application/json").body(body.to_vec());
        for (name, value) in headers {
            req = req.header(*name, value);
        }
        req.send()
            .map(|r| r.status().as_u16())
            .map_err(|e| OicError::new(ErrorCode::AuthorityUnavailable, format!("webhook delivery: {e}")))
    }
}

/// Outcome of one delivery pass for one subscription.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookDelivery {
    /// The subscription delivered to.
    pub subscription_id: WebhookSubscriptionId,
    /// Events acknowledged in this pass.
    pub delivered: u64,
    /// The subscription's cursor after this pass.
    pub acknowledged_sequence: u64,
    /// Why delivery stopped before the end of the log, if it did.
    pub stopped: Option<String>,
}

/// Delivery health of one subscription, written by every
/// [`Api::deliver_webhooks`] pass that had something to send.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookDeliveryStatus {
    /// When a pass last tried to deliver to this subscription.
    pub last_attempt_at: UnixSeconds,
    /// When an event was last acknowledged with a 2xx response.
    pub last_success_at: Option<UnixSeconds>,
    /// Events acknowledged over every pass.
    pub delivered_total: u64,
    /// Passes in a row that stopped on a failure; 0 after a clean pass.
    pub consecutive_failures: u32,
    /// Why the last failing pass stopped (HTTP status or transport error and
    /// the sequence it stopped at); `None` after a clean pass.
    pub last_failure: Option<String>,
}

/// One row of `GET /v1/webhooks`: the subscription with its cursor and its
/// delivery health (`None` until a pass had something to deliver).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookView {
    /// The subscription, with `acknowledged_sequence` as its cursor.
    pub subscription: WebhookSubscription,
    /// Delivery health.
    pub delivery: Option<WebhookDeliveryStatus>,
}

/// The snake_case name of an event kind, as matched by `WebhookRequest::kinds`.
pub fn event_kind_name(kind: &LifecycleEventKind) -> String {
    match serde_json::to_value(kind) {
        Ok(serde_json::Value::Object(map)) => map.keys().next().cloned().unwrap_or_default(),
        Ok(serde_json::Value::String(s)) => s,
        _ => String::new(),
    }
}

/// `https://` to any host, or `http://` only to `localhost`, `127.0.0.1` or
/// `[::1]`, judged on the parsed host; userinfo (`user:pass@`) is refused so
/// it cannot disguise a remote host as loopback.
///
/// Verify: `cargo test -p oic-service-api --test checks endpoints_come_from_environment_variables`.
pub(crate) fn valid_url(url: &str) -> bool {
    if url.len() > 2048 || url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    let Ok(parsed) = reqwest::Url::parse(url) else { return false };
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return false;
    }
    match (parsed.scheme(), parsed.host_str()) {
        ("https", Some(host)) => !host.is_empty(),
        ("http", Some(host)) => matches!(host, "localhost" | "127.0.0.1" | "[::1]"),
        _ => false,
    }
}

impl<S: AuthorityStore> Api<S> {
    /// Register a webhook subscription (`POST /v1/webhooks`), requiring
    /// `audit` on every vault, because events span the whole institution.
    /// The same request again returns the stored subscription; a different
    /// request under an existing id is `Conflict`. Invalid ids, URLs, or
    /// unknown kinds are `InvalidRequest`.
    pub fn subscribe_webhook(&self, principal: &ApiCredential, request: WebhookRequest) -> OicResult<WebhookSubscription> {
        self.authorize_institution(principal, Scope::Audit)?;
        const KINDS: [&str; 17] = [
            "operation_state_changed",
            "movement_observed",
            "case_opened",
            "case_resolved",
            "workflow_state_changed",
            "checkpoint_published",
            "policy_activated",
            "destination_activated",
            "user.rotation_pending",
            "user.rotation_cancelled",
            "user.rotation_completed",
            "user.backup_recovery_requested",
            "user.backup_recovery_cancelled",
            "user.backup_recovery_completed",
            "user.escrow_recovery_requested",
            "user.escrow_recovery_cancelled",
            "user.escrow_recovery_completed",
        ];
        if WebhookSubscriptionId::new(request.subscription_id.to_string()).is_none()
            || !valid_url(&request.url)
            || request.kinds.len() > KINDS.len()
            || request.kinds.iter().any(|k| !KINDS.contains(&k.as_str()))
        {
            return Err(OicError::invalid_request("webhook id, https URL, or event kinds"));
        }
        let subscription = WebhookSubscription {
            subscription_id: request.subscription_id,
            institution_id: self.coordinator.authority().config().institution_id.clone(),
            url: request.url,
            kinds: request.kinds,
            acknowledged_sequence: request.after_sequence,
            active: true,
            created_at: self.clock.now(),
        };
        let stored: WebhookSubscription = self.store.insert_record("webhook", subscription.subscription_id.as_str(), &subscription)?;
        let same = stored.url == subscription.url && stored.kinds == subscription.kinds && stored.institution_id == subscription.institution_id;
        if !same {
            return Err(OicError::new(ErrorCode::Conflict, "webhook subscription id already registered with another URL or kinds"));
        }
        Ok(stored)
    }

    /// Read a subscription and its delivery cursor (`GET /v1/webhooks/{id}`),
    /// requiring `audit` on every vault.
    pub fn webhook(&self, principal: &ApiCredential, id: &str) -> OicResult<WebhookSubscription> {
        self.authorize_institution(principal, Scope::Audit)?;
        self.store.record("webhook", id)?.ok_or_else(|| missing("webhook subscription"))
    }

    /// Every subscription with its cursor and delivery health
    /// (`GET /v1/webhooks`), requiring `audit` on every vault. Ordered by id.
    pub fn webhooks(&self, principal: &ApiCredential) -> OicResult<Vec<WebhookView>> {
        self.authorize_institution(principal, Scope::Audit)?;
        self.store
            .records::<WebhookSubscription>("webhook")?
            .into_iter()
            .map(|subscription| Ok(WebhookView { delivery: self.store.record("webhook-delivery", subscription.subscription_id.as_str())?, subscription }))
            .collect()
    }

    /// Deliver pending events to every active subscription once; see the
    /// module documentation for the protocol. Store and event-log errors
    /// propagate; transport errors and non-2xx responses are reported per
    /// subscription in [`WebhookDelivery::stopped`] and retried next call.
    pub fn deliver_webhooks(&self, transport: &dyn WebhookTransport, max_events: usize) -> OicResult<Vec<WebhookDelivery>> {
        let mut out = Vec::new();
        for sub in self.store.records::<WebhookSubscription>("webhook")? {
            if !sub.active {
                continue;
            }
            let mut current = sub.clone();
            let mut delivered = 0u64;
            let mut attempted = false;
            let mut stopped = None;
            'events: for event in self.reconciler.events_since(sub.acknowledged_sequence, max_events.clamp(1, 1000))? {
                let kind = event_kind_name(&event.body.kind);
                if current.kinds.is_empty() || current.kinds.contains(&kind) {
                    let body = serde_json::to_vec(&event).map_err(|e| OicError::internal(format!("event encoding: {e}")))?;
                    let headers = [
                        ("oic-event-sequence", event.body.sequence.to_string()),
                        ("oic-signing-key-id", event.signing_key_id.to_string()),
                        ("oic-subscription-id", current.subscription_id.to_string()),
                    ];
                    attempted = true;
                    match transport.post(&current.url, &headers, &body) {
                        Ok(status) if (200..300).contains(&status) => delivered += 1,
                        Ok(status) => {
                            stopped = Some(format!("HTTP {status} at sequence {}", event.body.sequence));
                            break 'events;
                        }
                        Err(e) => {
                            stopped = Some(format!("{e} at sequence {}", event.body.sequence));
                            break 'events;
                        }
                    }
                }
                let mut next = current.clone();
                next.acknowledged_sequence = event.body.sequence;
                self.store.replace_record("webhook", current.subscription_id.as_str(), &current, &next)?;
                current = next;
            }
            if attempted {
                let id = current.subscription_id.as_str();
                let now = self.clock.now();
                let before: Option<WebhookDeliveryStatus> = self.store.record("webhook-delivery", id)?;
                let status = WebhookDeliveryStatus {
                    last_attempt_at: now,
                    last_success_at: if delivered > 0 { Some(now) } else { before.as_ref().and_then(|b| b.last_success_at) },
                    delivered_total: before.as_ref().map_or(0, |b| b.delivered_total) + delivered,
                    consecutive_failures: if stopped.is_some() { before.as_ref().map_or(0, |b| b.consecutive_failures).saturating_add(1) } else { 0 },
                    last_failure: stopped.clone(),
                };
                self.store.put_record("webhook-delivery", id, &status)?;
            }
            out.push(WebhookDelivery { subscription_id: current.subscription_id.clone(), delivered, acknowledged_sequence: current.acknowledged_sequence, stopped });
        }
        Ok(out)
    }
}
