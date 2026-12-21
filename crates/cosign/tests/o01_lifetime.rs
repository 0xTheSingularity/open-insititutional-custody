//! O01.09 and O01.10 (0xTheSingularity/uvm#2305, #2306): mixed key epochs
//! and grant revocation or expiry stop a validator-only session before any
//! further share. Epochs one and two are disposable synthetic ceremonies;
//! they do not establish production rotation (K01, W01). Not audited;
//! never use with real funds.
//!
//! Verify: `cargo test --locked -p oic-cosign --test o01_lifetime -- --nocapture`
mod common;
mod o01;

use o01::*;
use oic_cosign::executor::*;
use oic_crypto_provider::*;
use oic_domain_types::*;
use serde_json::json;
use std::sync::atomic::Ordering;

fn sid(s: String) -> SigningSessionId {
    SigningSessionId::unchecked(s)
}

/// O01.09: an all-current control, one prior-epoch participant (honest and
/// lying), and an order or coordinator holding the old descriptor and
/// roster. No mixed-epoch aggregate; the current control verifies.
#[test]
fn a_previous_epoch_participant_or_descriptor_is_refused_and_the_current_quorum_signs() {
    let client = Client::new();
    let current = authorities(2);
    let old = authorities(1);
    let payloads = test_payloads(2, "o01.09");
    let signed = client.sign(&order(&current, &payloads, "op-o01-09")).unwrap();
    let old_payloads = test_payloads(1, "o01.09");
    let signed_old = client.sign(&order(&old, &old_payloads, "op-o01-09-old")).unwrap();
    client.disconnect();
    for (r, role) in ExecutorRole::ALL.into_iter().enumerate() {
        let (b1, b2) = (old.binding(role), current.binding(role));
        assert_ne!(b1.key_fingerprint(), b2.key_fingerprint());
        assert_ne!(b1.membership_digest().unwrap(), b2.membership_digest().unwrap(), "the epoch is part of the membership digest");
        let p = payloads.get(role);
        let fields = |stage: &str, abort: Option<&ExecutorAbort>, rig: &Rig| {
            json!({"role": role_name(role), "epoch": 2, "membership": hex(&b2.membership_digest().unwrap().0), "stage": stage,
                   "refusal": abort.map(|a| format!("{a:?}")), "ledgers": rig.ledger_state(), "consumed": rig.consumed()})
        };

        // All-current control.
        let rig = Rig::new(role, 2, &client, 9_000 + 100 * r as u64);
        let vs = rig.validators();
        let done = rig.coordinator().sign(&sid(format!("o01-09-control-{r}")), role, &signed, p, payloads.native(role), &links(&vs, &[0, 1, 2]), relay(role)).unwrap();
        assert!(verify_independently(role, &b2.key.public_key, p, &done.signature));
        assert!(!verify_independently(role, &b1.key.public_key, p, &done.signature), "not a signature of the old key");
        record("o01.09", fields("control", None, &rig));

        // val-c still holds its epoch-1 share.
        let rig = Rig::mixed(role, 2, [2, 2, 1, 2], &client, 9_050 + 100 * r as u64);
        let vs = rig.validators();
        assert!(!vs[2].is_current(role));
        let err = rig.coordinator().sign(&sid(format!("o01-09-stale-{r}")), role, &signed, p, payloads.native(role), &links(&vs, &[0, 1, 2]), relay(role)).unwrap_err();
        assert_eq!(err.abort, ExecutorAbort::StaleParticipant(pid("val-c")));
        assert!(err.opened.is_empty());
        let req = ExecutorRequest {
            session_id: sid(format!("direct-{r}")),
            role,
            order: &signed,
            payload: p,
            native: payloads.native(role),
            participants: vec![pid("val-a"), pid("val-b"), pid("val-c")],
        };
        assert_eq!(vs[2].open(&req).unwrap_err(), ExecutorAbort::StaleParticipant(pid("val-c")), "the stale validator refuses itself");
        assert_eq!(rig.ledger_state(), vec![(0, 0, 0); 4]);
        record("o01.09", fields("coordinator_open", Some(&err.abort), &rig));

        // The same stale share behind a link that claims the current
        // enrollment: the current validators refuse its epoch-1 message
        // before any share leaves.
        let liar = Unchecked { participant: pid("val-c"), provider: rig.providers[2].as_ref(), ledger: &rig.ledgers[2], claims: current.digest(role) };
        let set: Vec<&dyn ExecutorLink> = vec![&liar, &vs[0], &vs[1]];
        let err = rig.coordinator().sign(&sid(format!("o01-09-liar-{r}")), role, &signed, p, payloads.native(role), &set, relay(role)).unwrap_err();
        assert!(
            matches!(&err.abort, ExecutorAbort::WrongEpoch { from, key_epoch, expected } if *from == pid("val-c") && *key_epoch == Epoch(1) && *expected == Epoch(2)),
            "{:?}",
            err.abort
        );
        assert_eq!(rig.consumed(), 0, "no mixed-epoch share");
        assert_eq!(rig.ledgers[0].claims() + rig.ledgers[1].claims(), 2 * role.spends_native_nonce() as usize, "the current members' claims stay");
        assert!(vs.iter().all(|v| v.open_sessions() == 0));
        record("o01.09", fields("message", Some(&err.abort), &rig));

        // The old descriptor and roster: an order naming them, and a
        // coordinator that still holds them.
        let rig = Rig::new(role, 2, &client, 9_080 + 100 * r as u64);
        let vs = rig.validators();
        let err = rig
            .coordinator()
            .sign(&sid(format!("o01-09-old-order-{r}")), role, &signed_old, old_payloads.get(role), old_payloads.native(role), &links(&vs, &[0, 1, 2]), relay(role))
            .unwrap_err();
        assert_eq!(err.abort, ExecutorAbort::OrderDiffers(OrderField::Executor(role)));
        record("o01.09", fields("order", Some(&err.abort), &rig));
        let stale_coordinator = ExecutorCoordinator::new(&old, &rig.orders, &rig.grants, adapters());
        let err = stale_coordinator
            .sign(&sid(format!("o01-09-old-coord-{r}")), role, &signed_old, old_payloads.get(role), old_payloads.native(role), &links(&vs, &[0, 1, 2]), relay(role))
            .unwrap_err();
        assert!(matches!(err.abort, ExecutorAbort::StaleParticipant(_)), "{:?}", err.abort);
        // Even if the old coordinator skipped its own check, each current validator refuses at open.
        let req = ExecutorRequest {
            session_id: sid(format!("old-{r}")),
            role,
            order: &signed_old,
            payload: old_payloads.get(role),
            native: old_payloads.native(role),
            participants: vec![pid("val-a"), pid("val-b"), pid("val-c")],
        };
        assert_eq!(vs[0].open(&req).unwrap_err(), ExecutorAbort::OrderDiffers(OrderField::Executor(role)));
        assert_eq!(rig.ledger_state(), vec![(0, 0, 0); 4]);
        record("o01.09", fields("validator_open", Some(&err.abort), &rig));

        // The current quorum still signs afterwards.
        let done = rig.coordinator().sign(&sid(format!("o01-09-after-{r}")), role, &signed, p, payloads.native(role), &links(&vs, &[1, 2, 3]), relay(role)).unwrap();
        assert!(verify_independently(role, &b2.key.public_key, p, &done.signature));
    }
}

/// O01.10: grant expiry 200 at heads 199, 200 and 201; revocation and
/// expiry before opening and between rounds; a replayed head 199 after
/// expiry; and an action expiry apart from the grant's.
#[test]
fn revocation_or_expiry_stops_further_shares_and_an_older_head_does_not_revive_the_grant() {
    let client = Client::new();
    let auth = authorities(1);
    let payloads = test_payloads(1, "o01.10");
    let signed = client.sign(&order(&auth, &payloads, "op-o01-10")).unwrap();
    let mut short = order(&auth, &payloads, "op-o01-10-short");
    short.action_expiry_height = 180;
    let signed_short = client.sign(&short).unwrap();
    client.disconnect();
    for (r, role) in ExecutorRole::ALL.into_iter().enumerate() {
        let p = payloads.get(role);
        let mut events = Vec::new();

        // Heads around the expiry, before opening.
        for head in [199u64, 200, 201] {
            let rig = Rig::new(role, 1, &client, 10_000 + 100 * r as u64 + head);
            rig.grants.set_head(head);
            let vs = rig.validators();
            let out = rig.coordinator().sign(&sid(format!("o01-10-h{head}-{r}")), role, &signed, p, payloads.native(role), &links(&vs, &[0, 1, 2]), relay(role));
            match head {
                199 => assert!(verify_independently(role, &auth.binding(role).key.public_key, p, &out.as_ref().unwrap().signature)),
                _ => {
                    let err = out.as_ref().unwrap_err();
                    assert_eq!(err.abort, ExecutorAbort::GrantExpired { expiry_height: GRANT_EXPIRY, head });
                    assert!(err.opened.is_empty());
                    assert_eq!(rig.ledger_state(), vec![(0, 0, 0); 4]);
                }
            }
            events.push(json!({"event": format!("head_{head}"), "outcome": out.as_ref().map(|_| "signed".to_string()).unwrap_or_else(|e| format!("{:?}", e.abort)), "consumed": rig.consumed(), "claims": rig.claims()}));
        }

        // Revoked before opening.
        let rig = Rig::new(role, 1, &client, 10_500 + 100 * r as u64);
        rig.grants.revoke();
        let vs = rig.validators();
        let err = rig.coordinator().sign(&sid(format!("o01-10-revoked-{r}")), role, &signed, p, payloads.native(role), &links(&vs, &[0, 1, 2]), relay(role)).unwrap_err();
        assert_eq!(err.abort, ExecutorAbort::GrantRevoked);
        assert_eq!(rig.ledger_state(), vec![(0, 0, 0); 4]);
        events.push(json!({"event": "revoked_before_open", "outcome": format!("{:?}", err.abort), "consumed": 0, "claims": 0}));

        // Revoked, then expired, between rounds: the change lands before the
        // first round-2 message reaches any validator.
        for (name, change) in [("revoked_between_rounds", 0u64), ("expired_between_rounds", GRANT_EXPIRY)] {
            let rig = Rig::new(role, 1, &client, 10_600 + 100 * r as u64 + change);
            let vs = rig.validators();
            let grants = &rig.grants;
            let hook = move |m: &PeerMessage| {
                if m.round >= 2 {
                    if change == 0 {
                        grants.revoke()
                    } else {
                        grants.set_head(change)
                    }
                }
            };
            let wrapped: Vec<Faulty<'_>> = (0..3)
                .map(|i| {
                    let mut f = Faulty::new(&vs[i]);
                    f.before_advance = Box::new(hook);
                    f
                })
                .collect();
            let set: Vec<&dyn ExecutorLink> = wrapped.iter().map(|f| f as &dyn ExecutorLink).collect();
            let err = rig.coordinator().sign(&sid(format!("o01-10-{name}-{r}")), role, &signed, p, payloads.native(role), &set, relay(role)).unwrap_err();
            let want = if change == 0 { ExecutorAbort::GrantRevoked } else { ExecutorAbort::GrantExpired { expiry_height: GRANT_EXPIRY, head: GRANT_EXPIRY } };
            assert_eq!(err.abort, want, "{name}");
            assert_eq!(err.opened.len(), 3, "{name}: refused after opening");
            assert_eq!(rig.consumed(), 0, "{name}: no further share");
            let claims = rig.claims();
            assert_eq!(claims, 3 * role.spends_native_nonce() as usize, "{name}: the claims stay");
            assert!(vs.iter().all(|v| v.open_sessions() == 0));
            events.push(json!({"event": name, "outcome": format!("{:?}", err.abort), "consumed": 0, "claims": claims}));
        }

        // Expiry observed, then an older head replayed: no renewed authority
        // at the coordinator or at a validator, and nothing changes.
        let rig = Rig::new(role, 1, &client, 10_900 + 100 * r as u64);
        let vs = rig.validators();
        let coordinator = rig.coordinator();
        rig.grants.set_head(200);
        let req = ExecutorRequest {
            session_id: sid(format!("replay-{r}")),
            role,
            order: &signed,
            payload: p,
            native: payloads.native(role),
            participants: vec![pid("val-a"), pid("val-b"), pid("val-c")],
        };
        assert!(coordinator.sign(&sid(format!("o01-10-at200-{r}")), role, &signed, p, payloads.native(role), &links(&vs, &[0, 1, 2]), relay(role)).is_err());
        assert!(vs[0].open(&req).is_err());
        let before = rig.ledger_state();
        rig.grants.set_head(199);
        let err = coordinator.sign(&sid(format!("o01-10-replay199-{r}")), role, &signed, p, payloads.native(role), &links(&vs, &[0, 1, 2]), relay(role)).unwrap_err();
        assert_eq!(err.abort, ExecutorAbort::GrantExpired { expiry_height: GRANT_EXPIRY, head: 200 }, "the older head does not revive the grant");
        assert_eq!(vs[0].open(&req).unwrap_err(), ExecutorAbort::GrantExpired { expiry_height: GRANT_EXPIRY, head: 200 });
        assert_eq!(rig.ledger_state(), before, "consumed state and claims unchanged");
        events.push(json!({"event": "replay_head_199_after_200", "outcome": format!("{:?}", err.abort), "consumed": rig.consumed(), "claims": rig.claims()}));

        // Action expiry is separate from grant expiry.
        let rig = Rig::new(role, 1, &client, 11_000 + 100 * r as u64);
        rig.grants.set_head(185);
        let vs = rig.validators();
        let err = rig.coordinator().sign(&sid(format!("o01-10-action-{r}")), role, &signed_short, p, payloads.native(role), &links(&vs, &[0, 1, 2]), relay(role)).unwrap_err();
        assert_eq!(err.abort, ExecutorAbort::ActionExpired { expiry_height: 180, head: 185 });
        events.push(json!({"event": "action_expired_at_185", "outcome": format!("{:?}", err.abort), "consumed": 0, "claims": 0}));

        record("o01.10", json!({"role": role_name(role), "grant_expiry": GRANT_EXPIRY, "rule": "D92 refuse at expiry", "events": events}));
    }
    assert_eq!(client.signatures.load(Ordering::SeqCst), 2, "one signature per order");
    assert_eq!(client.calls_after_disconnect.load(Ordering::SeqCst), 0, "zero later client rounds");
}
