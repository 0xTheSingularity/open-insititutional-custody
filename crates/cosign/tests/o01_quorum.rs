//! O01.07 and O01.08 (0xTheSingularity/uvm#2303, #2304): every eligible
//! three-of-four subset signs for each role with the fourth validator
//! offline, and every subset below the threshold is refused. Three of four
//! is the D83 default ([`AuthorityPolicy::REHEARSAL`]). Not audited;
//! never use with real funds.
//!
//! Verify: `cargo test --locked -p oic-cosign --test o01_quorum -- --nocapture`
mod common;
mod o01;

use o01::*;
use oic_cosign::executor::*;
use oic_domain_types::*;
use serde_json::json;
use std::sync::atomic::Ordering;

/// O01.07: twelve positive cases, each from fresh disposable signing state,
/// each verified independently under the role's one public key, with the
/// excluded validator untouched and no client round.
#[test]
fn every_three_member_subset_signs_for_every_role_with_the_fourth_offline() {
    let client = Client::new();
    let auth = authorities(1);
    let payloads = test_payloads(1, "o01.07");
    let signed = client.sign(&order(&auth, &payloads, "op-o01-07")).unwrap();
    client.disconnect();
    let mut verified = 0;
    for (r, role) in ExecutorRole::ALL.into_iter().enumerate() {
        let b = auth.binding(role);
        for (q, quorum) in QUORUMS.iter().enumerate() {
            let excluded = (0..4).find(|i| !quorum.contains(i)).unwrap();
            let rig = Rig::new(role, 1, &client, 7_000 + 100 * r as u64 + 10 * q as u64);
            let vs = rig.validators();
            // The excluded validator is reachable only through a link that counts and refuses.
            let mut offline = Faulty::new(&vs[excluded]);
            offline.offline_after = Some(0);
            let p = payloads.get(role);
            let done =
                rig.coordinator().sign(&SigningSessionId::unchecked(format!("o01-07-{r}-{q}")), role, &signed, p, payloads.native(role), &links(&vs, quorum), relay(role)).unwrap();
            let ok = verify_independently(role, &b.key.public_key, p, &done.signature);
            assert!(ok, "{} {}", role_name(role), names(quorum));
            assert_eq!(done.key_fingerprint, key_fingerprint(&b.key.public_key));
            assert_eq!(offline.received.load(Ordering::SeqCst), 0, "no interaction with the excluded validator");
            assert_eq!(rig.ledgers[excluded].observe(), (0, 0, 0), "the excluded validator's ledger did not move");
            assert_eq!(vs[excluded].open_sessions(), 0);
            verified += 1;
            record(
                "o01.07",
                json!({"role": role_name(role), "participants": names(quorum), "excluded": names(&[excluded]), "key_fingerprint": hex(&done.key_fingerprint.0),
                       "verified": ok, "excluded_interactions": 0, "user_rounds": client.calls_after_disconnect.load(Ordering::SeqCst), "ledgers": rig.ledger_state()}),
            );
        }
    }
    assert_eq!(verified, 12);
    assert_eq!(client.signatures.load(Ordering::SeqCst), 1);
    assert_eq!(client.calls_after_disconnect.load(Ordering::SeqCst), 0);
}

/// O01.08: thirty explicit below-threshold refusals (four singletons and
/// six pairs per role), duplicate members, the backend's own refusal, and
/// one mid-session loss per role followed by a fresh case that completes.
#[test]
fn every_subset_below_the_threshold_is_refused_and_a_lost_member_stops_the_session() {
    let client = Client::new();
    let auth = authorities(1);
    let payloads = test_payloads(1, "o01.08");
    let signed = client.sign(&order(&auth, &payloads, "op-o01-08")).unwrap();
    client.disconnect();
    let mut refusals = 0;
    for (r, role) in ExecutorRole::ALL.into_iter().enumerate() {
        let rig = Rig::new(role, 1, &client, 8_000 + 100 * r as u64);
        let vs = rig.validators();
        let coordinator = rig.coordinator();
        let p = payloads.get(role);
        let below: Vec<&[usize]> = SINGLETONS.iter().map(|s| s.as_slice()).chain(PAIRS.iter().map(|s| s.as_slice())).collect();
        for set in below {
            let err = coordinator
                .sign(&SigningSessionId::unchecked(format!("o01-08-{r}-{}", names(set))), role, &signed, p, payloads.native(role), &links(&vs, set), relay(role))
                .unwrap_err();
            assert_eq!(err.abort, ExecutorAbort::BelowThreshold { distinct: set.len(), threshold: THRESHOLD }, "{} {}", role_name(role), names(set));
            assert!(err.opened.is_empty());
            // Each validator refuses the same set on its own.
            let req = ExecutorRequest {
                session_id: SigningSessionId::unchecked("direct"),
                role,
                order: &signed,
                payload: p,
                native: payloads.native(role),
                participants: set.iter().map(|i| pid(MEMBERS[*i])).collect(),
            };
            assert_eq!(vs[set[0]].open(&req).unwrap_err(), err.abort);
            refusals += 1;
            record("o01.08-below", json!({"role": role_name(role), "set": names(set), "distinct": set.len(), "refusal": format!("{:?}", err.abort), "valid_aggregates": 0}));
        }
        // The backend refuses a pair on its own as well.
        let scratch = Ledger::default();
        let e =
            rig.providers[0].start_signing_session(&SigningSessionId::unchecked("backend-pair"), &key_id(role), p, &[pid("val-a"), pid("val-b")], &scratch, Epoch(1)).unwrap_err();
        assert_eq!(e.code, ErrorCode::InvalidRequest, "{}", e.detail);
        // Duplicates do not make up a quorum.
        for set in [[0usize, 0, 1], [0, 1, 1], [2, 2, 2]] {
            let err = coordinator
                .sign(&SigningSessionId::unchecked(format!("o01-08-dup-{r}-{}", names(&set))), role, &signed, p, payloads.native(role), &links(&vs, &set), relay(role))
                .unwrap_err();
            assert!(matches!(err.abort, ExecutorAbort::DuplicateMember(_)), "{:?}", err.abort);
            assert!(err.opened.is_empty());
            record(
                "o01.08-duplicate",
                json!({"role": role_name(role), "set": names(&set), "distinct": distinct(&set.iter().map(|i| pid(MEMBERS[*i])).collect::<Vec<_>>()), "refusal": format!("{:?}", err.abort)}),
            );
        }
        assert_eq!(rig.ledger_state(), vec![(0, 0, 0); 4], "no refusal claimed a nonce or allocated state");

        // val-c is lost after the first message it receives.
        let mut lost = Faulty::new(&vs[2]);
        lost.offline_after = Some(1);
        let set: Vec<&dyn ExecutorLink> = vec![&vs[0], &vs[1], &lost];
        let err = coordinator.sign(&SigningSessionId::unchecked(format!("o01-08-loss-{r}")), role, &signed, p, payloads.native(role), &set, relay(role)).unwrap_err();
        assert!(
            matches!(&err.abort, ExecutorAbort::Provider { participant, error } if *participant == pid("val-c") && error.code == ErrorCode::AuthorityUnavailable),
            "{:?}",
            err.abort
        );
        let after_loss = rig.ledger_state();
        assert_eq!(rig.consumed(), 0, "no share left after the loss");
        assert_eq!(rig.claims(), 3 * role.spends_native_nonce() as usize, "the claims stay");
        assert!(vs.iter().all(|v| v.open_sessions() == 0));
        // Losing a member does not lower the threshold.
        let err2 =
            coordinator.sign(&SigningSessionId::unchecked(format!("o01-08-fallback-{r}")), role, &signed, p, payloads.native(role), &links(&vs, &[0, 1]), relay(role)).unwrap_err();
        assert_eq!(err2.abort, ExecutorAbort::BelowThreshold { distinct: 2, threshold: THRESHOLD });
        // A fresh authorized case with quorum restored completes.
        let done =
            coordinator.sign(&SigningSessionId::unchecked(format!("o01-08-restored-{r}")), role, &signed, p, payloads.native(role), &links(&vs, &[0, 1, 3]), relay(role)).unwrap();
        assert!(verify_independently(role, &auth.binding(role).key.public_key, p, &done.signature));
        record(
            "o01.08-loss",
            json!({"role": role_name(role), "lost": "C", "refusal": format!("{:?}", err.abort), "claims_after_loss": after_loss,
                   "fallback": format!("{:?}", err2.abort), "restored": names(&[0, 1, 3]), "restored_verified": true, "claims_after_restore": rig.ledger_state()}),
        );
    }
    assert_eq!(refusals, 30);
    assert_eq!(client.calls_after_disconnect.load(Ordering::SeqCst), 0);
}
