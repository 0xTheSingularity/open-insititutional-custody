//! Signer trust changes (RFC 0001 §4.2): the verifier builds, chain
//! profiles and material enrollment a running signer accepts change only
//! through ordered, admin-quorum-signed proposals with a before/after diff;
//! widening waits for the expansion delay, narrowing applies at once, and a
//! restart cannot skip the delay. The signer's governance (admin keys and
//! quorum, D1 authority key, approvers) changes the same way, and a durable
//! store keeps a scheduled change's activation time across a restart.
//!
//! Verify: `cargo test -p oic-signer --test trust_changes`

mod common;

use common::*;
use oic_adapter_api::ChainAdapter;
use oic_authorization_state::ChangeDirection;
use oic_domain_types::*;
use oic_one_time_state_ledger::InMemoryLedger;
use oic_policy_kernel::AdminRoster;
use oic_signer::*;
use std::sync::Arc;

const DELAY: u64 = 86_400;

fn code<T: std::fmt::Debug>(r: OicResult<T>) -> ErrorCode {
    r.expect_err("expected rejection").code
}

/// The case's materials, a signer whose trust sets a `DELAY` expansion
/// delay, and an envelope it would sign.
struct Delayed {
    c: EvmCase,
    roots: TrustRoots,
    node: Node,
    env: AuthorizationEnvelope,
    ledger: Arc<InMemoryLedger>,
    store: Arc<InMemoryGenerationStore>,
}

fn delayed() -> Delayed {
    let c = evm_case(0);
    let mut roots = c.world.trust_roots_for(vec![evm_profile()], &c.setup.m);
    c.world.resign_trust(&mut roots, |t| t.privilege_expansion_delay_seconds = DELAY);
    let (ledger, store) = (Arc::new(InMemoryLedger::new()), Arc::new(InMemoryGenerationStore::new()));
    let node = open_node(&pid(1), roots.clone(), c.setup.adapter.clone(), c.dev.clone(), ledger.clone(), store.clone());
    node.signer.load_key(&c.key, &c.sealed).unwrap();
    let env = c.setup.authorize(&c.world, "sess-trust", vec![pid(1)]);
    Delayed { c, roots, node, env, ledger, store }
}

fn sign(world: &World, c: SignerTrustConfig) -> SignerTrustConfig {
    sign_signer_trust_config(c, &world.admins[..2]).unwrap()
}

fn reopen(d: &Delayed, roots: TrustRoots) -> Result<(), ErrorCode> {
    let mut adapters: std::collections::BTreeMap<AdapterId, Arc<dyn ChainAdapter>> = Default::default();
    adapters.insert(d.c.setup.adapter.manifest().adapter_id, d.c.setup.adapter.clone());
    Signer::open(identity(&pid(1)), roots, adapters, d.c.dev.clone(), d.ledger.clone(), d.store.clone()).map(|_| ()).map_err(|e| e.code)
}

/// Removing the signer's verifier build narrows and applies at once;
/// accepting it again widens and waits the full delay on the signer's clock,
/// with every step in the signer's audit events.
#[test]
fn widening_trust_change_waits_for_the_delay_and_narrowing_applies_at_once() {
    let d = delayed();
    let s = &d.node.signer;
    let t0 = now();
    assert!(s.verify_envelope(&d.env, &d.c.setup.m, now()).is_ok());

    let mut narrower = s.trust_config().successor().unwrap();
    narrower.accepted_verifier_builds.remove(&AdapterId::unchecked("evm"));
    let narrower = sign(&d.c.world, narrower);
    let out = s.propose_trust_change(TrustChange::SignerTrust(Box::new(narrower.clone())), t0).unwrap();
    assert_eq!(out.diff.direction, ChangeDirection::Narrowing);
    assert_eq!(out.state, TrustChangeState::Active { at: t0 });
    assert_eq!(s.trust_config(), narrower);
    assert_eq!(code(s.verify_envelope(&d.env, &d.c.setup.m, now())), ErrorCode::UnsupportedCapability);

    let mut wider = narrower.successor().unwrap();
    wider.accepted_verifier_builds.insert(AdapterId::unchecked("evm"), [oic_adapter_evm::verifier_build_hash()].into());
    let wider = sign(&d.c.world, wider);
    let out = s.propose_trust_change(TrustChange::SignerTrust(Box::new(wider.clone())), t0).unwrap();
    assert_eq!(out.diff.direction, ChangeDirection::Widening);
    assert_eq!(out.diff.entries.len(), 1);
    assert!(out.diff.entries[0].path.starts_with("accepted_verifier_builds[evm]"), "{}", out.diff.entries[0].path);
    let due = UnixSeconds(t0.0 + DELAY);
    assert_eq!(out.state, TrustChangeState::Scheduled { activates_at: due });
    let later = UnixSeconds(t0.0 + 10);
    assert_eq!(s.propose_trust_change(TrustChange::SignerTrust(Box::new(wider.clone())), later).unwrap().state, out.state, "a repeat keeps the first activation time");
    assert_eq!(s.scheduled_trust_changes().len(), 1);
    assert_eq!(s.trust_config(), narrower, "still the narrow configuration");
    assert_eq!(code(s.verify_envelope(&d.env, &d.c.setup.m, now())), ErrorCode::UnsupportedCapability);

    assert!(s.activate_due_trust_changes(UnixSeconds(due.0 - 1)).unwrap().is_empty());
    assert_eq!(s.trust_config(), narrower);
    let done = s.activate_due_trust_changes(due).unwrap();
    assert_eq!(done.len(), 1);
    assert_eq!(done[0].state, TrustChangeState::Active { at: due });
    assert_eq!(s.trust_config(), wider);
    assert!(s.scheduled_trust_changes().is_empty());
    assert!(s.verify_envelope(&d.env, &d.c.setup.m, now()).is_ok());

    let trust: Vec<_> = d
        .node
        .events()
        .into_iter()
        .filter_map(|e| match e {
            SignerEvent::TrustChangeActivated { epoch, .. } => Some(format!("activated {}", epoch.0)),
            SignerEvent::TrustChangeScheduled { epoch, activates_at, widening, .. } => {
                assert_eq!(activates_at, due);
                assert_eq!(widening.len(), 1);
                Some(format!("scheduled {}", epoch.0))
            }
            SignerEvent::TrustChangeDiscarded { .. } => Some("discarded".into()),
            _ => None,
        })
        .collect();
    assert_eq!(trust, ["activated 2", "scheduled 3", "activated 3"]);
}

/// A15 (malicious image): one administrator cannot make a signer accept a
/// new chain profile or verifier build. Trust configurations are ordered
/// admin-quorum transactions: a change below quorum, for another institution, skipping an epoch or naming
/// another predecessor is refused and changes nothing. A restart may reload
/// the configuration in force but neither an older one nor a newer one the
/// signer has not put in force (that would skip the delay).
#[test]
fn trust_changes_are_ordered_admin_quorum_transactions_and_a_restart_cannot_skip_the_delay() {
    let d = delayed();
    let s = &d.node.signer;
    let genesis = s.trust_config();
    let mut next = genesis.successor().unwrap();
    next.chain_profiles.push(sol_profile());

    let one_admin = sign_signer_trust_config(next.clone(), &d.c.world.admins[..1]).unwrap();
    assert_eq!(code(s.propose_trust_change(TrustChange::SignerTrust(Box::new(one_admin)), now())), ErrorCode::InvalidSignature);
    let mut foreign = next.clone();
    foreign.institution_id = InstitutionId::unchecked("other");
    assert_eq!(code(s.propose_trust_change(TrustChange::SignerTrust(Box::new(sign(&d.c.world, foreign))), now())), ErrorCode::InvalidRequest);
    let mut skipped = next.clone();
    skipped.config_epoch = Epoch(3);
    assert_eq!(code(s.propose_trust_change(TrustChange::SignerTrust(Box::new(sign(&d.c.world, skipped))), now())), ErrorCode::Conflict);
    let mut forked = next.clone();
    forked.previous_config_hash = Some(Hash32([7; 32]));
    assert_eq!(code(s.propose_trust_change(TrustChange::SignerTrust(Box::new(sign(&d.c.world, forked))), now())), ErrorCode::Conflict);
    assert!(s.scheduled_trust_changes().is_empty());
    assert_eq!(s.trust_config(), genesis);

    let next = sign(&d.c.world, next);
    let out = s.propose_trust_change(TrustChange::SignerTrust(Box::new(next.clone())), now()).unwrap();
    assert!(matches!(out.state, TrustChangeState::Scheduled { .. }), "a new chain profile widens");
    assert_eq!(out.diff.entries[0].path, "chain_profiles[solana-devnet-v1]");

    let with = |c: &SignerTrustConfig| TrustRoots { trust_config: c.clone(), ..d.roots.clone() };
    assert_eq!(reopen(&d, with(&next)), Err(ErrorCode::RecoveryRequired), "not yet in force here");
    assert_eq!(reopen(&d, with(&genesis)), Ok(()), "the configuration in force reopens");
}

/// An enrollment that adds a record widens and waits; one that only
/// removes records narrows and applies at once. A restart with a newer
/// enrollment is refused while a delay is set.
#[test]
fn widening_material_enrollment_waits_and_a_restart_with_it_is_refused() {
    let d = delayed();
    let s = &d.node.signer;
    let current = s.material_enrollment().unwrap();
    let signed = |mut e: MaterialEnrollment| {
        e.administrative_signatures = d.c.world.admin_quorum_signatures(oic_policy_kernel::material_enrollment_hash(&e).unwrap());
        e
    };
    let mut wider = current.clone();
    wider.enrollment_epoch = Epoch(2);
    wider.assets.insert(Hash32([0xaa; 32]));
    let wider = signed(wider);
    let out = s.propose_trust_change(TrustChange::MaterialEnrollment(wider.clone()), now()).unwrap();
    assert_eq!(out.kind, TrustChangeKind::MaterialEnrollment);
    assert_eq!(out.state, TrustChangeState::Scheduled { activates_at: UnixSeconds(now().0 + DELAY) });
    assert_eq!(s.material_enrollment().unwrap(), current);

    // Revoking the destination narrows: it applies now and replaces the
    // scheduled widening of the same kind.
    let mut narrower = current.clone();
    narrower.enrollment_epoch = Epoch(3);
    narrower.destinations.clear();
    let narrower = signed(narrower);
    let out = s.propose_trust_change(TrustChange::MaterialEnrollment(narrower.clone()), now()).unwrap();
    assert_eq!(out.diff.direction, ChangeDirection::Narrowing);
    assert!(matches!(out.state, TrustChangeState::Active { .. }));
    assert!(s.scheduled_trust_changes().is_empty());
    assert!(d.node.events().iter().any(|e| matches!(e, SignerEvent::TrustChangeDiscarded { epoch: Epoch(2), .. })));
    assert_eq!(code(s.verify_envelope(&d.env, &d.c.setup.m, now())), ErrorCode::ScopeMismatch, "the destination is revoked");

    let mut newer = narrower.clone();
    newer.enrollment_epoch = Epoch(4);
    newer.assets.insert(Hash32([0xbb; 32]));
    let with = |e: &MaterialEnrollment| TrustRoots { enrolled_materials: Some(e.clone()), ..d.roots.clone() };
    assert_eq!(reopen(&d, with(&signed(newer))), Err(ErrorCode::RecoveryRequired));
    assert_eq!(reopen(&d, with(&narrower)), Ok(()));
}

/// The diff classifies each trust setting: new builds, profiles, versions,
/// trust levels, lower finality depth, older evidence and a shorter delay
/// widen; removals, a stricter profile and a renamed profile do not.
#[test]
fn signer_trust_diff_classifies_widening_and_narrowing() {
    let world = World::new();
    let before = world.trust_roots(vec![evm_profile()]).trust_config;
    let diff = |f: &dyn Fn(&mut SignerTrustConfig)| {
        let mut after = before.successor().unwrap();
        f(&mut after);
        signer_trust_diff(Some(&before), &after)
    };
    let widens = |f: &dyn Fn(&mut SignerTrustConfig)| diff(f).direction == ChangeDirection::Widening;
    assert!(widens(&|t| {
        t.accepted_verifier_builds.entry(AdapterId::unchecked("evm")).or_default().insert(Hash32([1; 32]));
    }));
    assert!(!widens(&|t| {
        t.accepted_verifier_builds.remove(&AdapterId::unchecked("solana"));
    }));
    assert!(widens(&|t| t.chain_profiles.push(sol_profile())));
    assert!(!widens(&|t| t.chain_profiles.clear()));
    assert!(widens(&|t| t.chain_profiles[0].finality_depth -= 1));
    assert!(!widens(&|t| t.chain_profiles[0].finality_depth += 1));
    assert!(widens(&|t| t.chain_profiles[0].max_evidence_age_seconds += 1));
    assert!(!widens(&|t| t.chain_profiles[0].max_evidence_age_seconds -= 1));
    assert!(widens(&|t| t.chain_profiles[0].accepted_versions.push("legacy".into())));
    assert!(widens(&|t| t.chain_profiles[0].network_binding = Bytes(vec![1])));
    assert!(!widens(&|t| t.chain_profiles[0].display_name = "renamed".into()));
    assert!(widens(&|t| t.privilege_expansion_delay_seconds = 0) == (before.privilege_expansion_delay_seconds > 0));
    let mut slow = before.clone();
    slow.privilege_expansion_delay_seconds = 10;
    let mut fast = slow.successor().unwrap();
    fast.privilege_expansion_delay_seconds = 5;
    assert_eq!(signer_trust_diff(Some(&slow), &fast).direction, ChangeDirection::Widening, "a shorter delay widens");
    fast.privilege_expansion_delay_seconds = 20;
    assert_eq!(signer_trust_diff(Some(&slow), &fast).direction, ChangeDirection::Narrowing);
    assert_eq!(diff(&|_| {}).entries, vec![], "epoch and predecessor are not compared");
}

/// Evidence sources (RFC 0001 §12.3) diff per `source_id`: trusting a new
/// source, or a new key, failure domain or kind under an id, widens; dropping
/// one narrows. Swapping one source for another still widens.
///
/// Verify: `cargo test -p oic-signer --test trust_changes evidence_sources`
#[test]
fn signer_trust_diff_classifies_evidence_sources() {
    let source = |id: &str, key: u8| EnrolledEvidenceSource {
        source_id: EvidenceSourceId::unchecked(id),
        failure_domain: format!("{id}-operator"),
        kind: EvidenceSourceKind::ValidatingNode,
        public_key: PublicKey { scheme: SchemeId::Ed25519Pure, bytes: Bytes(vec![key; 32]) },
    };
    let world = World::new();
    let mut before = world.trust_roots(vec![evm_profile()]).trust_config;
    before.chain_profiles[0].evidence_sources = vec![source("node-a", 1), source("node-b", 2)];
    let diff = |f: &dyn Fn(&mut Vec<EnrolledEvidenceSource>)| {
        let mut after = before.successor().unwrap();
        f(&mut after.chain_profiles[0].evidence_sources);
        signer_trust_diff(Some(&before), &after)
    };
    let gained = diff(&|s| s.push(source("node-c", 3)));
    assert_eq!(gained.direction, ChangeDirection::Widening);
    assert_eq!((gained.entries.len(), gained.entries[0].path.as_str()), (1, "chain_profiles[evm-sepolia-v1].evidence_sources[node-c]"), "{gained:?}");
    let lost = diff(&|s| s.retain(|x| x.source_id.as_str() != "node-b"));
    assert_eq!(lost.direction, ChangeDirection::Narrowing);
    assert_eq!((lost.entries.len(), lost.entries[0].after.clone()), (1, None));
    assert_eq!(
        gained.entries[0].after.as_deref(),
        Some(format!("source node-c kind=validating_node failure_domain=node-c-operator key=ed25519_pure {}", "03".repeat(32)).as_str()),
        "a source reads as a display string"
    );
    assert_eq!(diff(&|s| s[0].public_key.bytes = Bytes(vec![9; 32])).direction, ChangeDirection::Widening, "a new key under an id");
    assert_eq!(diff(&|s| s[0].kind = EvidenceSourceKind::Provider).direction, ChangeDirection::Widening);
    assert_eq!(diff(&|s| s[1] = source("node-c", 3)).direction, ChangeDirection::Widening, "a swap gains a source");
    assert_eq!(diff(&|s| s.reverse()).entries, vec![], "order alone changes nothing");
}

/// Reopen `d`'s signer (same ledger and generation store) with `store`.
fn reopen_with_store(d: &Delayed, roots: TrustRoots, store: Arc<dyn TrustChangeStore>) -> OicResult<Signer> {
    let mut adapters: std::collections::BTreeMap<AdapterId, Arc<dyn ChainAdapter>> = Default::default();
    adapters.insert(d.c.setup.adapter.manifest().adapter_id, d.c.setup.adapter.clone());
    Signer::open(identity(&pid(1)), roots, adapters, d.c.dev.clone(), d.ledger.clone(), d.store.clone())?.with_trust_change_store(store)
}

/// A widening change scheduled before a restart keeps its first activation
/// time: the reopened signer neither restarts the delay nor skips it, and a
/// store edited to an earlier time is refused.
#[test]
fn restart_keeps_a_scheduled_change_and_its_activation_time() {
    let d = delayed();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("trust-changes.cbor");
    let t0 = now();
    let first = reopen_with_store(&d, d.roots.clone(), Arc::new(FileTrustChangeStore::new(&path))).unwrap();
    let mut wider = first.trust_config().successor().unwrap();
    wider.chain_profiles.push(sol_profile());
    let wider = sign(&d.c.world, wider);
    let due = UnixSeconds(t0.0 + DELAY);
    let out = first.propose_trust_change(TrustChange::SignerTrust(Box::new(wider.clone())), t0).unwrap();
    assert_eq!(out.state, TrustChangeState::Scheduled { activates_at: due });
    drop(first);

    let later = UnixSeconds(t0.0 + DELAY / 2);
    let second = reopen_with_store(&d, d.roots.clone(), Arc::new(FileTrustChangeStore::new(&path))).unwrap();
    assert_eq!(second.scheduled_trust_changes(), vec![out.clone()], "same change, diff and activation time");
    assert_eq!(
        second.propose_trust_change(TrustChange::SignerTrust(Box::new(wider.clone())), later).unwrap().state,
        out.state,
        "proposing it again after the restart does not restart the delay"
    );
    assert!(second.activate_due_trust_changes(UnixSeconds(due.0 - 1)).unwrap().is_empty(), "nor skip it");
    assert_eq!(second.trust_config(), d.roots.trust_config);
    drop(second);

    // An edited store that moves the activation earlier is refused.
    let store = FileTrustChangeStore::new(&path);
    let mut stored = store.load().unwrap();
    stored[0].outcome.state = TrustChangeState::Scheduled { activates_at: later };
    store.store(&stored).unwrap();
    assert_eq!(code(reopen_with_store(&d, d.roots.clone(), Arc::new(FileTrustChangeStore::new(&path))).map(|_| ())), ErrorCode::RecoveryRequired);
    stored[0].outcome.state = out.state.clone();
    store.store(&stored).unwrap();

    let third = reopen_with_store(&d, d.roots.clone(), Arc::new(FileTrustChangeStore::new(&path))).unwrap();
    let done = third.activate_due_trust_changes(due).unwrap();
    assert_eq!(done[0].state, TrustChangeState::Active { at: due });
    assert_eq!(third.trust_config(), wider);
    assert!(third.scheduled_trust_changes().is_empty());
    assert!(FileTrustChangeStore::new(&path).load().unwrap().is_empty(), "activation clears the store");
    drop(third);
    assert_eq!(reopen(&d, TrustRoots { trust_config: wider.clone(), ..d.roots.clone() }), Ok(()), "the activated configuration reopens");

    // A validly signed change written into the store, which this signer
    // never scheduled, is discarded rather than activated without its delay.
    let mut wider2 = wider.successor().unwrap();
    wider2.chain_profiles[0].accepted_versions.push("v-next".into());
    let wider2 = sign(&d.c.world, wider2);
    let mut injected = stored[0].clone();
    injected.outcome.epoch = wider2.config_epoch;
    injected.outcome.hash = signer_trust_hash(&wider2).unwrap();
    injected.outcome.state = TrustChangeState::Scheduled { activates_at: t0 };
    injected.change = TrustChange::SignerTrust(Box::new(wider2));
    store.store(&[injected]).unwrap();
    let fourth = reopen_with_store(&d, TrustRoots { trust_config: wider.clone(), ..d.roots.clone() }, Arc::new(FileTrustChangeStore::new(&path))).unwrap();
    assert!(fourth.scheduled_trust_changes().is_empty(), "an unscheduled stored change is dropped");
    assert!(fourth.activate_due_trust_changes(due).unwrap().is_empty());
    assert_eq!(fourth.trust_config(), wider);
}

/// Governance follows the same rules: adding an approver or lowering the
/// quorum widens and waits, removing an administrator narrows and applies at
/// once. A change needs a quorum of the administrators in force, so a
/// removed administrator no longer counts (A14), and the enrollment in force
/// must keep a quorum under the new governance.
#[test]
fn governance_changes_are_quorum_signed_by_the_admins_in_force_and_delay_widening() {
    let d = delayed();
    let s = &d.node.signer;
    let w = &d.c.world;
    let t0 = now();

    let mut approver = s.trust_config().successor().unwrap();
    approver.governance.approvers.push(oic_approval_verifier::ApproverCredential {
        credential_id: CredentialId::unchecked("new-approver"),
        person_id: CredentialId::unchecked("new-approver"),
        verifying_key: ed25519_dalek::SigningKey::from_bytes(&[77; 32]).verifying_key().into(),
        role: ApprovalRole::TreasuryApprover,
    });
    let out = s.propose_trust_change(TrustChange::SignerTrust(Box::new(sign(w, approver))), t0).unwrap();
    assert_eq!(out.diff.direction, ChangeDirection::Widening);
    assert_eq!(out.diff.entries.iter().map(|e| e.path.as_str()).collect::<Vec<_>>(), ["governance.approvers[new-approver]"]);
    assert_eq!(out.state, TrustChangeState::Scheduled { activates_at: UnixSeconds(t0.0 + DELAY) });

    // Removing admin-1 from the roster, who signed the enrollment in force,
    // would leave it one signature short: refused until admins 2 and 3
    // sign a newer one.
    let roster = |r: &AdminRoster, f: &dyn Fn(&mut AdminRoster), by: &[(CredentialId, ed25519_dalek::SigningKey)]| {
        let mut next = r.successor().unwrap();
        f(&mut next);
        TrustChange::AdminRoster(Box::new(oic_policy_kernel::sign_admin_roster(next, by).unwrap()))
    };
    let drop_first = |r: &mut AdminRoster| {
        r.admin_keys.remove(0);
    };
    assert_eq!(code(s.propose_trust_change(roster(&s.admin_roster(), &drop_first, &w.admins[1..3]), t0)), ErrorCode::InvalidSignature);
    let mut enrollment = s.material_enrollment().unwrap();
    enrollment.enrollment_epoch = Epoch(2);
    enrollment = oic_policy_kernel::sign_material_enrollment(enrollment, &w.admins[1..3]).unwrap();
    assert!(matches!(s.propose_trust_change(TrustChange::MaterialEnrollment(enrollment), t0).unwrap().state, TrustChangeState::Active { .. }));

    let out = s.propose_trust_change(roster(&s.admin_roster(), &drop_first, &w.admins[1..3]), t0).unwrap();
    assert_eq!((out.kind, out.diff.direction), (TrustChangeKind::AdminRoster, ChangeDirection::Narrowing));
    assert_eq!(out.diff.entries.iter().map(|e| e.path.as_str()).collect::<Vec<_>>(), ["admin_keys[admin-1]"]);
    assert_eq!(out.state, TrustChangeState::Active { at: t0 }, "narrowing applies at once");
    assert_eq!(s.admin_roster().admin_keys.len(), 2);
    assert_eq!(s.scheduled_trust_changes().len(), 1, "the scheduled approver is another kind and stays");

    // admin-1 left: with admin-2 it is no longer a quorum of the admins in
    // force, for the next roster and for every other administrative object.
    let lower = |r: &mut AdminRoster| r.admin_quorum = 1;
    assert_eq!(code(s.propose_trust_change(roster(&s.admin_roster(), &lower, &w.admins[..2]), t0)), ErrorCode::InvalidSignature);
    let mut by_removed = s.trust_config().successor().unwrap();
    by_removed.chain_profiles.clear();
    assert_eq!(
        code(s.propose_trust_change(TrustChange::SignerTrust(Box::new(sign_signer_trust_config(by_removed, &w.admins[..2]).unwrap())), t0)),
        ErrorCode::InvalidSignature
    );
    let out = s.propose_trust_change(roster(&s.admin_roster(), &lower, &w.admins[1..3]), t0).unwrap();
    assert_eq!(out.diff.direction, ChangeDirection::Widening, "a lower quorum widens");
    assert!(matches!(out.state, TrustChangeState::Scheduled { .. }));

    // A new key under a kept credential id could never collect both the
    // predecessor's and its own quorum: refused, rotate under a new id.
    let rotate = |r: &mut AdminRoster| r.admin_keys[0].1 = ed25519_dalek::SigningKey::from_bytes(&[78; 32]).verifying_key().into();
    assert_eq!(code(s.propose_trust_change(roster(&s.admin_roster(), &rotate, &w.admins[1..3]), t0)), ErrorCode::InvalidRequest);
}

/// The governance diff: new or changed admin keys, approvers and authority
/// keys and a lower quorum widen; removals and a higher quorum narrow.
#[test]
fn governance_diff_classifies_widening_and_narrowing() {
    let world = World::new();
    let before = world.trust_roots(vec![evm_profile()]).trust_config;
    let widens = |f: &dyn Fn(&mut SignerGovernance)| {
        let mut after = before.successor().unwrap();
        f(&mut after.governance);
        let d = signer_trust_diff(Some(&before), &after);
        assert!(!d.entries.is_empty(), "every governance field is diffed");
        d.direction == ChangeDirection::Widening
    };
    let other = ed25519_dalek::SigningKey::from_bytes(&[91; 32]).verifying_key();
    assert!(widens(&|g| g.authority_pubkey = other));
    assert!(widens(&|g| g.authority_key_id = KeyId::unchecked("authority-key-2")));
    assert!(!before.governance.approvers.is_empty());
    assert!(!widens(&|g| g.approvers.clear()));
    assert!(widens(&|g| g.approvers[0].role = ApprovalRole::SecurityApprover));

    // The roster diff: a new or changed admin key and a lower quorum widen.
    let r = world.admin_roster();
    let roster_widens = |f: &dyn Fn(&mut AdminRoster)| {
        let mut after = r.successor().unwrap();
        f(&mut after);
        let d = oic_authorization_state::admin_roster_diff(&r, &after);
        assert!(!d.entries.is_empty());
        d.direction == ChangeDirection::Widening
    };
    assert!(roster_widens(&|r| r.admin_keys.push((CredentialId::unchecked("admin-new"), other.into()))));
    assert!(roster_widens(&|r| r.admin_keys[0].1 = other.into()));
    assert!(!roster_widens(&|r| {
        r.admin_keys.pop();
    }));
    assert!(roster_widens(&|r| r.admin_quorum = 1));
    assert!(!roster_widens(&|r| r.admin_quorum = 3));
}

/// Every diff entry administrators approve is readable: ids, hex keys and
/// snake_case names, never Rust `Debug` output such as `FieldElement51(..)`.
#[test]
fn every_signer_trust_diff_entry_is_readable() {
    let world = World::new();
    let before = world.trust_roots(vec![evm_profile()]).trust_config;
    let mut after = before.successor().unwrap();
    let other = ed25519_dalek::SigningKey::from_bytes(&[91; 32]).verifying_key();
    let g = &mut after.governance;
    g.authority_pubkey = other;
    g.authority_key_id = KeyId::unchecked("authority-key-2");
    g.approvers[0].role = ApprovalRole::SecurityApprover;
    g.approvers.push(oic_approval_verifier::ApproverCredential {
        credential_id: CredentialId::unchecked("passkey"),
        person_id: CredentialId::unchecked("person-p"),
        verifying_key: oic_policy_kernel::ApproverKey::WebAuthn {
            public_key_sec1: Bytes(vec![2; 33]),
            rp_id: "custody.example".into(),
            allowed_origins: vec!["https://custody.example".into()],
            backup_eligible: false,
            aaguid: None,
        },
        role: ApprovalRole::TreasuryApprover,
    });
    after.accepted_verifier_builds.entry(AdapterId::unchecked("evm")).or_default().insert(Hash32([4; 32]));
    let mut changed = after.chain_profiles[0].clone();
    changed.network_binding = Bytes(vec![1, 2]);
    changed.display_name = "renamed".into();
    changed.accepted_versions.push("legacy".into());
    changed.finality_depth += 1;
    changed.accepted_trust_levels.push(EvidenceTrustLevel::SingleProvider);
    after.chain_profiles = vec![changed, sol_profile()];
    after.privilege_expansion_delay_seconds += 1;

    let diff = signer_trust_diff(Some(&before), &after);
    let values: Vec<&String> = diff.entries.iter().flat_map(|e| e.before.iter().chain(e.after.iter())).collect();
    assert!(values.len() > 12, "{diff:?}");
    for v in &values {
        assert!(!v.contains(['{', '(']) && !v.contains("Bytes") && !v.contains("Key"), "Debug output in a diff: {v}");
    }
    let hex = |k: &ed25519_dalek::VerifyingKey| k.to_bytes().iter().map(|b| format!("{b:02x}")).collect::<String>();
    let entry = |path: &str| diff.entries.iter().find(|e| e.path == path).unwrap_or_else(|| panic!("no {path} in {diff:?}"));
    assert_eq!(entry("governance.authority_pubkey").after, Some(hex(&other)));
    assert_eq!(entry("governance.authority_key_id").after.as_deref(), Some("authority-key-2"));
    assert_eq!(
        entry("governance.approvers[passkey]").after.as_deref(),
        Some(format!("credential passkey role=treasury_approver person=person-p key=webauthn es256 {} rp_id=custody.example origins=[https://custody.example] backup_eligible=false aaguid=none", "02".repeat(33)).as_str())
    );
    let p = |f: &str| format!("chain_profiles[{}].{f}", before.chain_profiles[0].chain_profile_id);
    assert_eq!(entry(&p("network_binding")).after.as_deref(), Some("0102"));
    assert_eq!(entry(&p("display_name")).after.as_deref(), Some("renamed"));
    assert!(entry(&p("accepted_trust_levels")).after.as_deref().unwrap().contains("single_provider"));
}

/// A store that fails its next write when `fail` is set.
struct FlakyStore {
    inner: InMemoryTrustChangeStore,
    fail: std::sync::atomic::AtomicBool,
}

impl TrustChangeStore for FlakyStore {
    fn load(&self) -> OicResult<Vec<ScheduledTrustChange>> {
        self.inner.load()
    }
    fn store(&self, changes: &[ScheduledTrustChange]) -> OicResult<()> {
        if self.fail.swap(false, std::sync::atomic::Ordering::SeqCst) {
            return Err(OicError::internal("disk full"));
        }
        self.inner.store(changes)
    }
}

/// A repeat of a scheduled change whose first store write failed writes
/// it again, so its success means the schedule survives a restart.
#[test]
fn repeating_a_scheduled_change_retries_a_failed_store_write() {
    let d = delayed();
    let store = Arc::new(FlakyStore { inner: InMemoryTrustChangeStore::default(), fail: false.into() });
    let s = reopen_with_store(&d, d.roots.clone(), store.clone()).unwrap();
    let mut wider = s.trust_config().successor().unwrap();
    wider.chain_profiles.push(sol_profile());
    let wider = TrustChange::SignerTrust(Box::new(sign(&d.c.world, wider)));
    store.fail.store(true, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(code(s.propose_trust_change(wider.clone(), now()).map(|_| ())), ErrorCode::Internal);
    assert!(store.load().unwrap().is_empty());
    let out = s.propose_trust_change(wider.clone(), now()).unwrap();
    assert!(matches!(out.state, TrustChangeState::Scheduled { .. }));
    assert_eq!(store.load().unwrap().iter().map(|c| c.change.clone()).collect::<Vec<_>>(), vec![wider], "the repeat stored it");
}

/// A deployment can drop a scheduled change its administrators' record
/// rejected; only the change with that hash goes, and it never activates.
///
/// Verify: `cargo test -p oic-signer --test trust_changes discard`
#[test]
fn discard_drops_only_the_named_scheduled_change() {
    let d = delayed();
    let s = &d.node.signer;
    let t0 = now();
    let held = s.trust_config();
    let mut wider = held.successor().unwrap();
    wider.privilege_expansion_delay_seconds = DELAY - 1;
    let wider = sign(&d.c.world, wider);
    let out = s.propose_trust_change(TrustChange::SignerTrust(Box::new(wider)), t0).unwrap();
    assert!(matches!(out.state, TrustChangeState::Scheduled { .. }));
    assert!(!s.discard_scheduled_trust_change(out.kind, Hash32([0; 32]), "another hash").unwrap());
    assert_eq!(s.scheduled_trust_changes().len(), 1);
    assert!(s.discard_scheduled_trust_change(out.kind, out.hash, "rejected").unwrap());
    assert!(s.scheduled_trust_changes().is_empty());
    assert!(s.activate_due_trust_changes(UnixSeconds(t0.0 + DELAY)).unwrap().is_empty());
    assert_eq!(s.trust_config(), held);
}

/// Codex finding on PR #113: a cancellation whose store write failed keeps
/// the change scheduled, so retrying it writes again and a restart cannot
/// restore a change the caller cancelled.
///
/// Verify: `cargo test -p oic-signer --test trust_changes discard`
#[test]
fn discard_retries_a_failed_store_write() {
    let d = delayed();
    let store = Arc::new(FlakyStore { inner: InMemoryTrustChangeStore::default(), fail: false.into() });
    let s = reopen_with_store(&d, d.roots.clone(), store.clone()).unwrap();
    let mut wider = s.trust_config().successor().unwrap();
    wider.chain_profiles.push(sol_profile());
    let out = s.propose_trust_change(TrustChange::SignerTrust(Box::new(sign(&d.c.world, wider))), now()).unwrap();
    assert_eq!(store.load().unwrap().len(), 1);
    store.fail.store(true, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(code(s.discard_scheduled_trust_change(out.kind, out.hash, "rejected")), ErrorCode::Internal);
    assert_eq!(s.scheduled_trust_changes().len(), 1, "still scheduled while the store holds it");
    assert!(s.discard_scheduled_trust_change(out.kind, out.hash, "rejected").unwrap(), "the retry writes again");
    assert!(store.load().unwrap().is_empty());
    assert!(reopen_with_store(&d, d.roots.clone(), store).unwrap().scheduled_trust_changes().is_empty(), "a restart restores nothing");
}

/// CodeRabbit finding on PR #113: a store file restored after a discard
/// does not bring the discarded schedule back; the same change proposed
/// again waits its own delay.
///
/// Verify: `cargo test -p oic-signer --test trust_changes discard`
#[test]
fn discard_survives_a_restored_store_file() {
    let d = delayed();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("trust-changes.cbor");
    let t0 = now();
    let s = reopen_with_store(&d, d.roots.clone(), Arc::new(FileTrustChangeStore::new(&path))).unwrap();
    let mut wider = s.trust_config().successor().unwrap();
    wider.chain_profiles.push(sol_profile());
    let wider = TrustChange::SignerTrust(Box::new(sign(&d.c.world, wider)));
    let out = s.propose_trust_change(wider.clone(), t0).unwrap();
    let copy = std::fs::read(&path).unwrap();
    assert!(s.discard_scheduled_trust_change(out.kind, out.hash, "rejected").unwrap());
    drop(s);
    std::fs::write(&path, copy).unwrap();
    let s = reopen_with_store(&d, d.roots.clone(), Arc::new(FileTrustChangeStore::new(&path))).unwrap();
    assert!(s.scheduled_trust_changes().is_empty(), "the restored copy is dropped");
    assert!(s.activate_due_trust_changes(UnixSeconds(t0.0 + DELAY)).unwrap().is_empty());
    let again = s.propose_trust_change(wider, UnixSeconds(t0.0 + 10)).unwrap();
    assert_eq!(again.state, TrustChangeState::Scheduled { activates_at: UnixSeconds(t0.0 + 10 + DELAY) });
    drop(s);
    let s = reopen_with_store(&d, d.roots.clone(), Arc::new(FileTrustChangeStore::new(&path))).unwrap();
    assert_eq!(s.scheduled_trust_changes().len(), 1, "the new schedule survives a restart");
}

/// Codex finding on PR #113: a change discarded and proposed again in the
/// same second is scheduled after the discarded time, so the new schedule
/// survives a restart instead of being dropped as the discarded copy.
///
/// Verify: `cargo test -p oic-signer --test trust_changes same_second`
#[test]
fn rescheduling_in_the_same_second_as_a_discard_survives_a_restart() {
    let d = delayed();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("trust-changes.cbor");
    let t0 = now();
    let s = reopen_with_store(&d, d.roots.clone(), Arc::new(FileTrustChangeStore::new(&path))).unwrap();
    let mut wider = s.trust_config().successor().unwrap();
    wider.chain_profiles.push(sol_profile());
    let wider = TrustChange::SignerTrust(Box::new(sign(&d.c.world, wider)));
    let out = s.propose_trust_change(wider.clone(), t0).unwrap();
    assert!(s.discard_scheduled_trust_change(out.kind, out.hash, "rejected").unwrap());
    let again = s.propose_trust_change(wider.clone(), t0).unwrap();
    assert_eq!(again.state, TrustChangeState::Scheduled { activates_at: UnixSeconds(t0.0 + DELAY + 1) }, "after the discarded time");
    // Discarded again, then proposed with a clock five seconds behind: the
    // discarded time is above now + delay.
    assert!(s.discard_scheduled_trust_change(again.kind, again.hash, "rejected").unwrap());
    let again = s.propose_trust_change(wider, UnixSeconds(t0.0 - 5)).unwrap();
    assert_eq!(again.state, TrustChangeState::Scheduled { activates_at: UnixSeconds(t0.0 + DELAY + 2) });
    drop(s);
    let s = reopen_with_store(&d, d.roots.clone(), Arc::new(FileTrustChangeStore::new(&path))).unwrap();
    assert_eq!(s.scheduled_trust_changes(), vec![again], "the acknowledged schedule survives a restart");
}

/// CodeRabbit finding on PR #113: a due change whose activation fails in
/// the ledger stays scheduled, so the next call puts it in force.
///
/// Verify: `cargo test -p oic-signer --test trust_changes activation_failure`
#[test]
fn activation_failure_keeps_the_change_scheduled() {
    let c = evm_case(0);
    let mut roots = c.world.trust_roots_for(vec![evm_profile()], &c.setup.m);
    c.world.resign_trust(&mut roots, |t| t.privilege_expansion_delay_seconds = DELAY);
    let fail = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let hook = fail.clone();
    let ledger = Arc::new(InMemoryLedger::new().with_fault_hook(Box::new(move |_, _| {
        if hook.load(std::sync::atomic::Ordering::SeqCst) { Err(OicError::internal("ledger unavailable")) } else { Ok(()) }
    })));
    let node = open_node(&pid(1), roots, c.setup.adapter.clone(), c.dev.clone(), ledger, Arc::new(InMemoryGenerationStore::new()));
    let s = &node.signer;
    let held = s.trust_config();
    let mut wider = held.successor().unwrap();
    wider.chain_profiles.push(sol_profile());
    let t0 = now();
    s.propose_trust_change(TrustChange::SignerTrust(Box::new(sign(&c.world, wider.clone()))), t0).unwrap();
    let due = UnixSeconds(t0.0 + DELAY);
    fail.store(true, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(code(s.activate_due_trust_changes(due)), ErrorCode::Internal);
    assert_eq!((s.trust_config(), s.scheduled_trust_changes().len()), (held, 1), "still scheduled");
    fail.store(false, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(s.activate_due_trust_changes(due).unwrap().len(), 1);
    assert_eq!(s.trust_config().config_epoch, wider.config_epoch);
}
