//! Signer trust changes (RFC 0001 §4.2): the verifier builds, chain
//! profiles and material enrollment a running signer accepts change only
//! through ordered, admin-quorum-signed proposals with a before/after diff;
//! widening waits for the expansion delay, narrowing applies at once, and a
//! restart cannot skip the delay.
//!
//! Verify: `cargo test -p oic-signer --test trust_changes`

mod common;

use common::*;
use oic_adapter_api::ChainAdapter;
use oic_authorization_state::ChangeDirection;
use oic_domain_types::*;
use oic_one_time_state_ledger::InMemoryLedger;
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
    let out = s.propose_trust_change(TrustChange::SignerTrust(narrower.clone()), t0).unwrap();
    assert_eq!(out.diff.direction, ChangeDirection::Narrowing);
    assert_eq!(out.state, TrustChangeState::Active { at: t0 });
    assert_eq!(s.trust_config(), narrower);
    assert_eq!(code(s.verify_envelope(&d.env, &d.c.setup.m, now())), ErrorCode::UnsupportedCapability);

    let mut wider = narrower.successor().unwrap();
    wider.accepted_verifier_builds.insert(AdapterId::unchecked("evm"), [oic_adapter_evm::verifier_build_hash()].into());
    let wider = sign(&d.c.world, wider);
    let out = s.propose_trust_change(TrustChange::SignerTrust(wider.clone()), t0).unwrap();
    assert_eq!(out.diff.direction, ChangeDirection::Widening);
    assert_eq!(out.diff.entries.len(), 1);
    assert!(out.diff.entries[0].path.starts_with("accepted_verifier_builds[evm]"), "{}", out.diff.entries[0].path);
    let due = UnixSeconds(t0.0 + DELAY);
    assert_eq!(out.state, TrustChangeState::Scheduled { activates_at: due });
    let later = UnixSeconds(t0.0 + 10);
    assert_eq!(s.propose_trust_change(TrustChange::SignerTrust(wider.clone()), later).unwrap().state, out.state, "a repeat keeps the first activation time");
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
    assert_eq!(code(s.propose_trust_change(TrustChange::SignerTrust(one_admin), now())), ErrorCode::InvalidSignature);
    let mut foreign = next.clone();
    foreign.institution_id = InstitutionId::unchecked("other");
    assert_eq!(code(s.propose_trust_change(TrustChange::SignerTrust(sign(&d.c.world, foreign)), now())), ErrorCode::InvalidRequest);
    let mut skipped = next.clone();
    skipped.config_epoch = Epoch(3);
    assert_eq!(code(s.propose_trust_change(TrustChange::SignerTrust(sign(&d.c.world, skipped)), now())), ErrorCode::Conflict);
    let mut forked = next.clone();
    forked.previous_config_hash = Some(Hash32([7; 32]));
    assert_eq!(code(s.propose_trust_change(TrustChange::SignerTrust(sign(&d.c.world, forked)), now())), ErrorCode::Conflict);
    assert!(s.scheduled_trust_changes().is_empty());
    assert_eq!(s.trust_config(), genesis);

    let next = sign(&d.c.world, next);
    let out = s.propose_trust_change(TrustChange::SignerTrust(next.clone()), now()).unwrap();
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
    assert_eq!(diff(&|s| s[0].public_key.bytes = Bytes(vec![9; 32])).direction, ChangeDirection::Widening, "a new key under an id");
    assert_eq!(diff(&|s| s[0].kind = EvidenceSourceKind::Provider).direction, ChangeDirection::Widening);
    assert_eq!(diff(&|s| s[1] = source("node-c", 3)).direction, ChangeDirection::Widening, "a swap gains a source");
    assert_eq!(diff(&|s| s.reverse()).entries, vec![], "order alone changes nothing");
}
