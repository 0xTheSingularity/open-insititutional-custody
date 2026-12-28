//! Pre-sign checks in the D1 authorization path: screening verdicts and
//! automated co-signer outcomes gate approvals and reservations, fail closed,
//! and reach the audit sink. Chain-agnostic: the authority sees only
//! intents, grants and claims, so the same checks hold for every adapter.
//!
//! Verify: `cargo test -p oic-authorization-state --test checks`.

use ed25519_dalek::{Signer as _, SigningKey};
use oic_authorization_state::*;
use oic_domain_types::*;
use oic_policy_kernel::{grant_signing_hash, intent_hash, policy_hash, ApproverCredential, ApproverKey, Decision};
use std::sync::Arc;

const NOW: u64 = 1_800_000_007;

fn config() -> AuthorityConfig {
    AuthorityConfig {
        institution_id: InstitutionId::unchecked("institution-checks"),
        environment_id: EnvironmentId::unchecked("testnet"),
        authority_key_id: KeyId::unchecked("authority-receipts"),
        admin_keys: [21, 22].into_iter().map(|s| (admin_id(s), key(s).verifying_key().into())).collect(),
        admin_quorum: 2,
        freeze_responders: vec![],
        release_receipt_ttl_seconds: 60,
        max_clock_skew_seconds: 10,
    }
}

fn admin_id(seed: u8) -> CredentialId {
    CredentialId::unchecked(format!("admin-{seed}"))
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn admin_sigs(hash: Hash32) -> Vec<CredentialSignature> {
    [21, 22]
        .into_iter()
        .map(|s| CredentialSignature {
            credential_id: admin_id(s),
            signature: SignatureBytes { scheme: SchemeId::Ed25519Pure, bytes: Bytes(key(s).sign(&hash.0).to_bytes().to_vec()) },
        })
        .collect()
}

fn vault() -> VaultId {
    VaultId::unchecked("ops-vault")
}

fn screening(providers: &[&str]) -> VaultScreening {
    VaultScreening {
        vault_id: vault(),
        denied_addresses: vec![ScreenedAddress { network_id: NetworkId::unchecked("btc-signet"), address: Bytes(vec![0x51; 34]) }],
        providers: providers.iter().map(|p| p.to_string()).collect(),
    }
}

fn policy(epoch: u64, screening: Vec<VaultScreening>, cosigner: Option<&str>) -> PolicyBundle {
    let mut p = PolicyBundle {
        policy_id: PolicyId::unchecked("policy-checks"),
        policy_epoch: Epoch(epoch),
        institution_id: config().institution_id,
        environment_id: config().environment_id,
        rules: vec![PolicyRule {
            rule_id: "ops".into(),
            vaults: vec![vault()],
            assets: vec![],
            destinations: vec![],
            purposes: vec![],
            max_amount_per_operation: Amount(1000),
            max_native_fee_per_operation: Amount(100),
            rolling_limits: vec![],
            required_approvals: 1,
            approval_roles: vec![ApprovalRole::TreasuryApprover],
            exclude_proposer: true,
            operating_window: None,
            vault_tiers: vec![],
            rolling_native_fee_limits: vec![],
            allowed_authenticator_aaguids: vec![],
            approval_tiers: vec![],
            cosigner: cosigner.map(CredentialId::unchecked),
        }],
        denied_destinations: vec![],
        denied_assets: vec![],
        max_evidence_age_seconds: 60,
        allowlist_version: 1,
        activation_epoch: Epoch(epoch),
        privilege_expansion_delay_seconds: 0,
        screening,
        administrative_signatures: vec![],
    };
    p.administrative_signatures = admin_sigs(policy_hash(&p).unwrap());
    p
}

fn intent() -> Intent {
    Intent {
        schema_version: 1,
        intent_id: IntentId::unchecked("intent-checks-1"),
        institution_id: config().institution_id,
        environment_id: config().environment_id,
        vault_id: vault(),
        chain_wallet_id: ChainWalletId::unchecked("btc-wallet"),
        chain_profile_id: ChainProfileId::unchecked("btc-signet-v1"),
        operation: IntentOperation::AssetTransfer {
            asset_id: AssetId::unchecked("btc-signet"),
            amount_base_units: Amount(500),
            destination_id: DestinationId::unchecked("beneficiary"),
            destination_version: 1,
        },
        constraints: IntentConstraints { max_network_fee_base_units: Amount(50), approval_mode: ApprovalMode::ExactCandidate, maximum_successful_payments: 1 },
        purpose: OperationPurpose::Settlement,
        external_reference: "checks-1".into(),
        proposer_credential_id: CredentialId::unchecked("proposer"),
        created_at: UnixSeconds(NOW),
    }
}

struct World {
    authority: Authority<InMemoryAuthorityStore>,
    audit: Arc<MemoryAuditSink>,
    intent: Intent,
    family: OperationFamilyId,
}

const HUMAN: u8 = 31;
const COSIGNER: u8 = 32;

impl World {
    fn new(policy: PolicyBundle) -> Self {
        let audit = Arc::new(MemoryAuditSink::default());
        let authority = Authority::open(Arc::new(InMemoryAuthorityStore::new()), 0, config(), key(90), Arc::new(ManualClock::new(NOW)))
            .unwrap()
            .with_audit(audit.clone());
        authority.set_policy(&policy).unwrap();
        for (seed, id, role) in [(HUMAN, "human", ApprovalRole::TreasuryApprover), (COSIGNER, "cosigner", ApprovalRole::Automated)] {
            let proposal = CredentialChange {
                institution_id: config().institution_id,
                environment_id: config().environment_id,
                credential_id: CredentialId::unchecked(id),
                previous_change: 0,
                credential: Some(ApproverCredential {
                    credential_id: CredentialId::unchecked(id),
                    person_id: CredentialId::unchecked(format!("person-{id}")),
                    verifying_key: ApproverKey::Ed25519(key(seed).verifying_key()),
                    role,
                }),
            };
            authority.change_credential(proposal.clone(), admin_sigs(proposal.hash().unwrap())).unwrap();
        }
        let intent = intent();
        let key = IdempotencyKey { institution_id: config().institution_id, route: "POST /v1/intents".into(), key: "checks-1".into() };
        let family = authority.register_intent(&intent, intent_hash(&intent).unwrap(), key).unwrap().operation_family_id;
        World { authority, audit, intent, family }
    }

    fn grant(&self, seed: u8, id: &str, role: ApprovalRole) -> ApprovalGrant {
        let body = ApprovalGrantBody {
            grant_id: GrantId::unchecked(format!("grant-{id}")),
            institution_id: config().institution_id,
            environment_id: config().environment_id,
            vault_id: vault(),
            intent_id: self.intent.intent_id.clone(),
            intent_hash: intent_hash(&self.intent).unwrap(),
            policy_id: PolicyId::unchecked("policy-checks"),
            policy_epoch: self.authority.current_policy().unwrap().0,
            scope: GrantScope::ExactCandidate { candidate_id: CandidateId::unchecked("cand-1"), candidate_revision: 1, preview_hash: Hash32([7; 32]) },
            approver_credential_id: CredentialId::unchecked(id),
            approver_role: role,
            issued_at: UnixSeconds(NOW),
            expires_at: UnixSeconds(NOW + 600),
        };
        let sig = key(seed).sign(&grant_signing_hash(&body).unwrap().0);
        ApprovalGrant { body, signature: SignatureBytes { scheme: SchemeId::Ed25519Pure, bytes: Bytes(sig.to_bytes().to_vec()) } }
    }

    fn human(&self) -> ApprovalGrant {
        self.grant(HUMAN, "human", ApprovalRole::TreasuryApprover)
    }

    fn cosigner(&self) -> ApprovalGrant {
        self.grant(COSIGNER, "cosigner", ApprovalRole::Automated)
    }

    fn reserve(&self, grants: Vec<ApprovalGrant>) -> OicResult<(Reservation, AuthorityReceipt)> {
        let (policy_epoch, policy_hash) = self.authority.current_policy().unwrap();
        self.authority.reserve(ReserveRequest {
            family_id: self.family.clone(),
            candidate_id: CandidateId::unchecked("cand-1"),
            candidate_revision: 1,
            vault_id: vault(),
            intent_id: self.intent.intent_id.clone(),
            policy_epoch,
            policy_hash,
            claims: ResourceClaims {
                resources: vec![NativeResource::BitcoinUtxo {
                    network_id: NetworkId::unchecked("btc-signet"),
                    txid: Bytes(vec![0x11; 32]),
                    vout: 0,
                }],
                asset_outflows: vec![AssetOutflow { asset_id: AssetId::unchecked("btc-signet"), amount_base_units: Amount(500) }],
                native_fees: vec![NativeFee { network_id: NetworkId::unchecked("btc-signet"), amount_base_units: Amount(20) }],
            },
            grants,
            envelope_body_hash: Hash32([0x42; 32]),
            signer_session_id: SigningSessionId::unchecked("session-1"),
            issuance_deadline: UnixSeconds(NOW + 60),
            policy_decision: Decision::Allow { rule_id: "ops".into() },
            exposure_limits: vec![],
        })
    }

    fn screen(&self, outcome: CheckOutcome, entry: &VaultScreening) -> OicResult<u64> {
        let verdict = CheckVerdict { kind: CheckKind::Screening, outcome, config_hash: screening_config_hash(entry).unwrap(), detail: format!("test:{outcome:?}") };
        self.authority.record_check(&self.intent, verdict)
    }

    fn checks_in_audit(&self) -> Vec<(CheckKind, CheckOutcome)> {
        self.audit
            .events()
            .into_iter()
            .filter_map(|e| match e {
                AuthorityEvent::CheckRecorded { kind, outcome, .. } => Some((kind, outcome)),
                _ => None,
            })
            .collect()
    }
}

/// A screening `Fail` refuses the approval and the reservation, is final,
/// and is written to the audit sink.
#[test]
fn screening_deny_refuses() {
    let entry = screening(&["chainalysis"]);
    let w = World::new(policy(1, vec![entry.clone()], None));
    w.screen(CheckOutcome::Fail, &entry).unwrap();
    let e = w.authority.approve(&w.intent, w.human()).unwrap_err();
    assert_eq!(e.code, ErrorCode::PolicyDenied, "{e:?}");
    assert!(e.detail.contains("screening refused"), "{e:?}");
    assert_eq!(w.reserve(vec![w.human()]).unwrap_err().code, ErrorCode::PolicyDenied);
    assert_eq!(w.screen(CheckOutcome::Pass, &entry).unwrap_err().code, ErrorCode::Conflict, "a failed screening is final");
    assert_eq!(w.checks_in_audit(), vec![(CheckKind::Screening, CheckOutcome::Fail)]);
}

/// A screening `Fail` that lands after the reservation (a concurrent
/// screening request) refuses the release, so no issuance is committed.
#[test]
fn screening_deny_after_reservation_refuses_release() {
    let entry = screening(&["chainalysis"]);
    let w = World::new(policy(1, vec![entry.clone()], None));
    w.screen(CheckOutcome::Pass, &entry).unwrap();
    w.authority.approve(&w.intent, w.human()).unwrap();
    let (reservation, _) = w.reserve(vec![w.human()]).unwrap();
    w.screen(CheckOutcome::Fail, &entry).unwrap();
    let e = w
        .authority
        .release(ReleaseRequest {
            reservation_id: reservation.reservation_id.clone(),
            reservation_version: reservation.reservation_version,
            envelope_body_hash: Hash32([0x42; 32]),
            signer_session_id: SigningSessionId::unchecked("session-1"),
            expected_policy_epoch: reservation.policy_epoch,
            freshness: FreshnessContext { now: UnixSeconds(NOW) },
        })
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::PolicyDenied, "{e:?}");
    assert!(w.authority.releases_before(u64::MAX).unwrap().is_empty(), "no issuance committed");
}

/// No verdict and an `Unavailable` verdict (what the API records on a
/// provider timeout) both refuse; a later `Pass` lets approvals count.
#[test]
fn provider_timeout_fails_closed() {
    let entry = screening(&["chainalysis"]);
    let w = World::new(policy(1, vec![entry.clone()], None));
    assert_eq!(w.authority.approve(&w.intent, w.human()).unwrap_err().code, ErrorCode::PolicyDenied, "no verdict refuses");
    w.screen(CheckOutcome::Unavailable, &entry).unwrap();
    let e = w.authority.approve(&w.intent, w.human()).unwrap_err();
    assert_eq!(e.code, ErrorCode::PolicyDenied);
    assert!(e.detail.contains("Unavailable"), "{e:?}");
    w.screen(CheckOutcome::Pass, &entry).unwrap();
    w.authority.approve(&w.intent, w.human()).unwrap();
    w.reserve(vec![w.human()]).unwrap();
    assert_eq!(w.checks_in_audit(), vec![(CheckKind::Screening, CheckOutcome::Unavailable), (CheckKind::Screening, CheckOutcome::Pass)]);
}

/// A verdict made under one screening configuration does not satisfy a
/// changed one, a verdict for a configuration not in the policy is stale,
/// and an `Unavailable` cannot replace a `Pass` for the same configuration.
#[test]
fn screening_verdict_is_bound_to_its_configuration() {
    let entry = screening(&["chainalysis"]);
    let w = World::new(policy(1, vec![entry.clone()], None));
    let other = screening(&["elliptic"]);
    assert_eq!(w.screen(CheckOutcome::Pass, &other).unwrap_err().code, ErrorCode::StalePolicy);
    w.screen(CheckOutcome::Pass, &entry).unwrap();
    // A slower concurrent screening that timed out does not undo the Pass.
    assert_eq!(w.screen(CheckOutcome::Unavailable, &entry).unwrap_err().code, ErrorCode::Conflict);
    w.authority.approve(&w.intent, w.human()).unwrap();
    w.authority.set_policy(&policy(2, vec![other.clone()], None)).unwrap();
    let e = w.reserve(vec![]).unwrap_err();
    assert_eq!(e.code, ErrorCode::PolicyDenied, "{e:?}");
    assert!(e.detail.contains("current screening configuration"), "{e:?}");
}

/// An unscreened vault needs no verdict.
#[test]
fn unscreened_vault_needs_no_verdict() {
    let w = World::new(policy(1, vec![], None));
    w.authority.approve(&w.intent, w.human()).unwrap();
    w.reserve(vec![w.human()]).unwrap();
}

/// A co-signer reject is final: approvals and the reservation are refused
/// even with the human quorum, and the reject lands in the audit log.
#[test]
fn cosigner_reject_refuses() {
    let w = World::new(policy(1, vec![], Some("cosigner")));
    let verdict = |outcome| CheckVerdict {
        kind: CheckKind::Cosigner,
        outcome,
        config_hash: cosigner_config_hash(&CredentialId::unchecked("cosigner")).unwrap(),
        detail: "cosigner rejected: velocity".into(),
    };
    w.authority.approve(&w.intent, w.human()).unwrap();
    w.authority.record_check(&w.intent, verdict(CheckOutcome::Fail)).unwrap();
    let e = w.reserve(vec![w.human()]).unwrap_err();
    assert_eq!(e.code, ErrorCode::PolicyDenied);
    assert!(e.detail.contains("co-signer rejected"), "{e:?}");
    assert_eq!(w.authority.approve(&w.intent, w.cosigner()).unwrap_err().code, ErrorCode::PolicyDenied);
    assert_eq!(w.authority.record_check(&w.intent, verdict(CheckOutcome::Pass)).unwrap_err().code, ErrorCode::Conflict);
    assert_eq!(w.checks_in_audit(), vec![(CheckKind::Cosigner, CheckOutcome::Fail)]);
}

/// A rule with a co-signer reserves only with the co-signer's recorded
/// `Automated` grant, which does not count toward the human quorum.
#[test]
fn missing_cosigner_signature_refuses() {
    let w = World::new(policy(1, vec![], Some("cosigner")));
    w.authority.approve(&w.intent, w.human()).unwrap();
    let e = w.reserve(vec![w.human()]).unwrap_err();
    assert_eq!(e.code, ErrorCode::ApprovalRequired);
    assert!(e.detail.contains("co-signer"), "{e:?}");
    assert_eq!(w.reserve(vec![w.cosigner()]).unwrap_err().code, ErrorCode::ApprovalRequired, "an unrecorded co-signer grant does not count");
    w.authority.approve(&w.intent, w.cosigner()).unwrap();
    assert_eq!(w.reserve(vec![w.cosigner()]).unwrap_err().code, ErrorCode::ApprovalRequired, "the co-signer is not a human approver");
    w.reserve(vec![w.human(), w.cosigner()]).unwrap();
}

/// A rule that requires listed device-bound authenticators still refuses a
/// human Ed25519 key, but accepts its named `Automated` co-signer's key.
#[test]
fn cosigner_is_exempt_from_the_human_authenticator_allowlist() {
    let mut p = policy(1, vec![], Some("cosigner"));
    p.rules[0].allowed_authenticator_aaguids = vec![Bytes(vec![7; 16])];
    p.administrative_signatures = admin_sigs(policy_hash(&p).unwrap());
    let w = World::new(p);
    assert_eq!(w.authority.approve(&w.intent, w.human()).unwrap_err().code, ErrorCode::PolicyDenied, "human key is not a listed authenticator");
    w.authority.approve(&w.intent, w.cosigner()).unwrap();
}

/// RFC 0001 §12.2: once a candidate may be signed, a screening verdict that
/// turns to `Fail` (the destination is now denied) still lets a cancellation
/// (no asset outflow, the same native resource) be approved, reserved and
/// released, so the signed payment can be stopped. A transfer replacement
/// is still refused.
#[test]
fn screening_fail_after_signing_still_allows_a_cancellation() {
    let entry = screening(&["chainalysis"]);
    let w = World::new(policy(1, vec![entry.clone()], None));
    w.screen(CheckOutcome::Pass, &entry).unwrap();
    w.authority.approve(&w.intent, w.human()).unwrap();
    let release = |r: &Reservation, session: &str, envelope: u8| {
        w.authority.release(ReleaseRequest {
            reservation_id: r.reservation_id.clone(),
            reservation_version: r.reservation_version,
            envelope_body_hash: Hash32([envelope; 32]),
            signer_session_id: SigningSessionId::unchecked(session),
            expected_policy_epoch: r.policy_epoch,
            freshness: FreshnessContext { now: UnixSeconds(NOW) },
        })
    };
    let (first, _) = w.reserve(vec![w.human()]).unwrap();
    release(&first, "session-1", 0x42).unwrap();
    w.screen(CheckOutcome::Fail, &entry).unwrap();

    // Revision 2: the human's exact grant for it replaces the earlier one.
    let mut grant = w.human();
    grant.body.grant_id = GrantId::unchecked("grant-human-r2");
    grant.body.scope = GrantScope::ExactCandidate { candidate_id: CandidateId::unchecked("cand-2"), candidate_revision: 2, preview_hash: Hash32([8; 32]) };
    let sig = key(HUMAN).sign(&grant_signing_hash(&grant.body).unwrap().0);
    grant.signature = SignatureBytes { scheme: SchemeId::Ed25519Pure, bytes: Bytes(sig.to_bytes().to_vec()) };
    w.authority.approve(&w.intent, grant.clone()).unwrap();

    let (policy_epoch, policy_hash) = w.authority.current_policy().unwrap();
    let reserve = |outflows: Vec<AssetOutflow>| {
        w.authority.reserve(ReserveRequest {
            family_id: w.family.clone(),
            candidate_id: CandidateId::unchecked("cand-2"),
            candidate_revision: 2,
            vault_id: vault(),
            intent_id: w.intent.intent_id.clone(),
            policy_epoch,
            policy_hash,
            claims: ResourceClaims {
                resources: vec![NativeResource::BitcoinUtxo { network_id: NetworkId::unchecked("btc-signet"), txid: Bytes(vec![0x11; 32]), vout: 0 }],
                asset_outflows: outflows,
                native_fees: vec![NativeFee { network_id: NetworkId::unchecked("btc-signet"), amount_base_units: Amount(30) }],
            },
            grants: vec![grant.clone()],
            envelope_body_hash: Hash32([0x43; 32]),
            signer_session_id: SigningSessionId::unchecked("session-2"),
            issuance_deadline: UnixSeconds(NOW + 60),
            policy_decision: Decision::Allow { rule_id: "ops".into() },
            exposure_limits: vec![],
        })
    };
    let transfer = vec![AssetOutflow { asset_id: AssetId::unchecked("btc-signet"), amount_base_units: Amount(500) }];
    assert_eq!(reserve(transfer).unwrap_err().code, ErrorCode::PolicyDenied, "a transfer replacement is still screened");
    let (cancel, _) = reserve(vec![]).unwrap();
    release(&cancel, "session-2", 0x43).unwrap();
}
