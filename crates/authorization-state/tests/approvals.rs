//! Ordered approval contracts through public D1 and deterministic replay APIs.
//! These tests authenticate real ES256 assertions; they do not exercise browser
//! enrollment, a consensus network, or the adapter/kernel evaluation of a payment.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ed25519_dalek::{Signer as _, SigningKey as AdminKey};
use oic_authorization_state::*;
use oic_canonical_encoding::{canonical_bytes, from_canonical_bytes};
use oic_domain_types::*;
use oic_policy_kernel::{
    grant_signing_hash, intent_hash, policy_hash, ApproverCredential, ApproverKey, Decision,
};
use oic_webauthn::{encode_assertion, Assertion};
use p256::ecdsa::{Signature, SigningKey};
use sha2::{Digest as _, Sha256};
use std::path::PathBuf;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};

const NOW: u64 = 1_800_000_007;
const RP: &str = "custody.example";
const ORIGIN: &str = "https://approver.custody.example";

fn config() -> AuthorityConfig {
    AuthorityConfig {
        institution_id: InstitutionId::unchecked("institution-approvals"),
        environment_id: EnvironmentId::unchecked("test-approvals"),
        authority_key_id: KeyId::unchecked("authority-receipts"),
        admin_keys: [21, 22, 23]
            .into_iter()
            .map(|seed| (admin_id(seed), admin_key(seed).verifying_key().into()))
            .collect(),
        admin_quorum: 2,
        freeze_responders: vec![],
        release_receipt_ttl_seconds: 60,
        max_clock_skew_seconds: 10,
    }
}

fn admin_id(seed: u8) -> CredentialId {
    CredentialId::unchecked(format!("admin-{seed}"))
}

fn admin_key(seed: u8) -> AdminKey {
    AdminKey::from_bytes(&[seed; 32])
}

fn signatures(hash: Hash32) -> Vec<CredentialSignature> {
    [21, 23]
        .into_iter()
        .map(|seed| CredentialSignature {
            credential_id: admin_id(seed),
            signature: SignatureBytes {
                scheme: SchemeId::Ed25519Pure,
                bytes: Bytes(admin_key(seed).sign(&hash.0).to_bytes().to_vec()),
            },
        })
        .collect()
}

fn change(
    credential_id: CredentialId,
    previous_change: u64,
    credential: Option<ApproverCredential>,
) -> CredentialChange {
    CredentialChange {
        institution_id: config().institution_id,
        environment_id: config().environment_id,
        credential_id,
        previous_change,
        credential,
    }
}

fn policy(required: u8) -> PolicyBundle {
    policy_with_aaguids(required, vec![])
}

fn policy_with_aaguids(required: u8, aaguids: Vec<Bytes>) -> PolicyBundle {
    let mut policy = PolicyBundle {
        policy_id: PolicyId::unchecked("policy-approvals"),
        policy_epoch: Epoch(4),
        institution_id: config().institution_id,
        environment_id: config().environment_id,
        rules: vec![PolicyRule {
            rule_id: "treasury-transfer".into(),
            vaults: vec![VaultId::unchecked("treasury-vault")],
            assets: vec![AssetId::unchecked("native-sol")],
            destinations: vec![],
            purposes: vec![],
            max_amount_per_operation: Amount(1000),
            max_native_fee_per_operation: Amount(100),
            rolling_limits: vec![],
            required_approvals: required,
            approval_roles: vec![ApprovalRole::TreasuryApprover],
            exclude_proposer: true,
            operating_window: None,
            vault_tiers: vec![],
            rolling_native_fee_limits: vec![],
            allowed_authenticator_aaguids: aaguids, approval_tiers: vec![], cosigner: None,
        }],
        denied_destinations: vec![],
        denied_assets: vec![],
        max_evidence_age_seconds: 60,
        allowlist_version: 1,
        activation_epoch: Epoch(4),
        privilege_expansion_delay_seconds: 0,
        screening: vec![],
        administrative_signatures: vec![],
    };
    policy.administrative_signatures = signatures(policy_hash(&policy).unwrap());
    policy
}

fn intent(proposer: &str) -> Intent {
    Intent {
        schema_version: 1,
        intent_id: IntentId::unchecked("intent-payroll-7"),
        institution_id: config().institution_id,
        environment_id: config().environment_id,
        vault_id: VaultId::unchecked("treasury-vault"),
        chain_wallet_id: ChainWalletId::unchecked("solana-wallet"),
        chain_profile_id: ChainProfileId::unchecked("solana-devnet-v1"),
        operation: IntentOperation::AssetTransfer {
            asset_id: AssetId::unchecked("native-sol"),
            amount_base_units: Amount(137),
            destination_id: DestinationId::unchecked("beneficiary-9"),
            destination_version: 3,
        },
        constraints: IntentConstraints {
            max_network_fee_base_units: Amount(11),
            approval_mode: ApprovalMode::ExactCandidate,
            maximum_successful_payments: 1,
        },
        purpose: OperationPurpose::Settlement,
        external_reference: "payroll-7".into(),
        proposer_credential_id: CredentialId::unchecked(proposer),
        created_at: UnixSeconds(NOW),
    }
}

struct Passkey {
    key: SigningKey,
    credential: ApproverCredential,
    /// Signature counter: rises with every assertion, like an authenticator's.
    counter: std::cell::Cell<u32>,
}

impl Passkey {
    fn new(seed: u8, credential: &str, person: &str) -> Self {
        let key = SigningKey::from_slice(&[seed; 32]).unwrap();
        let public_key_sec1 = Bytes(
            key.verifying_key()
                .to_encoded_point(true)
                .as_bytes()
                .to_vec(),
        );
        Self {
            key,
            credential: ApproverCredential {
                credential_id: CredentialId::unchecked(credential),
                person_id: CredentialId::unchecked(person),
                verifying_key: ApproverKey::WebAuthn {
                    public_key_sec1,
                    rp_id: RP.into(),
                    allowed_origins: vec![ORIGIN.into()],
                    backup_eligible: false,
                    aaguid: None,
                },
                role: ApprovalRole::TreasuryApprover,
            },
            counter: std::cell::Cell::new(0x0102_0303),
        }
    }

    fn proposal(&self) -> CredentialChange {
        change(
            self.credential.credential_id.clone(),
            0,
            Some(self.credential.clone()),
        )
    }

    fn grant(&self, body: ApprovalGrantBody) -> ApprovalGrant {
        let hash = grant_signing_hash(&body).unwrap();
        self.grant_with(body, hash, ORIGIN, 0x05)
    }

    /// A grant whose authenticator reports exactly `count`.
    fn grant_counted(&self, body: ApprovalGrantBody, count: u32) -> ApprovalGrant {
        self.counter.set(count - 1);
        self.grant(body)
    }

    fn grant_with(
        &self,
        body: ApprovalGrantBody,
        challenge: Hash32,
        origin: &str,
        flags: u8,
    ) -> ApprovalGrant {
        let client = serde_json::to_vec(&serde_json::json!({
            "type": "webauthn.get", "challenge": URL_SAFE_NO_PAD.encode(challenge.0),
            "origin": origin, "crossOrigin": false,
        }))
        .unwrap();
        let mut auth = Sha256::digest(RP.as_bytes()).to_vec();
        auth.push(flags);
        let count = self.counter.get() + 1;
        self.counter.set(count);
        auth.extend_from_slice(&count.to_be_bytes());
        let mut signed = auth.clone();
        signed.extend_from_slice(&Sha256::digest(&client));
        let signature: Signature = self.key.sign(&signed);
        let der = signature.to_der();
        let bytes = encode_assertion(Assertion {
            authenticator_data: &auth,
            client_data_json: &client,
            signature: der.as_bytes(),
        })
        .unwrap();
        ApprovalGrant {
            body,
            signature: SignatureBytes {
                scheme: SchemeId::WebAuthnEs256,
                bytes: Bytes(bytes),
            },
        }
    }
}

struct Scenario<S: AuthorityStore> {
    authority: Authority<S>,
    clock: Arc<ManualClock>,
    intent: Intent,
    registered: RegisteredIntent,
}

impl<S: AuthorityStore> Scenario<S> {
    fn new(store: Arc<S>, required: u8, proposer: &str) -> Self {
        Self::with_policy(store, policy(required), proposer)
    }

    fn with_policy(store: Arc<S>, policy: PolicyBundle, proposer: &str) -> Self {
        Self::with_intent(store, policy, intent(proposer))
    }

    fn with_intent(store: Arc<S>, policy: PolicyBundle, intent: Intent) -> Self {
        let clock = Arc::new(ManualClock::new(NOW));
        let authority = Authority::open(store, 0, config(), admin_key(90), clock.clone()).unwrap();
        authority.set_policy(&policy).unwrap();
        let registered = authority
            .register_intent(
                &intent,
                intent_hash(&intent).unwrap(),
                IdempotencyKey {
                    institution_id: config().institution_id,
                    route: "POST /v1/intents".into(),
                    key: "payroll-7".into(),
                },
            )
            .unwrap();
        Self {
            authority,
            clock,
            intent,
            registered,
        }
    }

    fn enroll(&self, passkey: &Passkey) -> u64 {
        let proposal = passkey.proposal();
        self.authority
            .change_credential(proposal.clone(), signatures(proposal.hash().unwrap()))
            .unwrap()
    }

    fn body(&self, passkey: &Passkey) -> ApprovalGrantBody {
        ApprovalGrantBody {
            grant_id: GrantId::unchecked(format!("grant-{}", passkey.credential.credential_id)),
            institution_id: config().institution_id,
            environment_id: config().environment_id,
            vault_id: self.intent.vault_id.clone(),
            intent_id: self.intent.intent_id.clone(),
            intent_hash: intent_hash(&self.intent).unwrap(),
            policy_id: PolicyId::unchecked("policy-approvals"),
            policy_epoch: Epoch(4),
            scope: GrantScope::ExactCandidate {
                candidate_id: CandidateId::unchecked("candidate-payroll-7"),
                candidate_revision: 3,
                preview_hash: Hash32([0x41; 32]),
            },
            approver_credential_id: passkey.credential.credential_id.clone(),
            approver_role: ApprovalRole::TreasuryApprover,
            issued_at: UnixSeconds(NOW),
            expires_at: UnixSeconds(NOW + 120),
        }
    }

    fn request(&self, grants: Vec<ApprovalGrant>) -> ReserveRequest {
        let (policy_epoch, policy_hash) = self.authority.current_policy().unwrap();
        ReserveRequest {
            family_id: self.registered.operation_family_id.clone(),
            candidate_id: CandidateId::unchecked("candidate-payroll-7"),
            candidate_revision: 3,
            vault_id: self.intent.vault_id.clone(),
            intent_id: self.intent.intent_id.clone(),
            policy_epoch,
            policy_hash,
            claims: ResourceClaims {
                resources: vec![NativeResource::SolanaBlockhash {
                    network_id: NetworkId::unchecked("solana-devnet"),
                    fee_payer: Bytes(vec![0x91; 32]),
                    blockhash: Bytes(vec![0x92; 32]),
                }],
                asset_outflows: vec![{
                    let IntentOperation::AssetTransfer {
                        asset_id,
                        amount_base_units,
                        ..
                    } = &self.intent.operation;
                    AssetOutflow {
                        asset_id: asset_id.clone(),
                        amount_base_units: *amount_base_units,
                    }
                }],
                native_fees: vec![NativeFee {
                    network_id: NetworkId::unchecked("solana-devnet"),
                    amount_base_units: Amount(11),
                }],
            },
            grants,
            envelope_body_hash: Hash32([0x42; 32]),
            signer_session_id: SigningSessionId::unchecked("signer-session-7"),
            issuance_deadline: UnixSeconds(NOW + 90),
            policy_decision: Decision::Allow {
                rule_id: "treasury-transfer".into(),
            },
            exposure_limits: vec![],
        }
    }

    fn release(&self, request: &ReserveRequest) -> ReleaseRequest {
        ReleaseRequest {
            reservation_id: reservation_id_for(
                &request.family_id,
                &request.candidate_id,
                request.candidate_revision,
            )
            .unwrap(),
            reservation_version: 1,
            envelope_body_hash: request.envelope_body_hash,
            signer_session_id: request.signer_session_id.clone(),
            expected_policy_epoch: request.policy_epoch,
            freshness: FreshnessContext {
                now: self.clock.now(),
            },
        }
    }

    fn snapshot(&self) -> AuthorityState {
        self.authority.store().read(Clone::clone).unwrap()
    }

    fn reject<T>(&self, expected: ErrorCode, operation: impl FnOnce() -> OicResult<T>) {
        let before = self.snapshot();
        let error = operation().err().expect("operation must fail");
        assert_eq!(error.code, expected, "{}", error.detail);
        assert_eq!(
            self.snapshot(),
            before,
            "a rejection must not consume an approval or issue output"
        );
    }
}

fn setup(required: u8, proposer: &str) -> Scenario<InMemoryAuthorityStore> {
    Scenario::new(Arc::new(InMemoryAuthorityStore::new()), required, proposer)
}

#[test]
fn real_two_person_webauthn_grants_require_ordered_approval_before_reserve() {
    let scenario = setup(2, "proposer");
    let alice = Passkey::new(51, "alice-passkey", "alice");
    let bob = Passkey::new(63, "bob-passkey", "bob");
    let alice_grant = alice.grant(scenario.body(&alice));
    let bob_grant = bob.grant(scenario.body(&bob));
    let request = scenario.request(vec![alice_grant.clone(), bob_grant.clone()]);
    assert_eq!(scenario.authority.approval_credentials().unwrap(), None);
    scenario.reject(ErrorCode::InvalidSignature, || {
        scenario.authority.reserve(request.clone())
    });
    scenario.enroll(&alice);
    scenario.enroll(&bob);
    scenario.reject(ErrorCode::ApprovalRequired, || {
        scenario.authority.reserve(request.clone())
    });
    let first = scenario
        .authority
        .approve(&scenario.intent, alice_grant.clone())
        .unwrap();
    scenario.reject(ErrorCode::ApprovalRequired, || {
        scenario.authority.reserve(request.clone())
    });
    scenario.reject(ErrorCode::ApprovalRequired, || {
        scenario
            .authority
            .reserve(scenario.request(vec![alice_grant.clone()]))
    });
    let second = scenario
        .authority
        .approve(&scenario.intent, bob_grant)
        .unwrap();
    assert!(second > first);
    assert_eq!(
        scenario
            .authority
            .recorded_approvals(&scenario.intent.intent_id)
            .unwrap()
            .len(),
        2
    );
    let (reservation, receipt) = scenario.authority.reserve(request.clone()).unwrap();
    assert_eq!(receipt.body.kind, ReceiptKind::Reserved);
    assert_eq!(
        reservation.claims.asset_outflows[0].amount_base_units,
        Amount(137)
    );
    let (receipt, issuance) = scenario
        .authority
        .release(scenario.release(&request))
        .unwrap();
    verify_receipt(
        &receipt,
        &scenario.authority.verifying_key(),
        &ReceiptExpectation {
            kind: ReceiptKind::Release,
            envelope_body_hash: request.envelope_body_hash,
            signer_session_id: request.signer_session_id,
            candidate_id: request.candidate_id,
            candidate_revision: 3,
            now: UnixSeconds(NOW),
            policy_epoch: Epoch(4),
        },
    )
    .unwrap();
    assert!(issuance.commit_sequence > second);
    assert_eq!(scenario.snapshot().issuance.len(), 1);
}

#[test]
fn correctly_signed_wrong_challenge_origin_up_or_uv_cannot_be_recorded() {
    let scenario = setup(1, "proposer");
    let alice = Passkey::new(51, "alice-passkey", "alice");
    scenario.enroll(&alice);
    let body = scenario.body(&alice);
    let hash = grant_signing_hash(&body).unwrap();
    let mut wrong_hash = hash;
    wrong_hash.0[17] ^= 1;
    for (challenge, origin, flags) in [
        (wrong_hash, ORIGIN, 0x05),
        (hash, "https://console.custody.example", 0x05),
        (hash, ORIGIN, 0x04),
        (hash, ORIGIN, 0x01),
    ] {
        let grant = alice.grant_with(body.clone(), challenge, origin, flags);
        scenario.reject(ErrorCode::InvalidSignature, || {
            scenario.authority.approve(&scenario.intent, grant)
        });
    }
    let good = alice.grant(body);
    scenario
        .authority
        .approve(&scenario.intent, good.clone())
        .unwrap();
    scenario
        .authority
        .reserve(scenario.request(vec![good]))
        .unwrap();
}

#[test]
fn valid_signatures_do_not_override_intent_policy_scope_or_proposer_separation() {
    let scenario = setup(1, "proposer");
    let alice = Passkey::new(51, "alice-passkey", "alice");
    scenario.enroll(&alice);
    for case in 0..6 {
        let mut body = scenario.body(&alice);
        let expected = match case {
            0 => {
                body.intent_id = IntentId::unchecked("other-intent");
                ErrorCode::ScopeMismatch
            }
            1 => {
                body.intent_hash.0[19] ^= 1;
                ErrorCode::ScopeMismatch
            }
            2 => {
                body.environment_id = EnvironmentId::unchecked("other-environment");
                ErrorCode::ScopeMismatch
            }
            3 => {
                body.policy_epoch = Epoch(3);
                ErrorCode::StalePolicy
            }
            4 => {
                body.policy_id = PolicyId::unchecked("other-policy");
                ErrorCode::StalePolicy
            }
            5 => {
                body.vault_id = VaultId::unchecked("other-vault");
                ErrorCode::ScopeMismatch
            }
            _ => unreachable!(),
        };
        let grant = alice.grant(body);
        scenario.reject(expected, || {
            scenario.authority.approve(&scenario.intent, grant)
        });
    }
    let grant = alice.grant(scenario.body(&alice));
    let mut changed_intent = scenario.intent.clone();
    changed_intent.external_reference.push_str("-changed");
    scenario.reject(ErrorCode::ScopeMismatch, || {
        scenario.authority.approve(&changed_intent, grant)
    });
    for (same_credential, retire_proposer) in [(true, false), (false, false), (false, true)] {
        let scenario = setup(1, "alice-proposer");
        let proposer = Passkey::new(52, "alice-proposer", "alice");
        let other_key = Passkey::new(53, "alice-other-device", "alice");
        let proposer_sequence = scenario.enroll(&proposer);
        scenario.enroll(&other_key);
        if retire_proposer {
            let removal = change(
                proposer.credential.credential_id.clone(),
                proposer_sequence,
                None,
            );
            scenario
                .authority
                .change_credential(removal.clone(), signatures(removal.hash().unwrap()))
                .unwrap();
        }
        let approver = if same_credential {
            &proposer
        } else {
            &other_key
        };
        scenario.reject(ErrorCode::PolicyDenied, || {
            scenario
                .authority
                .approve(&scenario.intent, approver.grant(scenario.body(approver)))
        });
    }
}

#[test]
fn duplicate_credential_or_one_person_two_authenticators_cannot_form_quorum() {
    let scenario = setup(2, "proposer");
    let first = Passkey::new(51, "alice-one", "alice");
    let second = Passkey::new(52, "alice-two", "alice");
    let bob = Passkey::new(63, "bob-key", "bob");
    for passkey in [&first, &second, &bob] {
        scenario.enroll(passkey);
    }
    let grant = first.grant(scenario.body(&first));
    scenario
        .authority
        .approve(&scenario.intent, grant.clone())
        .unwrap();
    let mut body = scenario.body(&first);
    body.grant_id = GrantId::unchecked("new-grant-same-credential");
    scenario.reject(ErrorCode::Conflict, || {
        scenario
            .authority
            .approve(&scenario.intent, first.grant(body))
    });
    scenario.reject(ErrorCode::PolicyDenied, || {
        scenario
            .authority
            .approve(&scenario.intent, second.grant(scenario.body(&second)))
    });
    scenario.reject(ErrorCode::ApprovalRequired, || {
        scenario
            .authority
            .reserve(scenario.request(vec![grant.clone(), grant.clone()]))
    });
    let bob_grant = bob.grant(scenario.body(&bob));
    scenario
        .authority
        .approve(&scenario.intent, bob_grant.clone())
        .unwrap();
    scenario
        .authority
        .reserve(scenario.request(vec![grant, bob_grant]))
        .unwrap();
}

#[test]
fn enrollment_requires_admin_quorum_and_retired_credential_ids_never_revive() {
    let scenario = setup(1, "proposer");
    let alice = Passkey::new(51, "alice-key", "alice");
    let proposal = alice.proposal();
    let mut partial = signatures(proposal.hash().unwrap());
    partial.pop();
    scenario.reject(ErrorCode::InvalidSignature, || {
        scenario
            .authority
            .change_credential(proposal.clone(), partial)
    });
    let mut foreign = proposal.clone();
    foreign.institution_id = InstitutionId::unchecked("other-institution");
    scenario.reject(ErrorCode::ScopeMismatch, || {
        scenario
            .authority
            .change_credential(foreign.clone(), signatures(foreign.hash().unwrap()))
    });
    let enrollment_sequence = scenario.enroll(&alice);
    scenario.reject(ErrorCode::Conflict, || {
        scenario
            .authority
            .change_credential(proposal.clone(), signatures(proposal.hash().unwrap()))
    });
    let mut alias = alice.credential.clone();
    alias.credential_id = CredentialId::unchecked("different-id-same-key");
    let alias = change(alias.credential_id.clone(), 0, Some(alias));
    scenario.reject(ErrorCode::InvalidRequest, || {
        scenario
            .authority
            .change_credential(alias.clone(), signatures(alias.hash().unwrap()))
    });
    let removal = change(
        alice.credential.credential_id.clone(),
        enrollment_sequence,
        None,
    );
    scenario
        .authority
        .change_credential(removal.clone(), signatures(removal.hash().unwrap()))
        .unwrap();
    let retired = scenario.snapshot().ordered_approvals.unwrap().credentials
        [&alice.credential.credential_id]
        .clone();
    assert!(retired.credential.is_none());
    let revival = change(
        alice.credential.credential_id.clone(),
        retired.commit_sequence,
        Some(alice.credential.clone()),
    );
    scenario.reject(ErrorCode::Conflict, || {
        scenario
            .authority
            .change_credential(revival.clone(), signatures(revival.hash().unwrap()))
    });
    scenario.reject(ErrorCode::InvalidSignature, || {
        scenario
            .authority
            .approve(&scenario.intent, alice.grant(scenario.body(&alice)))
    });
    assert!(
        scenario.snapshot().ordered_approvals.is_some(),
        "removing the last credential must not restore legacy mode"
    );
    assert_eq!(
        scenario.authority.approval_credentials().unwrap(),
        Some(vec![])
    );
    scenario.reject(ErrorCode::ApprovalRequired, || {
        scenario.authority.reserve(scenario.request(vec![]))
    });
}

#[test]
fn enabling_ordered_profile_requires_aborting_pending_legacy_reservations() {
    let scenario = setup(0, "proposer");
    let alice = Passkey::new(51, "alice-key", "alice");
    let request = scenario.request(vec![]);
    let (reservation, _) = scenario.authority.reserve(request).unwrap();
    let proposal = alice.proposal();
    scenario.reject(ErrorCode::Conflict, || {
        scenario
            .authority
            .change_credential(proposal.clone(), signatures(proposal.hash().unwrap()))
    });
    assert!(scenario.snapshot().ordered_approvals.is_none());
    scenario
        .authority
        .abort_before_issuance(&reservation.reservation_id)
        .unwrap();
    scenario.enroll(&alice);
    assert!(scenario.snapshot().ordered_approvals.is_some());
}

#[test]
fn removal_blocks_new_issuance_but_already_issued_release_stays_idempotent() {
    for issued_before_removal in [false, true] {
        let scenario = setup(1, "proposer");
        let alice = Passkey::new(51, "alice-key", "alice");
        let enrollment_sequence = scenario.enroll(&alice);
        let grant = alice.grant(scenario.body(&alice));
        scenario
            .authority
            .approve(&scenario.intent, grant.clone())
            .unwrap();
        let request = scenario.request(vec![grant]);
        let (reservation, _) = scenario.authority.reserve(request.clone()).unwrap();
        let issuance = issued_before_removal.then(|| {
            scenario
                .authority
                .release(scenario.release(&request))
                .unwrap()
                .1
        });
        let removal = change(
            alice.credential.credential_id.clone(),
            enrollment_sequence,
            None,
        );
        scenario
            .authority
            .change_credential(removal.clone(), signatures(removal.hash().unwrap()))
            .unwrap();
        if let Some(issuance) = issuance {
            let before = scenario.snapshot();
            scenario.clock.advance(7);
            let (receipt, repeated) = scenario
                .authority
                .release(scenario.release(&request))
                .unwrap();
            assert_eq!(repeated, issuance);
            assert_eq!(receipt.body.commit_sequence, issuance.commit_sequence);
            assert_eq!(receipt.body.envelope_body_hash, request.envelope_body_hash);
            assert_eq!(
                scenario.snapshot(),
                before,
                "repeat must not issue a second record"
            );
        } else {
            scenario.reject(ErrorCode::InvalidSignature, || {
                scenario.authority.release(scenario.release(&request))
            });
            assert_eq!(
                scenario
                    .authority
                    .reservation(&reservation.reservation_id)
                    .unwrap()
                    .state,
                ReservationState::Reserved
            );
            assert!(scenario.snapshot().issuance.is_empty());
        }
    }
}

#[test]
fn canonical_enrollment_approval_and_reserve_commands_replay_identically() {
    let scenario = setup(1, "proposer");
    let alice = Passkey::new(51, "alice-key", "alice");
    let proposal = alice.proposal();
    // One assertion: the reserve carries the grant that was recorded.
    let grant = alice.grant(scenario.body(&alice));
    let commands = [
        AuthorityCommand::ChangeCredential {
            signatures: signatures(proposal.hash().unwrap()),
            proposal,
        },
        AuthorityCommand::Approve {
            intent: Box::new(scenario.intent.clone()),
            grant: grant.clone(),
        },
        AuthorityCommand::Reserve {
            request: scenario.request(vec![grant]),
        },
    ];
    let mut state = scenario.snapshot();
    for command in commands {
        let encoded = canonical_bytes(&command).unwrap();
        let decoded: AuthorityCommand = from_canonical_bytes(&encoded).unwrap();
        let result = apply(&config(), state.clone(), command, UnixSeconds(NOW)).unwrap();
        assert_eq!(
            apply(&config(), state, decoded, UnixSeconds(NOW)).unwrap(),
            result
        );
        state = result.0;
        assert_eq!(
            from_canonical_bytes::<AuthorityState>(&canonical_bytes(&state).unwrap()).unwrap(),
            state
        );
    }
    assert_eq!(
        state.ordered_approvals.as_ref().unwrap().grants[&scenario.intent.intent_id].len(),
        1
    );
    assert_eq!(state.reservations.len(), 1);
    assert!(state.issuance.is_empty());
}

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "oic-ordered-approvals-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn file_reopen_preserves_enrollment_recorded_approval_and_removal_before_release() {
    let directory = TestDirectory::new();
    let path = directory.0.join("authority.cbor");
    let store = Arc::new(FileAuthorityStore::open(&path, None).unwrap());
    let scenario = Scenario::new(store.clone(), 1, "proposer");
    let alice = Passkey::new(51, "alice-key", "alice");
    let enrollment_sequence = scenario.enroll(&alice);
    let grant = alice.grant(scenario.body(&alice));
    let approval_sequence = scenario
        .authority
        .approve(&scenario.intent, grant.clone())
        .unwrap();
    let request = scenario.request(vec![grant.clone()]);
    let before = store.snapshot();
    let fence = scenario.authority.fence_token();
    let clock = scenario.clock.clone();
    let intent = scenario.intent.clone();
    drop(scenario);
    drop(store);

    let store = Arc::new(FileAuthorityStore::open(&path, Some(approval_sequence)).unwrap());
    assert_eq!(store.snapshot(), before);
    let record = store.snapshot().ordered_approvals.unwrap().grants[&intent.intent_id]
        [&alice.credential.credential_id]
        .clone();
    assert_eq!(record.grant, grant);
    assert_eq!(record.credential_commit_sequence, enrollment_sequence);
    assert_eq!(record.commit_sequence, approval_sequence);
    let authority =
        Authority::open(store.clone(), fence, config(), admin_key(90), clock.clone()).unwrap();
    assert_eq!(
        authority.approve(&intent, grant).unwrap_err().code,
        ErrorCode::Conflict
    );
    let (reservation, _) = authority.reserve(request.clone()).unwrap();
    let removal = change(
        alice.credential.credential_id.clone(),
        enrollment_sequence,
        None,
    );
    let removal_sequence = authority
        .change_credential(removal.clone(), signatures(removal.hash().unwrap()))
        .unwrap();
    let fence = authority.fence_token();
    drop(authority);
    drop(store);

    let store = Arc::new(FileAuthorityStore::open(&path, Some(removal_sequence)).unwrap());
    let authority = Authority::open(store.clone(), fence, config(), admin_key(90), clock).unwrap();
    let before_release = store.snapshot();
    let release = ReleaseRequest {
        reservation_id: reservation.reservation_id,
        reservation_version: reservation.reservation_version,
        envelope_body_hash: request.envelope_body_hash,
        signer_session_id: request.signer_session_id,
        expected_policy_epoch: request.policy_epoch,
        freshness: FreshnessContext {
            now: UnixSeconds(NOW),
        },
    };
    assert_eq!(
        authority.release(release).unwrap_err().code,
        ErrorCode::InvalidSignature
    );
    assert_eq!(store.snapshot(), before_release);
    assert!(store.snapshot().issuance.is_empty());
    assert_eq!(authority.approval_credentials().unwrap(), Some(vec![]));
    assert_eq!(
        authority.recorded_approvals(&intent.intent_id).unwrap(),
        vec![record]
    );
}

/// RFC 0003 §15.6: a passkey whose signature counter does not increase
/// across approvals may be cloned; the authority refuses it.
#[test]
fn passkey_signature_counter_must_increase_across_approvals() {
    let scenario = setup(2, "proposer");
    let alice = Passkey::new(51, "alice-passkey", "alice");
    scenario.enroll(&alice);
    scenario.authority.approve(&scenario.intent, alice.grant_counted(scenario.body(&alice), 10)).unwrap();

    let mut other = intent("proposer");
    other.intent_id = IntentId::unchecked("intent-payroll-8");
    other.external_reference = "payroll-8".into();
    scenario
        .authority
        .register_intent(
            &other,
            intent_hash(&other).unwrap(),
            IdempotencyKey { institution_id: config().institution_id, route: "POST /v1/intents".into(), key: "payroll-8".into() },
        )
        .unwrap();
    let body = |count: u32| {
        let mut b = scenario.body(&alice);
        b.intent_id = other.intent_id.clone();
        b.intent_hash = intent_hash(&other).unwrap();
        b.grant_id = GrantId::unchecked(format!("grant-alice-{count}"));
        alice.grant_counted(b, count)
    };
    // A clone replaying the same or an older counter is refused.
    for stale in [10, 9] {
        scenario.reject(ErrorCode::InvalidSignature, || scenario.authority.approve(&other, body(stale)));
    }
    // The genuine authenticator, counting on, is accepted.
    scenario.authority.approve(&other, body(11)).unwrap();
}

/// RFC 0003 §15.6 (audit 0003-15): a rule with an AAGUID allowlist records
/// approvals only from passkeys whose admin-enrolled AAGUID is listed. An
/// unattested passkey (no AAGUID) and an unlisted model are refused without
/// recording anything; a listed device-bound authenticator is recorded.
#[test]
fn aaguid_allowlist_refuses_unlisted_and_unattested_authenticators() {
    let approved_model = Bytes(vec![0xa1; 16]);
    let scenario = Scenario::with_policy(Arc::new(InMemoryAuthorityStore::new()), policy_with_aaguids(2, vec![approved_model.clone()]), "proposer");
    let with_aaguid = |seed, id: &str, person: &str, aaguid: Option<Bytes>| {
        let mut passkey = Passkey::new(seed, id, person);
        if let ApproverKey::WebAuthn { aaguid: slot, .. } = &mut passkey.credential.verifying_key {
            *slot = aaguid;
        }
        passkey
    };
    let synced = with_aaguid(61, "synced-passkey", "sam", None);
    let unlisted = with_aaguid(62, "unlisted-passkey", "uma", Some(Bytes(vec![0xb2; 16])));
    let device = with_aaguid(63, "device-passkey", "dana", Some(approved_model));
    for passkey in [&synced, &unlisted, &device] {
        scenario.enroll(passkey);
    }
    for refused in [&synced, &unlisted] {
        scenario.reject(ErrorCode::PolicyDenied, || scenario.authority.approve(&scenario.intent, refused.grant(scenario.body(refused))));
    }
    scenario.authority.approve(&scenario.intent, device.grant(scenario.body(&device))).unwrap();
    // A malformed AAGUID cannot be enrolled at all.
    let short = with_aaguid(64, "short-aaguid", "sol", Some(Bytes(vec![1; 15])));
    let proposal = short.proposal();
    assert_eq!(
        scenario.authority.change_credential(proposal.clone(), signatures(proposal.hash().unwrap())).unwrap_err().code,
        ErrorCode::InvalidRequest
    );
}

// ------------------------------------------------------------ team rules
//
// One test per team-access rule, each through the D1 authority with real
// ES256 passkey assertions. People are named by `person_id`, as the console
// names a signed-in member when it proposes. Verify:
// `cargo test -p oic-authorization-state --test approvals -- self_approval_refused quorum_enforced offboarded_members_passkey_refused token_transfer_over_limit_needs_extra_approvers`.

/// A member who proposed (named by person id, with no enrolled proposer key)
/// cannot approve the same intent with their own passkey; another member can.
#[test]
fn self_approval_refused() {
    let scenario = setup(1, "alice");
    let alice = Passkey::new(51, "alice-passkey", "alice");
    let bob = Passkey::new(63, "bob-passkey", "bob");
    scenario.enroll(&alice);
    scenario.enroll(&bob);
    scenario.reject(ErrorCode::PolicyDenied, || {
        scenario
            .authority
            .approve(&scenario.intent, alice.grant(scenario.body(&alice)))
    });
    let bob_grant = bob.grant(scenario.body(&bob));
    scenario
        .authority
        .approve(&scenario.intent, bob_grant.clone())
        .unwrap();
    scenario
        .authority
        .reserve(scenario.request(vec![bob_grant]))
        .unwrap();
}

/// With a two-approver vault rule, one recorded approval is not enough to
/// reserve; the second distinct member's approval is.
#[test]
fn quorum_enforced() {
    let scenario = setup(2, "carol");
    let alice = Passkey::new(51, "alice-passkey", "alice");
    let bob = Passkey::new(63, "bob-passkey", "bob");
    scenario.enroll(&alice);
    scenario.enroll(&bob);
    let alice_grant = alice.grant(scenario.body(&alice));
    scenario
        .authority
        .approve(&scenario.intent, alice_grant.clone())
        .unwrap();
    scenario.reject(ErrorCode::ApprovalRequired, || {
        scenario
            .authority
            .reserve(scenario.request(vec![alice_grant.clone()]))
    });
    let bob_grant = bob.grant(scenario.body(&bob));
    scenario
        .authority
        .approve(&scenario.intent, bob_grant.clone())
        .unwrap();
    scenario
        .authority
        .reserve(scenario.request(vec![alice_grant, bob_grant]))
        .unwrap();
}

/// Offboarding retires the member's approval credential through the admin
/// quorum. Their passkey can then neither record a new approval nor keep an
/// approval it recorded before offboarding counting toward the quorum.
#[test]
fn offboarded_members_passkey_refused() {
    let scenario = setup(1, "carol");
    let bob = Passkey::new(63, "bob-passkey", "bob");
    let enrolled = scenario.enroll(&bob);
    let early = bob.grant(scenario.body(&bob));
    scenario
        .authority
        .approve(&scenario.intent, early.clone())
        .unwrap();
    let offboard = change(bob.credential.credential_id.clone(), enrolled, None);
    let mut one_admin = signatures(offboard.hash().unwrap());
    one_admin.pop();
    scenario.reject(ErrorCode::InvalidSignature, || {
        scenario
            .authority
            .change_credential(offboard.clone(), one_admin)
    });
    scenario
        .authority
        .change_credential(offboard.clone(), signatures(offboard.hash().unwrap()))
        .unwrap();
    let mut later = scenario.body(&bob);
    later.grant_id = GrantId::unchecked("grant-bob-after-offboarding");
    scenario.reject(ErrorCode::InvalidSignature, || {
        scenario.authority.approve(&scenario.intent, bob.grant(later))
    });
    scenario.reject(ErrorCode::InvalidSignature, || {
        scenario.authority.reserve(scenario.request(vec![early]))
    });
}

/// A token rule: one approver up to 100 base units, two above. A 137-unit
/// transfer needs the second approver before it can reserve. The rule names
/// only an asset and an amount, so it runs once per chain family: an SPL
/// token on Solana, an ERC-20 on EVM and a Bitcoin UTXO spend, each with its
/// own native resource claim and fee network.
#[test]
fn token_transfer_over_limit_needs_extra_approvers() {
    let families = [
        (
            "meme-spl-devnet",
            NativeResource::SolanaBlockhash {
                network_id: NetworkId::unchecked("solana-devnet"),
                fee_payer: Bytes(vec![0x91; 32]),
                blockhash: Bytes(vec![0x92; 32]),
            },
        ),
        (
            "meme-erc20-sepolia",
            NativeResource::EvmNonce {
                network_id: NetworkId::unchecked("evm-sepolia"),
                sender: Bytes(vec![0xcc; 20]),
                nonce: 7,
            },
        ),
        (
            "btc-signet",
            NativeResource::BitcoinUtxo {
                network_id: NetworkId::unchecked("bitcoin-signet"),
                txid: Bytes(vec![0xb7; 32]),
                vout: 1,
            },
        ),
    ];
    for (asset, resource) in families {
        let token = AssetId::unchecked(asset);
        let mut tiered = policy(1);
        tiered.rules[0].assets = vec![token.clone()];
        tiered.rules[0].approval_tiers = vec![ApprovalTier {
            above_base_units: Amount(100),
            required_approvals: 2,
        }];
        tiered.administrative_signatures = signatures(policy_hash(&tiered).unwrap());
        let mut transfer = intent("carol");
        let IntentOperation::AssetTransfer { asset_id, .. } = &mut transfer.operation;
        *asset_id = token;
        let scenario =
            Scenario::with_intent(Arc::new(InMemoryAuthorityStore::new()), tiered, transfer);
        let request = |grants| {
            let mut request = scenario.request(grants);
            let network_id = match &resource {
                NativeResource::SolanaBlockhash { network_id, .. }
                | NativeResource::EvmNonce { network_id, .. }
                | NativeResource::BitcoinUtxo { network_id, .. } => network_id.clone(),
                _ => unreachable!(),
            };
            request.claims.resources = vec![resource.clone()];
            request.claims.native_fees[0].network_id = network_id;
            request
        };
        let alice = Passkey::new(51, "alice-passkey", "alice");
        let bob = Passkey::new(63, "bob-passkey", "bob");
        scenario.enroll(&alice);
        scenario.enroll(&bob);
        let alice_grant = alice.grant(scenario.body(&alice));
        scenario
            .authority
            .approve(&scenario.intent, alice_grant.clone())
            .unwrap();
        scenario.reject(ErrorCode::ApprovalRequired, || {
            scenario.authority.reserve(request(vec![alice_grant.clone()]))
        });
        // Splitting the 137 units into claims of 60 and 77, each under the
        // 100-unit tier, still needs the second approver.
        scenario.reject(ErrorCode::ApprovalRequired, || {
            let mut split = request(vec![alice_grant.clone()]);
            let whole = split.claims.asset_outflows[0].clone();
            split.claims.asset_outflows = vec![
                AssetOutflow { asset_id: whole.asset_id.clone(), amount_base_units: Amount(60) },
                AssetOutflow { asset_id: whole.asset_id, amount_base_units: Amount(77) },
            ];
            scenario.authority.reserve(split)
        });
        let bob_grant = bob.grant(scenario.body(&bob));
        scenario
            .authority
            .approve(&scenario.intent, bob_grant.clone())
            .unwrap();
        let (reservation, _) = scenario
            .authority
            .reserve(request(vec![alice_grant, bob_grant]))
            .unwrap_or_else(|e| panic!("{asset}: {e:?}"));
        assert_eq!(reservation.claims.resources, vec![resource.clone()], "{asset}");
    }
}

#[test]
fn an_exact_grant_for_a_replacement_revision_takes_the_place_of_the_earlier_grant() {
    let scenario = setup(1, "proposer");
    let alice = Passkey::new(71, "alice-key", "alice");
    scenario.enroll(&alice);
    let first = alice.grant(scenario.body(&alice));
    scenario.authority.approve(&scenario.intent, first.clone()).unwrap();
    let exact = |id: &str, revision: u32| {
        let mut body = scenario.body(&alice);
        body.grant_id = GrantId::unchecked(format!("grant-{id}"));
        body.scope = GrantScope::ExactCandidate {
            candidate_id: CandidateId::unchecked(id),
            candidate_revision: revision,
            preview_hash: Hash32([0x43; 32]),
        };
        body
    };
    // Not a replacement: the same revision under another id, a lower
    // revision, or a bounded grant.
    scenario.reject(ErrorCode::Conflict, || scenario.authority.approve(&scenario.intent, alice.grant(exact("other-r3", 3))));
    scenario.reject(ErrorCode::Conflict, || scenario.authority.approve(&scenario.intent, alice.grant(exact("older-r2", 2))));
    let replacement = alice.grant(exact("candidate-payroll-7-r4", 4));
    scenario.authority.approve(&scenario.intent, replacement.clone()).unwrap();
    let recorded = scenario.authority.recorded_approvals(&scenario.intent.intent_id).unwrap();
    assert_eq!(recorded.iter().map(|r| &r.grant).collect::<Vec<_>>(), vec![&replacement]);
    // The earlier grant no longer counts toward any reservation.
    scenario.reject(ErrorCode::ApprovalRequired, || scenario.authority.reserve(scenario.request(vec![first.clone()])));
}

/// Administrators' passkeys replace the generated Ed25519 administrators:
/// add them, re-sign the policy, then drop the old keys. From then on only
/// the passkeys can change what the authority enforces.
#[test]
fn administrators_passkeys_take_over_from_the_generated_keys() {
    let s = Scenario::new(Arc::new(InMemoryAuthorityStore::new()), 1, "proposer");
    let people = [Passkey::new(61, "admin-ana", "ana"), Passkey::new(62, "admin-bo", "bo")];
    let sign = |who: &Passkey, h: Hash32, origin: &str| CredentialSignature {
        credential_id: who.credential.credential_id.clone(),
        signature: who.grant_with(s.body(who), h, origin, 0x05).signature,
    };
    let by_people = |h: Hash32| people.iter().map(|p| sign(p, h, ORIGIN)).collect::<Vec<_>>();
    let genesis = s.authority.admin_roster().unwrap();
    assert!(
        !serde_json::to_string(&genesis).unwrap().contains("ed25519"),
        "an Ed25519 administrator encodes as it did before passkeys"
    );

    // 1. Add the people beside the generated administrators.
    let mut both = genesis.successor().unwrap();
    both.admin_keys.extend(people.iter().map(|p| {
        (p.credential.credential_id.clone(), oic_policy_kernel::AdminKey::Passkey(p.credential.verifying_key.clone()))
    }));
    both.administrative_signatures = signatures(oic_policy_kernel::admin_roster_hash(&both).unwrap());
    s.authority.propose_admin_roster(&both).unwrap();
    let stored: oic_policy_kernel::AdminRoster = serde_json::from_slice(&serde_json::to_vec(&both).unwrap()).unwrap();
    assert_eq!(stored, both, "the roster survives storage");
    assert_eq!(from_canonical_bytes::<oic_policy_kernel::AdminRoster>(&canonical_bytes(&both).unwrap()).unwrap(), both);

    // An administrator's passkey is never also an approval key.
    let mut reuse = Passkey::new(61, "approver-ana", "ana").proposal();
    reuse.previous_change = 0;
    let refused = s.authority.change_credential(reuse.clone(), signatures(reuse.hash().unwrap())).unwrap_err();
    assert_eq!(refused.code, ErrorCode::InvalidRequest);

    // 2. The old keys cannot leave while the policy rests on them alone.
    let mut only = both.successor().unwrap();
    only.admin_keys.retain(|(id, _)| id.as_str() == "admin-ana" || id.as_str() == "admin-bo");
    let h = oic_policy_kernel::admin_roster_hash(&only).unwrap();
    only.administrative_signatures = by_people(h);
    assert_eq!(s.authority.propose_admin_roster(&only).unwrap_err().code, ErrorCode::InvalidSignature);
    let mut next = policy(1);
    next.policy_epoch = Epoch(5);
    next.activation_epoch = Epoch(5);
    let ph = policy_hash(&next).unwrap();
    next.administrative_signatures = by_people(ph);
    s.authority.set_policy(&next).unwrap();

    // 3. One person, or a passkey used on another site, is not a quorum.
    for bad in [vec![sign(&people[0], h, ORIGIN)], vec![sign(&people[0], h, ORIGIN), sign(&people[1], h, "https://wallet.custody.example")], vec![sign(&people[0], h, ORIGIN), sign(&people[1], ph, ORIGIN)]] {
        only.administrative_signatures = bad;
        assert_eq!(s.authority.propose_admin_roster(&only).unwrap_err().code, ErrorCode::InvalidSignature);
    }
    only.administrative_signatures = by_people(h);
    s.authority.propose_admin_roster(&only).unwrap();

    // 4. The generated keys now change nothing.
    let mut after = policy(1);
    after.policy_epoch = Epoch(6);
    after.activation_epoch = Epoch(6);
    after.administrative_signatures = signatures(policy_hash(&after).unwrap());
    assert_eq!(s.authority.set_policy(&after).unwrap_err().code, ErrorCode::InvalidSignature);
    after.administrative_signatures = by_people(policy_hash(&after).unwrap());
    s.authority.set_policy(&after).unwrap();
}
