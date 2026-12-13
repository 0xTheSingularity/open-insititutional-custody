//! Native tests of the approver light client over a real four-validator
//! committee. Run with `cargo test -p oic-approver-client --test client`.
//! Fixtures are in `common/mod.rs`.

mod common;
use common::{
    d2::{self, Chain},
    *,
};
use commonware_codec::{DecodeExt, Encode};
use commonware_consensus::{
    CertifiableBlock,
    types::{Epoch as ConsensusEpoch, Height},
};
use oic_approver_client::{Client, FinalizedEntry};
use oic_authorization_state::{AuthorityCommand, CredentialChange};
use oic_domain_types::*;
use oic_replicated_authority::AuthorityBlock;

#[test]
fn native_operation_and_browser_grant_are_confirmed_only_after_ordering_on_every_chain() {
    for chain in [Chain::Evm, Chain::Solana, Chain::Bitcoin, Chain::Xrpl] {
        let mut scenario = Scenario::new(chain);
        let mut client = scenario.client();
        let prepared = client
            .prepare(
                scenario.fixture.built.package.clone(),
                credential_id(),
                Hash32([7; 32]),
                d2::now(),
            )
            .unwrap();
        assert_eq!(prepared.display.amount_base_units, "1000000");
        assert_eq!(
            prepared.display.preview_hash,
            scenario.fixture.built.preview_hash
        );
        match chain {
            Chain::Evm => assert_eq!(
                prepared.display.recipient_address_display.to_lowercase(),
                "0xdededededededededededededededededededede"
            ),
            Chain::Solana => assert_eq!(
                prepared.display.recipient_address_display,
                "EUzYVniKtgNNgFweMtRA9vciTWtE8MDTRfh6ai6VvXoU"
            ),
            // The simulator profile is regtest-like: `bcrt1q…` for the
            // P2WPKH script, and it parses back to exactly that script.
            Chain::Bitcoin => {
                let shown = &prepared.display.recipient_address_display;
                assert!(shown.starts_with("bcrt1q"), "{shown}");
                assert_eq!(
                    oic_adapter_bitcoin::address::address_to_script(
                        shown,
                        oic_adapter_bitcoin::address::AddressNetwork::Regtest
                    )
                    .unwrap(),
                    d2::bitcoin_destination_script()
                );
            }
            Chain::Xrpl => {
                let shown = &prepared.display.recipient_address_display;
                assert!(shown.starts_with('r'), "{shown}");
                assert_eq!(
                    oic_adapter_xrpl::address::decode_classic(shown).unwrap(),
                    d2::xrpl_destination_account()
                );
            }
        }
        assert!(!client.confirmed(d2::now()).unwrap());
        let assertion = Assertion::new(prepared.challenge, ORIGIN, "localhost", 5, "webauthn.get");
        let command = client
            .assertion(RAW_ID, assertion.raw(), d2::now())
            .unwrap();
        assert!(!client.confirmed(d2::now()).unwrap());
        let entry = scenario.order(std::slice::from_ref(&command)).unwrap();
        client.apply(&entry, d2::now()).unwrap();
        assert!(client.confirmed(d2::now()).unwrap());
        assert!(scenario.order(&[command]).is_err());
        let again = client
            .prepare(
                scenario.fixture.built.package.clone(),
                credential_id(),
                Hash32([8; 32]),
                d2::now(),
            )
            .unwrap();
        assert!(again.recorded);
        assert!(
            client
                .assertion(RAW_ID, assertion.raw(), d2::now())
                .is_err()
        );
    }
}

#[test]
fn rejects_wrong_committee_epoch_body_state_and_rollback_without_snapshot_import() {
    let mut scenario = Scenario::new(Chain::Evm);
    let mut client = scenario.client();
    let before = client.floor();
    let block = AuthorityBlock::decode(scenario.initial.block.as_slice()).unwrap();
    let other = d2::Committee::with_seed(977);
    assert!(
        client
            .apply(
                &FinalizedEntry::new(&block, &other.certify(&block)),
                d2::now()
            )
            .is_err()
    );
    let mut context = block.context();
    context.round =
        commonware_consensus::types::Round::new(ConsensusEpoch::new(1), context.round.view());
    let epoch = AuthorityBlock::new(
        context,
        Height::new(1),
        d2::now(),
        block.state_hash(),
        &block.commands().unwrap(),
    )
    .unwrap();
    assert!(
        client
            .apply(
                &FinalizedEntry::new(&epoch, &scenario.committee.certify(&epoch)),
                d2::now()
            )
            .is_err()
    );
    let tampered = AuthorityBlock::new(
        block.context(),
        Height::new(1),
        UnixSeconds(d2::NOW + 1),
        block.state_hash(),
        &block.commands().unwrap(),
    )
    .unwrap();
    let mut entry = scenario.initial.clone();
    entry.block = tampered.encode().to_vec().into();
    assert!(client.apply(&entry, d2::now()).is_err());
    let invalid = AuthorityBlock::new(
        scenario.committee.context(&scenario.tip, 2),
        Height::new(2),
        d2::now(),
        Hash32([91; 32]),
        &[],
    )
    .unwrap();
    assert!(
        client
            .apply(
                &FinalizedEntry::new(&invalid, &scenario.committee.certify(&invalid)),
                d2::now()
            )
            .is_err()
    );
    assert_eq!(client.floor(), before);
    let second = scenario.order(&[]).unwrap();
    client.apply(&second, d2::now()).unwrap();
    assert!(client.apply(&scenario.initial, d2::now()).is_err());
    let mut provision = scenario.provision.clone();
    provision.minimum_floor = client.floor();
    let mut restored = Client::new(provision.clone(), [1; 32], ORIGIN, d2::now()).unwrap();
    restored.apply(&scenario.initial, d2::now()).unwrap();
    assert!(
        restored
            .prepare(
                scenario.fixture.built.package.clone(),
                credential_id(),
                Hash32([1; 32]),
                d2::now()
            )
            .is_err()
    );
    provision.minimum_floor.digest = Hash32([33; 32]);
    let mut restored = Client::new(provision, [1; 32], ORIGIN, d2::now()).unwrap();
    restored.apply(&scenario.initial, d2::now()).unwrap();
    assert!(restored.apply(&second, d2::now()).is_err());
    for mutate in [0, 1, 2] {
        let mut provision = scenario.provision.clone();
        match mutate {
            0 => provision.institution_id = InstitutionId::unchecked("attacker"),
            1 => provision.registry.assets[0].decimals += 1,
            _ => provision.admin_quorum = 1,
        }
        assert!(Client::new(provision, [1; 32], ORIGIN, d2::now()).is_err());
    }
    assert!(
        Client::new(
            scenario.provision,
            [1; 32],
            "https://console.example",
            d2::now()
        )
        .is_err()
    );
}

#[test]
fn descendant_certificate_authenticates_ancestors_only_after_atomic_native_replay() {
    let mut scenario = Scenario::new(Chain::Evm);
    let mut client = scenario.client();
    let prepared = client
        .prepare(
            scenario.fixture.built.package.clone(),
            credential_id(),
            Hash32([73; 32]),
            d2::now(),
        )
        .unwrap();
    let assertion = Assertion::new(prepared.challenge, ORIGIN, "localhost", 5, "webauthn.get");
    let command = client
        .assertion(RAW_ID, assertion.raw(), d2::now())
        .unwrap();
    let approval = scenario.order(&[command]).unwrap();
    let middle = scenario.order(&[]).unwrap();
    let mut checkpoint = scenario.order(&[]).unwrap();
    // Only the height-4 tip's certificate is delivered. The approval at height
    // 2 and the height-3 ancestor have no individual finalizations in this input.
    checkpoint.ancestors = vec![approval.block, middle.block];
    let before = client.floor();
    for case in 0..4 {
        let mut invalid = checkpoint.clone();
        match case {
            0 => {
                invalid.ancestors.remove(0);
            }
            1 => invalid.ancestors.swap(0, 1),
            2 => invalid.ancestors[1].0[0] ^= 1,
            _ => invalid.ancestors = vec![invalid.ancestors[0].clone(); 256],
        }
        assert!(client.apply(&invalid, d2::now()).is_err());
        assert_eq!(client.floor(), before);
        assert!(!client.confirmed(d2::now()).unwrap());
    }
    let mut provision = scenario.provision.clone();
    provision.minimum_floor = oic_approver_client::Floor {
        height: 2,
        digest: Hash32([11; 32]),
    };
    let mut restored = Client::new(provision, [81; 32], ORIGIN, d2::now()).unwrap();
    restored.apply(&scenario.initial, d2::now()).unwrap();
    assert!(restored.apply(&checkpoint, d2::now()).is_err());
    assert_eq!(restored.floor(), before);
    assert_eq!(client.apply(&checkpoint, d2::now()).unwrap().height, 4);
    assert!(client.confirmed(d2::now()).unwrap());
}

#[test]
fn assertions_fail_for_uv_login_origin_rp_challenge_and_returned_credential() {
    let scenario = Scenario::new(Chain::Solana);
    for case in 0..7 {
        let mut client = scenario.client();
        let prepared = client
            .prepare(
                scenario.fixture.built.package.clone(),
                credential_id(),
                Hash32([7; 32]),
                d2::now(),
            )
            .unwrap();
        let challenge = if case == 4 {
            Hash32([99; 32])
        } else {
            prepared.challenge
        };
        let assertion = Assertion::new(
            challenge,
            if case == 1 {
                "https://console.example"
            } else {
                ORIGIN
            },
            if case == 2 {
                "console.example"
            } else {
                "localhost"
            },
            if case == 0 { 1 } else { 5 },
            if case == 3 {
                "webauthn.create"
            } else {
                "webauthn.get"
            },
        );
        let now = if case == 6 {
            UnixSeconds(d2::NOW + 121)
        } else {
            d2::now()
        };
        assert!(
            client
                .assertion(
                    if case == 5 { b"login-key" } else { RAW_ID },
                    assertion.raw(),
                    now
                )
                .is_err()
        );
        assert!(client.confirmed(now).is_err() || !client.confirmed(now).unwrap());
    }
}

/// A grant body for the fixture intent and candidate, signed by nobody yet.
fn grant_body(
    scenario: &Scenario,
    grant_id: &str,
    approver: &oic_policy_kernel::ApproverCredential,
    preview_hash: Hash32,
) -> ApprovalGrantBody {
    let p = &scenario.fixture.built.package;
    ApprovalGrantBody {
        grant_id: GrantId::unchecked(grant_id),
        institution_id: p.intent.institution_id.clone(),
        environment_id: p.intent.environment_id.clone(),
        vault_id: p.vault.vault_id.clone(),
        intent_id: p.intent.intent_id.clone(),
        intent_hash: oic_policy_kernel::intent_hash(&p.intent).unwrap(),
        policy_id: p.policy.policy_id.clone(),
        policy_epoch: p.policy.policy_epoch,
        scope: GrantScope::ExactCandidate {
            candidate_id: p.candidate.candidate_id.clone(),
            candidate_revision: p.candidate.candidate_revision,
            preview_hash,
        },
        approver_credential_id: approver.credential_id.clone(),
        approver_role: approver.role,
        issued_at: d2::now(),
        expires_at: UnixSeconds(d2::NOW + 120),
    }
}

fn approve(scenario: &Scenario, grant: ApprovalGrant) -> oic_replicated_authority::Command {
    d2::authority(AuthorityCommand::Approve {
        intent: Box::new(scenario.fixture.built.package.intent.clone()),
        grant,
    })
}

#[test]
fn own_finalized_grant_prepares_as_recorded_while_self_and_other_credentials_stay_refused() {
    let mut scenario = Scenario::new(Chain::Evm);
    let mut client = scenario.client();
    let package = scenario.fixture.built.package.clone();
    let now = d2::now();
    // Another credential's ordered grant neither records nor blocks this one.
    let other = d2::approver(1);
    let body = grant_body(
        &scenario,
        "grant-other",
        &other,
        scenario.fixture.built.preview_hash,
    );
    let grant =
        oic_approval_verifier::sign_grant(&ed25519_dalek::SigningKey::from_bytes(&[61; 32]), body)
            .unwrap();
    let entry = scenario.order(&[approve(&scenario, grant)]).unwrap();
    client.apply(&entry, now).unwrap();
    let fresh = client
        .prepare(package.clone(), credential_id(), Hash32([7; 32]), now)
        .unwrap();
    assert!(!fresh.recorded);
    assert_eq!(fresh.recorded_approvals, 1);
    assert_ne!(fresh.challenge, Hash32::ZERO);
    // The other credential's grant is in state, yet it is never "recorded" here.
    assert!(
        client
            .prepare(package.clone(), other.credential_id, Hash32([8; 32]), now)
            .is_err()
    );

    // Gateway acknowledgement is not enough; only the applied block records it.
    let prepared = client
        .prepare(package.clone(), credential_id(), Hash32([9; 32]), now)
        .unwrap();
    let assertion = Assertion::new(prepared.challenge, ORIGIN, "localhost", 5, "webauthn.get");
    let command = client.assertion(RAW_ID, assertion.raw(), now).unwrap();
    let before = client
        .prepare(package.clone(), credential_id(), Hash32([10; 32]), now)
        .unwrap();
    assert!(!before.recorded, "submitted but unordered grant");
    let entry = scenario.order(&[command]).unwrap();
    client.apply(&entry, now).unwrap();

    let again = client
        .prepare(package.clone(), credential_id(), Hash32([11; 32]), now)
        .unwrap();
    assert!(again.recorded);
    assert_eq!(again.floor, client.floor());
    assert_eq!(again.recorded_approvals, 2);
    assert_eq!(again.challenge, Hash32::ZERO);
    assert!(
        again.display == fresh.display,
        "verified details still shown"
    );
    // Nothing is pending, so no second grant can be signed or submitted.
    let assertion = Assertion::new(fresh.challenge, ORIGIN, "localhost", 5, "webauthn.get");
    assert!(client.assertion(RAW_ID, assertion.raw(), now).is_err());

    // Self-approval stays refused even though this credential's grant is recorded.
    let proposer = oic_policy_kernel::ApproverCredential {
        credential_id: package.intent.proposer_credential_id.clone(),
        person_id: credential().person_id,
        role: ApprovalRole::TreasuryApprover,
        verifying_key: ed25519_dalek::SigningKey::from_bytes(&[94; 32])
            .verifying_key()
            .into(),
    };
    let proposal = CredentialChange {
        institution_id: package.intent.institution_id.clone(),
        environment_id: package.intent.environment_id.clone(),
        credential_id: proposer.credential_id.clone(),
        previous_change: 0,
        credential: Some(proposer),
    };
    let command = d2::authority(AuthorityCommand::ChangeCredential {
        signatures: d2::admin_signatures(proposal.hash().unwrap()),
        proposal,
    });
    let entry = scenario.order(&[command]).unwrap();
    client.apply(&entry, now).unwrap();
    let error = client
        .prepare(package, credential_id(), Hash32([12; 32]), now)
        .err()
        .expect("self-approval refused");
    assert_eq!(error.code, ErrorCode::PolicyDenied);
}

#[test]
fn own_finalized_grant_for_a_different_preview_stays_refused() {
    let mut scenario = Scenario::new(Chain::Solana);
    let mut client = scenario.client();
    let now = d2::now();
    let body = grant_body(
        &scenario,
        "grant-other-preview",
        &credential(),
        Hash32([5; 32]),
    );
    let assertion = Assertion::new(
        oic_policy_kernel::grant_signing_hash(&body).unwrap(),
        ORIGIN,
        "localhost",
        5,
        "webauthn.get",
    );
    let grant = ApprovalGrant {
        body,
        signature: SignatureBytes {
            scheme: SchemeId::WebAuthnEs256,
            bytes: oic_webauthn::encode_assertion(assertion.raw())
                .unwrap()
                .into(),
        },
    };
    let entry = scenario.order(&[approve(&scenario, grant)]).unwrap();
    client.apply(&entry, now).unwrap();
    let error = client
        .prepare(
            scenario.fixture.built.package.clone(),
            credential_id(),
            Hash32([7; 32]),
            now,
        )
        .err()
        .expect("a different grant by this credential is not the displayed operation");
    assert_eq!(error.code, ErrorCode::PolicyDenied);
}

/// RFC 0001 §9.4: a replacement or cancellation is a new candidate, so the
/// credential's grant for an earlier revision does not block approving it.
#[test]
fn own_grant_for_an_earlier_revision_does_not_block_a_replacement() {
    let mut scenario = Scenario::new(Chain::Solana);
    let mut client = scenario.client();
    let now = d2::now();
    let mut body = grant_body(&scenario, "grant-earlier-revision", &credential(), Hash32([5; 32]));
    body.scope = GrantScope::ExactCandidate { candidate_id: CandidateId::unchecked("cand-earlier"), candidate_revision: 0, preview_hash: Hash32([5; 32]) };
    let assertion = Assertion::new(oic_policy_kernel::grant_signing_hash(&body).unwrap(), ORIGIN, "localhost", 5, "webauthn.get");
    let grant = ApprovalGrant {
        body,
        signature: SignatureBytes { scheme: SchemeId::WebAuthnEs256, bytes: oic_webauthn::encode_assertion(assertion.raw()).unwrap().into() },
    };
    let entry = scenario.order(&[approve(&scenario, grant)]).unwrap();
    client.apply(&entry, now).unwrap();
    client.prepare(scenario.fixture.built.package.clone(), credential_id(), Hash32([7; 32]), now).unwrap();
}

#[test]
fn prepared_card_reports_intent_hash_and_evidence_age_from_verified_bytes() {
    for chain in [Chain::Evm, Chain::Solana] {
        let scenario = Scenario::new(chain);
        let mut client = scenario.client();
        let package = scenario.fixture.built.package.clone();
        let prepared = client
            .prepare(package.clone(), credential_id(), Hash32([7; 32]), d2::now())
            .unwrap();
        let independent =
            oic_canonical_encoding::domain_hash(domains::INTENT, &package.intent).unwrap();
        assert_eq!(prepared.display.intent_hash, independent);
        assert_eq!(
            scenario.state.authority.intents[&package.intent.intent_id].intent_hash,
            independent
        );
        let observed = package.evidence.observed_at.0;
        let limit = package
            .policy
            .max_evidence_age_seconds
            .min(package.evidence.max_staleness_seconds);
        assert_eq!(prepared.display.evidence_age_seconds, d2::NOW - observed);
        assert_eq!(prepared.max_evidence_age_seconds, limit);
        assert_eq!(prepared.evidence_expires_at, UnixSeconds(observed + limit));
        assert!(prepared.evidence_expires_at <= prepared.view_expires_at);
        // The reported limit is the one enforced: fine at it, stale one second after.
        let at = client
            .prepare(
                package.clone(),
                credential_id(),
                Hash32([8; 32]),
                prepared.evidence_expires_at,
            )
            .unwrap();
        assert_eq!(at.display.evidence_age_seconds, limit);
        let error = client
            .prepare(
                package,
                credential_id(),
                Hash32([9; 32]),
                UnixSeconds(prepared.evidence_expires_at.0 + 1),
            )
            .err()
            .expect("evidence past its limit");
        assert_eq!(error.code, ErrorCode::StaleEvidence);
    }
}

#[test]
fn stale_frozen_removed_self_approved_and_changed_policy_cannot_prepare() {
    for case in 0..7 {
        let mut scenario = Scenario::new(Chain::Evm);
        let mut client = scenario.client();
        let mut package = scenario.fixture.built.package.clone();
        let mut now = d2::now();
        match case {
            0 => now = UnixSeconds(d2::NOW + 61),
            1 => {
                let freeze = scenario.fixture.freeze();
                let entry = scenario.order(&[freeze]).unwrap();
                client.apply(&entry, now).unwrap();
            }
            2 => {
                let previous_change = scenario
                    .state
                    .authority
                    .ordered_approvals
                    .as_ref()
                    .unwrap()
                    .credentials[&credential_id()]
                    .commit_sequence;
                let proposal = CredentialChange {
                    institution_id: package.intent.institution_id.clone(),
                    environment_id: package.intent.environment_id.clone(),
                    credential_id: credential_id(),
                    previous_change,
                    credential: None,
                };
                let command = d2::authority(AuthorityCommand::ChangeCredential {
                    signatures: d2::admin_signatures(proposal.hash().unwrap()),
                    proposal,
                });
                let entry = scenario.order(&[command]).unwrap();
                client.apply(&entry, now).unwrap();
            }
            3 => {
                let proposer = oic_policy_kernel::ApproverCredential {
                    credential_id: package.intent.proposer_credential_id.clone(),
                    person_id: credential().person_id,
                    role: ApprovalRole::TreasuryApprover,
                    verifying_key: ed25519_dalek::SigningKey::from_bytes(&[94; 32])
                        .verifying_key()
                        .into(),
                };
                let proposal = CredentialChange {
                    institution_id: package.intent.institution_id.clone(),
                    environment_id: package.intent.environment_id.clone(),
                    credential_id: proposer.credential_id.clone(),
                    previous_change: 0,
                    credential: Some(proposer),
                };
                let command = d2::authority(AuthorityCommand::ChangeCredential {
                    signatures: d2::admin_signatures(proposal.hash().unwrap()),
                    proposal,
                });
                let entry = scenario.order(&[command]).unwrap();
                client.apply(&entry, now).unwrap();
            }
            4 => package.policy.policy_epoch = Epoch(package.policy.policy_epoch.0 + 1),
            5 => package.destination.version += 1,
            _ => package.intent.constraints.approval_mode = ApprovalMode::BoundedDirectTransfer,
        }
        assert!(
            client
                .prepare(package, credential_id(), Hash32([7; 32]), now)
                .is_err()
        );
    }
}
