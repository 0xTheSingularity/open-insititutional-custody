//! External D2 contracts: real 3-of-4 Commonware finalizations and native
//! candidates. This is not a Simplex network or a threshold-signing test.
mod common;

use common::{Chain, Committee, Fixture, NOW, approver, authority, now};
use commonware_codec::{DecodeExt, Encode};
use commonware_consensus::{
    CertifiableBlock, Heightable,
    simplex::types::{Finalize, Proposal},
    types::{Epoch as ConsensusEpoch, Height, Round, View},
};
use commonware_cryptography::{Digestible, Hasher, Sha256};
use commonware_parallel::Sequential;
use commonware_runtime::{Runner as _, Supervisor as _, deterministic};
use commonware_utils::{TestRng, non_empty};
use oic_authorization_state::{
    AuthorityCommand, AuthorityOutput, BudgetKey, CheckKind, CheckOutcome, CheckVerdict, ReservationState, apply,
};
use oic_canonical_encoding::canonical_bytes;
use oic_domain_types::*;
use oic_policy_kernel::{policy_hash, verify_grants};
use oic_replicated_authority::*;

fn ready(fixture: &Fixture) -> ReplicatedState {
    let mut commands = fixture.bootstrap();
    commands.extend(fixture.approvals());
    fixture
        .executor
        .execute(ReplicatedState::default(), &commands, now())
        .unwrap()
        .0
}

#[test]
fn finalization_authenticates_body_context_epoch_and_enrolled_vote_keys() {
    let fixture = Fixture::new(Chain::Evm, 1);
    let committee = Committee::new();
    let genesis = fixture.genesis(&committee);
    let context = committee.context(&genesis, 1);
    let (block, _) = fixture
        .executor
        .propose_block(
            &genesis,
            ReplicatedState::default(),
            context.clone(),
            &fixture.bootstrap(),
            now(),
            now(),
        )
        .unwrap();
    let finalization = committee.certify(&block);
    let mut rng = TestRng::new(31);
    committee
        .trust
        .verify(&mut rng, &block, &finalization)
        .unwrap();
    let decoded = AuthorityBlock::decode(block.encode()).unwrap();
    assert_eq!(decoded, block);
    assert_eq!(decoded.digest(), block.digest());
    committee
        .trust
        .verify(&mut rng, &decoded, &finalization)
        .unwrap();

    let recreate = |context, height, time, root, commands: &[Command]| {
        AuthorityBlock::new(context, height, time, root, commands).unwrap()
    };
    let mut leader = context.clone();
    leader.leader = genesis.context().leader;
    let mut parent = context.clone();
    parent.parent.1 = Sha256::hash(&[b"different parent digest"]);
    let mut parent_view = context.clone();
    parent_view.parent.0 = View::new(9);
    let mut view = context.clone();
    view.round = Round::new(committee.trust.epoch(), View::new(3));
    let mut epoch = context.clone();
    epoch.round = Round::new(ConsensusEpoch::new(1), View::new(1));
    let commands = block.commands().unwrap();
    let mutations = [
        recreate(
            context.clone(),
            block.height(),
            now(),
            block.state_hash(),
            &[],
        ),
        recreate(leader, block.height(), now(), block.state_hash(), &commands),
        recreate(parent, block.height(), now(), block.state_hash(), &commands),
        recreate(
            parent_view,
            block.height(),
            now(),
            block.state_hash(),
            &commands,
        ),
        recreate(view, block.height(), now(), block.state_hash(), &commands),
        recreate(
            epoch.clone(),
            block.height(),
            now(),
            block.state_hash(),
            &commands,
        ),
        recreate(
            context.clone(),
            Height::new(9),
            now(),
            block.state_hash(),
            &commands,
        ),
        recreate(
            context.clone(),
            block.height(),
            UnixSeconds(NOW + 1),
            block.state_hash(),
            &commands,
        ),
        recreate(
            context.clone(),
            block.height(),
            now(),
            Hash32([7; 32]),
            &commands,
        ),
    ];
    for (index, tampered) in mutations.iter().enumerate() {
        assert_ne!(
            tampered.digest(),
            block.digest(),
            "mutation {index} must actually change the signed block"
        );
        assert_eq!(
            committee
                .trust
                .verify(&mut rng, tampered, &finalization)
                .unwrap_err()
                .code,
            ErrorCode::InvalidSignature,
            "mutation {index}"
        );
    }
    // Correct committee signatures cannot turn an unactivated epoch into trust.
    let future = recreate(epoch, block.height(), now(), block.state_hash(), &commands);
    assert_eq!(
        committee
            .trust
            .verify(&mut rng, &future, &committee.certify(&future))
            .unwrap_err()
            .code,
        ErrorCode::InvalidSignature
    );
    let foreign = Committee::with_seed(900);
    let foreign_certificate = foreign.certify(&block);
    foreign
        .trust
        .verify(&mut rng, &block, &foreign_certificate)
        .unwrap();
    assert_eq!(
        committee
            .trust
            .verify(&mut rng, &block, &foreign_certificate)
            .unwrap_err()
            .code,
        ErrorCode::InvalidSignature
    );
    assert!(
        committee
            .trust
            .signer(&committee.keys[0].0, foreign.keys[0].1.clone())
            .is_err()
    );
    assert!(
        committee
            .trust
            .signer(
                &NodeId::unchecked("not-enrolled"),
                committee.keys[0].1.clone()
            )
            .is_err()
    );

    let proposal = Proposal::new(context.round, context.parent.0, block.digest());
    let votes: Vec<_> = committee.keys[..2]
        .iter()
        .map(|(node, key)| {
            Finalize::sign(
                &committee.trust.signer(node, key.clone()).unwrap(),
                proposal.clone(),
            )
            .unwrap()
        })
        .collect();
    assert!(
        AuthorityFinalization::from_finalizes(
            &committee.trust.verifier(),
            non_empty![@votes.iter()],
            &Sequential
        )
        .is_err()
    );
}

#[test]
fn authentic_three_of_four_finalization_is_not_proof_of_correct_execution() {
    let fixture = Fixture::new(Chain::Evm, 1);
    let committee = Committee::new();
    let genesis = fixture.genesis(&committee);
    let context = committee.context(&genesis, 1);
    let (valid, expected) = fixture
        .executor
        .propose_block(
            &genesis,
            ReplicatedState::default(),
            context.clone(),
            &fixture.bootstrap(),
            now(),
            now(),
        )
        .unwrap();
    assert_eq!(
        fixture
            .executor
            .verify_block(
                &genesis,
                ReplicatedState::default(),
                &context,
                &valid,
                now()
            )
            .unwrap(),
        expected
    );
    let invalid = AuthorityBlock::new(
        context.clone(),
        valid.height(),
        now(),
        Hash32([0x93; 32]),
        &valid.commands().unwrap(),
    )
    .unwrap();
    let finalization = committee.certify(&invalid);
    committee
        .trust
        .verify(&mut TestRng::new(4), &invalid, &finalization)
        .unwrap();
    assert_eq!(
        fixture
            .executor
            .verify_block(
                &genesis,
                ReplicatedState::default(),
                &context,
                &invalid,
                now()
            )
            .unwrap_err()
            .code,
        ErrorCode::UnverifiableTransaction
    );
}

#[test]
fn exact_parent_reexecution_and_both_timestamp_boundaries_are_enforced() {
    let fixture = Fixture::new(Chain::Evm, 1);
    let committee = Committee::new();
    let genesis = fixture.genesis(&committee);
    let context = committee.context(&genesis, 1);
    let (parent, state) = fixture
        .executor
        .propose_block(
            &genesis,
            ReplicatedState::default(),
            context.clone(),
            &fixture.bootstrap(),
            now(),
            now(),
        )
        .unwrap();
    let successor_context = committee.context(&parent, 2);
    let (child, child_state) = fixture
        .executor
        .propose_block(
            &parent,
            state.clone(),
            successor_context.clone(),
            &fixture.approvals(),
            now(),
            now(),
        )
        .unwrap();
    assert_eq!(
        fixture
            .executor
            .verify_block(&parent, state.clone(), &successor_context, &child, now())
            .unwrap(),
        child_state
    );
    assert!(
        fixture
            .executor
            .verify_block(
                &parent,
                ReplicatedState::default(),
                &successor_context,
                &child,
                now()
            )
            .is_err()
    );
    assert!(
        fixture
            .executor
            .verify_block(
                &genesis,
                ReplicatedState::default(),
                &successor_context,
                &child,
                now()
            )
            .is_err()
    );
    assert!(
        fixture
            .executor
            .verify_block(&parent, state.clone(), &context, &child, now())
            .is_err()
    );
    let wrong_height = AuthorityBlock::new(
        successor_context.clone(),
        Height::new(4),
        now(),
        child.state_hash(),
        &child.commands().unwrap(),
    )
    .unwrap();
    assert!(
        fixture
            .executor
            .verify_block(
                &parent,
                state.clone(),
                &successor_context,
                &wrong_height,
                now()
            )
            .is_err()
    );

    for timestamp in [UnixSeconds(NOW - 1), UnixSeconds(NOW + 31)] {
        assert_eq!(
            fixture
                .executor
                .propose_block(
                    &parent,
                    state.clone(),
                    successor_context.clone(),
                    &[],
                    timestamp,
                    now()
                )
                .unwrap_err()
                .code,
            ErrorCode::StaleEvidence
        );
        let hostile = AuthorityBlock::new(
            successor_context.clone(),
            Height::new(2),
            timestamp,
            parent.state_hash(),
            &[],
        )
        .unwrap();
        assert_eq!(
            fixture
                .executor
                .verify_block(&parent, state.clone(), &successor_context, &hostile, now())
                .unwrap_err()
                .code,
            ErrorCode::StaleEvidence
        );
    }
    // Equality at parent time and exactly +skew are valid, unlike either side.
    for timestamp in [now(), UnixSeconds(NOW + 30)] {
        let (block, expected) = fixture
            .executor
            .propose_block(
                &parent,
                state.clone(),
                successor_context.clone(),
                &[],
                timestamp,
                now(),
            )
            .unwrap();
        assert_eq!(
            fixture
                .executor
                .verify_block(&parent, state.clone(), &successor_context, &block, now())
                .unwrap(),
            expected
        );
    }
    // Another proposal may depend on genesis even after this caller saw parent.
    let (branch, branch_state) = fixture
        .executor
        .propose_block(
            &genesis,
            ReplicatedState::default(),
            context.clone(),
            &[],
            now(),
            now(),
        )
        .unwrap();
    assert_eq!(
        fixture
            .executor
            .verify_block(
                &genesis,
                ReplicatedState::default(),
                &context,
                &branch,
                now()
            )
            .unwrap(),
        branch_state
    );
    assert!(
        fixture
            .executor
            .verify_block(&genesis, state, &context, &branch, now())
            .is_err()
    );
}

#[test]
fn real_native_evm_and_solana_reserve_release_require_ordered_enrollment_and_grants() {
    for chain in [Chain::Evm, Chain::Solana] {
        let fixture = Fixture::new(chain, 2);
        let proof = fixture.proof();
        assert!(!proof.package.candidate.native_unsigned_bytes.is_empty());
        let legacy = fixture
            .executor
            .execute(ReplicatedState::default(), &fixture.bootstrap()[..2], now())
            .unwrap()
            .0;
        assert_eq!(
            fixture
                .executor
                .execute(legacy, &[Command::Reserve(Box::new(proof.clone()))], now())
                .unwrap_err()
                .code,
            ErrorCode::InvalidRequest
        );
        let (enrolled, _, _) = fixture
            .executor
            .execute(ReplicatedState::default(), &fixture.bootstrap(), now())
            .unwrap();
        verify_grants(&fixture.grants, &[approver(1), approver(2)], now()).unwrap();
        let reserve = Command::Reserve(Box::new(proof.clone()));
        assert_eq!(
            fixture
                .executor
                .execute(enrolled.clone(), std::slice::from_ref(&reserve), now())
                .unwrap_err()
                .code,
            ErrorCode::ApprovalRequired
        );
        let state = fixture
            .executor
            .execute(enrolled, &fixture.approvals(), now())
            .unwrap()
            .0;
        let (reserved, output, _) = fixture.executor.execute(state, &[reserve], now()).unwrap();
        let id = &proof.envelope.budget_reservation_id;
        assert_eq!(
            reserved.authority.reservations[id].state,
            ReservationState::Reserved
        );
        assert!(
            matches!(output.as_slice(), [AuthorityOutput::Reserved { receipt, .. }] if receipt.kind == ReceiptKind::Reserved)
        );
        assert_eq!(reserved.reservations[id], proof);
        let (released, output, _) = fixture
            .executor
            .execute(reserved, &[fixture.release()], now())
            .unwrap();
        let [AuthorityOutput::Released { receipt, issuance }] = output.as_slice() else {
            panic!("missing unsigned issuance result")
        };
        assert_eq!(receipt.kind, ReceiptKind::Release);
        assert_eq!(issuance.envelope_hash, proof.request.envelope_body_hash);
        assert_eq!(issuance.signer_session_id, proof.request.signer_session_id);
        assert_eq!(released.authority.issuance.len(), 1);
        assert!(matches!(
            released.authority.reservations[id].state,
            ReservationState::Released { .. }
        ));
        assert!(
            released.authority.families[&proof.request.family_id].candidates[0].possibly_issued
        );
        let (again, repeated, events) = fixture
            .executor
            .execute(released.clone(), &[fixture.release()], now())
            .unwrap();
        assert_eq!(again, released);
        assert_eq!(repeated, output);
        assert!(events.is_empty());
    }
}

/// Codex finding on PR #117: D2 verifies a reservation's policy against
/// the admin roster in force. A roster of admin-1, admin-2 and admin-4 goes
/// in force first; the policy admin-1 and admin-4 sign activates under it
/// and reserves, though the genesis admins (1 to 3) never signed it.
///
/// Verify: `cargo test -p oic-replicated-authority --test contracts reserve_verifies_the_policy`
#[test]
fn reserve_verifies_the_policy_under_the_roster_in_force() {
    use ed25519_dalek::{Signer as _, SigningKey};
    let mut fixture = Fixture::new(Chain::Evm, 2);
    let mut roster = fixture.executor.authority.genesis_roster().successor().unwrap();
    roster.admin_keys = [1u8, 2, 4].map(|seed| (CredentialId::unchecked(format!("admin-{seed}")), SigningKey::from_bytes(&[seed; 32]).verifying_key().into())).to_vec();
    roster.administrative_signatures = common::admin_signatures(oic_signer::admin_roster_hash(&roster).unwrap());
    let policy = &mut fixture.built.package.policy;
    let hash = policy_hash(policy).unwrap();
    policy.administrative_signatures = [1u8, 4]
        .map(|seed| CredentialSignature {
            credential_id: CredentialId::unchecked(format!("admin-{seed}")),
            signature: SignatureBytes { scheme: SchemeId::Ed25519Pure, bytes: SigningKey::from_bytes(&[seed; 32]).sign(&hash.0).to_bytes().to_vec().into() },
        })
        .to_vec();
    let mut commands = vec![authority(AuthorityCommand::ProposeAdminRoster { roster })];
    commands.extend(fixture.bootstrap());
    commands.extend(fixture.approvals());
    let (state, _, _) = fixture.executor.execute(ReplicatedState::default(), &commands, now()).unwrap();
    let (reserved, _, _) = fixture.executor.execute(state, &[Command::Reserve(Box::new(fixture.proof()))], now()).unwrap();
    assert_eq!(reserved.authority.reservations[&fixture.proof().envelope.budget_reservation_id].state, ReservationState::Reserved);
}

#[test]
fn signed_native_proofs_cannot_substitute_an_allow_for_policy_or_proposer_checks() {
    for chain in [Chain::Evm, Chain::Solana] {
        // Valid native bytes, valid admin policy signatures and real approvals;
        // the active policy still denies this amount despite the claimed Allow.
        let denied = Fixture::with_inputs(chain, 1, |inputs| {
            inputs.policy.rules[0].max_amount_per_operation = Amount(999_999)
        });
        let state = ready(&denied);
        let proof = denied.proof();
        verify_grants(&proof.request.grants, &[approver(1)], now()).unwrap();
        assert!(proof.request.policy_decision.is_allow());
        let committee = Committee::new();
        let genesis = denied.genesis(&committee);
        let context = committee.context(&genesis, 1);
        let mut commands = denied.bootstrap();
        commands.extend(denied.approvals());
        commands.push(Command::Reserve(Box::new(proof.clone())));
        let hostile = AuthorityBlock::new(
            context.clone(),
            Height::new(1),
            now(),
            Hash32::ZERO,
            &commands,
        )
        .unwrap();
        committee
            .trust
            .verify(&mut TestRng::new(8), &hostile, &committee.certify(&hostile))
            .unwrap();
        assert_eq!(
            denied
                .executor
                .verify_block(
                    &genesis,
                    ReplicatedState::default(),
                    &context,
                    &hostile,
                    now()
                )
                .unwrap_err()
                .code,
            ErrorCode::PolicyDenied
        );
        assert_eq!(
            denied
                .executor
                .execute(state, &[Command::Reserve(Box::new(proof))], now())
                .unwrap_err()
                .code,
            ErrorCode::PolicyDenied
        );

        let self_approved = Fixture::with_inputs(chain, 1, |inputs| {
            inputs.intent.proposer_credential_id = approver(1).credential_id
        });
        let state = self_approved
            .executor
            .execute(
                ReplicatedState::default(),
                &self_approved.bootstrap(),
                now(),
            )
            .unwrap()
            .0;
        verify_grants(&self_approved.grants, &[approver(1)], now()).unwrap();
        assert_eq!(
            self_approved
                .executor
                .execute(state.clone(), &self_approved.approvals(), now())
                .unwrap_err()
                .code,
            ErrorCode::PolicyDenied
        );
        assert_eq!(
            self_approved
                .executor
                .execute(
                    state,
                    &[Command::Reserve(Box::new(self_approved.proof()))],
                    now()
                )
                .unwrap_err()
                .code,
            ErrorCode::PolicyDenied
        );

        let fixture = Fixture::new(chain, 1);
        let mut wrong_policy = fixture.proof();
        wrong_policy.package.policy.rules[0].max_amount_per_operation = Amount(2_000_000_000_000);
        wrong_policy.package.policy.administrative_signatures =
            common::admin_signatures(policy_hash(&wrong_policy.package.policy).unwrap());
        assert_eq!(
            fixture
                .executor
                .execute(
                    ready(&fixture),
                    &[Command::Reserve(Box::new(wrong_policy))],
                    now()
                )
                .unwrap_err()
                .code,
            ErrorCode::ScopeMismatch
        );
        let raw = authority(AuthorityCommand::Reserve {
            request: fixture.proof().request,
        });
        assert_eq!(
            fixture
                .executor
                .execute(ready(&fixture), &[raw], now())
                .unwrap_err()
                .code,
            ErrorCode::InvalidRequest
        );
        let observation = authority(AuthorityCommand::RecordObservation {
            family_id: fixture.proof().request.family_id,
            candidate_id: fixture.built.candidate.candidate_id.clone(),
            observation: ChainObservation::Conflict {
                sources: vec![],
                detail: "unverified observation".into(),
            },
        });
        assert_eq!(
            fixture
                .executor
                .execute(ready(&fixture), &[observation], now())
                .unwrap_err()
                .code,
            ErrorCode::InvalidRequest
        );
    }
}

#[test]
fn freeze_release_order_matches_real_authority_and_does_not_erase_issued_exposure() {
    let fixture = Fixture::new(Chain::Solana, 1);
    let proof = fixture.proof();
    let state = fixture
        .executor
        .execute(
            ready(&fixture),
            &[Command::Reserve(Box::new(proof.clone()))],
            now(),
        )
        .unwrap()
        .0;
    let release = fixture.release();
    let freeze = fixture.freeze();
    let (released_frozen, _, _) = fixture
        .executor
        .execute(state.clone(), &[release.clone(), freeze.clone()], now())
        .unwrap();
    let mut direct = state.authority.clone();
    for command in [&release, &freeze] {
        let Command::Authority(command) = command else {
            unreachable!()
        };
        direct = apply(&fixture.executor.authority, direct, *command.clone(), now())
            .unwrap()
            .0;
    }
    assert_eq!(
        canonical_bytes(&direct).unwrap(),
        canonical_bytes(&released_frozen.authority).unwrap()
    );
    assert_eq!(released_frozen.authority.issuance.len(), 1);
    assert!(released_frozen.authority.freeze.global_freeze.is_some());
    assert_eq!(
        released_frozen.authority.outstanding(
            &proof.request.vault_id,
            &BudgetKey::Asset {
                asset_id: fixture.built.package.asset.asset_id.clone()
            }
        ),
        Some(Amount(1_000_000))
    );
    assert_eq!(
        released_frozen.authority.outstanding(
            &proof.request.vault_id,
            &BudgetKey::NativeFee {
                network_id: fixture.built.package.asset.network_id.clone()
            }
        ),
        Some(Amount(5_000))
    );
    let (repeat, _, events) = fixture
        .executor
        .execute(
            released_frozen.clone(),
            std::slice::from_ref(&release),
            now(),
        )
        .unwrap();
    assert_eq!(repeat, released_frozen);
    assert!(events.is_empty());

    let frozen = fixture
        .executor
        .execute(state.clone(), std::slice::from_ref(&freeze), now())
        .unwrap()
        .0;
    assert_eq!(
        fixture
            .executor
            .execute(frozen.clone(), std::slice::from_ref(&release), now())
            .unwrap_err()
            .code,
        ErrorCode::Frozen
    );
    assert_eq!(
        fixture
            .executor
            .execute(state, &[freeze, release.clone()], now())
            .unwrap_err()
            .code,
        ErrorCode::Frozen
    );
    let Command::Authority(release) = release else {
        unreachable!()
    };
    assert_eq!(
        apply(
            &fixture.executor.authority,
            frozen.authority.clone(),
            *release,
            now()
        )
        .unwrap_err()
        .code,
        ErrorCode::Frozen
    );
    assert!(frozen.authority.issuance.is_empty());
    assert_eq!(
        frozen.authority.reservations[&proof.envelope.budget_reservation_id].state,
        ReservationState::Reserved
    );
}

#[test]
fn follower_sync_reopen_independent_floor_and_gap_replay_contract() {
    for chain in [Chain::Evm, Chain::Solana] {
        deterministic::Runner::default().start(move |context| async move {
            let fixture = Fixture::new(chain, 1);
            let committee = Committee::new();
            let genesis = fixture.genesis(&committee);
            let mut bootstrap = fixture.bootstrap();
            bootstrap.extend(fixture.approvals());
            let (first, state1) = fixture
                .executor
                .propose_block(
                    &genesis,
                    ReplicatedState::default(),
                    committee.context(&genesis, 1),
                    &bootstrap,
                    now(),
                    now(),
                )
                .unwrap();
            let (second, state2) = fixture
                .executor
                .propose_block(
                    &first,
                    state1.clone(),
                    committee.context(&first, 2),
                    &[Command::Reserve(Box::new(fixture.proof()))],
                    now(),
                    now(),
                )
                .unwrap();
            let (third, state3) = fixture
                .executor
                .propose_block(
                    &second,
                    state2.clone(),
                    committee.context(&second, 3),
                    &[fixture.release()],
                    now(),
                    now(),
                )
                .unwrap();
            let config = |partition: &str, floor| FollowerConfig {
                partition: partition.into(),
                executor: fixture.executor.clone(),
                trust: committee.trust.clone(),
                genesis: genesis.clone(),
                genesis_state: ReplicatedState::default(),
                minimum_floor: floor,
                local_now: now(),
                storage_key: oic_at_rest::AtRestKey::from_bytes([0x5a; 32]),
            };
            let mut rng = TestRng::new(13);
            let mut follower = Follower::open(
                context.child("first_open"),
                config("finalized", FinalizedFloor::at(&genesis)),
                &mut rng,
            )
            .await
            .unwrap();
            assert!(follower.finalization().is_none());
            assert!(
                follower
                    .apply_finalized(&mut rng, second.clone(), committee.certify(&second), now())
                    .await
                    .is_err()
            );
            assert_eq!(follower.floor(), FinalizedFloor::at(&genesis));
            let wrong_root = AuthorityBlock::new(
                first.context(),
                first.height(),
                now(),
                Hash32([91; 32]),
                &first.commands().unwrap(),
            )
            .unwrap();
            let certificate = committee.certify(&wrong_root);
            committee
                .trust
                .verify(&mut rng, &wrong_root, &certificate)
                .unwrap();
            assert_eq!(
                follower
                    .apply_finalized(&mut rng, wrong_root, certificate, now())
                    .await
                    .unwrap_err()
                    .code,
                ErrorCode::UnverifiableTransaction
            );
            assert_eq!(follower.state(), &ReplicatedState::default());
            assert!(
                follower
                    .apply_finalized(&mut rng, first.clone(), committee.certify(&first), now())
                    .await
                    .unwrap()
            );
            assert_eq!(follower.state(), &state1);
            assert!(
                !follower
                    .apply_finalized(&mut rng, first.clone(), committee.certify(&first), now())
                    .await
                    .unwrap()
            );
            let mut bad_repeat = committee.certify(&first);
            bad_repeat.proposal.payload = genesis.digest();
            assert_eq!(
                follower
                    .apply_finalized(&mut rng, first.clone(), bad_repeat, now())
                    .await
                    .unwrap_err()
                    .code,
                ErrorCode::InvalidSignature
            );
            assert!(
                follower
                    .apply_finalized(&mut rng, second.clone(), committee.certify(&second), now())
                    .await
                    .unwrap()
            );
            let floor2 = follower.floor();
            assert_eq!(follower.state(), &state2);
            drop(follower);

            let mut follower = Follower::open(
                context.child("reopen_reserved"),
                config("finalized", floor2),
                &mut rng,
            )
            .await
            .unwrap();
            assert_eq!(follower.floor(), floor2);
            assert_eq!(follower.state(), &state2);
            assert_eq!(
                follower.finalization().unwrap().proposal.payload,
                second.digest()
            );
            assert!(
                follower
                    .apply_finalized(&mut rng, first.clone(), committee.certify(&first), now())
                    .await
                    .is_err()
            );
            assert_eq!(follower.floor(), floor2);
            assert!(
                follower
                    .apply_finalized(&mut rng, third.clone(), committee.certify(&third), now())
                    .await
                    .unwrap()
            );
            assert!(
                !follower
                    .apply_finalized(&mut rng, third.clone(), committee.certify(&third), now())
                    .await
                    .unwrap()
            );
            assert_eq!(follower.state(), &state3);
            assert_eq!(follower.state().authority.issuance.len(), 1);
            let floor3 = follower.floor();
            drop(follower);

            let follower = Follower::open(
                context.child("reopen_issued"),
                config("finalized", floor3),
                &mut rng,
            )
            .await
            .unwrap();
            assert_eq!(follower.floor(), floor3);
            assert_eq!(follower.state(), &state3);
            assert_eq!(
                follower.finalization().unwrap().proposal.payload,
                third.digest()
            );
            // Ordinary journal records paginate without fabricating ancestor
            // certificates or changing the already-synced authorization state.
            let mut cursor = FinalizedFloor::at(&genesis);
            for (index, expected) in [&first, &second, &third].into_iter().enumerate() {
                let page = follower.read_page(cursor).await.unwrap();
                assert_eq!(page.entries.len(), 1);
                assert!(page.entries[0].ancestors.is_empty());
                assert_eq!(page.entries[0].block.as_slice(), expected.encode().as_ref());
                assert_eq!(page.tip.block, page.entries[0].block);
                assert_eq!(page.more, index < 2);
                cursor = FinalizedFloor::at(expected);
            }
            let page = follower.read_page(cursor).await.unwrap();
            assert!(page.entries.is_empty());
            assert!(!page.more);
            assert_eq!(follower.state(), &state3);
            drop(follower);
            let wrong_floor = FinalizedFloor {
                height: floor3.height,
                digest: Hash32([81; 32]),
            };
            let result = Follower::open(
                context.child("wrong_floor"),
                config("finalized", wrong_floor),
                &mut rng,
            )
            .await;
            assert!(matches!(result, Err(error) if error.code == ErrorCode::RecoveryRequired));
            let result = Follower::open(
                context.child("missing_history"),
                config("lost-partition", floor3),
                &mut rng,
            )
            .await;
            assert!(matches!(result, Err(error) if error.code == ErrorCode::RecoveryRequired));
            let ahead = FinalizedFloor {
                height: floor3.height + 1,
                digest: floor3.digest,
            };
            let result = Follower::open(
                context.child("ahead_floor"),
                config("finalized", ahead),
                &mut rng,
            )
            .await;
            assert!(matches!(result, Err(error) if error.code == ErrorCode::RecoveryRequired));

            // Marshal may finalize ancestors through a descendant certificate.
            // No certificate for first/second exists in this independent log.
            let mut caught_up = Follower::open(
                context.child("ancestry"),
                config("ancestry", FinalizedFloor::at(&genesis)),
                &mut rng,
            )
            .await
            .unwrap();
            assert!(caught_up.verified_log().is_err());
            for blocks in [
                vec![third.clone()],
                vec![first.clone(), third.clone()],
                vec![second.clone(), first.clone(), third.clone()],
            ] {
                assert!(
                    caught_up
                        .apply_finalized_chain(&mut rng, blocks, committee.certify(&third), now())
                        .await
                        .is_err()
                );
                assert_eq!(caught_up.floor(), FinalizedFloor::at(&genesis));
                assert!(caught_up.verified_log().is_err());
            }
            let mut wrong_certificate = committee.certify(&third);
            wrong_certificate.proposal.payload = second.digest();
            assert!(
                caught_up
                    .apply_finalized_chain(
                        &mut rng,
                        vec![first.clone(), second.clone(), third.clone()],
                        wrong_certificate,
                        now()
                    )
                    .await
                    .is_err()
            );
            caught_up
                .apply_finalized_chain(
                    &mut rng,
                    vec![first.clone(), second.clone(), third.clone()],
                    committee.certify(&third),
                    now(),
                )
                .await
                .unwrap();
            assert_eq!(caught_up.floor(), FinalizedFloor::at(&third));
            assert_eq!(caught_up.state(), &state3);
            caught_up
                .verified_log()
                .unwrap()
                .authorize(&fixture.proof().envelope)
                .unwrap();
            for (floor, remaining) in [
                (FinalizedFloor::at(&genesis), 2),
                (FinalizedFloor::at(&first), 1),
                (FinalizedFloor::at(&second), 0),
            ] {
                let page = caught_up.read_page(floor).await.unwrap();
                assert_eq!(page.entries.len(), 1);
                assert_eq!(page.entries[0].ancestors.len(), remaining);
                assert_eq!(page.entries[0].block.as_slice(), third.encode().as_ref());
                assert_eq!(
                    page.entries[0].finalization.as_slice(),
                    committee.certify(&third).encode().as_ref()
                );
                assert!(!page.more);
            }
            for floor in [
                FinalizedFloor {
                    height: 0,
                    digest: Hash32([81; 32]),
                },
                FinalizedFloor {
                    height: 2,
                    digest: Hash32([81; 32]),
                },
                FinalizedFloor {
                    height: 3,
                    digest: Hash32([81; 32]),
                },
                FinalizedFloor {
                    height: 4,
                    digest: Hash32([81; 32]),
                },
            ] {
                assert!(caught_up.read_page(floor).await.is_err());
            }
            drop(caught_up);
            // An independent floor can fall inside the certified ancestry, not
            // just at a journal checkpoint. Replay must check its exact digest.
            let caught_up = Follower::open(
                context.child("ancestry_reopen"),
                config("ancestry", FinalizedFloor::at(&second)),
                &mut rng,
            )
            .await
            .unwrap();
            assert_eq!(caught_up.floor(), FinalizedFloor::at(&third));
            assert_eq!(caught_up.state(), &state3);
            committee
                .trust
                .verify(&mut rng, caught_up.tip(), caught_up.finalization().unwrap())
                .unwrap();
            caught_up
                .verified_log()
                .unwrap()
                .authorize(&fixture.proof().envelope)
                .unwrap();
            let page = caught_up
                .read_page(FinalizedFloor::at(&first))
                .await
                .unwrap();
            assert_eq!(
                page.entries[0].ancestors,
                vec![second.encode().to_vec().into()]
            );
            assert_eq!(page.entries[0].block.as_slice(), third.encode().as_ref());
            drop(caught_up);
            let wrong_middle = FinalizedFloor {
                height: second.height().get(),
                digest: Hash32([81; 32]),
            };
            let result = Follower::open(
                context.child("ancestry_wrong_floor"),
                config("ancestry", wrong_middle),
                &mut rng,
            )
            .await;
            assert!(matches!(result, Err(error) if error.code == ErrorCode::RecoveryRequired));
        });
    }
}

/// Grants bind the registered intent hash, but a zero-approval rule has none.
/// A proposer still must not reserve another intent body under a registered id.
/// D2 never orders a claimed signature: the raw D1 command is refused and a
/// signature that does not verify natively against the retained candidate is
/// refused by every replica. The accepting path runs live in
/// `signer-net/tests/finalized.rs` with a real FROST signature.
#[test]
fn record_signature_requires_a_natively_verifying_signature() {
    for chain in [Chain::Evm, Chain::Solana] {
        let fixture = Fixture::new(chain, 2);
        let proof = fixture.proof();
        let id = proof.envelope.budget_reservation_id.clone();
        let (released, _, _) = fixture
            .executor
            .execute(ready(&fixture), &[Command::Reserve(Box::new(proof.clone())), fixture.release()], now())
            .unwrap();
        let raw = authority(AuthorityCommand::RecordSignature {
            reservation_id: id.clone(),
            observation: oic_authorization_state::SignatureObservation {
                envelope_body_hash: proof.request.envelope_body_hash,
                signer_session_id: proof.request.signer_session_id.clone(),
                signed_tx_id: ChainTxId::unchecked("claimed"),
                signed_transaction_hash: Hash32::ZERO,
            },
        });
        let refused = fixture.executor.execute(released.clone(), &[raw], now()).unwrap_err();
        assert_eq!(refused.code, ErrorCode::InvalidRequest, "{chain:?}");
        let scheme = fixture.built.package.key.scheme;
        let forged = Command::RecordSignature {
            reservation_id: id.clone(),
            signatures: vec![SignatureBytes { scheme, bytes: Bytes(vec![1; if matches!(chain, Chain::Evm) { 65 } else { 64 }]) }],
        };
        assert!(fixture.executor.execute(released.clone(), &[forged], now()).is_err(), "{chain:?}");
        let unknown = Command::RecordSignature { reservation_id: ReservationId::unchecked("absent"), signatures: vec![] };
        assert_eq!(fixture.executor.execute(released.clone(), &[unknown], now()).unwrap_err().code, ErrorCode::NotFound);
        assert_eq!(released.authority.reservations[&id].observed_signature, None);
        assert_eq!(released.authority.reservations[&id].candidate_lifecycle, LifecycleState::IssuanceCommitted);
    }
}

#[test]
fn reserve_rejects_an_intent_body_that_was_not_registered() {
    for chain in [Chain::Evm, Chain::Solana] {
        let registered = Fixture::new(chain, 0);
        let altered = Fixture::with_inputs(chain, 0, |inputs| {
            let IntentOperation::AssetTransfer { amount_base_units, .. } = &mut inputs.intent.operation;
            *amount_base_units = Amount(amount_base_units.0 + 1);
        });
        assert_eq!(altered.built.package.intent.intent_id, registered.built.package.intent.intent_id);
        let state = ready(&registered);
        registered
            .executor
            .execute(state.clone(), &[Command::Reserve(Box::new(registered.proof()))], now())
            .unwrap();
        assert_eq!(
            registered
                .executor
                .execute(state, &[Command::Reserve(Box::new(altered.proof()))], now())
                .unwrap_err()
                .code,
            ErrorCode::ScopeMismatch
        );
    }
}

/// D2 refuses a raw pre-sign check verdict: nothing in it is signed, so a
/// Byzantine proposer could otherwise order a fabricated screening `Pass`.
#[test]
fn replicated_execution_refuses_unauthenticated_check_verdicts() {
    let fixture = Fixture::new(Chain::Evm, 0);
    let state = ready(&fixture);
    for outcome in [CheckOutcome::Pass, CheckOutcome::Fail] {
        let verdict = CheckVerdict { kind: CheckKind::Screening, outcome, config_hash: Hash32([1; 32]), detail: "fabricated".into() };
        let command = Command::Authority(Box::new(AuthorityCommand::RecordCheck { intent: Box::new(fixture.built.package.intent.clone()), verdict }));
        let e = fixture.executor.execute(state.clone(), &[command], now()).unwrap_err();
        assert_eq!(e.code, ErrorCode::InvalidRequest, "{e:?}");
    }
}

/// A Solana fixture whose 1-of-1 key the test holds, so it can produce the
/// native signature `Command::RecordSignature` verifies, released and
/// signature-observed under D2. Returns the fixture, the state, and the
/// ordered transaction id.
fn signed_solana() -> (Fixture, ReplicatedState, ChainTxId) {
    let key = ed25519_dalek::SigningKey::from_bytes(&[31; 32]);
    let fixture = Fixture::with_inputs(Chain::Solana, 2, |inputs| {
        inputs.key.public_key = PublicKey { scheme: SchemeId::Ed25519Pure, bytes: key.verifying_key().to_bytes().to_vec().into() };
        inputs.wallet = common::signer::sol_wallet(&inputs.key);
    });
    let proof = fixture.proof();
    let (released, _, _) = fixture.executor.execute(ready(&fixture), &[Command::Reserve(Box::new(proof.clone())), fixture.release()], now()).unwrap();
    use ed25519_dalek::Signer as _;
    let payload = &proof.envelope.native_signing_payloads[0];
    let signature = SignatureBytes { scheme: SchemeId::Ed25519Pure, bytes: key.sign(payload.message_or_digest.as_slice()).to_bytes().to_vec().into() };
    let record = Command::RecordSignature { reservation_id: proof.envelope.budget_reservation_id.clone(), signatures: vec![signature] };
    let (signed, _, _) = fixture.executor.execute(released, &[record], now()).unwrap();
    let tx_id = signed.authority.reservations[&proof.envelope.budget_reservation_id].observed_signature.clone().unwrap().signed_tx_id;
    (fixture, signed, tx_id)
}

fn attest(fixture: &Fixture, observer: u8, signing: u8, observation: &ChainObservation) -> ObservationAttestation {
    attest_proving(fixture, observer, signing, observation, vec![])
}

fn attest_proving(fixture: &Fixture, observer: u8, signing: u8, observation: &ChainObservation, proven_transactions: Vec<Hash32>) -> ObservationAttestation {
    let envelope = &fixture.proof().envelope;
    sign_observation(
        &common::observer_key(signing),
        ObservationAttestationBody {
            institution_id: common::signer::inst(),
            environment_id: common::signer::env_id(),
            operation_family_id: envelope.operation_family_id.clone(),
            candidate_id: envelope.candidate_id.clone(),
            observation: observation.clone(),
            observer: common::observer_id(observer),
            attested_at: now(),
            proven_transactions,
        },
    )
    .unwrap()
}

fn observe(fixture: &Fixture, sequence: u64, observation: &ChainObservation, attestations: Vec<ObservationAttestation>) -> Command {
    let envelope = &fixture.proof().envelope;
    Command::RecordObservation {
        family_id: envelope.operation_family_id.clone(),
        candidate_id: envelope.candidate_id.clone(),
        sequence,
        observation: observation.clone(),
        attestations,
    }
}

fn finalized(tx_id: &ChainTxId, success: bool, commitment: &str) -> ChainObservation {
    ChainObservation::Finalized { l2_settlement: None,
        tx_id: tx_id.clone(),
        state: StateReference { height: 40, hash: Bytes(vec![4; 32]), commitment: commitment.into() },
        execution_success: success,
        fee_paid: Amount(5_000),
        effects_hash: Hash32([9; 32]),
    }
}

/// Gap 0003-02: D2 orders chain observations with the same transition as D1,
/// but settles only on a quorum of pinned observers that each signed exactly
/// the observation, binds every transaction-naming observation to the
/// ordered signature, and applies each family sequence number once. The
/// state D2 reaches equals D1 `apply` over the same observations.
#[test]
fn d2_settles_only_on_an_observer_quorum_like_d1() {
    let (fixture, signed, tx_id) = signed_solana();
    let exec = &fixture.executor;
    let envelope = fixture.proof().envelope;
    let (family, rid) = (envelope.operation_family_id.clone(), envelope.budget_reservation_id.clone());
    let submitted = ChainObservation::Submitted { tx_id: tx_id.clone(), source: EvidenceSourceId::unchecked("broadcaster"), at: now() };
    let included = ChainObservation::Included { l2_settlement: None,
        tx_id: tx_id.clone(),
        state: StateReference { height: 10, hash: Bytes(vec![1; 32]), commitment: "confirmed".into() },
        execution_success: true,
        fee_paid: Amount(5_000),
    };
    let settled = finalized(&tx_id, true, "finalized");
    let code = |state: &ReplicatedState, command: Command| exec.execute(state.clone(), &[command], now()).unwrap_err().code;

    // A raw D1 observation stays refused; a transaction must be ordered first
    // and must be the ordered one.
    let raw = authority(AuthorityCommand::RecordObservation { family_id: family.clone(), candidate_id: envelope.candidate_id.clone(), observation: submitted.clone() });
    assert_eq!(code(&signed, raw), ErrorCode::InvalidRequest);
    let (released, _, _) = exec.execute(ready(&fixture), &[Command::Reserve(Box::new(fixture.proof())), fixture.release()], now()).unwrap();
    assert_eq!(code(&released, observe(&fixture, 1, &submitted, vec![])), ErrorCode::Conflict, "no ordered signature yet");
    let other = ChainObservation::Submitted { tx_id: ChainTxId::unchecked("another-transaction"), source: EvidenceSourceId::unchecked("b"), at: now() };
    assert_eq!(code(&signed, observe(&fixture, 1, &other, vec![])), ErrorCode::ScopeMismatch);

    // Lifecycle-only observations apply once per sequence number.
    let (s1, _, _) = exec.execute(signed.clone(), &[observe(&fixture, 1, &submitted, vec![])], now()).unwrap();
    assert_eq!(s1.authority.families[&family].lifecycle, LifecycleState::Submitted);
    assert_eq!(code(&s1, observe(&fixture, 1, &submitted, vec![])), ErrorCode::Conflict, "a resubmitted copy never applies twice");
    assert_eq!(code(&s1, observe(&fixture, 3, &included, vec![])), ErrorCode::Conflict, "a sequence gap is refused");
    let (s2, _, _) = exec.execute(s1, &[observe(&fixture, 2, &included, vec![])], now()).unwrap();
    assert_eq!(s2.authority.families[&family].lifecycle, LifecycleState::Included);
    assert!(matches!(s2.authority.reservations[&rid].state, ReservationState::Released { .. }), "inclusion keeps exposure");

    // Settlement needs two distinct pinned observers signing exactly it.
    let good = [attest(&fixture, 0, 0, &settled), attest(&fixture, 2, 2, &settled)];
    assert_eq!(code(&s2, observe(&fixture, 3, &settled, vec![])), ErrorCode::UnverifiableTransaction);
    assert_eq!(code(&s2, observe(&fixture, 3, &settled, vec![good[0].clone()])), ErrorCode::UnverifiableTransaction);
    assert_eq!(code(&s2, observe(&fixture, 3, &settled, vec![good[0].clone(), good[0].clone()])), ErrorCode::InvalidRequest, "one observer twice");
    let mut unpinned = attest(&fixture, 0, 0, &settled);
    unpinned.body.observer = NodeId::unchecked("observer-9");
    assert_eq!(code(&s2, observe(&fixture, 3, &settled, vec![good[0].clone(), unpinned])), ErrorCode::PeerNotAdmitted);
    let forged = attest(&fixture, 1, 0, &settled);
    assert_eq!(code(&s2, observe(&fixture, 3, &settled, vec![good[0].clone(), forged])), ErrorCode::InvalidSignature, "observer-0's key claiming observer-1");
    let dissent = attest(&fixture, 1, 1, &finalized(&tx_id, false, "finalized"));
    assert_eq!(code(&s2, observe(&fixture, 3, &settled, vec![good[0].clone(), good[1].clone(), dissent])), ErrorCode::ScopeMismatch, "a dissenting observer cannot be hidden");
    let confirmed = finalized(&tx_id, true, "confirmed");
    let quorum = vec![attest(&fixture, 0, 0, &confirmed), attest(&fixture, 1, 1, &confirmed)];
    assert_eq!(code(&s2, observe(&fixture, 3, &confirmed, quorum)), ErrorCode::StaleEvidence, "not the profile's finality commitment");
    let mut unpinned_exec = exec.clone();
    unpinned_exec.registry.settlement = None;
    assert_eq!(unpinned_exec.execute(s2.clone(), &[observe(&fixture, 3, &settled, good.to_vec())], now()).unwrap_err().code, ErrorCode::UnsupportedCapability);
    assert_eq!(s2.authority.ledger.len(), 0, "no refusal settled anything");

    let (s3, _, _) = exec.execute(s2, &[observe(&fixture, 3, &settled, good.to_vec())], now()).unwrap();
    assert_eq!(s3.authority.families[&family].lifecycle, LifecycleState::FinalizedSuccess);
    assert!(matches!(s3.authority.reservations[&rid].state, ReservationState::Settled { success: true, .. }));
    assert_eq!(s3.observations[&family], ObservationLog { entries: [&submitted, &included, &settled].map(|o| observation_identity(&envelope.candidate_id, o).unwrap()).to_vec(), settlements: good.to_vec() });

    // D1 over the same observations reaches the same authority state.
    let mut d1 = signed.authority.clone();
    for observation in [submitted, included, settled] {
        let command = AuthorityCommand::RecordObservation { family_id: family.clone(), candidate_id: envelope.candidate_id.clone(), observation };
        d1 = apply(&exec.authority, d1, command, now()).unwrap().0;
    }
    assert_eq!(d1, s3.authority);
    assert!(d1.ledger.iter().any(|entry| entry.budget == BudgetKey::Asset { asset_id: fixture.built.package.asset.asset_id.clone() }));
}

/// An observer that signs two contradicting settlements for one candidate
/// produces evidence anyone verifies offline against the pinned observers;
/// ordering it keeps it once in replicated state and quarantines the family.
#[test]
fn observer_equivocation_is_ordered_attributable_evidence() {
    let (fixture, signed, tx_id) = signed_solana();
    let exec = &fixture.executor;
    let envelope = fixture.proof().envelope;
    let family = envelope.operation_family_id.clone();
    let settled = finalized(&tx_id, true, "finalized");
    let good = vec![attest(&fixture, 0, 0, &settled), attest(&fixture, 1, 1, &settled)];
    let (state, _, _) = exec.execute(signed, &[observe(&fixture, 1, &settled, good.clone())], now()).unwrap();
    let ledger = state.authority.ledger.clone();

    let lie = attest(&fixture, 0, 0, &finalized(&tx_id, false, "finalized"));
    let evidence = ObserverEquivocation::new(lie.clone(), good[0].clone()).unwrap();
    assert_eq!(evidence, ObserverEquivocation::new(good[0].clone(), lie.clone()).unwrap(), "one canonical form");
    let trust = exec.registry.settlement.clone().unwrap();
    assert_eq!(evidence.verify(&trust, &common::signer::inst(), &common::signer::env_id()).unwrap(), common::observer_id(0));
    assert_eq!(ObserverEquivocation::new(good[0].clone(), good[1].clone()).unwrap_err().code, ErrorCode::InvalidRequest, "two observers agreeing");
    let invalidated = ChainObservation::DefinitivelyInvalidated { reason: "expired".into(), state: StateReference { height: 1, hash: Bytes(vec![2; 32]), commitment: "finalized".into() } };
    let other_invalidated = ChainObservation::DefinitivelyInvalidated { reason: "expired".into(), state: StateReference { height: 2, hash: Bytes(vec![3; 32]), commitment: "finalized".into() } };
    assert!(ObserverEquivocation::new(attest(&fixture, 0, 0, &invalidated), attest(&fixture, 0, 0, &other_invalidated)).is_err(), "two invalidation proofs are not a contradiction");
    assert!(ObserverEquivocation::new(attest(&fixture, 0, 0, &invalidated), good[0].clone()).is_ok(), "finality against invalidation is");
    let mut tampered = evidence.clone();
    tampered.second.body.attested_at = UnixSeconds(1);
    assert_eq!(tampered.verify(&trust, &common::signer::inst(), &common::signer::env_id()).unwrap_err().code, ErrorCode::InvalidSignature);
    let mut misattributed = evidence.clone();
    misattributed.first.body.observer = common::observer_id(2);
    misattributed.second.body.observer = common::observer_id(2);
    assert_eq!(misattributed.verify(&trust, &common::signer::inst(), &common::signer::env_id()).unwrap_err().code, ErrorCode::InvalidSignature);

    let report = Command::ReportObserverEquivocation(Box::new(evidence.clone()));
    let (reported, _, _) = exec.execute(state, std::slice::from_ref(&report), now()).unwrap();
    assert_eq!(reported.observer_equivocations, vec![evidence]);
    assert!(reported.authority.families[&family].quarantined);
    assert_eq!(reported.authority.families[&family].lifecycle, LifecycleState::FinalizedSuccess, "the settlement stands; the family is flagged");
    assert_eq!(reported.authority.ledger, ledger);
    assert_eq!(exec.execute(reported, &[report], now()).unwrap_err().code, ErrorCode::Conflict, "kept once");
}

/// PR #51 finding 2: two honest observers reading one EVM-style settlement at
/// different heights sign different `effects_hash`es (the EVM adapter hashes
/// the receipt including its growing confirmation count). That is one
/// settlement: it is not an equivocation, and the two attestations form a
/// quorum. A different inclusion block, result or fee still contradicts.
#[test]
fn finalized_observations_read_at_different_heights_are_one_settlement() {
    let (fixture, signed, tx_id) = signed_solana();
    let early = finalized(&tx_id, true, "finalized");
    let later = match early.clone() {
        ChainObservation::Finalized { tx_id, state, execution_success, fee_paid, .. } => {
            ChainObservation::Finalized { l2_settlement: None, tx_id, state, execution_success, fee_paid, effects_hash: Hash32([10; 32]) }
        }
        _ => unreachable!(),
    };
    assert!(same_settlement(&early, &later) && !settlements_conflict(&early, &later));
    let (first, second) = (attest(&fixture, 0, 0, &early), attest(&fixture, 0, 0, &later));
    assert_eq!(ObserverEquivocation::new(first.clone(), second).unwrap_err().code, ErrorCode::InvalidRequest, "an honest observer is not blamed");

    let quorum = vec![first.clone(), attest(&fixture, 1, 1, &later)];
    let (settled, _, _) = fixture.executor.execute(signed.clone(), &[observe(&fixture, 1, &early, quorum)], now()).unwrap();
    let rid = fixture.proof().envelope.budget_reservation_id;
    assert!(matches!(settled.authority.reservations[&rid].state, ReservationState::Settled { success: true, .. }));

    let moved = |edit: fn(&mut ChainObservation)| {
        let mut other = early.clone();
        edit(&mut other);
        other
    };
    for other in [
        moved(|o| if let ChainObservation::Finalized { state, .. } = o { state.hash = Bytes(vec![5; 32]) }),
        moved(|o| if let ChainObservation::Finalized { state, .. } = o { state.height += 1 }),
        moved(|o| if let ChainObservation::Finalized { execution_success, .. } = o { *execution_success = false }),
        moved(|o| if let ChainObservation::Finalized { fee_paid, .. } = o { *fee_paid = Amount(6_000) }),
    ] {
        assert!(settlements_conflict(&early, &other), "{other:?}");
        assert!(ObserverEquivocation::new(first.clone(), attest(&fixture, 0, 0, &other)).is_ok());
        let mixed = vec![first.clone(), attest(&fixture, 1, 1, &other)];
        assert!(fixture.executor.execute(signed.clone(), &[observe(&fixture, 1, &early, mixed)], now()).is_err());
    }
}

/// PR #51 finding 1, replica side: an invalidation settles only when every
/// attestation proved the signed transaction `RecordSignature` ordered for
/// the target candidate. A quorum proving another transaction (an expired
/// sibling) is refused, and so is any invalidation before a signature is
/// ordered, because the replicas would not know which bytes to require.
#[test]
fn invalidation_settles_only_when_the_target_signature_was_proven() {
    let (fixture, signed, _) = signed_solana();
    let exec = &fixture.executor;
    let rid = fixture.proof().envelope.budget_reservation_id;
    let target = signed.authority.reservations[&rid].observed_signature.clone().unwrap().signed_transaction_hash;
    let sibling = Hash32([77; 32]);
    let invalidated = ChainObservation::DefinitivelyInvalidated {
        reason: "all family blockhashes expired".into(),
        state: StateReference { height: 400, hash: Bytes(vec![6; 32]), commitment: "finalized".into() },
    };
    let proving = |proven: Vec<Hash32>| (0..2).map(|i| attest_proving(&fixture, i, i, &invalidated, proven.clone())).collect::<Vec<_>>();

    let refused = exec.execute(signed.clone(), &[observe(&fixture, 1, &invalidated, proving(vec![sibling]))], now()).unwrap_err();
    assert_eq!(refused.code, ErrorCode::ScopeMismatch, "an expired sibling's proof cannot release the target");
    let mut one_short = proving(vec![sibling, target]);
    one_short[1] = attest_proving(&fixture, 1, 1, &invalidated, vec![sibling]);
    assert_eq!(exec.execute(signed.clone(), &[observe(&fixture, 1, &invalidated, one_short)], now()).unwrap_err().code, ErrorCode::ScopeMismatch);
    let (released, _, _) = exec.execute(ready(&fixture), &[Command::Reserve(Box::new(fixture.proof())), fixture.release()], now()).unwrap();
    assert_eq!(exec.execute(released, &[observe(&fixture, 1, &invalidated, proving(vec![target]))], now()).unwrap_err().code, ErrorCode::Conflict);

    let (invalid, _, _) = exec.execute(signed, &[observe(&fixture, 1, &invalidated, proving(vec![sibling, target]))], now()).unwrap();
    assert!(matches!(invalid.authority.reservations[&rid].state, ReservationState::Invalidated { .. }));
}

/// Every blob of a storage partition, by name.
async fn journal_files(context: &deterministic::Context, partition: &str) -> Vec<(String, Vec<u8>)> {
    use commonware_runtime::{Blob as _, ReadOptions, Storage as _};
    let mut files = Vec::new();
    for name in context.scan(partition).await.unwrap() {
        let (blob, size) = context.open(partition, &name).await.unwrap();
        let bytes = blob.read_at(0, size as usize, ReadOptions::default()).await.unwrap().coalesce().as_ref().to_vec();
        files.push((format!("{partition}/{name:?}"), bytes));
    }
    assert!(!files.is_empty(), "{partition} has no blobs");
    files
}

/// The D2 follower journal is sealed at rest: no record holds a block's
/// plaintext, replay needs the same key, and a journal written in plaintext
/// before sealing (the control, which does hold the block) is refused rather
/// than replayed or rewritten.
#[test]
fn sealed_follower_journal_hides_class_c_blocks_and_needs_its_key() {
    deterministic::Runner::default().start(|context| async move {
        let fixture = Fixture::new(Chain::Solana, 2);
        let committee = Committee::new();
        let genesis = fixture.genesis(&committee);
        let marker = fixture.built.package.intent.intent_id.as_str().as_bytes().to_vec();
        let (block, _) = fixture
            .executor
            .propose_block(&genesis, ReplicatedState::default(), committee.context(&genesis, 1), &fixture.bootstrap(), now(), now())
            .unwrap();
        let config = |partition: &str, key: [u8; 32]| FollowerConfig {
            partition: partition.into(),
            executor: fixture.executor.clone(),
            trust: committee.trust.clone(),
            genesis: genesis.clone(),
            genesis_state: ReplicatedState::default(),
            minimum_floor: FinalizedFloor::at(&genesis),
            local_now: now(),
            storage_key: oic_at_rest::AtRestKey::from_bytes(key),
        };
        let mut rng = TestRng::new(5);
        let mut follower = Follower::open(context.child("sealed"), config("sealed-follower", [44; 32]), &mut rng).await.unwrap();
        assert!(follower.apply_finalized(&mut rng, block.clone(), committee.certify(&block), now()).await.unwrap());
        assert_eq!(follower.read_page(FinalizedFloor::at(&genesis)).await.unwrap().entries.len(), 1);
        drop(follower);

        // A journal record as the follower wrote it before sealing existed.
        let entry = FinalizedEntry { block: Bytes(block.encode().to_vec()), finalization: Bytes(committee.certify(&block).encode().to_vec()), ancestors: Vec::new() };
        {
            use commonware_storage::journal::segmented::variable::{Config, Journal};
            let page_cache = commonware_runtime::buffer::paged::CacheRef::from_pooler(&context, commonware_utils::NZU16!(4096), commonware_utils::NZUsize!(4));
            let journal = Journal::<_, Vec<u8>>::init(
                context.child("legacy"),
                Config { partition: "legacy-follower".into(), compression: None, codec_config: ((..=4 * 1024 * 1024usize).into(), ()), page_cache, write_buffer: commonware_utils::NZUsize!(4096) },
            )
            .await
            .unwrap();
            let (journal, _, _) = journal.append(0, &canonical_bytes(&entry).unwrap()).await.unwrap();
            journal.sync_all().await.unwrap();
        }
        let leaks = |files: Vec<(String, Vec<u8>)>| files.iter().any(|(_, bytes)| bytes.windows(marker.len()).any(|w| w == marker));
        let legacy = journal_files(&context, "legacy-follower").await;
        assert!(leaks(legacy.clone()), "control: a plaintext journal holds the intent id");
        assert!(!leaks(journal_files(&context, "sealed-follower").await), "the sealed journal leaks the intent id");

        let reopened = Follower::open(context.child("again"), config("sealed-follower", [44; 32]), &mut rng).await.unwrap();
        assert_eq!(reopened.floor(), FinalizedFloor::at(&block));
        drop(reopened);
        let wrong = Follower::open(context.child("wrong"), config("sealed-follower", [45; 32]), &mut rng).await;
        assert_eq!(wrong.err().unwrap().code, ErrorCode::RecoveryRequired);
        let plaintext = Follower::open(context.child("unsealed"), config("legacy-follower", [44; 32]), &mut rng).await;
        assert_eq!(plaintext.err().unwrap().code, ErrorCode::RecoveryRequired);
        assert_eq!(journal_files(&context, "legacy-follower").await, legacy, "a refused journal is left untouched");
    });
}
