//! `settle::ChainObserver` against a Solana development simulator, without a
//! network: what an observer will and will not sign. Not audited; never use
//! with real funds.
#[path = "../../../crates/replicated-authority/tests/common/mod.rs"]
mod common;

use common::{Chain, Fixture, observer_id, observer_key, signer};
use ed25519_dalek::{Signer as _, SigningKey};
use oic_adapter_api::{ChainAdapter, InvalidationEvidence};
use oic_canonical_encoding::sha256;
use oic_chain_simulator::{
    SimClock,
    solana::{SolanaEvidenceQuery, SolanaSimConfig, SolanaSimulator},
};
use oic_domain_types::*;
use oic_service_broadcaster::{ChainClient, Commitment, PossiblyIssued, SolanaSimulatorClient};
use oic_service_signer_net::settle::ChainObserver;
use std::sync::Arc;

struct SimTime(SimClock);
impl oic_authorization_state::Clock for SimTime {
    fn now(&self) -> UnixSeconds {
        self.0.now()
    }
}

/// PR #51 finding 1, observer side: an invalidation proof covers only the
/// candidates whose signed bytes it was given. Here an expired, signed,
/// never-broadcast candidate is provably invalid, and the observer is asked
/// to sign that proof for another candidate id (the live replacement). It
/// refuses, and also refuses when the expired bytes are relabeled as the
/// target candidate; for the real target it lists the proven bytes' hash.
#[test]
fn invalidation_attestation_must_prove_the_target_candidate() {
    let sim = Arc::new(SolanaSimulator::new(SolanaSimConfig::with_seed([21; 32]), SimClock::new(UnixSeconds(signer::T0 + 10))).unwrap());
    let signing = SigningKey::from_bytes(&[31; 32]);
    let fixture = Fixture::with_inputs(Chain::Solana, 0, |inputs| {
        let profile = sim.profile();
        inputs.key.public_key = PublicKey { scheme: SchemeId::Ed25519Pure, bytes: signing.verifying_key().to_bytes().to_vec().into() };
        inputs.key.networks = vec![profile.network_id.clone()];
        inputs.wallet = signer::sol_wallet(&inputs.key);
        inputs.wallet.chain_profile_id = profile.chain_profile_id.clone();
        inputs.wallet.network_id = profile.network_id.clone();
        let wallet: [u8; 32] = inputs.wallet.address.as_slice().try_into().unwrap();
        sim.airdrop(&wallet, 10_000_000_000).unwrap();
        sim.advance_slots(sim.config().finality_depth + 1).unwrap();
        inputs.asset.network_id = profile.network_id.clone();
        inputs.destination.network_id = profile.network_id.clone();
        inputs.intent.chain_profile_id = profile.chain_profile_id.clone();
        inputs.evidence = sim.evidence(&SolanaEvidenceQuery::finalized()).unwrap();
        inputs.profile = profile;
    });
    let adapter: Arc<dyn ChainAdapter> = Arc::new(oic_adapter_solana::SolanaAdapter);
    let package = &fixture.built.package;
    let candidate = package.candidate.clone();
    let payload = &candidate.signing_payloads[0].message_or_digest;
    let signature = SignatureBytes { scheme: SchemeId::Ed25519Pure, bytes: signing.sign(payload.as_slice()).to_bytes().to_vec().into() };
    let signed = adapter.assemble_signed_transaction(&candidate, &package.key, &[signature]).unwrap();
    // Never broadcast; let its blockhash expire under finality.
    let config = sim.config();
    sim.advance_slots(config.blockhash_validity_slots + 2 * config.finality_depth + 2).unwrap();

    let client: Arc<dyn ChainClient> = Arc::new(SolanaSimulatorClient::new(sim.clone()));
    let family = candidate.operation_family_id.clone();
    let issued = vec![PossiblyIssued { candidate: candidate.clone(), signed: signed.clone() }];
    let source = client.sources()[0].clone();
    let evidence = client.evidence_for_candidates(&source, &issued, Commitment::Finalized).unwrap();
    let InvalidationEvidence::Definitive { reason, state } = adapter.prove_invalidation(&family, std::slice::from_ref(&candidate), &fixture.profile, &evidence).unwrap()
    else {
        panic!("the expired candidate is provably invalid")
    };
    let invalidated = ChainObservation::DefinitivelyInvalidated { reason, state };
    let observer = ChainObserver::new(
        observer_id(0),
        observer_key(0),
        signer::inst(),
        signer::env_id(),
        fixture.profile.clone(),
        adapter.clone(),
        client,
        Arc::new(SimTime(sim.clock().clone())),
    )
    .unwrap();

    let live = CandidateId::unchecked("live-replacement");
    assert_eq!(observer.attest(&family, &live, &invalidated, &issued).unwrap_err().code, ErrorCode::InvalidRequest, "the target is not in the proof set");
    let mut relabeled = issued.clone();
    relabeled[0].candidate.candidate_id = live.clone();
    assert_eq!(observer.attest(&family, &live, &invalidated, &relabeled).unwrap_err().code, ErrorCode::InvalidRequest, "expired bytes relabeled as the target");

    let attestation = observer.attest(&family, &candidate.candidate_id, &invalidated, &issued).unwrap();
    assert_eq!(attestation.body.proven_transactions, vec![sha256(signed.signed_bytes.as_slice())]);
    assert_eq!(attestation.body.candidate_id, candidate.candidate_id);
}
