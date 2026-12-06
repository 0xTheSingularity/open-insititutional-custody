//! Broadcaster against the Cosmos, Sui and Aptos development simulators:
//! submitted → included → finalized with two agreeing sources, invalidation
//! of a possibly issued candidate only once finalized evidence proves it
//! dead (timeout height, expiration epoch, expiration timestamp), and a
//! lying source quarantining the family (A30).
//!
//! Run with `cargo test -p oic-service-broadcaster --test cosmos_move`.

mod common;

use common::*;
use ed25519_dalek::Signer;
use oic_adapter_api::*;
use oic_authorization_state::*;
use oic_chain_simulator::aptos::{AptosSimConfig, AptosSimulator};
use oic_chain_simulator::cosmos::{CosmosSimConfig, CosmosSimulator};
use oic_chain_simulator::sui::{SuiSimConfig, SuiSimulator};
use oic_chain_simulator::SimClock;
use oic_domain_types::*;
use oic_service_broadcaster::*;
use std::sync::Arc;

const AMOUNT: u128 = 1_000_000;

struct Fixture {
    clock: SimClock,
    auth: Arc<Authority<InMemoryAuthorityStore>>,
    adapter: Arc<dyn ChainAdapter>,
    t: Transfer,
    candidate: Candidate,
    verified: VerifiedSignedTransaction,
    reservation: ReservationId,
}

impl Fixture {
    /// Build from `ev`, sign with `sign`, verify, and make the candidate possibly issued.
    fn new(clock: SimClock, adapter: Arc<dyn ChainAdapter>, t: Transfer, ev: EvidenceBundle, sign: impl Fn(&[u8]) -> SignatureBytes) -> Self {
        let candidate = adapter.build_candidate(&t.build_ctx(ev.clone(), "cand-1", clock.now())).unwrap();
        let op = adapter.verify_candidate(&candidate, &AuthorizationTarget::Intent(&t.intent), &t.vctx(&ev)).unwrap();
        let sig = sign(candidate.signing_payloads[0].message_or_digest.as_slice());
        let signed = adapter.assemble_signed_transaction(&candidate, &t.party.key, &[sig]).unwrap();
        let verified = adapter.verify_signed_transaction(&signed, &candidate, &t.party.key).unwrap();
        let auth = authority(&clock);
        let reservation = issue(&auth, &clock, &t, &candidate, &op.claims);
        Fixture { clock, auth, adapter, t, candidate, verified, reservation }
    }

    fn broadcaster(&self, client: Arc<dyn ChainClient>) -> Broadcaster<InMemoryAuthorityStore> {
        let mut b = Broadcaster::new(self.auth.clone(), Arc::new(MemorySubmissionStore::new()), Arc::new(SimTime(self.clock.clone())));
        b.register_network(self.t.profile.clone(), self.adapter.clone(), client).unwrap();
        b
    }

    fn outstanding(&self) -> Amount {
        outstanding(&self.auth, &self.clock, &self.t.asset.asset_id)
    }

    fn settled(&self) -> Amount {
        settled(&self.auth, &self.clock, &self.t.asset.asset_id)
    }
}

fn second(id: &str) -> Vec<EvidenceSourceId> {
    vec![EvidenceSourceId::unchecked(id), EvidenceSourceId::unchecked(format!("{id}-second"))]
}

fn cosmos(cfg: CosmosSimConfig) -> (Fixture, Arc<CosmosSimulator>) {
    let clock = SimClock::default();
    let sim = Arc::new(CosmosSimulator::new(cfg, clock.clone()).unwrap());
    let sk = k256::ecdsa::SigningKey::from_bytes((&[0x41u8; 32]).into()).unwrap();
    let pk: [u8; 33] = sk.verifying_key().to_encoded_point(true).as_bytes().try_into().unwrap();
    let me = oic_adapter_cosmos::address::account_address(&pk);
    sim.fund(&me, 10_000_000).unwrap();
    sim.produce_block().unwrap();
    let p = sim.profile();
    let dest = [0x77u8; 20];
    let t = Transfer::new(
        p.clone(),
        party(&p, SchemeId::EcdsaSecp256k1Sha256Prehashed, pk.to_vec(), me.to_vec(), sim.bech32(&me)),
        asset(&p, AssetKind::Native, 6, "STAKE"),
        destination(&p, dest.to_vec(), sim.bech32(&dest)),
        AMOUNT,
        10_000_000,
        1,
    );
    let ev = sim.evidence(&oic_chain_simulator::cosmos::CosmosEvidenceQuery::latest().account(me)).unwrap();
    let f = Fixture::new(clock, Arc::new(oic_adapter_cosmos::CosmosAdapter), t, ev, |digest| {
        use k256::ecdsa::signature::hazmat::PrehashSigner;
        let s: k256::ecdsa::Signature = sk.sign_prehash(digest).unwrap();
        let s = s.normalize_s().unwrap_or(s);
        SignatureBytes { scheme: SchemeId::EcdsaSecp256k1Sha256Prehashed, bytes: Bytes(s.to_bytes().to_vec()) }
    });
    (f, sim)
}

fn ed_sign(sk: ed25519_dalek::SigningKey) -> impl Fn(&[u8]) -> SignatureBytes {
    move |m| SignatureBytes { scheme: SchemeId::Ed25519Pure, bytes: Bytes(sk.sign(m).to_bytes().to_vec()) }
}

fn sui(cfg: SuiSimConfig) -> (Fixture, Arc<SuiSimulator>) {
    let clock = SimClock::default();
    let sim = Arc::new(SuiSimulator::new(cfg, clock.clone()).unwrap());
    let sk = ed25519_dalek::SigningKey::from_bytes(&[0x42; 32]);
    let pk = sk.verifying_key().to_bytes();
    let me = oic_adapter_sui::tx::ed25519_address(&pk);
    sim.fund(&me, 3_000_000_000).unwrap();
    sim.produce_checkpoint().unwrap();
    let p = sim.profile();
    let dest = [0x77u8; 32];
    let t = Transfer::new(
        p.clone(),
        party(&p, SchemeId::Ed25519Pure, pk.to_vec(), me.to_vec(), format!("0x{}", Bytes(me.to_vec()).to_hex())),
        asset(&p, AssetKind::Native, 9, "SUI"),
        destination(&p, dest.to_vec(), format!("0x{}", Bytes(dest.to_vec()).to_hex())),
        AMOUNT,
        10_000_000,
        1,
    );
    let ev = sim.evidence(&oic_chain_simulator::sui::SuiEvidenceQuery::latest().owner(me)).unwrap();
    (Fixture::new(clock, Arc::new(oic_adapter_sui::SuiAdapter), t, ev, ed_sign(sk)), sim)
}

fn aptos(cfg: AptosSimConfig) -> (Fixture, Arc<AptosSimulator>) {
    let clock = SimClock::default();
    let sim = Arc::new(AptosSimulator::new(cfg, clock.clone()).unwrap());
    let sk = ed25519_dalek::SigningKey::from_bytes(&[0x43; 32]);
    let pk = sk.verifying_key().to_bytes();
    let me = oic_adapter_aptos::tx::ed25519_authentication_key(&pk);
    sim.fund(&me, 300_000_000).unwrap();
    sim.produce_block().unwrap();
    let p = sim.profile();
    let dest = [0x77u8; 32];
    let t = Transfer::new(
        p.clone(),
        party(&p, SchemeId::Ed25519Pure, pk.to_vec(), me.to_vec(), format!("0x{}", Bytes(me.to_vec()).to_hex())),
        asset(&p, AssetKind::Native, 8, "APT"),
        destination(&p, dest.to_vec(), format!("0x{}", Bytes(dest.to_vec()).to_hex())),
        AMOUNT,
        10_000_000,
        1,
    );
    let ev = sim.evidence(&oic_chain_simulator::aptos::AptosEvidenceQuery::latest().account(me)).unwrap();
    (Fixture::new(clock, Arc::new(oic_adapter_aptos::AptosAdapter), t, ev, ed_sign(sk)), sim)
}

/// Submit, then step the chain with `step`: one step includes, the next finalizes.
fn submitted_included_finalized(f: &Fixture, client: Arc<dyn ChainClient>, step: &dyn Fn()) {
    let b = f.broadcaster(client);
    let fam = f.t.family();
    assert_eq!(b.submit(&fam, &f.candidate, &f.verified, &f.t.profile.chain_profile_id).unwrap().lifecycle, LifecycleState::Submitted);
    assert_eq!(b.poll(&fam).unwrap(), LifecycleState::Submitted, "queued is not visible");
    step();
    assert_eq!(b.poll(&fam).unwrap(), LifecycleState::Included);
    assert_eq!(f.outstanding(), Amount(AMOUNT));
    step();
    assert_eq!(b.poll(&fam).unwrap(), LifecycleState::FinalizedSuccess);
    assert!(matches!(f.auth.reservation(&f.reservation).unwrap().state, ReservationState::Settled { success: true, .. }));
    assert_eq!((f.outstanding(), f.settled()), (Amount::ZERO, Amount(AMOUNT)));
}

#[test]
fn cosmos_sui_aptos_submitted_to_finalized_with_two_agreeing_sources() {
    use oic_chain_simulator::{aptos, cosmos, sui};
    let (f, sim) = cosmos(CosmosSimConfig::with_seed([1; 32]));
    let client = CosmosSimulatorClient::with_sources(sim.clone(), second(cosmos::SOURCE_ID)).unwrap();
    submitted_included_finalized(&f, Arc::new(client), &|| {
        sim.produce_block().unwrap();
    });
    assert_eq!(sim.balance(&[0x77; 20]), AMOUNT);
    assert!(CosmosSimulatorClient::with_sources(sim.clone(), vec![]).is_err());

    let (f, sim) = sui(SuiSimConfig::with_seed([2; 32]));
    let client = SuiSimulatorClient::with_sources(sim.clone(), second(sui::SOURCE_ID)).unwrap();
    submitted_included_finalized(&f, Arc::new(client), &|| {
        sim.produce_checkpoint().unwrap();
    });
    assert_eq!(sim.balance(&[0x77; 32]) as u128, AMOUNT);

    let (f, sim) = aptos(AptosSimConfig::with_seed([3; 32]));
    let client = AptosSimulatorClient::with_sources(sim.clone(), second(aptos::SOURCE_ID)).unwrap();
    submitted_included_finalized(&f, Arc::new(client), &|| {
        f.clock.advance(1).unwrap();
        sim.produce_block().unwrap();
    });
    assert_eq!(sim.balance(&[0x77; 32]) as u128, AMOUNT);
}

/// Register as possibly issued (never broadcast); `before` keeps it unprovable,
/// `after` makes finalized evidence prove it dead.
fn unknown_resolves_only_with_proof(f: &Fixture, client: Arc<dyn ChainClient>, before: &dyn Fn(), after: &dyn Fn()) {
    let b = f.broadcaster(client);
    let fam = f.t.family();
    let rec = b.register_possibly_issued(&fam, &f.candidate, &f.verified.signed, &f.t.profile.chain_profile_id).unwrap();
    assert_eq!(rec.lifecycle, LifecycleState::IssuanceUnknown);
    assert_eq!(b.resolve_unknown(&fam).unwrap(), LifecycleState::IssuanceUnknown);
    before();
    assert_eq!(b.resolve_unknown(&fam).unwrap(), LifecycleState::IssuanceUnknown);
    assert_eq!(f.outstanding(), Amount(AMOUNT));
    after();
    assert_eq!(b.resolve_unknown(&fam).unwrap(), LifecycleState::DefinitivelyInvalidated);
    assert!(matches!(f.auth.reservation(&f.reservation).unwrap().state, ReservationState::Invalidated { .. }));
    assert_eq!((f.outstanding(), f.settled()), (Amount::ZERO, Amount::ZERO));
    // The chain refuses the dead bytes; nothing changes.
    assert!(b.rebroadcast(&fam).is_err());
    assert_eq!(b.resolve_unknown(&fam).unwrap(), LifecycleState::DefinitivelyInvalidated);
}

#[test]
fn cosmos_issuance_unknown_invalidated_after_finalized_timeout_height() {
    let (f, sim) = cosmos(CosmosSimConfig { max_timeout_blocks: 2, ..CosmosSimConfig::with_seed([4; 32]) });
    // Built at height 1: timeout_height 3; finalized trails the head by one block.
    unknown_resolves_only_with_proof(&f, Arc::new(CosmosSimulatorClient::new(sim.clone())), &|| {
        sim.produce_blocks(3).unwrap();
    }, &|| {
        sim.produce_block().unwrap();
    });
    assert_eq!(sim.finalized().height, 4);
}

#[test]
fn sui_issuance_unknown_invalidated_after_finalized_expiration_epoch() {
    let (f, sim) = sui(SuiSimConfig { max_expiration_epochs: 1, ..SuiSimConfig::with_seed([5; 32]) });
    // Expires after epoch 1; the finalized checkpoint must be in epoch 2.
    unknown_resolves_only_with_proof(&f, Arc::new(SuiSimulatorClient::new(sim.clone())), &|| {
        sim.advance_epoch().unwrap();
        sim.advance_epoch().unwrap();
    }, &|| {
        sim.produce_checkpoint().unwrap();
    });
}

#[test]
fn aptos_issuance_unknown_invalidated_after_finalized_expiration_timestamp() {
    let (f, sim) = aptos(AptosSimConfig { max_expiration_secs: 30, ..AptosSimConfig::with_seed([6; 32]) });
    unknown_resolves_only_with_proof(&f, Arc::new(AptosSimulatorClient::new(sim.clone())), &|| {
        f.clock.advance(31).unwrap();
        sim.produce_block().unwrap();
    }, &|| {
        sim.produce_block().unwrap();
    });
}

#[test]
fn a30_cosmos_lying_source_quarantines_and_never_releases() {
    use oic_adapter_cosmos::evidence::{TxLookup, TxObservation};
    let (f, sim) = cosmos(CosmosSimConfig::with_seed([7; 32]));
    let honest = EvidenceSourceId::unchecked(oic_chain_simulator::cosmos::SOURCE_ID);
    let liar = EvidenceSourceId::unchecked("devsim-cosmos-liar");
    let b = f.broadcaster(Arc::new(CosmosSimulatorClient::with_sources(sim.clone(), vec![honest, liar.clone()]).unwrap()));
    let fam = f.t.family();
    b.submit(&fam, &f.candidate, &f.verified, &f.t.profile.chain_profile_id).unwrap();
    let head = sim.head();
    let hash = oic_chain_simulator::cosmos::parse_tx_id(&f.verified.signed.chain_tx_id).unwrap();
    sim.set_lie(&liar, hash, TxLookup::Committed(TxObservation { height: head.height, block_hash: head.hash, code: 0, gas_used: 1, fee_paid: Amount(1) })).unwrap();
    assert_eq!(b.poll(&fam).unwrap(), LifecycleState::Submitted);
    assert!(f.auth.family(&fam).unwrap().quarantined);
    let rec = b.record(&fam).unwrap().unwrap();
    assert!(matches!(rec.last_observation, Some(ChainObservation::Conflict { ref sources, .. }) if sources.len() == 2));
    sim.clear_lies(&liar);
    sim.produce_blocks(2).unwrap();
    assert_eq!(b.poll(&fam).unwrap(), LifecycleState::Submitted);
    assert_eq!(f.outstanding(), Amount(AMOUNT));
    assert_eq!(b.rebroadcast(&fam).unwrap_err().code, ErrorCode::IssuanceUncertain);
}
