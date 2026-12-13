//! Money loop on the Cosmos, Sui and Aptos development simulators: a
//! deposit to an enrolled wallet is observed, then accepted at finality;
//! the builder's simulator evidence source feeds the pinned adapter, the
//! signed transfer goes through the broadcaster to `FinalizedSuccess`, the
//! reconciler indexes the fee and transfer legs from the chain's block feed,
//! and an independent balance read reconciles with the journal.
//!
//! Run with `cargo test -p oic-service-reconciler --test cosmos_move`.

#[path = "../../broadcaster/tests/common/mod.rs"]
mod common;

use common::*;
use ed25519_dalek::Signer;
use oic_adapter_api::*;
use oic_chain_simulator::aptos::{AptosSimConfig, AptosSimulator};
use oic_chain_simulator::cosmos::{CosmosSimConfig, CosmosSimulator};
use oic_chain_simulator::sui::{SuiSimConfig, SuiSimulator};
use oic_chain_simulator::SimClock;
use oic_domain_types::*;
use oic_service_broadcaster::*;
use oic_service_builder::{AptosSimulatorEvidence, CosmosSimulatorEvidence, EvidenceCommitment, EvidenceRequest, EvidenceSource, SuiSimulatorEvidence};
use oic_service_reconciler::*;
use std::collections::BTreeMap;
use std::sync::Arc;

const AMOUNT: u128 = 1_000_000;

/// Signs one signing payload with the wallet key.
type Sign = Box<dyn Fn(&[u8]) -> SignatureBytes>;

/// One chain's wiring: simulator behind a builder evidence source, a
/// broadcaster client and a reconciler block source.
struct Case {
    clock: SimClock,
    t: Transfer,
    adapter: Arc<dyn ChainAdapter>,
    evidence: Arc<dyn EvidenceSource>,
    client: Arc<dyn ChainClient>,
    blocks: Box<dyn BlockSource>,
    sign: Sign,
    /// Produce one block / checkpoint.
    step: Box<dyn Fn()>,
    /// Fee the transfer is charged on this chain.
    fee: u128,
    deposit: u128,
    /// The wallet address in the simulator's balance units.
    chain_balance: Box<dyn Fn() -> u128>,
}

fn transfer(p: ChainProfile, scheme: SchemeId, pk: Vec<u8>, me: Vec<u8>, dest: Vec<u8>, decimals: u8, symbol: &str) -> Transfer {
    let display = Bytes(me.clone()).to_hex();
    let dd = Bytes(dest.clone()).to_hex();
    Transfer::new(p.clone(), party(&p, scheme, pk, me, display), asset(&p, AssetKind::Native, decimals, symbol), destination(&p, dest, dd), AMOUNT, 10_000_000, 1)
}

fn ed_sign(sk: ed25519_dalek::SigningKey) -> Sign {
    Box::new(move |m| SignatureBytes { scheme: SchemeId::Ed25519Pure, bytes: Bytes(sk.sign(m).to_bytes().to_vec()) })
}

fn cosmos() -> Case {
    let clock = SimClock::default();
    let sim = Arc::new(CosmosSimulator::new(CosmosSimConfig::with_seed([1; 32]), clock.clone()).unwrap());
    let sk = k256::ecdsa::SigningKey::from_bytes((&[0x51u8; 32]).into()).unwrap();
    let pk: [u8; 33] = sk.verifying_key().to_encoded_point(true).as_bytes().try_into().unwrap();
    let me = oic_adapter_cosmos::address::account_address(&pk);
    let mut t = transfer(sim.profile(), SchemeId::EcdsaSecp256k1Sha256Prehashed, pk.to_vec(), me.to_vec(), vec![0x77; 20], 6, "STAKE");
    t.party.wallet.address_display = sim.bech32(&me);
    sim.fund(&me, 10_000_000).unwrap();
    let s = sim.clone();
    let b = sim.clone();
    Case {
        clock,
        t,
        adapter: Arc::new(oic_adapter_cosmos::CosmosAdapter),
        evidence: Arc::new(CosmosSimulatorEvidence(sim.clone())),
        client: Arc::new(CosmosSimulatorClient::new(sim.clone())),
        blocks: Box::new(CosmosBlocks(sim.clone())),
        sign: Box::new(move |digest| {
            use k256::ecdsa::signature::hazmat::PrehashSigner;
            let s: k256::ecdsa::Signature = sk.sign_prehash(digest).unwrap();
            let s = s.normalize_s().unwrap_or(s);
            SignatureBytes { scheme: SchemeId::EcdsaSecp256k1Sha256Prehashed, bytes: Bytes(s.to_bytes().to_vec()) }
        }),
        step: Box::new(move || {
            s.produce_block().unwrap();
        }),
        fee: 2_500,
        deposit: 10_000_000,
        chain_balance: Box::new(move || b.balance(&me)),
    }
}

fn sui() -> Case {
    let clock = SimClock::default();
    let sim = Arc::new(SuiSimulator::new(SuiSimConfig::with_seed([2; 32]), clock.clone()).unwrap());
    let sk = ed25519_dalek::SigningKey::from_bytes(&[0x52; 32]);
    let pk = sk.verifying_key().to_bytes();
    let me = oic_adapter_sui::tx::ed25519_address(&pk);
    let t = transfer(sim.profile(), SchemeId::Ed25519Pure, pk.to_vec(), me.to_vec(), vec![0x77; 32], 9, "SUI");
    sim.fund(&me, 3_000_000_000).unwrap();
    let s = sim.clone();
    let b = sim.clone();
    Case {
        clock,
        t,
        adapter: Arc::new(oic_adapter_sui::SuiAdapter),
        evidence: Arc::new(SuiSimulatorEvidence(sim.clone())),
        client: Arc::new(SuiSimulatorClient::new(sim.clone())),
        blocks: Box::new(SuiBlocks(sim.clone())),
        sign: ed_sign(sk),
        step: Box::new(move || {
            s.produce_checkpoint().unwrap();
        }),
        fee: 2_000_000,
        deposit: 3_000_000_000,
        chain_balance: Box::new(move || b.balance(&me) as u128),
    }
}

fn aptos() -> Case {
    let clock = SimClock::default();
    let sim = Arc::new(AptosSimulator::new(AptosSimConfig::with_seed([3; 32]), clock.clone()).unwrap());
    let sk = ed25519_dalek::SigningKey::from_bytes(&[0x53; 32]);
    let pk = sk.verifying_key().to_bytes();
    let me = oic_adapter_aptos::tx::ed25519_authentication_key(&pk);
    let t = transfer(sim.profile(), SchemeId::Ed25519Pure, pk.to_vec(), me.to_vec(), vec![0x77; 32], 8, "APT");
    sim.fund(&me, 300_000_000).unwrap();
    let s = sim.clone();
    let c = clock.clone();
    let b = sim.clone();
    Case {
        clock,
        t,
        adapter: Arc::new(oic_adapter_aptos::AptosAdapter),
        evidence: Arc::new(AptosSimulatorEvidence(sim.clone())),
        client: Arc::new(AptosSimulatorClient::new(sim.clone())),
        blocks: Box::new(AptosBlocks(sim.clone())),
        sign: ed_sign(sk),
        step: Box::new(move || {
            c.advance(1).unwrap();
            s.produce_block().unwrap();
        }),
        fee: 2_000,
        deposit: 300_000_000,
        chain_balance: Box::new(move || b.balance(&me) as u128),
    }
}

fn enroll(r: &Reconciler, t: &Transfer) {
    let id = DepositAddressId::unchecked(t.party.wallet.chain_wallet_id.to_string());
    r.enroll(
        DepositAddress {
            deposit_address_id: id.clone(),
            institution_id: inst(),
            environment_id: env(),
            vault_id: vault(),
            chain_wallet_id: Some(t.party.wallet.chain_wallet_id.clone()),
            chain_profile_id: t.profile.chain_profile_id.clone(),
            network_id: t.profile.network_id.clone(),
            address: t.party.wallet.address.clone(),
            address_display: t.party.wallet.address_display.clone(),
            custody: AddressCustody::Controlled,
            supported_assets: vec![t.asset.asset_id.clone()],
            routing_reference: None,
            state: DepositAddressState::Active,
            created_at: UnixSeconds(1),
            retired_at: None,
        },
        std::slice::from_ref(&t.asset),
        Amount(100),
    )
    .unwrap();
    let step = Some(ActivationStep { committed_at: UnixSeconds(1), commitment: Hash32([1; 32]), actor: "domain-operator".into() });
    let activation = AddressActivation {
        deposit_address_id: id,
        public_key_agreement: step.clone(),
        asset_network_configuration: step.clone(),
        recovery_metadata: step.clone(),
        monitoring_registration: step,
    };
    assert_eq!(r.activate(activation).unwrap(), DepositAddressState::Active);
}

fn money_loop(c: Case) {
    let t = &c.t;
    let (wallet, asset) = (&t.party.wallet.chain_wallet_id, &t.asset.asset_id);
    let dir = tempfile::tempdir().unwrap();
    let r = Reconciler::open(Arc::new(OperationsStore::open(dir.path().join("ops.json")).unwrap()), inst(), env(), KeyId::unchecked("reconciler"), ed25519_dalek::SigningKey::from_bytes(&[44; 32])).unwrap();
    enroll(&r, t);
    let held = || r.holdings(wallet, asset, Amount::ZERO).unwrap();

    // Deposit: observed in the head block, accepted once it is finalized.
    (c.step)();
    r.sync(c.blocks.as_ref()).unwrap();
    assert_eq!((held().settled, held().pending_inbound), (Amount::ZERO, Amount(c.deposit)), "observed != accepted");
    (c.step)();
    r.sync(c.blocks.as_ref()).unwrap();
    assert_eq!((held().settled, held().pending_inbound), (Amount(c.deposit), Amount::ZERO));

    // Build from the builder's evidence source, sign, issue, broadcast.
    let req = EvidenceRequest {
        profile: t.profile.clone(),
        wallet: t.party.wallet.clone(),
        asset: t.asset.clone(),
        destination: t.destination.clone(),
        commitment: EvidenceCommitment::Latest,
        lookup_tables: vec![],
        replaced: vec![],
        cancellation: false,
        amount_base_units: match &t.intent.operation {
            oic_domain_types::IntentOperation::AssetTransfer { amount_base_units, .. } => *amount_base_units,
        },
    };
    let ev = c.evidence.evidence(&req).unwrap();
    let candidate = c.adapter.build_candidate(&t.build_ctx(ev.clone(), "cand-1", c.clock.now())).unwrap();
    let op = c.adapter.verify_candidate(&candidate, &AuthorizationTarget::Intent(&t.intent), &t.vctx(&ev)).unwrap();
    let sig = (c.sign)(candidate.signing_payloads[0].message_or_digest.as_slice());
    let signed = c.adapter.assemble_signed_transaction(&candidate, &t.party.key, &[sig]).unwrap();
    let verified = c.adapter.verify_signed_transaction(&signed, &candidate, &t.party.key).unwrap();
    let auth = authority(&c.clock);
    issue(&auth, &c.clock, t, &candidate, &op.claims);
    let mut b = Broadcaster::new(auth.clone(), Arc::new(MemorySubmissionStore::new()), Arc::new(SimTime(c.clock.clone())));
    b.register_network(t.profile.clone(), c.adapter.clone(), c.client.clone()).unwrap();
    let fam = t.family();
    r.link_operation(signed.chain_tx_id.clone(), fam.clone()).unwrap();
    b.submit(&fam, &candidate, &verified, &t.profile.chain_profile_id).unwrap();
    (c.step)();
    assert_eq!(b.poll(&fam).unwrap(), LifecycleState::Included);
    (c.step)();
    assert_eq!(b.poll(&fam).unwrap(), LifecycleState::FinalizedSuccess);

    // Index the fee and transfer legs and reconcile against an independent balance read.
    r.sync(c.blocks.as_ref()).unwrap();
    let checkpoint = r.reconcile(c.blocks.as_ref(), &BTreeMap::new()).unwrap();
    assert!(checkpoint.body.is_consistent(), "{:?}", checkpoint.body.balances);
    let expected = c.deposit - AMOUNT - c.fee;
    assert_eq!(held().settled, Amount(expected));
    assert_eq!((c.chain_balance)(), expected);
    let journal = r.export().unwrap().journal;
    let kinds = |pred: fn(&JournalEntryKind) -> bool| journal.iter().filter(|e| pred(&e.body.kind)).count();
    assert_eq!(kinds(|k| matches!(k, JournalEntryKind::NetworkFee { .. })), 1);
    assert_eq!(kinds(|k| matches!(k, JournalEntryKind::OutgoingMovement { .. })), 1);
    assert_eq!(kinds(|k| matches!(k, JournalEntryKind::AcceptedReceipt { .. })), 1);
    // Replaying the scan never duplicates postings.
    r.sync(c.blocks.as_ref()).unwrap();
    assert_eq!(r.export().unwrap().journal, journal);
}

#[test]
fn cosmos_deposit_send_and_reconcile_actual_fee() {
    money_loop(cosmos());
}

#[test]
fn sui_deposit_send_and_reconcile_actual_gas() {
    money_loop(sui());
}

#[test]
fn aptos_deposit_send_and_reconcile_actual_gas() {
    money_loop(aptos());
}
