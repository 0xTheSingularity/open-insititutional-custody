//! How to check the Sui GraphQL client: the offline tests run by default;
//! the `#[ignore]`d tests talk to the public Sui devnet
//! (`graphql.devnet.sui.io`) and its faucet, and need the internet.
//!
//! Offline: transaction effects equal the simulator source's for the same
//! transfers, a sponsored or rebated transaction charges the right owner,
//! and mainnet is refused before any request unless `mainnet_enabled` is set.
//!
//! Live: chain identifier binding and coin evidence; an endpoint of another
//! network is refused; and a funded run: a FROST 2-of-3 wallet is funded by
//! the faucet (deposit detected and accepted by the reconciler), pays a
//! fresh account through the adapter and the broadcaster to
//! `FinalizedSuccess`, and the reconciler's journal matches the ledger.
//!
//! Not audited; never use with real funds.
//!
//! Verify: `cargo test -p oic-service-chain-rpc --test sui_devnet -- --include-ignored --test-threads 1 --nocapture`.

#[path = "../../broadcaster/tests/common/mod.rs"]
mod common;

use common::*;
use ed25519_dalek::SigningKey;
use oic_adapter_api::*;
use oic_adapter_sui::evidence::KEY_CHAIN_IDENTIFIER;
use oic_adapter_sui::tx::ed25519_address;
use oic_adapter_sui::SuiAdapter;
use oic_chain_simulator::sui::{SuiSimConfig, SuiSimulator, SuiTxRecord};
use oic_chain_simulator::SimClock;
use oic_crypto_provider::{CryptoProvider as _, KeygenCeremony, PeerMessage, ProtocolStep};
use oic_crypto_provider_frost_ed25519::{build_signing_package, run_dkg, FrostEd25519Provider, PROTOCOL_VERSION};
use oic_domain_types::*;
use oic_one_time_state_ledger::InMemoryLedger;
use oic_service_broadcaster::{Broadcaster, ChainClient, Commitment, MemorySubmissionStore};
use oic_service_chain_rpc::sui::{transaction_effects, SuiNetwork, SuiRpcClient, SuiRpcConfig};
use oic_service_reconciler::*;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// MIST the funded run pays to a fresh account (0.1 SUI).
const PAY_MIST: u128 = 100_000_000;

const SUI: &str = "0x0000000000000000000000000000000000000000000000000000000000000002::sui::SUI";

fn hex32(b: &[u8; 32]) -> String {
    format!("0x{}", hex::encode(b))
}

fn change(owner: &[u8; 32], amount: i128) -> Value {
    json!({ "owner": { "address": hex32(owner) }, "amount": amount.to_string(), "coinType": { "repr": SUI } })
}

/// The GraphQL transaction a node reports for a simulator record, with all
/// of its net gas charged as computation.
fn live_shape(t: &SuiTxRecord) -> Value {
    let mut changes = vec![change(&t.sender, -i128::from(t.amount) - i128::from(t.gas_charged))];
    if t.amount > 0 {
        changes.push(change(&t.recipient, i128::from(t.amount)));
    }
    json!({
        "digest": bs58::encode(t.digest).into_string(),
        "sender": { "address": hex32(&t.sender) },
        "gasInput": { "gasSponsor": { "address": hex32(&t.sender) } },
        "effects": {
            "status": if t.success { "SUCCESS" } else { "FAILURE" },
            "gasEffects": { "gasSummary": { "computationCost": t.gas_charged.to_string(), "storageCost": "0", "storageRebate": "0" } },
            "balanceChanges": { "nodes": changes },
        },
    })
}

#[test]
fn sui_transaction_effects_match_the_simulator_source() {
    let sim = Arc::new(SuiSimulator::new(SuiSimConfig::with_seed([7; 32]), SimClock::new(UnixSeconds(1_700_000_000))).unwrap());
    let a = ed25519_address(&[1; 32]);
    let b = ed25519_address(&[2; 32]);
    sim.fund(&a, 5_000_000).unwrap();
    sim.fund(&b, 7_000_000).unwrap();
    let cp = sim.produce_checkpoint().unwrap();
    assert_eq!(cp.transactions.len(), 2);
    let mut live = Vec::new();
    for t in &cp.transactions {
        live.extend(transaction_effects(&live_shape(t)).unwrap());
    }
    assert_eq!(live, SuiBlocks(sim.clone()).block(cp.sequence).unwrap().effects);
}

#[test]
fn sui_transaction_effects_charge_the_sponsor_and_keep_rebate_credits() {
    let (sender, to, sponsor) = ([1; 32], [2; 32], [3; 32]);
    let tx = |sponsor: [u8; 32], comp: u64, storage: u64, rebate: u64, changes: Vec<Value>| {
        json!({
            "digest": bs58::encode([9u8; 32]).into_string(),
            "sender": { "address": hex32(&sender) },
            "gasInput": { "gasSponsor": { "address": hex32(&sponsor) } },
            "effects": {
                "status": "SUCCESS",
                "gasEffects": { "gasSummary": { "computationCost": comp.to_string(), "storageCost": storage.to_string(), "storageRebate": rebate.to_string() } },
                "balanceChanges": { "nodes": changes },
            },
        })
    };
    let legs = |v: Value| -> Vec<_> { transaction_effects(&v).unwrap().into_iter().map(|e| (e.index, e.address.0, e.direction, e.amount.0, e.kind)).collect() };
    // Sponsored: the sponsor pays 1 500 net gas, the sender moves 40 000.
    let sponsored = tx(sponsor, 1_000, 900, 400, vec![change(&sender, -40_000), change(&to, 40_000), change(&sponsor, -1_500)]);
    assert_eq!(
        legs(sponsored),
        vec![
            (0, sponsor.to_vec(), MovementDirection::Outbound, 1_500, EffectKind::Fee),
            (1, sender.to_vec(), MovementDirection::Outbound, 40_000, EffectKind::Transfer),
            (2, to.to_vec(), MovementDirection::Inbound, 40_000, EffectKind::Transfer),
        ]
    );
    // The sender reimburses the sponsor exactly its 1 500 gas: the sponsor's
    // net change is zero, so Sui reports no change for it, yet it still
    // pays the fee and receives the reimbursement.
    let reimbursed = tx(sponsor, 1_000, 900, 400, vec![change(&sender, -41_500), change(&to, 40_000)]);
    assert_eq!(
        legs(reimbursed),
        vec![
            (0, sponsor.to_vec(), MovementDirection::Outbound, 1_500, EffectKind::Fee),
            (1, sender.to_vec(), MovementDirection::Outbound, 41_500, EffectKind::Transfer),
            (2, to.to_vec(), MovementDirection::Inbound, 40_000, EffectKind::Transfer),
            (3, sponsor.to_vec(), MovementDirection::Inbound, 1_500, EffectKind::Transfer),
        ]
    );
    // A rebate above the cost (net -2 000 gas) is no fee: the sender's
    // balance change carries the credit.
    let rebated = tx(sender, 1_000, 0, 3_000, vec![change(&sender, 2_000)]);
    assert_eq!(legs(rebated), vec![(1, sender.to_vec(), MovementDirection::Inbound, 2_000, EffectKind::Transfer)]);
}

#[test]
fn sui_mainnet_is_refused_unless_mainnet_enabled() {
    // Nothing listens on port 9: the refusal happens before any request.
    let mut cfg = SuiRpcConfig::public(SuiNetwork::Mainnet);
    cfg.url = "http://127.0.0.1:9/graphql".into();
    let err = SuiRpcClient::connect(cfg).err().expect("mainnet refused");
    assert_eq!(err.code, ErrorCode::InvalidRequest);
    assert!(err.detail.contains("mainnet_enabled"), "{}", err.detail);
    let mut cfg = SuiRpcConfig::public(SuiNetwork::Mainnet);
    cfg.url = "http://127.0.0.1:9/graphql".into();
    cfg.mainnet_enabled = true;
    assert_eq!(SuiRpcClient::connect(cfg).err().expect("no server").code, ErrorCode::StaleEvidence, "the switch only lifts the refusal");
}

fn devnet() -> SuiRpcClient {
    SuiRpcClient::connect(SuiRpcConfig::public(SuiNetwork::Devnet)).expect("Sui devnet answers")
}

#[test]
#[ignore = "needs the public Sui devnet"]
fn sui_devnet_binds_the_live_chain_identifier_and_reads_evidence() {
    let client = devnet();
    let profile = client.profile();
    let fresh: [u8; 32] = rand::random();
    let ev = client.build_evidence(&[fresh], Commitment::Latest).unwrap();
    SuiAdapter.identify_network(&profile, &ev).expect("the adapter accepts the live binding");
    assert_eq!(ev.items[KEY_CHAIN_IDENTIFIER].0, client.chain_identifier().to_vec());
    assert!(!ev.items.keys().any(|k| k.starts_with("object:")), "a fresh address owns no coins");
    let tip = BlockSource::finalized(&client);
    assert!(tip.height > 0 && tip.hash.0.len() == 32, "{tip:?}");
    assert_eq!(client.block(tip.height).unwrap().state.hash, tip.hash, "the tip is a fetchable checkpoint");

    // A testnet config pointed at the devnet endpoint is refused.
    let mut wrong = SuiRpcConfig::public(SuiNetwork::Testnet);
    wrong.url = SuiNetwork::Devnet.public_url().into();
    assert_eq!(SuiRpcClient::connect(wrong).err().expect("wrong network").code, ErrorCode::ScopeMismatch);
}

fn wall() -> UnixSeconds {
    UnixSeconds(SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs())
}

/// Move the authority's clock up to wall time (live evidence is stamped with it).
fn tick(clock: &SimClock) {
    let now = wall();
    if now > clock.now() {
        clock.set(now).unwrap();
    }
}

/// Retry `f` every 10 s while it fails with `StaleEvidence` (the indexer
/// has not caught up, a head moved), up to `secs`. No attempt starts after
/// the deadline; one already running is not cut short.
fn retry<T>(secs: u64, mut f: impl FnMut() -> OicResult<Option<T>>) -> T {
    let deadline = Instant::now() + Duration::from_secs(secs);
    loop {
        match f() {
            Ok(Some(v)) => return v,
            Ok(None) => {}
            Err(e) if e.code == ErrorCode::StaleEvidence => eprintln!("retrying: {}", e.detail),
            Err(e) => panic!("{e}"),
        }
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(!left.is_zero(), "timed out after {secs}s");
        std::thread::sleep(left.min(Duration::from_secs(10)));
        assert!(Instant::now() < deadline, "timed out after {secs}s");
    }
}

/// Sign `payload` with exactly two of the three FROST providers.
fn frost_sign(signers: [&FrostEd25519Provider; 2], key_id: &KeyId, payload: &NativeSigningPayload) -> SignatureBytes {
    let session = SigningSessionId::unchecked(format!("sui-devnet-{}", wall().0));
    let set: Vec<ParticipantId> = signers.iter().map(|s| s.participant().clone()).collect();
    let ledgers: Vec<InMemoryLedger> = signers.iter().map(|_| InMemoryLedger::new()).collect();
    let mut round1 = Vec::new();
    for (s, ledger) in signers.iter().zip(&ledgers) {
        match s.start_signing_session(&session, key_id, payload, &set, ledger, Epoch(1)).unwrap() {
            ProtocolStep::Send(msgs) => round1.extend(msgs),
            other => panic!("unexpected {other:?}"),
        }
    }
    for m in &round1 {
        for (s, ledger) in signers.iter().zip(&ledgers) {
            if s.participant() != &m.from {
                assert_eq!(s.advance_protocol(&session, m, ledger).unwrap(), ProtocolStep::Waiting);
            }
        }
    }
    let commitments: Vec<(ParticipantId, Bytes)> = round1.iter().map(|m| (m.from.clone(), m.payload.clone())).collect();
    let package = build_signing_package(&commitments, payload.message_or_digest.as_slice()).unwrap();
    let shares: Vec<(ParticipantId, Bytes)> = signers
        .iter()
        .zip(&ledgers)
        .map(|(s, ledger)| {
            let m = PeerMessage {
                session_id: session.clone(),
                key_id: key_id.clone(),
                key_epoch: Epoch(1),
                from: ParticipantId::unchecked("coordinator"),
                from_generation: Epoch(1),
                to: Some(s.participant().clone()),
                round: 2,
                sequence: 10,
                protocol_version: PROTOCOL_VERSION.into(),
                payload: package.clone(),
            };
            match s.advance_protocol(&session, &m, ledger).unwrap() {
                ProtocolStep::Share(b) => (s.participant().clone(), b),
                other => panic!("unexpected {other:?}"),
            }
        })
        .collect();
    signers[0].aggregate(&session, &shares).unwrap()
}

fn enroll_wallet(r: &Reconciler, t: &Transfer) {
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
            created_at: wall(),
            retired_at: None,
        },
        std::slice::from_ref(&t.asset),
        Amount(1_000),
    )
    .unwrap();
    let step = Some(ActivationStep { committed_at: wall(), commitment: Hash32([1; 32]), actor: "domain-operator".into() });
    r.activate(AddressActivation {
        deposit_address_id: id,
        public_key_agreement: step.clone(),
        asset_network_configuration: step.clone(),
        recovery_metadata: step.clone(),
        monitoring_registration: step,
    })
    .unwrap();
}


/// Ask the devnet faucet (no captcha) for gas; returns its transaction digest.
fn faucet(account: &[u8; 32]) -> String {
    let text = reqwest::blocking::Client::new()
        .post("https://faucet.devnet.sui.io/v2/gas")
        .json(&json!({ "FixedAmountRequest": { "recipient": hex32(account) } }))
        .timeout(Duration::from_secs(60))
        .send()
        .expect("faucet answers")
        .text()
        .expect("faucet body");
    let body: Value = serde_json::from_str(&text).unwrap_or_else(|_| panic!("faucet answered: {text}"));
    body["coins_sent"][0]["transferTxDigest"].as_str().unwrap_or_else(|| panic!("faucet refused: {body}")).to_string()
}

#[test]
#[ignore = "needs the public Sui devnet and its faucet"]
fn sui_devnet_frost_2_of_3_transfer_broadcast_confirmation_deposit_detection_and_reconcile() {
    let client = Arc::new(devnet());
    let profile = client.profile();

    // A fresh FROST 2-of-3 key: its group key is the custody address.
    let providers: Vec<FrostEd25519Provider> =
        (1..=3).map(|i| FrostEd25519Provider::with_os_rng(ParticipantId::unchecked(format!("signer-{i}")), [i as u8; 32]).unwrap()).collect();
    let dkg = run_dkg(
        &providers.iter().collect::<Vec<_>>(),
        &KeygenCeremony {
            key_id: KeyId::unchecked("key-1"),
            key_epoch: Epoch(1),
            institution_id: inst(),
            environment_id: env(),
            participants: providers.iter().map(|p| p.participant().clone()).collect(),
            threshold: 2,
            networks: vec![profile.network_id.clone()],
            recovery_profile: "dkg".into(),
        },
    )
    .unwrap();
    let key = dkg.descriptor.clone();
    let (address, display) = SuiAdapter.derive_address(&key.public_key).unwrap();
    let custody: [u8; 32] = address.as_slice().try_into().unwrap();
    let beneficiary: [u8; 32] = rand::random();
    let mut t = Transfer::new(
        profile.clone(),
        party(&profile, SchemeId::Ed25519Pure, key.public_key.bytes.0.clone(), address.0.clone(), display.clone()),
        asset(&profile, AssetKind::Native, 9, "SUI"),
        destination(&profile, beneficiary.to_vec(), hex32(&beneficiary)),
        PAY_MIST,
        20_000_000,
        1,
    );
    t.party.key = key.clone();
    eprintln!("custody address https://suiscan.xyz/devnet/account/{display}");

    // Deposit detection: watch and anchor the reconciler before the faucet pays.
    let dir = tempfile::tempdir().unwrap();
    let r = Reconciler::open(Arc::new(OperationsStore::open(dir.path().join("ops.json")).unwrap()), inst(), env(), KeyId::unchecked("reconciler"), SigningKey::from_bytes(&[44; 32])).unwrap();
    enroll_wallet(&r, &t);
    client.watch(custody);
    retry(240, || Ok(Some(r.start_at(client.as_ref(), BlockSource::finalized(client.as_ref()).height)?)));
    let funding = faucet(&custody);
    eprintln!("faucet deposit https://suiscan.xyz/devnet/tx/{funding}");
    let deposit = retry(240, || Ok(Some(client.balance_now(&custody)?).filter(|b| *b > 0)));
    let held = || r.holdings(&t.party.wallet.chain_wallet_id, &t.asset.asset_id, Amount::ZERO).unwrap();
    retry(300, || {
        r.sync(client.as_ref())?;
        Ok((held().settled == Amount(u128::from(deposit))).then_some(()))
    });
    let movements = r.export().unwrap().movements();
    let dep = movements.iter().find(|m| m.tx_id.as_str() == funding && m.direction == MovementDirection::Inbound).expect("faucet deposit discovered");
    assert_eq!((dep.amount_base_units, dep.mechanism, dep.acceptance), (Amount(u128::from(deposit)), DiscoveryMechanism::SuiBalanceChange, MovementAcceptance::Accepted));

    // Build from live evidence, verify, threshold-sign with two of three.
    let ev = client.build_evidence(&[custody], Commitment::Latest).unwrap();
    let clock = SimClock::new(wall());
    let candidate = SuiAdapter.build_candidate(&t.build_ctx(ev.clone(), "cand-1", wall())).unwrap();
    let op = SuiAdapter.verify_candidate(&candidate, &AuthorizationTarget::Intent(&t.intent), &t.vctx(&ev)).unwrap();
    let sig = frost_sign([&providers[0], &providers[2]], &key.key_id, &candidate.signing_payloads[0]);
    let signed = SuiAdapter.assemble_signed_transaction(&candidate, &key, &[sig]).unwrap();
    let verified = SuiAdapter.verify_signed_transaction(&signed, &candidate, &key).unwrap();

    // Issue through the authority, broadcast, and confirm to finality.
    let auth = authority(&clock);
    issue(&auth, &clock, &t, &candidate, &op.claims);
    let mut b = Broadcaster::new(auth.clone(), Arc::new(MemorySubmissionStore::new()), Arc::new(SimTime(clock.clone())));
    b.register_network(profile.clone(), Arc::new(SuiAdapter), client.clone()).unwrap();
    let fam = t.family();
    r.link_operation(signed.chain_tx_id.clone(), fam.clone()).unwrap();
    tick(&clock);
    b.submit(&fam, &candidate, &verified, &profile.chain_profile_id).unwrap();
    eprintln!("transfer https://suiscan.xyz/devnet/tx/{}", signed.chain_tx_id);
    retry(240, || {
        tick(&clock);
        Ok((b.poll(&fam)? == LifecycleState::FinalizedSuccess).then_some(()))
    });
    let obs = client.evidence_for_tx(&client.sources()[0], &signed.chain_tx_id, Commitment::Finalized).unwrap();
    let fee = match SuiAdapter.observe(&signed.chain_tx_id, &profile, &obs).unwrap() {
        ChainObservation::Finalized { execution_success: true, fee_paid, .. } => fee_paid.0,
        other => panic!("{other:?}"),
    };
    assert_eq!(client.balance_now(&beneficiary).unwrap() as u128, PAY_MIST, "the fresh account holds exactly the transfer");

    // Reconcile: fee and transfer legs indexed, journal equals the ledger.
    retry(300, || {
        r.sync(client.as_ref())?;
        Ok((held().settled == Amount(u128::from(deposit) - PAY_MIST - fee)).then_some(()))
    });
    let checkpoint = retry(240, || {
        r.sync(client.as_ref())?;
        Ok(Some(r.reconcile(client.as_ref(), &BTreeMap::new())?))
    });
    assert!(checkpoint.body.is_consistent(), "{:?}", checkpoint.body.balances);
    let journal = r.export().unwrap().journal;
    let count = |pred: fn(&JournalEntryKind) -> bool| journal.iter().filter(|e| pred(&e.body.kind)).count();
    assert_eq!(count(|k| matches!(k, JournalEntryKind::NetworkFee { .. })), 1);
    assert_eq!(count(|k| matches!(k, JournalEntryKind::OutgoingMovement { .. })), 1);
    assert_eq!(count(|k| matches!(k, JournalEntryKind::AcceptedReceipt { .. })), 1);
    eprintln!("deposit {deposit} MIST, paid {PAY_MIST} MIST, fee {fee} MIST; reconciled at checkpoint {}", checkpoint.body.state.height);
}
