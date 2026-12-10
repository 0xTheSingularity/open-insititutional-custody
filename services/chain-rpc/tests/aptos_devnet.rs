//! How to check the Aptos fullnode and indexer client: the offline tests
//! run by default; the `#[ignore]`d tests talk to the public Aptos devnet
//! (`fullnode.devnet.aptoslabs.com`, `api.devnet.aptoslabs.com`) and its
//! faucet, and need the internet.
//!
//! Offline: transaction effects equal the simulator source's for the same
//! transfers, the faucet's mint-then-send nets to one leg per owner, and
//! mainnet is refused before any request unless `mainnet_enabled` is set.
//!
//! Live: chain id binding and account evidence; an endpoint of another
//! network is refused; and a funded run: a FROST 2-of-3 wallet is funded by
//! the faucet (deposit detected and accepted by the reconciler), pays a
//! fresh account through the adapter and the broadcaster to
//! `FinalizedSuccess`, and the reconciler's journal matches the ledger.
//!
//! Not audited; never use with real funds.
//!
//! Verify: `cargo test -p oic-service-chain-rpc --test aptos_devnet -- --include-ignored --test-threads 1 --nocapture`.

#[path = "../../broadcaster/tests/common/mod.rs"]
mod common;

use common::*;
use ed25519_dalek::SigningKey;
use oic_adapter_api::*;
use oic_adapter_aptos::evidence::{account_key, get_canonical, AccountEvidence};
use oic_adapter_aptos::tx::ed25519_authentication_key;
use oic_adapter_aptos::AptosAdapter;
use oic_chain_simulator::aptos::{AptosSimConfig, AptosSimulator, AptosTxRecord};
use oic_chain_simulator::SimClock;
use oic_crypto_provider::{CryptoProvider as _, KeygenCeremony, PeerMessage, ProtocolStep};
use oic_crypto_provider_frost_ed25519::{build_signing_package, run_dkg, FrostEd25519Provider, PROTOCOL_VERSION};
use oic_domain_types::*;
use oic_one_time_state_ledger::InMemoryLedger;
use oic_service_broadcaster::{Broadcaster, ChainClient, Commitment, MemorySubmissionStore};
use oic_service_chain_rpc::aptos::{storage_refund, transaction_effects, AptosNetwork, AptosRpcClient, AptosRpcConfig};
use oic_service_reconciler::*;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Octas the funded run pays to a fresh account (0.1 APT).
const PAY_OCTAS: u128 = 10_000_000;

fn hex32(b: &[u8; 32]) -> String {
    format!("0x{}", hex::encode(b))
}

/// The REST transaction and indexer rows a node reports for a simulator record.
fn live_shape(t: &AptosTxRecord) -> (Value, Vec<Value>) {
    let tx = json!({
        "type": "user_transaction",
        "hash": hex32(&t.hash),
        "sender": hex32(&t.sender),
        "success": t.success,
        "gas_used": t.gas_used.to_string(),
        "gas_unit_price": t.gas_unit_price.to_string(),
        "events": [],
    });
    let row = |owner: &[u8; 32], amount: u64, kind: &str, asset: &str, gas: bool| {
        json!({ "owner_address": hex32(owner), "amount": amount, "type": kind, "asset_type": asset, "is_gas_fee": gas, "gas_fee_payer_address": null, "storage_refund_amount": 0 })
    };
    let mut rows = vec![row(&t.sender, t.fee(), "0x1::aptos_coin::GasFeeEvent", "0x1::aptos_coin::AptosCoin", true)];
    if t.amount > 0 {
        rows.push(row(&t.sender, t.amount, "0x1::fungible_asset::Withdraw", "0xa", false));
        rows.push(row(&t.recipient, t.amount, "0x1::fungible_asset::Deposit", &format!("0x{:0>64}", "a"), false));
    }
    (tx, rows)
}

#[test]
fn aptos_transaction_effects_match_the_simulator_source() {
    let sim = Arc::new(AptosSimulator::new(AptosSimConfig::with_seed([7; 32]), SimClock::new(UnixSeconds(1_700_000_000))).unwrap());
    let a = ed25519_authentication_key(&[1; 32]);
    let b = ed25519_authentication_key(&[2; 32]);
    sim.fund(&a, 5_000).unwrap();
    sim.fund(&b, 7_000).unwrap();
    let block = sim.produce_block().unwrap();
    assert_eq!(block.transactions.len(), 2);
    let mut live = Vec::new();
    for t in &block.transactions {
        let (tx, rows) = live_shape(t);
        live.extend(transaction_effects(&tx, &rows).unwrap());
    }
    assert_eq!(live, AptosBlocks(sim.clone()).block(block.height).unwrap().effects);
}

#[test]
fn aptos_transaction_effects_net_the_faucet_mint_refunds_and_sponsored_fees() {
    // Devnet faucet transaction 0x62c9…5530: the faucet receives a mint,
    // withdraws the grant from the same store and deposits it to the
    // recipient, paying 10 574 gas units at 100 octas.
    let faucet = "0x255c76485a78172e991d4549966e3fcb2cfcaa96f751d97375b0d1c6b0f9da61";
    let recipient = "0xa368cd4852af36add7371e39492d9b30d928004caa53d99d99c2538878a93381";
    let tx = json!({ "hash": "0x62c9e4e26d4ca7255d8bcdfce280c6553573e1acd0150de2d3406831444e5530", "sender": faucet, "success": true, "gas_used": "10574", "gas_unit_price": "100", "events": [] });
    // The refund comes from the REST fee statement, never the indexer row.
    let with_refund = |tx: &Value, refund: u64| {
        let mut tx = tx.clone();
        tx["events"] = json!([{ "type": "0x1::transaction_fee::FeeStatement", "data": { "storage_fee_refund_octas": refund.to_string() } }]);
        tx
    };
    let row = |owner: &str, amount: u64, kind: &str| json!({ "owner_address": owner, "amount": amount, "type": kind, "asset_type": "0xa", "is_gas_fee": false });
    let gas = json!({ "owner_address": faucet, "amount": 1_057_400, "type": "0x1::aptos_coin::GasFeeEvent", "asset_type": "0x1::aptos_coin::AptosCoin", "is_gas_fee": true, "gas_fee_payer_address": null, "storage_refund_amount": 0 });
    let rows = [gas.clone(), row(faucet, 100_100_000, "0x1::fungible_asset::Deposit"), row(faucet, 100_000_000, "0x1::fungible_asset::Withdraw"), row(recipient, 100_000_000, "0x1::fungible_asset::Deposit")];
    let legs: Vec<_> = transaction_effects(&tx, &rows).unwrap().into_iter().map(|e| (e.index, hex::encode(e.address.0), e.direction, e.amount.0, hex::encode(e.counterparty.0), e.kind)).collect();
    let (f, r) = (&faucet[2..], &recipient[2..]);
    assert_eq!(
        legs,
        vec![
            (0, f.to_string(), MovementDirection::Outbound, 1_057_400, String::new(), EffectKind::Fee),
            (1, f.to_string(), MovementDirection::Inbound, 100_000, r.to_string(), EffectKind::Transfer),
            (2, r.to_string(), MovementDirection::Inbound, 100_000_000, f.to_string(), EffectKind::Transfer),
        ]
    );

    // A failed transaction moves only its fee, less the storage refund. The
    // indexer row's own refund field is ignored.
    let mut failed = tx.clone();
    failed["success"] = json!(false);
    let mut refunded = gas;
    refunded["storage_refund_amount"] = json!(999_999);
    let effects = transaction_effects(&with_refund(&failed, 57_400), &[refunded.clone(), row(faucet, 5, "0x1::fungible_asset::Withdraw")]).unwrap();
    assert_eq!(effects.iter().map(|e| (e.index, e.amount.0, e.kind.clone())).collect::<Vec<_>>(), vec![(0, 1_000_000, EffectKind::Fee)]);

    // A refund above the charge (1 057 400) credits the payer the excess
    // and charges no fee, even when the transaction failed.
    let effects = transaction_effects(&with_refund(&failed, 2_000_000), std::slice::from_ref(&refunded)).unwrap();
    let legs: Vec<_> = effects.iter().map(|e| (e.index, hex::encode(&e.address.0), e.direction, e.amount.0, e.kind.clone())).collect();
    assert_eq!(legs, vec![(1, f.to_string(), MovementDirection::Inbound, 942_600, EffectKind::Transfer)]);

    // A sponsored transaction charges the fee to the sponsor named in
    // `gas_fee_payer_address`, not to the sender the gas row is filed under.
    let mut sponsored = refunded;
    sponsored["gas_fee_payer_address"] = json!(recipient);
    let effects = transaction_effects(&failed, &[sponsored]).unwrap();
    let legs: Vec<_> = effects.iter().map(|e| (e.index, hex::encode(&e.address.0), e.direction, e.amount.0, e.kind.clone())).collect();
    assert_eq!(legs, vec![(0, r.to_string(), MovementDirection::Outbound, 1_057_400, EffectKind::Fee)]);

    // The coin module's module events move APT like the other two forms.
    let rows = [row(faucet, 7, "0x1::coin::CoinWithdraw"), row(recipient, 7, "0x1::coin::CoinDeposit")];
    let legs: Vec<_> = transaction_effects(&tx, &rows).unwrap().into_iter().map(|e| (e.index, hex::encode(e.address.0), e.direction, e.amount.0)).collect();
    assert_eq!(
        legs,
        vec![
            (0, f.to_string(), MovementDirection::Outbound, 1_057_400),
            (1, f.to_string(), MovementDirection::Outbound, 7),
            (2, r.to_string(), MovementDirection::Inbound, 7),
        ]
    );
}

#[test]
fn aptos_fee_statement_storage_refund_is_read_from_the_rest_transaction() {
    // Event shape from devnet transfer 0xcda1…1578 (refund 0), with a refund.
    let fee = |refund: &str| json!({ "type": "0x1::transaction_fee::FeeStatement", "data": { "storage_fee_octas": "1024000", "storage_fee_refund_octas": refund, "total_charge_gas_units": "10335" } });
    let deposit = json!({ "type": "0x1::fungible_asset::Deposit", "data": { "amount": "10000000" } });
    assert_eq!(storage_refund(&json!({ "events": [deposit.clone(), fee("0")] })).unwrap(), 0);
    assert_eq!(storage_refund(&json!({ "events": [deposit.clone(), fee("57400")] })).unwrap(), 57_400);
    assert_eq!(storage_refund(&json!({ "events": [deposit] })).unwrap(), 0, "no fee statement: no refund");
    assert!(storage_refund(&json!({ "events": [fee("x")] })).is_err(), "a malformed refund is not read as 0");
    assert!(storage_refund(&json!({})).is_err(), "a transaction without events is refused");
}

#[test]
fn aptos_mainnet_is_refused_unless_mainnet_enabled() {
    // Nothing listens on port 9: the refusal happens before any request.
    let mut cfg = AptosRpcConfig::public(AptosNetwork::Mainnet);
    cfg.url = "http://127.0.0.1:9/v1".into();
    let err = AptosRpcClient::connect(cfg).err().expect("mainnet refused");
    assert_eq!(err.code, ErrorCode::InvalidRequest);
    assert!(err.detail.contains("mainnet_enabled"), "{}", err.detail);
    let mut cfg = AptosRpcConfig::public(AptosNetwork::Mainnet);
    cfg.url = "http://127.0.0.1:9/v1".into();
    cfg.mainnet_enabled = true;
    assert_eq!(AptosRpcClient::connect(cfg).err().expect("no server").code, ErrorCode::StaleEvidence, "the switch only lifts the refusal");
}

fn devnet() -> AptosRpcClient {
    AptosRpcClient::connect(AptosRpcConfig::public(AptosNetwork::Devnet)).expect("Aptos devnet answers")
}

#[test]
#[ignore = "needs the public Aptos devnet"]
fn aptos_devnet_binds_the_live_chain_id_and_reads_account_evidence() {
    let client = devnet();
    let profile = client.profile();
    let framework = {
        let mut a = [0; 32];
        a[31] = 1;
        a
    };
    let fresh: [u8; 32] = rand::random();
    // Public nodes answer 429 or 503 now and then: retry those reads.
    let ev = retry(60, || Ok(Some(client.build_evidence(&[framework, fresh], Commitment::Latest)?)));
    AptosAdapter.identify_network(&profile, &ev).expect("the adapter accepts the live binding");
    assert_eq!(ev.items["chain_id"].0, vec![client.chain_id()]);
    let unused: AccountEvidence = get_canonical(&ev, &account_key(&fresh)).expect("the node reports a stateless default");
    assert_eq!((unused.sequence_number, unused.authentication_key.0), (0, fresh.to_vec()), "an unused account is sequence 0 with its address as key");
    let fin = retry(60, || Ok(Some(client.build_evidence(&[], Commitment::Finalized)?)));
    assert_eq!(fin.state.commitment, "finalized");
    assert!(fin.state.height >= ev.state.height, "committed versions only grow");
    let tip = BlockSource::finalized(&client);
    assert!(tip.height > 0 && tip.hash.0.len() == 32, "{tip:?}");
    assert_eq!(retry(60, || Ok(Some(client.block(tip.height)?))).state.hash, tip.hash, "the indexed tip is a fetchable block");

    // A testnet config pointed at the devnet fullnode is refused.
    let mut wrong = AptosRpcConfig::public(AptosNetwork::Testnet);
    wrong.url = AptosNetwork::Devnet.public_url().into();
    assert_eq!(AptosRpcClient::connect(wrong).err().expect("wrong network").code, ErrorCode::ScopeMismatch);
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
/// has not caught up, a head moved), up to `secs`. Ten seconds keeps the
/// run inside the anonymous quota of 40 000 compute units per 5 minutes.
/// No attempt starts after the deadline; one already running is not cut short.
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
    let session = SigningSessionId::unchecked(format!("aptos-devnet-{}", wall().0));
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

/// Ask the devnet faucet (no captcha) for 1 APT; returns its `0x` transaction hash.
fn faucet(account: &[u8; 32]) -> String {
    let text = reqwest::blocking::Client::new()
        .post(format!("https://faucet.devnet.aptoslabs.com/mint?amount=100000000&address={}", hex32(account)))
        .header("content-length", "0")
        .timeout(Duration::from_secs(60))
        .send()
        .expect("faucet answers")
        .text()
        .expect("faucet body");
    let body: Value = serde_json::from_str(&text).unwrap_or_else(|_| panic!("faucet answered: {text}"));
    let hash = body[0].as_str().unwrap_or_else(|| panic!("faucet refused: {body}"));
    format!("0x{}", hash.trim_start_matches("0x"))
}

#[test]
#[ignore = "needs the public Aptos devnet and its faucet"]
fn aptos_devnet_frost_2_of_3_transfer_broadcast_confirmation_deposit_detection_and_reconcile() {
    let client = Arc::new(devnet());
    let profile = client.profile();

    // A fresh FROST 2-of-3 key: its group key is the custody account.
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
    let (address, display) = AptosAdapter.derive_address(&key.public_key).unwrap();
    let custody: [u8; 32] = address.as_slice().try_into().unwrap();
    let beneficiary: [u8; 32] = rand::random();
    let mut t = Transfer::new(
        profile.clone(),
        party(&profile, SchemeId::Ed25519Pure, key.public_key.bytes.0.clone(), address.0.clone(), display.clone()),
        asset(&profile, AssetKind::Native, 8, "APT"),
        destination(&profile, beneficiary.to_vec(), hex32(&beneficiary)),
        PAY_OCTAS,
        5_000_000,
        1,
    );
    t.party.key = key.clone();
    eprintln!("custody account https://explorer.aptoslabs.com/account/{display}?network=devnet");

    // Deposit detection: watch and anchor the reconciler before the faucet pays.
    let dir = tempfile::tempdir().unwrap();
    let r = Reconciler::open(Arc::new(OperationsStore::open(dir.path().join("ops.json")).unwrap()), inst(), env(), KeyId::unchecked("reconciler"), SigningKey::from_bytes(&[44; 32])).unwrap();
    enroll_wallet(&r, &t);
    client.watch(custody);
    // Anchor at a finality read that succeeded: a failed read reports
    // height 0 with an empty hash, which must not become the anchor.
    retry(240, || {
        let fin = BlockSource::finalized(client.as_ref());
        if fin.hash.0.is_empty() {
            return Err(OicError::stale_evidence("finality unreadable"));
        }
        Ok(Some(r.start_at(client.as_ref(), fin.height)?))
    });
    let funding = faucet(&custody);
    eprintln!("faucet deposit https://explorer.aptoslabs.com/txn/{funding}?network=devnet");
    let deposit = retry(240, || Ok(Some(client.balance_now(&custody)?).filter(|b| *b > 0)));
    let held = || r.holdings(&t.party.wallet.chain_wallet_id, &t.asset.asset_id, Amount::ZERO).unwrap();
    retry(300, || {
        r.sync(client.as_ref())?;
        Ok((held().settled == Amount(u128::from(deposit))).then_some(()))
    });
    let movements = r.export().unwrap().movements();
    let dep = movements.iter().find(|m| m.tx_id.as_str() == funding && m.direction == MovementDirection::Inbound).expect("faucet deposit discovered");
    assert_eq!((dep.amount_base_units, dep.mechanism, dep.acceptance), (Amount(u128::from(deposit)), DiscoveryMechanism::AptosFungibleAssetEvent, MovementAcceptance::Accepted));

    // Build from live evidence, verify, threshold-sign with two of three.
    let ev = client.build_evidence(&[custody], Commitment::Latest).unwrap();
    let clock = SimClock::new(wall());
    let candidate = AptosAdapter.build_candidate(&t.build_ctx(ev.clone(), "cand-1", wall())).unwrap();
    let op = AptosAdapter.verify_candidate(&candidate, &AuthorizationTarget::Intent(&t.intent), &t.vctx(&ev)).unwrap();
    let sig = frost_sign([&providers[0], &providers[2]], &key.key_id, &candidate.signing_payloads[0]);
    let signed = AptosAdapter.assemble_signed_transaction(&candidate, &key, &[sig]).unwrap();
    let verified = AptosAdapter.verify_signed_transaction(&signed, &candidate, &key).unwrap();

    // Issue through the authority, broadcast, and confirm to finality.
    let auth = authority(&clock);
    issue(&auth, &clock, &t, &candidate, &op.claims);
    let mut b = Broadcaster::new(auth.clone(), Arc::new(MemorySubmissionStore::new()), Arc::new(SimTime(clock.clone())));
    b.register_network(profile.clone(), Arc::new(AptosAdapter), client.clone()).unwrap();
    let fam = t.family();
    r.link_operation(signed.chain_tx_id.clone(), fam.clone()).unwrap();
    tick(&clock);
    b.submit(&fam, &candidate, &verified, &profile.chain_profile_id).unwrap();
    eprintln!("transfer https://explorer.aptoslabs.com/txn/{}?network=devnet", signed.chain_tx_id);
    retry(240, || {
        tick(&clock);
        Ok((b.poll(&fam)? == LifecycleState::FinalizedSuccess).then_some(()))
    });
    let obs = client.evidence_for_tx(&client.sources()[0], &signed.chain_tx_id, Commitment::Finalized).unwrap();
    let fee = match AptosAdapter.observe(&signed.chain_tx_id, &profile, &obs).unwrap() {
        ChainObservation::Finalized { execution_success: true, fee_paid, .. } => fee_paid.0,
        other => panic!("{other:?}"),
    };
    assert_eq!(client.balance_now(&beneficiary).unwrap() as u128, PAY_OCTAS, "the fresh account holds exactly the transfer");

    // Reconcile: fee and transfer legs indexed, journal equals the ledger.
    retry(300, || {
        r.sync(client.as_ref())?;
        Ok((held().settled == Amount(u128::from(deposit) - PAY_OCTAS - fee)).then_some(()))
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
    eprintln!("deposit {deposit} octas, paid {PAY_OCTAS} octas, fee {fee} octas; reconciled at block {}", checkpoint.body.state.height);
}
