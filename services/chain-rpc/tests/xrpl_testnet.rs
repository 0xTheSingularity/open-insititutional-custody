//! How to check the XRPL rippled client: the offline tests run by default;
//! the `#[ignore]`d tests talk to the public XRPL testnet
//! (`s.altnet.rippletest.net`) and its faucet, and need the internet.
//!
//! Offline: ledger effects equal the simulator source's for the same
//! payments, and mainnet is refused before any request unless
//! `mainnet_enabled` is set.
//!
//! Live: network binding, fee schedule and account evidence; an endpoint of
//! another network is refused; and a funded run: a FROST 2-of-3 wallet is
//! funded by the faucet (deposit detected and accepted by the reconciler),
//! pays a fresh account through the adapter and the broadcaster to
//! `FinalizedSuccess`, and the reconciler's journal matches the ledger.
//!
//! Not audited; never use with real funds.
//!
//! Verify: `cargo test -p oic-service-chain-rpc --test xrpl_testnet -- --include-ignored --test-threads 1 --nocapture`.

#[path = "../../broadcaster/tests/common/mod.rs"]
mod common;

use common::*;
use ed25519_dalek::SigningKey;
use oic_adapter_api::*;
use oic_adapter_xrpl::address::encode_classic;
use oic_adapter_xrpl::codec::{tx_hash_display, Payment};
use oic_adapter_xrpl::evidence::{get_account, get_ledger};
use oic_adapter_xrpl::{network_binding_for, XrplAdapter};
use oic_chain_simulator::{xrpl as sim, SimClock};
use oic_crypto_provider::{CryptoProvider as _, KeygenCeremony, PeerMessage, ProtocolStep};
use oic_crypto_provider_frost_ed25519::{build_signing_package, run_dkg, FrostEd25519Provider, PROTOCOL_VERSION};
use oic_domain_types::*;
use oic_one_time_state_ledger::InMemoryLedger;
use oic_service_broadcaster::{Broadcaster, ChainClient, Commitment, MemorySubmissionStore};
use oic_service_chain_rpc::xrpl::{charged_fee, ledger_effects, XrplNetwork, XrplRpcClient, XrplRpcConfig};
use oic_service_reconciler::*;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Drops the funded run pays: 2 XRP, above the 1 XRP base reserve that
/// creating the destination account needs.
const PAY_DROPS: u128 = 2_000_000;

/// An AccountRoot ModifiedNode moving `account` from `before` to `after` drops.
fn account_root(account: &[u8; 20], before: u64, after: u64) -> Value {
    json!({ "ModifiedNode": { "LedgerEntryType": "AccountRoot", "FinalFields": { "Account": encode_classic(account), "Balance": after.to_string() }, "PreviousFields": { "Balance": before.to_string() } } })
}

/// rippled's `ledger` JSON (API v2, `expand`) for one simulator payment,
/// with the AccountRoot changes rippled would report (balances before the
/// payment are arbitrary; only the differences matter).
fn rippled_json(t: &sim::XrplIncludedTx) -> Value {
    let p = &t.payment;
    let mut meta = json!({ "TransactionResult": t.result, "AffectedNodes": [account_root(&p.account, 900_000_000, 900_000_000 - p.fee_drops - t.delivered)] });
    if t.delivered > 0 {
        meta["delivered_amount"] = json!(t.delivered.to_string());
        meta["AffectedNodes"].as_array_mut().unwrap().push(json!({ "CreatedNode": { "LedgerEntryType": "AccountRoot", "NewFields": { "Account": encode_classic(&p.destination), "Balance": t.delivered.to_string() } } }));
    }
    json!({
        "hash": tx_hash_display(&t.hash),
        "tx_json": {
            "TransactionType": "Payment",
            "Account": encode_classic(&p.account),
            "Destination": encode_classic(&p.destination),
            "DeliverMax": p.amount_drops.to_string(),
            "Fee": p.fee_drops.to_string(),
        },
        "meta": meta,
    })
}

fn pay(chain: &sim::XrplSimulator, sk: &SigningKey, to: [u8; 20], drops: u64) {
    let from = sim::account_of(sk);
    let mut p = Payment {
        network_id: None,
        flags: 0,
        sequence: chain.account(&from).sequence,
        destination_tag: None,
        last_ledger_sequence: chain.head().height as u32 + 20,
        amount_drops: drops,
        fee_drops: sim::DEFAULT_BASE_FEE,
        signing_pub_key: vec![],
        txn_signature: None,
        account: from,
        destination: to,
    };
    chain.submit(&sim::sign_payment(sk, &mut p)).unwrap();
}

#[test]
fn xrpl_ledger_effects_match_the_simulator_source() {
    let chain = Arc::new(sim::XrplSimulator::new(sim::XrplSimConfig::with_seed([12; 32]), SimClock::default()).unwrap());
    let sk = SigningKey::from_bytes(&[0x41; 32]);
    let me = sim::account_of(&sk);
    let other = sim::account_of(&SigningKey::from_bytes(&[0x42; 32]));
    chain.fund(me, 30_000_000).unwrap();
    chain.close_ledger().unwrap();
    pay(&chain, &sk, other, 5_000_000);
    chain.close_ledger().unwrap();
    // Above the spendable balance: included as tec, fee only.
    pay(&chain, &sk, other, 29_000_000);
    chain.close_ledger().unwrap();
    let source = XrplBlocks(chain.clone());
    let mut compared = 0;
    for index in 2..=chain.head().height as u32 {
        let l = chain.ledger(index).unwrap();
        let txs: Vec<Value> = l.transactions.iter().map(rippled_json).collect();
        assert_eq!(ledger_effects(&txs).unwrap(), source.block(u64::from(index)).unwrap().effects, "ledger {index}");
        compared += txs.len();
    }
    assert_eq!(compared, 3, "faucet payment, success and tec");

    // A TrustSet and an issued-currency payment change no XRP beyond the fee.
    let iou = |n: &str| json!({ "currency": "USD", "issuer": encode_classic(&other), "value": n });
    let trust_set = json!({
        "hash": "AB".repeat(32),
        "tx_json": { "TransactionType": "TrustSet", "Account": encode_classic(&me), "Fee": "12" },
        "meta": { "TransactionResult": "tesSUCCESS", "AffectedNodes": [account_root(&me, 100, 88)] },
    });
    let iou_payment = json!({
        "hash": "CD".repeat(32),
        "tx_json": { "TransactionType": "Payment", "Account": encode_classic(&me), "Destination": encode_classic(&other), "Fee": "10", "DeliverMax": iou("5") },
        "meta": { "TransactionResult": "tesSUCCESS", "delivered_amount": iou("5"), "AffectedNodes": [account_root(&me, 88, 78)] },
    });
    let effects = ledger_effects(&[trust_set, iou_payment]).unwrap();
    assert_eq!(effects.iter().map(|e| (e.kind.clone(), e.amount.0)).collect::<Vec<_>>(), vec![(EffectKind::Fee, 12), (EffectKind::Fee, 10)]);

    // Cross-currency: `me` spends USD, an offer owner sells XRP, `other`
    // receives 7 XRP. `me` loses only the fee in XRP; the 7 XRP the
    // destination gains come out of the offer owner's account.
    let maker = sim::account_of(&SigningKey::from_bytes(&[0x43; 32]));
    let cross = json!({
        "hash": "EF".repeat(32),
        "tx_json": { "TransactionType": "Payment", "Account": encode_classic(&me), "Destination": encode_classic(&other), "Fee": "10", "DeliverMax": "7000000", "SendMax": iou("8") },
        "meta": {
            "TransactionResult": "tesSUCCESS",
            "delivered_amount": "7000000",
            "AffectedNodes": [account_root(&maker, 50_000_000, 43_000_000), account_root(&me, 78, 68), account_root(&other, 1_000_000, 8_000_000)],
        },
    });
    let effects = ledger_effects(&[cross]).unwrap();
    let legs: Vec<_> = effects.iter().map(|e| (e.index, e.address.as_slice().to_vec(), e.direction, e.amount.0)).collect();
    assert_eq!(
        legs,
        vec![
            (0, me.to_vec(), MovementDirection::Outbound, 10),
            (2, other.to_vec(), MovementDirection::Inbound, 7_000_000),
            (3, maker.to_vec(), MovementDirection::Outbound, 7_000_000),
        ],
        "no fictitious XRP debit against the sender"
    );
    // tecINSUFF_FEE: 50 drops left, Fee 100. The charge is the 50 destroyed,
    // with no fictitious receipt of the difference.
    let insuff = json!({
        "hash": "12".repeat(32),
        "tx_json": { "TransactionType": "Payment", "Account": encode_classic(&me), "Destination": encode_classic(&other), "Fee": "100", "DeliverMax": "1" },
        "meta": { "TransactionResult": "tecINSUFF_FEE", "AffectedNodes": [account_root(&me, 50, 0)] },
    });
    // A token/token AMM's AccountRoot is created with no `Balance` field.
    let amm = sim::account_of(&SigningKey::from_bytes(&[0x44; 32]));
    let amm_create = json!({
        "hash": "34".repeat(32),
        "tx_json": { "TransactionType": "AMMCreate", "Account": encode_classic(&maker), "Fee": "10" },
        "meta": { "TransactionResult": "tesSUCCESS", "AffectedNodes": [
            { "CreatedNode": { "LedgerEntryType": "AccountRoot", "NewFields": { "Account": encode_classic(&amm), "Sequence": 1 } } },
            account_root(&maker, 43_000_000, 42_999_990),
        ] },
    });
    assert_eq!(charged_fee(&insuff).unwrap(), 50, "the tx: evidence item settles the same charge");

    // A sponsored transaction: the sponsor pays the fee and the sender's
    // XRP is unchanged. Refused rather than charged to the sender.
    let sponsored = json!({
        "hash": "56".repeat(32),
        "tx_json": { "TransactionType": "Payment", "Account": encode_classic(&me), "Destination": encode_classic(&other), "Fee": "10", "DeliverMax": "1", "Sponsor": encode_classic(&maker) },
        "meta": { "TransactionResult": "tesSUCCESS", "AffectedNodes": [account_root(&maker, 100, 90), account_root(&me, 50, 49), account_root(&other, 1, 2)] },
    });
    assert_eq!(charged_fee(&sponsored).unwrap_err().code, ErrorCode::UnverifiableTransaction);
    assert_eq!(ledger_effects(std::slice::from_ref(&sponsored)).unwrap_err().code, ErrorCode::UnverifiableTransaction);
    let more = ledger_effects(&[insuff, amm_create]).unwrap();
    assert_eq!(
        more.iter().map(|e| (e.index, e.address.as_slice().to_vec(), e.kind.clone(), e.amount.0)).collect::<Vec<_>>(),
        vec![(0, me.to_vec(), EffectKind::Fee, 50), (0, maker.to_vec(), EffectKind::Fee, 10)],
        "the charged fee only; the empty AMM account adds nothing and does not stall the ledger"
    );

    // A threading-only AccountRoot modification (no PreviousFields, no
    // FinalFields) in an unrelated transaction changes nothing and does not
    // fail the ledger.
    let threading = json!({
        "hash": "56".repeat(32),
        "tx_json": { "TransactionType": "OfferCreate", "Account": encode_classic(&maker), "Fee": "10" },
        "meta": { "TransactionResult": "tesSUCCESS", "AffectedNodes": [
            { "ModifiedNode": { "LedgerEntryType": "AccountRoot", "LedgerIndex": "78".repeat(32), "PreviousTxnID": "9A".repeat(32), "PreviousTxnLgrSeq": 5 } },
            account_root(&maker, 42_999_990, 42_999_980),
        ] },
    });
    assert_eq!(ledger_effects(&[threading]).unwrap().iter().map(|e| (e.kind.clone(), e.amount.0)).collect::<Vec<_>>(), vec![(EffectKind::Fee, 10)]);

    // Every account's legs sum to its AccountRoot change.
    let net = |a: &[u8; 20]| effects.iter().filter(|e| e.address.as_slice() == a).map(|e| if e.direction == MovementDirection::Inbound { e.amount.0 as i128 } else { -(e.amount.0 as i128) }).sum::<i128>();
    assert_eq!((net(&me), net(&other), net(&maker)), (-10, 7_000_000, -7_000_000));
}

#[test]
fn xrpl_mainnet_is_refused_unless_mainnet_enabled() {
    // Nothing listens on port 9: the refusal happens before any request.
    let mut cfg = XrplRpcConfig::public(XrplNetwork::Mainnet);
    cfg.url = "http://127.0.0.1:9".into();
    let err = XrplRpcClient::connect(cfg).err().expect("mainnet refused");
    assert_eq!(err.code, ErrorCode::InvalidRequest);
    assert!(err.detail.contains("mainnet_enabled"), "{}", err.detail);
    let mut cfg = XrplRpcConfig::public(XrplNetwork::Mainnet);
    cfg.url = "http://127.0.0.1:9".into();
    cfg.mainnet_enabled = true;
    assert_eq!(XrplRpcClient::connect(cfg).err().expect("no server").code, ErrorCode::StaleEvidence, "the switch only lifts the refusal");
}

/// A stand-in rippled on loopback with validated and closed ledger 120;
/// `tx` answers with `tx_result(params)`.
fn stand_in_rippled(tx_result: impl Fn(&Value) -> Value + Send + 'static) -> String {
    use std::io::{BufRead, BufReader, Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut length = 0;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = v.trim().parse().unwrap();
                }
                if line == "\r\n" || line.is_empty() {
                    break;
                }
            }
            let mut body = vec![0; length];
            reader.read_exact(&mut body).unwrap();
            let req: Value = serde_json::from_slice(&body).unwrap();
            let params = &req["params"][0];
            let close_time = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() - 946_684_800 - 1;
            let result = match req["method"].as_str().unwrap() {
                "server_state" => json!({ "status": "success", "state": { "network_id": 1, "validated_ledger": {
                    "seq": 120, "hash": "AB".repeat(32), "close_time": close_time, "base_fee": 10, "reserve_base": 1_000_000, "reserve_inc": 200_000 } } }),
                // Ledger 121 (hash EF…) exists only when asked for by hash:
                // a closed ledger a server ahead of the views already has.
                "ledger" if params["ledger_hash"] == json!("EF".repeat(32)) => {
                    json!({ "status": "success", "ledger": { "ledger_index": 121, "ledger_hash": "EF".repeat(32), "parent_hash": "AB".repeat(32), "closed": true } })
                }
                "ledger" => json!({ "status": "success", "ledger": { "ledger_index": 120, "ledger_hash": "AB".repeat(32), "parent_hash": "CD".repeat(32), "closed": true } }),
                "tx" => tx_result(params),
                m => panic!("unexpected method {m}"),
            };
            let out = serde_json::to_vec(&json!({ "result": result })).unwrap();
            write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", out.len()).unwrap();
            stream.write_all(&out).unwrap();
        }
    });
    url
}

/// A stand-in rippled whose transaction history starts at ledger 101 and
/// finds no transaction; records each bounded `tx` request's `min_ledger`.
fn rippled_missing_ledger_100() -> (String, Arc<std::sync::Mutex<Vec<u64>>>) {
    let searched = Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = searched.clone();
    let url = stand_in_rippled(move |params| match params["min_ledger"].as_u64() {
        None => json!({ "status": "error", "error": "txnNotFound" }),
        Some(min) => {
            log.lock().unwrap().push(min);
            json!({ "status": "error", "error": "txnNotFound", "searched_all": min > 100 })
        }
    });
    (url, searched)
}

fn stand_in_client(url: String) -> XrplRpcClient {
    let mut cfg = XrplRpcConfig::public(XrplNetwork::Testnet);
    cfg.url = url;
    XrplRpcClient::connect(cfg).unwrap()
}

/// The ledger views come from a server at 120 while `tx` is answered by one
/// that already has the transaction in closed, unvalidated ledger 121
/// (public endpoints balance across servers). API v2 then gives no
/// top-level `ledger_index`, only `ledger_hash`, which the client resolves. The Latest view is behind a found transaction:
/// `StaleEvidence`, not "not found" (which would read as a reorg). The
/// Finalized view reports it not yet validated.
#[test]
fn xrpl_latest_view_behind_a_found_transaction_is_stale_evidence() {
    let client = stand_in_client(stand_in_rippled(|_| {
        json!({ "status": "success", "ledger_hash": "EF".repeat(32), "validated": false,
                "tx_json": { "Account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh", "Fee": "10" },
                "meta": { "TransactionResult": "tesSUCCESS", "AffectedNodes": [] } })
    }));
    let source = client.sources()[0].clone();
    let tx = sim::tx_id(&[0x5b; 32]);
    assert_eq!(client.evidence_for_tx(&source, &tx, Commitment::Latest).unwrap_err().code, ErrorCode::StaleEvidence);
    let fin = client.evidence_for_tx(&source, &tx, Commitment::Finalized).unwrap();
    assert!(matches!(XrplAdapter.observe(&tx, &client.profile(), &fin).unwrap(), ChainObservation::Submitted { .. }), "not validated yet");
}

/// A restarted client asked about a transaction the submission store saw
/// included at ledger 100, on a server missing ledger 100: the last 16
/// ledgers alone would prove "not found" (a false reorg); once the
/// broadcaster hands over the stored inclusion (`note_inclusion`, as
/// `poll_record` does before every poll) the lookup must cover ledger 100,
/// cannot, and returns `StaleEvidence`, which `poll` propagates without
/// changing the record.
#[test]
fn xrpl_restart_with_missing_inclusion_ledger_is_stale_evidence_not_a_reorg() {
    let (url, searched) = rippled_missing_ledger_100();
    let client = stand_in_client(url);
    let source = client.sources()[0].clone();
    let tx = sim::tx_id(&[0x5a; 32]);

    // Without the stored inclusion only ledgers 105..=120 are searched, and
    // they prove absence: what used to read as a reorg.
    let ev = client.evidence_for_tx(&source, &tx, Commitment::Latest).unwrap();
    assert!(matches!(XrplAdapter.observe(&tx, &client.profile(), &ev).unwrap(), ChainObservation::Submitted { .. }));
    assert_eq!(*searched.lock().unwrap(), vec![105]);

    // With it, the search starts at ledger 100, which the server lacks.
    let included = StateReference { height: 100, hash: Bytes(vec![0xee; 32]), commitment: "current".into() };
    client.note_inclusion(&tx, &included);
    for commitment in [Commitment::Latest, Commitment::Finalized] {
        assert_eq!(client.evidence_for_tx(&source, &tx, commitment).unwrap_err().code, ErrorCode::StaleEvidence);
    }
    assert_eq!(*searched.lock().unwrap(), vec![105, 100, 100]);

    // A stored inclusion above the views (at 121, views at 120): a search
    // ending at 120 can never reach it, so it is not even attempted.
    let ahead = sim::tx_id(&[0x5c; 32]);
    client.note_inclusion(&ahead, &StateReference { height: 121, ..included });
    assert_eq!(client.evidence_for_tx(&source, &ahead, Commitment::Latest).unwrap_err().code, ErrorCode::StaleEvidence);
    assert_eq!(*searched.lock().unwrap(), vec![105, 100, 100], "no absence search below the inclusion");
    // The validated view may trail an unvalidated inclusion: it proves
    // only "not validated yet" over its own window.
    let fin = client.evidence_for_tx(&source, &ahead, Commitment::Finalized).unwrap();
    assert!(matches!(XrplAdapter.observe(&ahead, &client.profile(), &fin).unwrap(), ChainObservation::Submitted { .. }));
    assert_eq!(*searched.lock().unwrap(), vec![105, 100, 100, 105]);
}

fn testnet() -> XrplRpcClient {
    XrplRpcClient::connect(XrplRpcConfig::public(XrplNetwork::Testnet)).expect("XRPL testnet answers")
}

/// The genesis account, present on every XRPL network.
const GENESIS: &str = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh";

#[test]
#[ignore = "needs the public XRPL testnet"]
fn xrpl_testnet_live_network_binding_fees_and_account_evidence() {
    let client = testnet();
    let profile = client.profile();
    assert_eq!(profile.network_binding, network_binding_for(1));
    let genesis = oic_adapter_xrpl::address::decode_classic(GENESIS).unwrap();
    let absent = sim::account_of(&SigningKey::from_bytes(&rand::random::<[u8; 32]>()));
    let ev = client.build_evidence(&[genesis, absent], Commitment::Latest).unwrap();
    XrplAdapter.identify_network(&profile, &ev).expect("the adapter accepts the live binding");
    let ledger = get_ledger(&ev).unwrap();
    assert!(ledger.base_fee_drops > 0 && ledger.reserve_base_drops > 0, "{ledger:?}");
    assert!(ev.state.height >= u64::from(ledger.validated_ledger_index), "Latest is at or above validated");
    assert!(get_account(&ev, &genesis).unwrap().exists);
    assert!(!get_account(&ev, &absent).unwrap().exists, "an unfunded account is `exists: false`, not missing");
    let fin = client.build_evidence(&[], Commitment::Finalized).unwrap();
    assert_eq!((fin.state.height, fin.state.commitment.as_str()), (u64::from(get_ledger(&fin).unwrap().validated_ledger_index), "validated"));

    // A devnet config pointed at the testnet server is refused.
    let mut wrong = XrplRpcConfig::public(XrplNetwork::Devnet);
    wrong.url = XrplNetwork::Testnet.public_url().into();
    assert_eq!(XrplRpcClient::connect(wrong).err().expect("wrong network").code, ErrorCode::ScopeMismatch);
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

/// Retry `f` while it fails with `StaleEvidence` (a live head moved, a
/// ledger not closed yet), up to `secs`. No attempt starts after the
/// deadline; one already running is not cut short.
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
        std::thread::sleep(left.min(Duration::from_secs(3)));
        assert!(Instant::now() < deadline, "timed out after {secs}s");
    }
}

/// Sign `message` with exactly two of the three FROST providers.
fn frost_sign(signers: [&FrostEd25519Provider; 2], key_id: &KeyId, payload: &NativeSigningPayload) -> SignatureBytes {
    let session = SigningSessionId::unchecked(format!("xrpl-testnet-{}", wall().0));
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

/// Ask the testnet faucet (no captcha) to fund `account`; returns the
/// faucet's transaction hash.
fn faucet(account: &[u8; 20]) -> String {
    let body: Value = reqwest::blocking::Client::new()
        .post("https://faucet.altnet.rippletest.net/accounts")
        .json(&json!({ "destination": encode_classic(account) }))
        .timeout(Duration::from_secs(60))
        .send()
        .expect("faucet answers")
        .json()
        .expect("faucet JSON");
    body["transactionHash"].as_str().unwrap_or_else(|| panic!("faucet refused: {body}")).to_string()
}

#[test]
#[ignore = "needs the public XRPL testnet and its faucet"]
fn xrpl_testnet_live_frost_2_of_3_payment_broadcast_confirmation_deposit_detection_and_reconcile() {
    let client = Arc::new(testnet());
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
    let (address, display) = XrplAdapter.derive_address(&key.public_key).unwrap();
    let custody: [u8; 20] = address.as_slice().try_into().unwrap();
    let beneficiary = sim::account_of(&SigningKey::from_bytes(&rand::random::<[u8; 32]>()));
    let mut t = Transfer::new(
        profile.clone(),
        party(&profile, SchemeId::Ed25519Pure, key.public_key.bytes.0.clone(), address.0.clone(), display.clone()),
        asset(&profile, AssetKind::Native, 6, "XRP"),
        destination(&profile, beneficiary.to_vec(), encode_classic(&beneficiary)),
        PAY_DROPS,
        1_000,
        1,
    );
    t.party.key = key.clone();
    eprintln!("custody account {display} (https://testnet.xrpl.org/accounts/{display})");

    // Deposit detection: anchor the reconciler before the faucet pays.
    let dir = tempfile::tempdir().unwrap();
    let r = Reconciler::open(Arc::new(OperationsStore::open(dir.path().join("ops.json")).unwrap()), inst(), env(), KeyId::unchecked("reconciler"), SigningKey::from_bytes(&[44; 32])).unwrap();
    enroll_wallet(&r, &t);
    retry(60, || Ok(Some(r.start_at(client.as_ref(), BlockSource::finalized(client.as_ref()).height)?)));
    let funding = faucet(&custody);
    eprintln!("faucet deposit https://testnet.xrpl.org/transactions/{funding}");
    let deposit = retry(120, || Ok(Some(client.validated_balance(&custody)?).filter(|b| *b > 0)));
    let held = || r.holdings(&t.party.wallet.chain_wallet_id, &t.asset.asset_id, Amount::ZERO).unwrap();
    retry(120, || {
        r.sync(client.as_ref())?;
        Ok((held().settled == Amount(u128::from(deposit))).then_some(()))
    });
    let movements = r.export().unwrap().movements();
    let dep = movements.iter().find(|m| m.tx_id.as_str() == funding && m.direction == MovementDirection::Inbound).expect("faucet deposit discovered");
    assert_eq!((dep.amount_base_units, dep.mechanism, dep.acceptance), (Amount(u128::from(deposit)), DiscoveryMechanism::XrplDeliveredAmount, MovementAcceptance::Accepted));

    // Build from live evidence, verify, threshold-sign with two of three.
    let ev = client.build_evidence(&[custody, beneficiary], Commitment::Latest).unwrap();
    let clock = SimClock::new(wall());
    let candidate = XrplAdapter.build_candidate(&t.build_ctx(ev.clone(), "cand-1", wall())).unwrap();
    let op = XrplAdapter.verify_candidate(&candidate, &AuthorizationTarget::Intent(&t.intent), &t.vctx(&ev)).unwrap();
    let sig = frost_sign([&providers[0], &providers[2]], &key.key_id, &candidate.signing_payloads[0]);
    let signed = XrplAdapter.assemble_signed_transaction(&candidate, &key, &[sig]).unwrap();
    let verified = XrplAdapter.verify_signed_transaction(&signed, &candidate, &key).unwrap();

    // Issue through the authority, broadcast, and confirm to finality.
    let auth = authority(&clock);
    issue(&auth, &clock, &t, &candidate, &op.claims);
    let mut b = Broadcaster::new(auth.clone(), Arc::new(MemorySubmissionStore::new()), Arc::new(SimTime(clock.clone())));
    b.register_network(profile.clone(), Arc::new(XrplAdapter), client.clone()).unwrap();
    let fam = t.family();
    r.link_operation(signed.chain_tx_id.clone(), fam.clone()).unwrap();
    tick(&clock);
    b.submit(&fam, &candidate, &verified, &profile.chain_profile_id).unwrap();
    eprintln!("payment https://testnet.xrpl.org/transactions/{}", signed.chain_tx_id);
    retry(120, || {
        tick(&clock);
        Ok((b.poll(&fam)? == LifecycleState::FinalizedSuccess).then_some(()))
    });
    let obs = client.evidence_for_tx(&client.sources()[0], &signed.chain_tx_id, Commitment::Finalized).unwrap();
    let fee = match XrplAdapter.observe(&signed.chain_tx_id, &profile, &obs).unwrap() {
        ChainObservation::Finalized { execution_success: true, fee_paid, .. } => fee_paid.0,
        other => panic!("{other:?}"),
    };
    assert_eq!(client.validated_balance(&beneficiary).unwrap() as u128, PAY_DROPS, "the fresh account holds exactly the payment");

    // Reconcile: fee and transfer legs indexed, journal equals the ledger.
    retry(120, || {
        r.sync(client.as_ref())?;
        Ok((held().settled == Amount(u128::from(deposit) - PAY_DROPS - fee)).then_some(()))
    });
    // Reconcile at the finalized ledger the index just reached; a ledger
    // closing in between makes it stale, so sync and try again.
    let checkpoint = retry(120, || {
        r.sync(client.as_ref())?;
        Ok(Some(r.reconcile(client.as_ref(), &BTreeMap::new())?))
    });
    assert!(checkpoint.body.is_consistent(), "{:?}", checkpoint.body.balances);
    let journal = r.export().unwrap().journal;
    let count = |pred: fn(&JournalEntryKind) -> bool| journal.iter().filter(|e| pred(&e.body.kind)).count();
    assert_eq!(count(|k| matches!(k, JournalEntryKind::NetworkFee { .. })), 1);
    assert_eq!(count(|k| matches!(k, JournalEntryKind::OutgoingMovement { .. })), 1);
    assert_eq!(count(|k| matches!(k, JournalEntryKind::AcceptedReceipt { .. })), 1);
    eprintln!("deposit {deposit} drops, paid {PAY_DROPS} drops, fee {fee} drops; reconciled at ledger {}", checkpoint.body.state.height);
}
