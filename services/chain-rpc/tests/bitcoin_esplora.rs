//! How to check the Bitcoin Esplora client: the offline tests run by
//! default; the `#[ignore]`d tests talk to public signet and testnet4
//! through mempool.space and need the internet.
//!
//! Offline: block effects equal the simulator source's for the same
//! transactions, and mainnet is refused before any request unless
//! `mainnet_enabled` is set.
//!
//! Live (no funds needed): network binding and fee rate; an endpoint of
//! another network is refused; a deep transaction is `Finalized`, a fresh
//! one `Included`, an unknown one `Submitted`; a funded P2WPKH script's
//! unspent outputs, balance and deposit effects agree; a transaction
//! spending a missing output is rejected by the node as `ResourceConflict`.
//! A funded transfer waits for the owner to fund a signet key.
//!
//! Not audited; never use with real funds.
//!
//! Verify: `cargo test -p oic-service-chain-rpc --test bitcoin_esplora -- --include-ignored --test-threads 1`.

use k256::ecdsa::SigningKey;
use oic_adapter_api::{ChainAdapter, SignedTransaction};
use oic_adapter_bitcoin::evidence::{all_utxos, KEY_FEE_RATE};
use oic_adapter_bitcoin::tx::{OutPoint, Transaction, TxIn, TxOut, SEQUENCE_RBF};
use oic_adapter_bitcoin::BitcoinAdapter;
use oic_chain_simulator::{bitcoin as sim, SimClock};
use oic_domain_types::*;
use oic_service_broadcaster::{ChainClient, Commitment};
use oic_service_chain_rpc::bitcoin::{block_effects, coinbase_spendable, BitcoinNetwork, BitcoinRpcClient, BitcoinRpcConfig, EsploraTx, COINBASE_MATURITY};
use oic_service_reconciler::{BitcoinBlocks, BlockSource};
use serde_json::Value;
use std::sync::Arc;

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32].into()).unwrap()
}

#[test]
fn bitcoin_esplora_block_effects_match_the_simulator_source() {
    let chain = Arc::new(sim::BitcoinSimulator::new(sim::BitcoinSimConfig::with_seed([9; 32]), SimClock::default()).unwrap());
    let sk = key(0x31);
    let wallet = sim::script_of(&sk);
    let external = sim::script_of(&key(0x32));
    chain.fund(&wallet, 400_000).unwrap();
    chain.mine().unwrap();
    // A spend with change back to the wallet, mined in its own block next to a fresh deposit.
    let (outpoint, prev) = chain.utxos(&wallet).into_iter().next().unwrap();
    let mut tx = Transaction {
        version: 2,
        inputs: vec![TxIn { prevout: outpoint, script_sig: vec![], sequence: SEQUENCE_RBF, witness: vec![] }],
        outputs: vec![
            TxOut { value: 150_000, script_pubkey: external.clone() },
            TxOut { value: prev.value - 150_000 - 900, script_pubkey: wallet.clone() },
        ],
        lock_time: 0,
    };
    sim::sign_p2wpkh(&sk, &mut tx, &[prev.value]).unwrap();
    chain.submit(&tx.encode()).unwrap();
    chain.fund(&external, 30_000).unwrap();
    let block = chain.mine().unwrap();

    // The same block as Esplora would report it.
    let reported: Vec<EsploraTx> = block
        .transactions
        .iter()
        .map(|t| EsploraTx {
            txid: t.txid,
            spent: t.spent.iter().map(|(_, o)| (o.script_pubkey.clone(), o.value)).collect(),
            outputs: t.tx.outputs.iter().map(|o| (o.script_pubkey.clone(), o.value)).collect(),
            fee: t.fee,
        })
        .collect();
    let ours = block_effects(&reported).unwrap();
    let simulator = BitcoinBlocks(chain.clone()).block(block.height).unwrap().effects;
    assert_eq!(ours, simulator);
    // Change nets out: the wallet shows a fee leg and one outbound leg, never a receipt.
    let wallet_legs: Vec<_> = ours.iter().filter(|e| e.address.as_slice() == wallet.as_slice()).map(|e| (e.direction, e.amount.0)).collect();
    assert_eq!(wallet_legs, vec![(MovementDirection::Outbound, 900), (MovementDirection::Outbound, 150_000)]);
}

#[test]
fn bitcoin_coinbase_outputs_are_spendable_only_at_maturity() {
    assert!(!coinbase_spendable(0));
    assert!(!coinbase_spendable(COINBASE_MATURITY - 1));
    assert!(coinbase_spendable(COINBASE_MATURITY));
}

#[test]
fn bitcoin_mainnet_is_refused_unless_mainnet_enabled() {
    // Port 9 (discard) is closed: had the switch not refused first, connect
    // would fail with StaleEvidence instead.
    let mut cfg = BitcoinRpcConfig::public(BitcoinNetwork::Mainnet);
    cfg.url = "http://127.0.0.1:9".into();
    let err = BitcoinRpcClient::connect(cfg).err().unwrap();
    assert_eq!(err.code, ErrorCode::InvalidRequest, "{}", err.detail);
    assert!(err.detail.contains("mainnet_enabled"), "{}", err.detail);

    let mut cfg = BitcoinRpcConfig::public(BitcoinNetwork::Mainnet);
    cfg.url = "http://127.0.0.1:9".into();
    cfg.mainnet_enabled = true;
    assert_eq!(BitcoinRpcClient::connect(cfg).err().unwrap().code, ErrorCode::StaleEvidence);
}

fn live(network: BitcoinNetwork) -> BitcoinRpcClient {
    BitcoinRpcClient::connect(BitcoinRpcConfig::public(network)).expect("public Esplora endpoint answers")
}

/// A test-side Esplora read. The tip moves and public endpoints rate-limit,
/// so a non-success answer is retried a few times before the test fails.
fn esplora(network: BitcoinNetwork, path: &str) -> Value {
    let url = format!("{}{path}", network.public_url());
    let mut last = String::new();
    for _ in 0..5 {
        let response = reqwest::blocking::get(&url).unwrap();
        let ok = response.status().is_success();
        let body = response.text().unwrap();
        if ok {
            return serde_json::from_str(&body).unwrap_or(Value::String(body));
        }
        last = body;
        std::thread::sleep(std::time::Duration::from_secs(2));
    }
    panic!("GET {url} kept failing: {last}");
}

/// A confirmed transaction about `depth` blocks below the tip, with its
/// block height and hash (display order).
fn tx_at_depth(network: BitcoinNetwork, client: &BitcoinRpcClient, depth: u64) -> (ChainTxId, u64, String) {
    let height = ChainClient::head(client).height - depth;
    let hash = esplora(network, &format!("/block-height/{height}"));
    let hash = hash.as_str().unwrap_or_else(|| panic!("block-height answered {hash}")).to_string();
    let ids = esplora(network, &format!("/block/{hash}/txids"));
    (ChainTxId::unchecked(ids[0].as_str().unwrap_or_else(|| panic!("txids answered {ids}"))), height, hash)
}

fn check_finality(network: BitcoinNetwork) {
    let client = live(network);
    let profile = client.profile();
    let source = client.sources()[0].clone();
    let observe = |tx: &ChainTxId, c: Commitment| {
        let ev = client.evidence_for_tx(&source, tx, c).unwrap();
        BitcoinAdapter.observe(tx, &profile, &ev).unwrap()
    };
    let (deep, _, _) = tx_at_depth(network, &client, 20);
    assert!(matches!(observe(&deep, Commitment::Latest), ChainObservation::Finalized { .. }));
    assert!(matches!(observe(&deep, Commitment::Finalized), ChainObservation::Finalized { .. }));
    // Two blocks deep: included, not yet final. testnet4 reorganises its
    // tip often; if that block was replaced meanwhile, the client must say
    // not included, and the chain must show a different block there.
    let (fresh, height, hash) = tx_at_depth(network, &client, 2);
    match observe(&fresh, Commitment::Latest) {
        ChainObservation::Included { state, .. } => assert_eq!(state.height, height),
        ChainObservation::Submitted { .. } => {
            let now = esplora(network, &format!("/block-height/{height}"));
            assert_ne!(now.as_str(), Some(hash.as_str()), "block {hash} is still canonical but its transaction was reported not included");
        }
        other => panic!("a transaction two blocks deep should be Included, got {other:?}"),
    }
    let unknown = ChainTxId::unchecked("11".repeat(32));
    assert!(matches!(observe(&unknown, Commitment::Latest), ChainObservation::Submitted { .. }));
}

#[test]
#[ignore = "talks to public Bitcoin signet"]
fn bitcoin_signet_live_profile_fee_and_network_binding() {
    let client = live(BitcoinNetwork::Signet);
    let ev = client.build_evidence(&[], Commitment::Latest).unwrap();
    let ctx = BitcoinAdapter.identify_network(&client.profile(), &ev).unwrap();
    assert_eq!(ctx.network_id.as_str(), "bitcoin-signet");
    // Signet and testnet4 profiles must not collide in one broadcaster.
    assert_eq!(client.profile().chain_profile_id.as_str(), "bitcoin-esplora-signet-v1");
    assert_ne!(BitcoinNetwork::Signet.chain_profile_id(), BitcoinNetwork::Testnet4.chain_profile_id());
    let rate = u64::from_be_bytes(ev.items[KEY_FEE_RATE].as_slice().try_into().unwrap());
    assert!((1..=100_000).contains(&rate), "fee rate {rate} sat/vB");
    // Head first: a block found between the reads can only raise the finality view.
    let head = ChainClient::head(&client).height;
    let lag = head - ChainClient::finalized(&client).height;
    assert!((4..=5).contains(&lag), "finality view should sit finality_depth - 1 = 5 blocks behind the head, lag {lag}");
}

#[test]
#[ignore = "talks to public Bitcoin signet and testnet4"]
fn bitcoin_signet_live_endpoint_of_another_network_is_refused() {
    let mut cfg = BitcoinRpcConfig::public(BitcoinNetwork::Signet);
    cfg.url = BitcoinNetwork::Testnet4.public_url().into();
    let err = BitcoinRpcClient::connect(cfg).err().unwrap();
    assert_eq!(err.code, ErrorCode::ScopeMismatch, "{}", err.detail);
}

#[test]
#[ignore = "talks to public Bitcoin signet"]
fn bitcoin_signet_live_confirmation_and_finality() {
    check_finality(BitcoinNetwork::Signet);
}

#[test]
#[ignore = "talks to public Bitcoin testnet4"]
fn bitcoin_testnet4_live_confirmation_and_finality() {
    check_finality(BitcoinNetwork::Testnet4);
}

#[test]
#[ignore = "talks to public Bitcoin signet"]
fn bitcoin_signet_live_deposit_detection_utxos_and_balance() {
    let network = BitcoinNetwork::Signet;
    let client = live(network);
    let tip = ChainClient::head(&client).height;
    // Find a P2WPKH output a few blocks deep whose script has a short history and still holds coins.
    let mut found = None;
    'search: for depth in 3..12 {
        let hash = esplora(network, &format!("/block-height/{}", tip - depth));
        let txs = esplora(network, &format!("/block/{}/txs", hash.as_str().unwrap()));
        for tx in txs.as_array().unwrap() {
            // A fresh coinbase is not spendable yet, so build evidence rightly leaves it out.
            if tx["vin"][0]["is_coinbase"].as_bool() == Some(true) {
                continue;
            }
            for out in tx["vout"].as_array().unwrap() {
                if out["scriptpubkey_type"] != "v0_p2wpkh" {
                    continue;
                }
                let address = out["scriptpubkey_address"].as_str().unwrap();
                let stats = esplora(network, &format!("/address/{address}"));
                let count = stats["chain_stats"]["tx_count"].as_u64().unwrap();
                let funded = stats["chain_stats"]["funded_txo_sum"].as_u64().unwrap() > stats["chain_stats"]["spent_txo_sum"].as_u64().unwrap();
                // A deposit, not change: the script must not also pay into this transaction.
                let spends_too = tx["vin"].as_array().unwrap().iter().any(|i| i["prevout"]["scriptpubkey"] == out["scriptpubkey"]);
                if count <= 40 && funded && !spends_too {
                    found = Some((hex::decode(out["scriptpubkey"].as_str().unwrap()).unwrap(), tip - depth, tx["txid"].as_str().unwrap().to_string()));
                    break 'search;
                }
            }
        }
    }
    let (script, height, txid) = found.expect("a funded P2WPKH script on recent signet blocks");

    // Deposit detection: the block that paid the script has an inbound effect for it.
    let block = BlockSource::block(&client, height).unwrap();
    let parent = BlockSource::block(&client, height - 1).unwrap();
    assert_eq!(block.parent_hash, parent.state.hash);
    assert!(block
        .effects
        .iter()
        .any(|e| e.tx_id.as_str() == txid && e.address.as_slice() == script.as_slice() && e.direction == MovementDirection::Inbound));

    // UTXO evidence at the view never exceeds the balance at the same block.
    let ev = client.build_evidence(std::slice::from_ref(&script), Commitment::Latest).unwrap();
    let utxos = all_utxos(&ev).unwrap();
    assert!(!utxos.is_empty());
    for (_, u) in &utxos {
        assert_eq!(u.script_pubkey.as_slice(), script.as_slice());
        assert_eq!(u.confirmations, ev.state.height - u.height + 1);
    }
    let sum: u128 = utxos.iter().map(|(_, u)| u128::from(u.value)).sum();
    let balance = BlockSource::balance(&client, &ev.state, &Bytes(script.clone()), &AssetKind::Native).unwrap();
    assert!(balance.0 >= sum && sum > 0, "balance {} vs utxo sum {sum}", balance.0);
}

#[test]
#[ignore = "talks to public Bitcoin signet"]
fn bitcoin_signet_live_broadcast_of_a_spend_of_a_missing_output_is_a_conflict() {
    let client = live(BitcoinNetwork::Signet);
    let sk = key(0x41);
    let mut tx = Transaction {
        version: 2,
        inputs: vec![TxIn { prevout: OutPoint { txid: [0x5a; 32], vout: 0 }, script_sig: vec![], sequence: SEQUENCE_RBF, witness: vec![] }],
        outputs: vec![TxOut { value: 10_000, script_pubkey: sim::script_of(&sk) }],
        lock_time: 0,
    };
    sim::sign_p2wpkh(&sk, &mut tx, &[20_000]).unwrap();
    let signed = SignedTransaction {
        candidate_id: CandidateId::unchecked("btc-missing-input"),
        candidate_revision: 1,
        signed_bytes: Bytes(tx.encode()),
        chain_tx_id: sim::tx_id(&tx.txid()),
    };
    let err = client.submit(&signed).err().unwrap();
    assert_eq!(err.code, ErrorCode::ResourceConflict, "{}", err.detail);
}
