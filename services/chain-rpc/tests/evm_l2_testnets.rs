//! How to check the named EVM L2 profiles against their public testnets:
//! Base Sepolia, OP Sepolia, Arbitrum Sepolia, Polygon Amoy, HyperEVM
//! testnet and Monad testnet. Every test is `#[ignore]`d because it needs
//! the internet; none needs a funded key.
//!
//! For each chain the macro below generates six tests, named for the
//! feature and the chain:
//! - `network_binding_<chain>`: `EvmRpcConfig::named` connects, binds the
//!   pinned genesis hash (even where the public node refuses block 0) and
//!   the adapter accepts the evidence for the profile.
//! - `fee_estimation_<chain>`: base fee, priority fee and the node's gas
//!   estimate come from the live chain; OP Stack chains also carry
//!   `l1_fee_params` and Arbitrum does not need them.
//! - `confirmation_finality_<chain>`: a transaction in a finalized block is
//!   `Finalized`, and on OP Stack and Arbitrum `l2_settlement` reports
//!   `FinalizedOnL1`.
//! - `block_effects_<chain>`: the reconciler's `block()` reads a recent
//!   finalized block, including L2 system transactions (OP Stack deposits,
//!   Arbitrum internal transactions), and links it to its parent.
//! - `wrong_endpoint_refused_<chain>`: the chain's named config pointed at
//!   another testnet's endpoint fails with `ScopeMismatch`.
//! - `mainnet_refused_<chain>`: the matching mainnet endpoint is refused
//!   while `mainnet_enabled` is off.
//!
//! Endpoints can be overridden with `OIC_<CHAIN>_RPC`, for example
//! `OIC_BASE_SEPOLIA_RPC`. `block()` needs `eth_getBlockReceipts`, which
//! sepolia.optimism.io refuses (HTTP 403), so OP Sepolia defaults to
//! publicnode. A funded transfer waits for the owner to fund
//! the testnet keys.
//!
//! Not audited; never use with real funds.
//!
//! Verify: `cargo test -p oic-service-chain-rpc --test evm_l2_testnets -- --ignored --test-threads 1`.

use oic_adapter_api::ChainAdapter;
use oic_adapter_evm::evidence::{GasEstimate, KEY_BASE_FEE, KEY_GAS_ESTIMATE, KEY_L1_FEE_PARAMS, KEY_PRIORITY_FEE};
use oic_adapter_evm::{l2_settlement, network_binding_from_profile, EvmAdapter, EvmFeeModel, L2Settlement};
use oic_chain_simulator::evm::EvmGasCall;
use oic_domain_types::*;
use oic_service_broadcaster::{ChainClient, Commitment};
use oic_service_chain_rpc::evm::{evm_chain, EvmRpcClient, EvmRpcConfig};
use oic_service_reconciler::BlockSource;
use serde_json::{json, Value};

fn url(var: &str, default: &str) -> String {
    std::env::var(var).unwrap_or_else(|_| default.into())
}

fn rpc(url: &str, method: &str, params: Value) -> Value {
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
    let v: Value = reqwest::blocking::Client::new().post(url).json(&body).send().unwrap().json().unwrap();
    assert!(v.get("error").is_none_or(Value::is_null), "{method}: {v}");
    v["result"].clone()
}

fn quantity(v: &Value) -> u64 {
    u64::from_str_radix(v.as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
}

fn connect(chain_id: u64, url: &str) -> EvmRpcClient {
    let mut cfg = EvmRpcConfig::named(chain_id, url).unwrap();
    cfg.timeout = std::time::Duration::from_secs(30);
    EvmRpcClient::connect(cfg).expect("testnet endpoint answers")
}

fn network_binding(chain_id: u64, url: &str) {
    let client = connect(chain_id, url);
    let chain = evm_chain(chain_id).unwrap();
    assert_eq!(client.chain_id(), chain_id);
    assert_eq!(client.genesis_hash(), chain.anchors[0].1);
    let binding = network_binding_from_profile(&client.profile()).unwrap();
    assert_eq!((binding.chain_id, binding.genesis_hash.0, binding.fee_model), (chain_id, chain.anchors[0].1, chain.fee_model));
    let ev = client.build_evidence(&[], &[], None, Commitment::Latest).unwrap();
    let ctx = EvmAdapter.identify_network(&client.profile(), &ev).unwrap();
    assert_eq!(ctx.network_id.as_str(), format!("evm-{chain_id}"));
}

fn fee_estimation(chain_id: u64, url: &str) {
    let client = connect(chain_id, url);
    let sender: [u8; 20] = [0x11; 20];
    let call = EvmGasCall { from: sender, to: [0x22; 20], value: 0, data: Vec::new() };
    let ev = client.build_evidence(&[sender], &[], Some(&call), Commitment::Latest).unwrap();
    EvmAdapter.identify_network(&client.profile(), &ev).unwrap();
    let base = u128::from_be_bytes(ev.items[KEY_BASE_FEE].as_slice().try_into().unwrap());
    let priority = u128::from_be_bytes(ev.items[KEY_PRIORITY_FEE].as_slice().try_into().unwrap());
    let est: GasEstimate = oic_canonical_encoding::from_canonical_bytes(ev.items[KEY_GAS_ESTIMATE].as_slice()).unwrap();
    assert!(base > 0, "base fee {base}");
    // Arbitrum's estimate includes its L1 component. This zero-value call
    // costs 21000 before EIP-2780 and 15000 after it (Sepolia since
    // 2026-10-06); 12000 is EIP-2780's TX_BASE_COST, so nothing lower is
    // a real estimate on any fork.
    assert!(est.gas >= 12_000 && est.gas < 1_000_000, "gas {}", est.gas);
    let fee_model = evm_chain(chain_id).unwrap().fee_model;
    assert_eq!(ev.items.contains_key(KEY_L1_FEE_PARAMS), fee_model == EvmFeeModel::OpStack);
    eprintln!("chain {chain_id}: base fee {base} wei, priority fee {priority} wei, transfer gas {}", est.gas);
}

/// The hash of a user transaction (the last in its block, past any L2
/// system transaction) in a finalized block at least 5 blocks deep.
fn finalized_tx(url: &str) -> [u8; 32] {
    let finalized = quantity(&rpc(url, "eth_getBlockByNumber", json!(["finalized", false]))["number"]);
    for height in (finalized.saturating_sub(200)..finalized.saturating_sub(5)).rev() {
        let block = rpc(url, "eth_getBlockByNumber", json!([format!("0x{height:x}"), false]));
        if let Some(last) = block["transactions"].as_array().and_then(|t| t.last()) {
            return hex::decode(last.as_str().unwrap().trim_start_matches("0x")).unwrap().try_into().unwrap();
        }
    }
    panic!("no transaction in the 200 blocks below finalized");
}

fn confirmation_finality(chain_id: u64, url: &str) {
    let client = connect(chain_id, url);
    let hash = finalized_tx(url);
    let tx = oic_chain_simulator::evm::tx_id(&hash);
    let source = client.sources()[0].clone();
    let profile = client.profile();
    let ev = client.evidence_for_tx(&source, &tx, Commitment::Finalized).unwrap();
    assert!(matches!(EvmAdapter.observe(&tx, &profile, &ev).unwrap(), ChainObservation::Finalized { .. }));
    let settlement = l2_settlement(&profile, &hash, &ev).unwrap();
    let expected = match evm_chain(chain_id).unwrap().fee_model {
        EvmFeeModel::L1 => L2Settlement::NotApplicable,
        EvmFeeModel::OpStack | EvmFeeModel::Arbitrum => L2Settlement::FinalizedOnL1,
    };
    assert_eq!(settlement, expected);
    let unknown = oic_chain_simulator::evm::tx_id(&[0x77; 32]);
    let ev = client.evidence_for_tx(&source, &unknown, Commitment::Latest).unwrap();
    assert!(matches!(EvmAdapter.observe(&unknown, &profile, &ev).unwrap(), ChainObservation::Submitted { .. }));
}

fn block_effects(chain_id: u64, url: &str) {
    let client = connect(chain_id, url);
    let height = BlockSource::finalized(&client).height - 2;
    let block = BlockSource::block(&client, height).unwrap();
    let parent = BlockSource::block(&client, height - 1).unwrap();
    assert_eq!(block.parent_hash, parent.state.hash);
    assert_eq!(block.state.height, height);
}

/// A named config pointed at another network's endpoint is refused.
fn wrong_endpoint_refused(chain_id: u64, other_url: &str) {
    let err = EvmRpcClient::connect(EvmRpcConfig::named(chain_id, other_url).unwrap()).err().expect("another network is refused");
    assert_eq!(err.code, ErrorCode::ScopeMismatch, "{}", err.detail);
}

fn mainnet_refused(chain_id: u64, url: &str) {
    let err = EvmRpcClient::connect(EvmRpcConfig::named(chain_id, url).unwrap()).err().expect("mainnet is refused");
    assert_eq!(err.code, ErrorCode::InvalidRequest, "{}", err.detail);
    assert!(err.detail.contains("mainnet_enabled"), "{}", err.detail);
}

/// Runs one live check up to three times, 5 s apart, when it fails on a
/// public-RPC hiccup: a rate limit (HTTP 429), a pruned or lagging node
/// (StaleEvidence), or a load-balanced node that has not seen a height
/// another node just reported. Any other failure fails at once, so a real
/// assertion still fails on the first try.
///
/// Verify: `cargo test -p oic-service-chain-rpc --test evm_l2_testnets -- --ignored --test-threads 2`.
fn retry_transient(check: impl Fn() + std::panic::RefUnwindSafe) {
    const TRANSIENT: [&str; 5] = ["StaleEvidence", "HTTP 429", "invalid block height", "rate limit", "Too Many Requests"];
    for attempt in 1..=3 {
        let Err(panic) = std::panic::catch_unwind(&check) else { return };
        let message = panic.downcast_ref::<String>().cloned().or_else(|| panic.downcast_ref::<&str>().map(|s| s.to_string())).unwrap_or_default();
        if attempt == 3 || !TRANSIENT.iter().any(|t| message.contains(t)) {
            std::panic::resume_unwind(panic);
        }
        eprintln!("transient public-RPC failure (attempt {attempt} of 3), retrying in 5 s: {message}");
        std::thread::sleep(std::time::Duration::from_secs(5));
    }
}

macro_rules! chain_tests {
    ($chain:ident, $var:literal, $id:expr, $url:literal, $mainnet_id:expr, $mainnet_url:literal) => {
        mod $chain {
            fn url() -> String {
                super::url($var, $url)
            }

            #[test]
            #[ignore = "talks to a public testnet"]
            fn network_binding() {
                super::retry_transient(|| super::network_binding($id, &url()));
            }

            #[test]
            #[ignore = "talks to a public testnet"]
            fn fee_estimation() {
                super::retry_transient(|| super::fee_estimation($id, &url()));
            }

            #[test]
            #[ignore = "talks to a public testnet"]
            fn confirmation_finality() {
                super::retry_transient(|| super::confirmation_finality($id, &url()));
            }

            #[test]
            #[ignore = "talks to a public testnet"]
            fn block_effects() {
                super::retry_transient(|| super::block_effects($id, &url()));
            }

            #[test]
            #[ignore = "talks to a public testnet"]
            fn wrong_endpoint_refused() {
                // Base Sepolia's endpoint for every other chain; OP Sepolia's for Base Sepolia.
                let other = if $id == 84_532 { "https://optimism-sepolia-rpc.publicnode.com" } else { "https://sepolia.base.org" };
                super::retry_transient(|| super::wrong_endpoint_refused($id, other));
            }

            #[test]
            #[ignore = "reads the chain id of a public mainnet endpoint"]
            fn mainnet_refused() {
                super::retry_transient(|| super::mainnet_refused($mainnet_id, $mainnet_url));
            }
        }
    };
}

chain_tests!(base_sepolia, "OIC_BASE_SEPOLIA_RPC", 84_532, "https://sepolia.base.org", 8_453, "https://mainnet.base.org");
chain_tests!(op_sepolia, "OIC_OP_SEPOLIA_RPC", 11_155_420, "https://optimism-sepolia-rpc.publicnode.com", 10, "https://mainnet.optimism.io");
chain_tests!(arbitrum_sepolia, "OIC_ARBITRUM_SEPOLIA_RPC", 421_614, "https://sepolia-rollup.arbitrum.io/rpc", 42_161, "https://arb1.arbitrum.io/rpc");
chain_tests!(polygon_amoy, "OIC_POLYGON_AMOY_RPC", 80_002, "https://polygon-amoy-bor-rpc.publicnode.com", 137, "https://polygon-bor-rpc.publicnode.com");
chain_tests!(hyperevm_testnet, "OIC_HYPEREVM_TESTNET_RPC", 998, "https://rpc.hyperliquid-testnet.xyz/evm", 999, "https://rpc.hyperliquid.xyz/evm");
chain_tests!(monad_testnet, "OIC_MONAD_TESTNET_RPC", 10_143, "https://rpc-testnet.monadinfra.com", 143, "https://rpc.monad.xyz");
