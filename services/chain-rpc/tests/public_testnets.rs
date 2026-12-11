//! How to check the EVM and Solana clients against public test networks:
//! Ethereum Sepolia (publicnode) and Solana devnet. Every test is
//! `#[ignore]`d because it needs the internet; none needs a funded key.
//!
//! Each test checks network binding, fee and nonce evidence, finality of a
//! deep transaction, token reads (Sepolia USDC, devnet USDC mint), block
//! effects, and that the matching mainnet endpoint is refused while
//! `mainnet_enabled` is off. A funded transfer waits for the owner to fund
//! the testnet keys.
//!
//! Endpoints can be overridden with `OIC_SEPOLIA_RPC` and `OIC_DEVNET_RPC`.
//!
//! Not audited; never use with real funds.
//!
//! Verify: `cargo test -p oic-service-chain-rpc --test public_testnets -- --ignored --test-threads 1`.

mod live_retry;
use live_retry::retry_transient;

use oic_adapter_api::ChainAdapter;
use oic_adapter_evm::evidence::{nonce_key, GasEstimate, KEY_BASE_FEE, KEY_GAS_ESTIMATE, KEY_PRIORITY_FEE};
use oic_adapter_evm::EvmAdapter;
use oic_adapter_solana::address::{from_base58, TOKEN_PROGRAM_ID};
use oic_adapter_solana::evidence::{get_u64, mint_key, view_block_height, MintEvidence, KEY_BLOCKHASH_LAST_VALID_HEIGHT, KEY_BLOCK_HEIGHT};
use oic_adapter_solana::SolanaAdapter;
use oic_chain_simulator::evm::EvmGasCall;
use oic_domain_types::*;
use oic_service_broadcaster::{ChainClient, Commitment};
use oic_service_chain_rpc::evm::{EvmRpcClient, EvmRpcConfig};
use oic_service_chain_rpc::solana::{SolanaRpcClient, SolanaRpcConfig};
use oic_service_reconciler::{BlockSource, EffectKind};
use serde_json::{json, Value};

const SEPOLIA_CHAIN_ID: u64 = 11_155_111;
/// Circle's USDC on Sepolia.
const SEPOLIA_USDC: &str = "1c7d4b196cb0c7b01d743fbc6116a902379c7238";
/// Circle's USDC mint on Solana devnet.
const DEVNET_USDC: &str = "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU";
/// keccak256("Transfer(address,address,uint256)").
const TRANSFER_TOPIC: &str = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";

fn sepolia_url() -> String {
    std::env::var("OIC_SEPOLIA_RPC").unwrap_or_else(|_| "https://ethereum-sepolia-rpc.publicnode.com".into())
}

fn devnet_url() -> String {
    std::env::var("OIC_DEVNET_RPC").unwrap_or_else(|_| "https://api.devnet.solana.com".into())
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

fn sepolia() -> EvmRpcClient {
    let mut cfg = EvmRpcConfig::development(sepolia_url());
    cfg.display_name = "Ethereum Sepolia".into();
    cfg.timeout = std::time::Duration::from_secs(30);
    EvmRpcClient::connect(cfg).expect("Sepolia endpoint answers")
}

#[test]
#[ignore = "talks to public Ethereum Sepolia"]
fn evm_sepolia_live_network_binding_fees_nonce_and_gas_estimate() {
    retry_transient(|| {
        let client = sepolia();
        assert_eq!(client.chain_id(), SEPOLIA_CHAIN_ID);
        let sender: [u8; 20] = [0x11; 20];
        let call = EvmGasCall { from: sender, to: [0x22; 20], value: 0, data: Vec::new() };
        let usdc: [u8; 20] = hex::decode(SEPOLIA_USDC).unwrap().try_into().unwrap();
        let ev = client.build_evidence(&[sender], &[usdc], Some(&call), Commitment::Latest).unwrap();
        let ctx = EvmAdapter.identify_network(&client.profile(), &ev).unwrap();
        assert_eq!(ctx.network_id.as_str(), "evm-11155111");
        // EIP-1559 fee inputs come from the live chain.
        assert_eq!(ev.items[KEY_BASE_FEE].len(), 16);
        assert_eq!(ev.items[KEY_PRIORITY_FEE].len(), 16);
        assert!(u128::from_be_bytes(ev.items[KEY_BASE_FEE].as_slice().try_into().unwrap()) > 0);
        // An unused account has nonce 0 at the view.
        assert_eq!(ev.items[&nonce_key(&sender)].as_slice(), 0u64.to_be_bytes());
        // The estimate is the node's for exactly this call. A plain value
        // transfer costs at most 21000 gas (Sepolia answered 15000 on
        // 2026-12-07 after a fork lowered intrinsic gas).
        let est: GasEstimate = oic_canonical_encoding::from_canonical_bytes(ev.items[KEY_GAS_ESTIMATE].as_slice()).unwrap();
        assert_eq!((est.from.as_slice(), est.to.as_slice(), est.value), (&sender[..], &[0x22u8; 20][..], Amount(0)));
        assert!((1..=21_000).contains(&est.gas), "gas {}", est.gas);
    });
}

#[test]
#[ignore = "talks to public Ethereum Sepolia"]
fn evm_sepolia_live_confirmation_and_finality() {
    retry_transient(|| {
        let client = sepolia();
        let url = sepolia_url();
        let finalized = quantity(&rpc(&url, "eth_getBlockByNumber", json!(["finalized", false]))["number"]);
        let block = rpc(&url, "eth_getBlockByNumber", json!([format!("0x{:x}", finalized - 5), false]));
        let hash: [u8; 32] = hex::decode(block["transactions"][0].as_str().unwrap().trim_start_matches("0x")).unwrap().try_into().unwrap();
        let tx = oic_chain_simulator::evm::tx_id(&hash);
        let source = client.sources()[0].clone();
        let profile = client.profile();
        let ev = client.evidence_for_tx(&source, &tx, Commitment::Finalized).unwrap();
        assert!(matches!(EvmAdapter.observe(&tx, &profile, &ev).unwrap(), ChainObservation::Finalized { .. }));
        // At the head view the same transaction is included, never finalized.
        let ev = client.evidence_for_tx(&source, &tx, Commitment::Latest).unwrap();
        assert!(matches!(EvmAdapter.observe(&tx, &profile, &ev).unwrap(), ChainObservation::Included { .. }));
        let unknown = oic_chain_simulator::evm::tx_id(&[0x77; 32]);
        let ev = client.evidence_for_tx(&source, &unknown, Commitment::Latest).unwrap();
        assert!(matches!(EvmAdapter.observe(&unknown, &profile, &ev).unwrap(), ChainObservation::Submitted { .. }));
    });
}

#[test]
#[ignore = "talks to public Ethereum Sepolia"]
fn evm_sepolia_live_erc20_deposit_detection_and_balance() {
    retry_transient(|| {
        let client = sepolia();
        let url = sepolia_url();
        let head = quantity(&rpc(&url, "eth_blockNumber", json!([])));
        // A recent USDC Transfer log names a block, a recipient and an amount.
        let mut log = None;
        for back in [200u64, 2_000, 20_000] {
            let from = head.saturating_sub(back);
            let logs = rpc(&url, "eth_getLogs", json!([{ "address": format!("0x{SEPOLIA_USDC}"), "topics": [TRANSFER_TOPIC], "fromBlock": format!("0x{from:x}"), "toBlock": format!("0x{:x}", head - 2) }]));
            if let Some(l) = logs.as_array().unwrap().iter().rev().find(|l| l["topics"].as_array().unwrap().len() == 3 && !l["removed"].as_bool().unwrap_or(false)) {
                log = Some(l.clone());
                break;
            }
        }
        let log = log.expect("a recent Sepolia USDC transfer");
        let height = quantity(&log["blockNumber"]);
        let to = hex::decode(&log["topics"][2].as_str().unwrap()[26..]).unwrap();
        let amount = u128::from_str_radix(log["data"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
        let tx_hash = log["transactionHash"].as_str().unwrap().trim_start_matches("0x").to_string();

        let block = BlockSource::block(&client, height).unwrap();
        let usdc = AssetKind::Erc20 { contract: Bytes(hex::decode(SEPOLIA_USDC).unwrap()) };
        assert!(
            block.effects.iter().any(|e| e.tx_id.as_str().contains(&tx_hash)
                && e.kind == EffectKind::Transfer
                && e.asset == usdc
                && e.address.as_slice() == to.as_slice()
                && e.direction == oic_domain_types::MovementDirection::Inbound
                && e.amount.0 == amount),
            "no inbound USDC effect for {tx_hash} in block {height}"
        );
        let parent = BlockSource::block(&client, height - 1).unwrap();
        assert_eq!(block.parent_hash, parent.state.hash);
        // balanceOf answers at that exact block.
        BlockSource::balance(&client, &block.state, &Bytes(to), &usdc).unwrap();
    });
}

#[test]
#[ignore = "talks to public Ethereum mainnet (reads eth_chainId only)"]
fn evm_mainnet_live_endpoint_is_refused_unless_mainnet_enabled() {
    retry_transient(|| {
        let err = EvmRpcClient::connect(EvmRpcConfig::development("https://ethereum-rpc.publicnode.com")).err().unwrap();
        assert_eq!(err.code, ErrorCode::InvalidRequest, "{}", err.detail);
        assert!(err.detail.contains("chain id 1 "), "{}", err.detail);
    });
}

fn devnet() -> SolanaRpcClient {
    let mut cfg = SolanaRpcConfig::development(devnet_url());
    cfg.display_name = "Solana devnet".into();
    cfg.timeout = std::time::Duration::from_secs(30);
    SolanaRpcClient::connect(cfg).expect("devnet endpoint answers")
}

#[test]
#[ignore = "talks to public Solana devnet"]
fn solana_devnet_live_network_binding_block_height_and_spl_mint() {
    retry_transient(|| {
        let client = devnet();
        let mint = from_base58(DEVNET_USDC).unwrap();
        let ev = client.build_evidence(&[], &[mint], Commitment::Latest).unwrap();
        SolanaAdapter.identify_network(&client.profile(), &ev).unwrap();
        // devnet skips slots: the slot is far ahead of the block height, and
        // expiry must follow the block height.
        let block_height = get_u64(&ev, KEY_BLOCK_HEIGHT).unwrap();
        assert_eq!(view_block_height(&ev).unwrap(), block_height);
        assert!(ev.state.height > block_height, "slot {} vs block height {block_height}", ev.state.height);
        let last_valid = get_u64(&ev, KEY_BLOCKHASH_LAST_VALID_HEIGHT).unwrap();
        assert!(block_height <= last_valid && last_valid <= block_height + 300, "block height {block_height}, last valid {last_valid}");
        let m: MintEvidence = oic_canonical_encoding::from_canonical_bytes(ev.items[&mint_key(&mint)].as_slice()).unwrap();
        assert_eq!((m.owner_program.as_slice(), m.decimals, m.is_initialized), (&TOKEN_PROGRAM_ID[..], 6, true));
    });
}

#[test]
#[ignore = "talks to public Solana devnet"]
fn solana_devnet_live_confirmation_finality_and_fee_effects() {
    retry_transient(|| {
        let client = devnet();
        let url = devnet_url();
        let finalized = rpc(&url, "getSlot", json!([{ "commitment": "finalized" }])).as_u64().unwrap();
        // The newest produced slot at least 40 below the finalized one. Devnet
        // blocks carry version-1 transactions, so this also checks the client
        // reads them.
        let slots = rpc(&url, "getBlocks", json!([finalized - 80, finalized - 40]));
        let slot = slots.as_array().unwrap().last().unwrap().as_u64().unwrap();
        let raw = rpc(&url, "getBlock", json!([slot, { "encoding": "json", "transactionDetails": "full", "rewards": false, "maxSupportedTransactionVersion": 1 }]));
        let first = &raw["transactions"][0];
        let signature: [u8; 64] = from_base58_64(first["transaction"]["signatures"][0].as_str().unwrap());
        let fee = first["meta"]["fee"].as_u64().unwrap();
        let tx = oic_chain_simulator::solana::tx_id(&signature);

        let profile = client.profile();
        let source = client.sources()[0].clone();
        let ev = client.evidence_for_tx(&source, &tx, Commitment::Finalized).unwrap();
        assert!(matches!(SolanaAdapter.observe(&tx, &profile, &ev).unwrap(), ChainObservation::Finalized { .. }));
        let unknown = oic_chain_simulator::solana::tx_id(&[0x33; 64]);
        let ev = client.evidence_for_tx(&source, &unknown, Commitment::Latest).unwrap();
        // The node has no record: the item is absent and the adapter refuses
        // to read absence as anything, rather than reporting a state.
        assert_eq!(SolanaAdapter.observe(&unknown, &profile, &ev).unwrap_err().code, ErrorCode::StaleEvidence);

        // Block discovery charges the transaction's fee once.
        let block = BlockSource::block(&client, slot).unwrap();
        let fees: u128 = block.effects.iter().filter(|e| e.tx_id == tx && e.kind == EffectKind::Fee).map(|e| e.amount.0).sum();
        assert_eq!(fees, u128::from(fee));
    });
}

#[test]
#[ignore = "talks to public Solana mainnet-beta (reads getGenesisHash only)"]
fn solana_mainnet_live_endpoint_is_refused_unless_mainnet_enabled() {
    retry_transient(|| {
        let err = SolanaRpcClient::connect(SolanaRpcConfig::development("https://api.mainnet-beta.solana.com")).err().unwrap();
        assert_eq!(err.code, ErrorCode::InvalidRequest, "{}", err.detail);
    });
}

fn from_base58_64(s: &str) -> [u8; 64] {
    bs58::decode(s).into_vec().unwrap().try_into().unwrap()
}
