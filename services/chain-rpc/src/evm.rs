//! EVM JSON-RPC chain client for live development networks (anvil, reth, geth).
//!
//! Implements the broadcaster's [`ChainClient`] and the reconciler's
//! [`BlockSource`] against the standard `eth_*` API, assembling exactly the
//! [`EvidenceBundle`] items the EVM adapter documents in
//! `oic_adapter_evm::evidence`. Transaction ids reuse the simulator's format
//! so movements from both sources deduplicate identically.
//!
//! Trust: one endpoint is one evidence source, enrolled in [`EvmRpcClient::profile`]
//! with the key of `evidence_seed`, and every bundle carries its
//! attestation (`crate::evidence_key`). The default trust level is
//! [`EvidenceTrustLevel::SingleProvider`]; an operator running their own
//! validating node can declare [`EvidenceTrustLevel::ValidatingNode`],
//! which enrolls the source as a validating node. The enrollment, which
//! the profile hash commits to, is what the adapters accept; a bundle's
//! own label is checked against it (RFC 0001 §12.3).

use crate::jsonrpc::{data_bytes, data_fixed, quantity_u128, quantity_u64, to_hex, to_quantity, Endpoint};
use oic_adapter_api::{ChainProfile, SignedTransaction};
use oic_adapter_evm::address::{keccak256, Address};
use oic_adapter_evm::evidence::{
    code_key, nonce_key, signed_tx_key, storage_key, tx_key, code_bytes_key, loupe_key, loupe_probe, call_probe, probe_result, ProbeOutcome, ALLOWANCE_READ_GAS, ALLOWANCE_READ_MAX_OUT, AllowanceEntry, AllowanceInventory, PERMIT2_ADDRESS, GasEstimate, L1FeeParams, L2SafetyHeads, parse_approval_log, TxObservation, KEY_L2_SAFETY_HEADS, PROXY_SLOTS, KEY_BASE_FEE, KEY_CHAIN_ID, KEY_GAS_ESTIMATE, KEY_GENESIS_HASH, KEY_L1_FEE_PARAMS, KEY_PRIORITY_FEE,
};
use oic_adapter_evm::tx::{tx_hash, EvmTx};
use oic_adapter_evm::{gas_limit_for_estimate, network_binding, recover_address, EvmFeeModel, ADAPTER_ID, VERSION_TYPE2};
use oic_chain_simulator::evm::{parse_tx_id, tx_id, transfer_topic0, EvmGasCall, FINALITY_COMMITMENT, LATEST_COMMITMENT};
use oic_chain_simulator::EVIDENCE_MAX_STALENESS_SECONDS;
use oic_domain_types::*;
use oic_service_broadcaster::{ChainClient, Commitment, PossiblyIssued};
use oic_service_reconciler::{BlockSource, ChainEffect, EffectKind, IndexedBlock};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Chain profile id for a live EVM endpoint.
pub const CHAIN_PROFILE_ID: &str = "evm-rpc-v1";
/// Version string recorded in produced evidence bundles.
pub const VERIFIER_VERSION: &str = concat!("oic-chain-rpc/", env!("CARGO_PKG_VERSION"));
/// How many recent blocks to scan for the transaction that consumed a nonce.
const NONCE_SCAN_WINDOW: u64 = 64;
/// OP Stack `GasPriceOracle` predeploy, which prices the L1 data fee.
const OP_GAS_PRICE_ORACLE: Address = [
    0x42, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0f,
];

/// A public EVM network with pinned identity: the blocks `connect` checks
/// the node against, and the fee model the network charges.
///
/// How to use it: call [`EvmRpcConfig::named`] with the chain id and an
/// endpoint URL. `connect` then refuses a node that serves none of
/// `anchors`, a node whose block at an anchor height has a different hash,
/// and a configured `fee_model` other than this one.
pub struct EvmChain {
    /// EIP-155 chain id.
    pub chain_id: u64,
    /// Display name recorded in the profile.
    pub name: &'static str,
    /// Fee model the network charges; `connect` refuses any other.
    pub fee_model: EvmFeeModel,
    /// `(height, block hash)` pairs, each confirmed from at least two
    /// independent providers except where the table notes otherwise. The
    /// first entry's hash is bound into the profile as `genesis_hash`: block
    /// 0 for every chain except HyperEVM testnet, where no public node
    /// serves blocks below about 20,000,000.
    pub anchors: &'static [(u64, [u8; 32])],
}

/// Decode a 64-digit hex block hash at compile time.
const fn h32(s: &str) -> [u8; 32] {
    const fn d(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => panic!("lowercase hex only"),
        }
    }
    let b = s.as_bytes();
    assert!(b.len() == 64, "block hash must be 64 hex digits");
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 64 {
        out[i / 2] = (d(b[i]) << 4) | d(b[i + 1]);
        i += 2;
    }
    out
}

/// Named EVM networks, testnets and mainnets. Mainnets still need
/// `mainnet_enabled`, which nothing in this repository sets.
///
/// Hashes were read on 2026-12-07 unless an entry says otherwise, and agree across the providers listed
/// in the comment on each entry. Pruned public nodes refuse old blocks
/// (Ethereum mainnet and Base Sepolia public nodes start at blocks
/// 15,500,000 and 55,000,000; HyperEVM's own RPC refuses block 0), so each
/// chain also pins a later checkpoint those nodes serve.
///
/// Verify: `cargo test -p oic-service-chain-rpc --test evm_l2_testnets -- --include-ignored --test-threads 1`.
pub const EVM_CHAINS: &[EvmChain] = &[
    // drpc, tenderly; publicnode serves the checkpoint.
    EvmChain { chain_id: 11_155_111, name: "Ethereum Sepolia", fee_model: EvmFeeModel::L1, anchors: &[
        (0, h32("25a5cc106eea7138acab33231d7160d69cb777ee0c2c553fcddf5138993e6dd9")),
        (9_000_000, h32("aba1149231ddd05aa12d2e9da610bd161de30f9f34085a8e3477010d4830a9db")),
    ] },
    // drpc; publicnode and drpc for the checkpoint.
    EvmChain { chain_id: 1, name: "Ethereum", fee_model: EvmFeeModel::L1, anchors: &[
        (0, h32("d4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3")),
        (16_000_000, h32("3dc4ef568ae2635db1419c5fec55c4a9322c05302ae527cd40bff380c1d465dd")),
    ] },
    // tenderly for block 0; tenderly and drpc for 55,000,000; sepolia.base.org, publicnode and tenderly for 70,000,000 (those two prune below 56,500,000 since Dec 2026).
    EvmChain { chain_id: 84_532, name: "Base Sepolia", fee_model: EvmFeeModel::OpStack, anchors: &[
        (0, h32("0dcc9e089e30b90ddfc55be9a37dd15bc551aeee999d2e2b51414c54eaf934e4")),
        (55_000_000, h32("c870854f64a1250482724626ebb8e096857593c9ff8f156ce944be1741a5ad21")),
        (70_000_000, h32("974a88ac84233afa97337eab8f109d7a58afe922c8bd075181b0ef35383991dc")),
    ] },
    // mainnet.base.org, drpc, tenderly.
    EvmChain { chain_id: 8_453, name: "Base", fee_model: EvmFeeModel::OpStack, anchors: &[
        (0, h32("f712aa9241cc24369b143cf6dce85f0902a9731e70d66818a3a5845b296c73dd")),
        (30_000_000, h32("4153b494cd159df8d742381b13f0523d6f5620151b025cb62fcb2f4e5f898697")),
    ] },
    // sepolia-rollup.arbitrum.io, publicnode, drpc.
    EvmChain { chain_id: 421_614, name: "Arbitrum Sepolia", fee_model: EvmFeeModel::Arbitrum, anchors: &[
        (0, h32("77194da4010e549a7028a9c3c51c3e277823be6ac7d138d0bb8a70197b5c004c")),
        (100_000_000, h32("53680bb969ba025d4893e32f30423e42611664c16f43315140b351f3f8cd52de")),
    ] },
    // arb1.arbitrum.io, publicnode, drpc.
    EvmChain { chain_id: 42_161, name: "Arbitrum One", fee_model: EvmFeeModel::Arbitrum, anchors: &[
        (0, h32("7ee576b35482195fc49205cec9af72ce14f003b9ae69f6ba0faef4514be8b442")),
        (300_000_000, h32("cd596eb42e1004bed0f83993ef42849a4f065b84940241a65416f47a61f5a5b3")),
    ] },
    // sepolia.optimism.io, publicnode, drpc.
    EvmChain { chain_id: 11_155_420, name: "OP Sepolia", fee_model: EvmFeeModel::OpStack, anchors: &[
        (0, h32("102de6ffb001480cc9b8b548fd05c34cd4f46ae4aa91759393db90ea0409887d")),
        (20_000_000, h32("2c9e89ab1c016ba83916d8c723cfea9915a0dac1ef580a42e00c62d54e3a3af5")),
    ] },
    // mainnet.optimism.io, publicnode, drpc.
    EvmChain { chain_id: 10, name: "OP Mainnet", fee_model: EvmFeeModel::OpStack, anchors: &[
        (0, h32("7ca38a1916c42007829c55e69d3e9a73265554b586a499015373241b8a3fa48b")),
        (120_000_000, h32("cad6bf99757384f6f16fac0974aa234bb9bc866d8c89d9a56addbd9a3f13dc13")),
    ] },
    // publicnode, drpc.
    EvmChain { chain_id: 80_002, name: "Polygon Amoy", fee_model: EvmFeeModel::L1, anchors: &[
        (0, h32("7202b2b53c5a0836e773e319d18922cc756dd67432f9a1f65352b61f4406c697")),
        (20_000_000, h32("e3bf07daa030040d7409cc2138031ff77b1ae14bf50be138fd52df053ced6f2d")),
    ] },
    // publicnode, drpc.
    EvmChain { chain_id: 137, name: "Polygon PoS", fee_model: EvmFeeModel::L1, anchors: &[
        (0, h32("a9c28ce2141b56c474f1dc504bee9b01eb1bd7d1a507580d5519d4437a97de1b")),
        (70_000_000, h32("6c1a30c6fc8bbf41e3be0e10a19c8c11a2e07f3b6718ae4ac30dc6a5225e0e95")),
    ] },
    // Single source: rpc.hyperliquid-testnet.xyz is the only public node
    // found serving these heights, and it refuses every block below about
    // 20,000,000, so there is no genesis to pin.
    EvmChain { chain_id: 998, name: "HyperEVM testnet", fee_model: EvmFeeModel::L1, anchors: &[
        (20_000_000, h32("d86a1b96d3326578cd86b77b5cfa320a2cc27c1e97bef79af1c7034221562f14")),
        (30_000_000, h32("8fc1ba577f1c06072cf4f4dde6e1490a11291232f15725865649817f3eafe2f6")),
    ] },
    // drpc for block 0 (its block 1 names it as parent on both providers);
    // rpc.hyperliquid.xyz refuses block 0 and serves the rest.
    EvmChain { chain_id: 999, name: "HyperEVM", fee_model: EvmFeeModel::L1, anchors: &[
        (0, h32("d8fcc13b6a195b88b7b2da3722ff6cad767b13a8c1e9ffb1c73aa9d216d895f0")),
        (1, h32("de151843548b88d06f201d86e860e45fbf07d49612f1934fba5746abd942fb01")),
        (10_000_000, h32("433762ce0777423d6bd8a0525aa4f7d5ecaf2cb03aa4bd36781ee2d4e5f6d629")),
    ] },
    // testnet-rpc.monad.xyz, rpc-testnet.monadinfra.com.
    EvmChain { chain_id: 10_143, name: "Monad testnet", fee_model: EvmFeeModel::L1, anchors: &[
        (0, h32("298034669ee44327d2da9744b9b2782848e2f2a6959756b7b0471b09a404f5c9")),
        (10_000_000, h32("645b37d3a292ea02693beba80e9cea930fe4debb15c04879a276e4f7ce253732")),
    ] },
    // rpc.monad.xyz, rpc1.monad.xyz.
    EvmChain { chain_id: 143, name: "Monad", fee_model: EvmFeeModel::L1, anchors: &[
        (0, h32("0c47353304f22b1c15706367d739b850cda80b5c87bbc335014fef3d88deaac9")),
        (10_000_000, h32("be3b433feba298f1654a37a6403abb181e6dd46746ede69bb9b9228c002dafa9")),
    ] },
    // Read 2026-12-23: bnbchain.org, zan.top, nodereal.io.
    EvmChain { chain_id: 97, name: "BNB Smart Chain testnet", fee_model: EvmFeeModel::L1, anchors: &[
        (0, h32("6d3c66c5357ec91d5c43af47e234a939b22557cbb552dc45bebbceeed90fbe34")),
        (75_000_000, h32("898397c169783a3b22c4cd900a1423f0e929e3bbdd9bc371c6c5b87404d8d189")),
    ] },
    // Read 2026-12-23: bnbchain.org, drpc and 1rpc for block 0; bnbchain.org, drpc and publicnode for the checkpoint.
    EvmChain { chain_id: 56, name: "BNB Smart Chain", fee_model: EvmFeeModel::L1, anchors: &[
        (0, h32("0d21840abff46b96c84b2ac9e10e4f5cdaeb5693cb665db62a2f3b02d2d57b5b")),
        (60_000_000, h32("8f4154902cb1ccdbc9f98c02090415b310111a118cdd03341c7d11b1fdf6518a")),
    ] },
];

/// The pinned entry for `chain_id`, if [`EVM_CHAINS`] has one.
pub fn evm_chain(chain_id: u64) -> Option<&'static EvmChain> {
    EVM_CHAINS.iter().find(|c| c.chain_id == chain_id)
}

/// Check a node against a pinned chain and return the hash to bind as
/// `genesis_hash` (the first anchor's).
///
/// `block_hash(height)` asks the node for its block at `height`: `Ok(None)`
/// or `Err` when it does not serve that block (pruned, refused, timed out).
/// Every anchor the node serves must match its pin, or this fails with
/// `ScopeMismatch`; when it serves none, this fails with `StaleEvidence`.
fn check_anchors(chain: &EvmChain, block_hash: impl Fn(u64) -> OicResult<Option<[u8; 32]>>) -> OicResult<[u8; 32]> {
    let mut matched = false;
    let mut unserved = Vec::new();
    for (height, pinned) in chain.anchors {
        match block_hash(*height) {
            Ok(Some(hash)) if hash == *pinned => matched = true,
            Ok(Some(hash)) => {
                return Err(OicError::scope(format!(
                    "{} block {height} is {} on this node, pinned {}: the endpoint serves a different network",
                    chain.name,
                    hex::encode(hash),
                    hex::encode(pinned)
                )))
            }
            Ok(None) => unserved.push(format!("{height}: not served")),
            Err(e) => unserved.push(format!("{height}: {}", e.detail)),
        }
    }
    if !matched {
        return Err(OicError::stale_evidence(format!(
            "the node serves none of the pinned {} blocks ({}); use an endpoint that keeps them",
            chain.name,
            unserved.join("; ")
        )));
    }
    Ok(chain.anchors[0].1)
}

/// Refuse a node whose `eth_chainId` is not the configured one
/// (`ScopeMismatch`); `None` accepts any.
fn check_expected_chain_id(expected: Option<u64>, reported: u64) -> OicResult<()> {
    match expected {
        Some(id) if id != reported => Err(OicError::scope(format!(
            "the endpoint reports EVM chain id {reported}, configured {id}: it serves a different network"
        ))),
        _ => Ok(()),
    }
}

/// Configuration for [`EvmRpcClient::connect`].
///
/// Start from [`EvmRpcConfig::development`] for a local node or
/// [`EvmRpcConfig::named`] for a network in [`EVM_CHAINS`], and override
/// fields as needed.
pub struct EvmRpcConfig {
    /// JSON-RPC HTTP URL of the node. May embed an API key; errors redact it.
    pub url: String,
    /// Evidence source identity recorded in bundles and movements.
    pub source_id: EvidenceSourceId,
    /// Human-readable name recorded in the profile.
    pub display_name: String,
    /// End-to-end timeout for each RPC call.
    pub timeout: Duration,
    /// Trust level declared for this endpoint's evidence.
    pub trust_level: EvidenceTrustLevel,
    /// Ed25519 secret this endpoint attests its evidence with; `profile()`
    /// enrolls the matching key under `source_id` (`crate::evidence_key`).
    /// The constructors draw a fresh random seed: set a persisted one for a
    /// profile that must outlive the process.
    pub evidence_seed: [u8; 32],
    /// Failure domain enrolled with the source (the operator or provider
    /// behind the endpoint); `None` uses `source_id`.
    pub failure_domain: Option<String>,
    /// Recorded in the profile. Observed finality comes from the node's
    /// `finalized` tag, not this count; the adapter uses it only as an extra
    /// margin before it proves a candidate invalidated.
    pub finality_depth: u64,
    /// How the network charges fees, bound into the profile. With
    /// [`EvmFeeModel::OpStack`] build evidence also carries `l1_fee_params`
    /// read from the `GasPriceOracle` predeploy.
    pub fee_model: EvmFeeModel,
    /// Also discover native value moved by internal call frames, through
    /// `debug_traceBlockByNumber` with the callTracer. Off by default:
    /// public providers often disable debug APIs, and the capability must
    /// degrade loudly - when tracing is on, a node that refuses or garbles
    /// the call fails `block()` instead of returning partial effects.
    pub trace_internal_transfers: bool,
    /// Must be `true` to connect to a chain id outside
    /// [`crate::network::EVM_TEST_CHAIN_IDS`]. Off by default.
    pub mainnet_enabled: bool,
    /// The chain id the endpoint must report. [`EvmRpcConfig::named`] sets
    /// it; `connect` refuses any other `eth_chainId` with `ScopeMismatch`,
    /// so a Base Sepolia config pointed at an OP Sepolia URL fails instead
    /// of binding OP Sepolia under the Base Sepolia name. `None` (the
    /// [`EvmRpcConfig::development`] default) accepts whatever the node
    /// reports.
    pub expected_chain_id: Option<u64>,
}

impl EvmRpcConfig {
    /// Single-provider profile for a local development node.
    pub fn development(url: impl Into<String>) -> Self {
        EvmRpcConfig {
            url: url.into(),
            source_id: EvidenceSourceId::unchecked("evm-rpc"),
            display_name: "EVM development network".into(),
            timeout: Duration::from_secs(10),
            trust_level: EvidenceTrustLevel::SingleProvider,
            evidence_seed: crate::evidence_key::random_seed(),
            failure_domain: None,
            finality_depth: 1,
            fee_model: EvmFeeModel::L1,
            trace_internal_transfers: false,
            mainnet_enabled: false,
            expected_chain_id: None,
        }
    }

    /// Single-provider profile for the public network `chain_id` in
    /// [`EVM_CHAINS`], with that network's name and fee model. `connect`
    /// refuses an endpoint that reports another chain id, then checks the
    /// node against the network's pinned blocks. Fails with
    /// `InvalidRequest` for a chain id the table does not have. A mainnet
    /// entry still needs `mainnet_enabled`, which stays off.
    ///
    /// Verify: `cargo test -p oic-service-chain-rpc --lib evm::tests`.
    pub fn named(chain_id: u64, url: impl Into<String>) -> OicResult<Self> {
        let chain = evm_chain(chain_id).ok_or_else(|| OicError::invalid_request(format!("EVM chain id {chain_id} has no named profile")))?;
        Ok(EvmRpcConfig { display_name: chain.name.into(), fee_model: chain.fee_model, expected_chain_id: Some(chain_id), ..EvmRpcConfig::development(url) })
    }
}

/// Live EVM node speaking standard JSON-RPC.
pub struct EvmRpcClient {
    rpc: Endpoint,
    cfg: EvmRpcConfig,
    chain_id: u64,
    genesis_hash: [u8; 32],
    network_binding: Bytes,
}

impl EvmRpcClient {
    /// Connect and bind to the node's network: its chain id and the hash of
    /// its block 0, together with the configured fee model, become the
    /// profile's `network_binding` (see `oic_adapter_evm::EvmNetworkBinding`).
    ///
    /// Both are read once, here. Every evidence bundle then carries them as
    /// `chain_id` and `genesis_hash`, and the adapter refuses a bundle whose
    /// values differ from the profile, so a node later switched to another
    /// network (a fork or a local chain reusing the chain id) fails closed
    /// with `ScopeMismatch`. Enroll the profile only after checking the
    /// genesis hash against a source you trust. Fails with `StaleEvidence`
    /// when the node does not answer or has no block 0, and with
    /// `InvalidRequest` for a mainnet chain id while `mainnet_enabled` is off.
    ///
    /// For a chain id in [`EVM_CHAINS`] the hash comes from the table
    /// instead, so a pruned node that refuses block 0 still connects: the
    /// node must serve at least one pinned block and every pinned block it
    /// serves must match (`ScopeMismatch` otherwise), and `cfg.fee_model`
    /// must be the network's (`InvalidRequest` otherwise; an OP Stack chain
    /// bound as `L1` would under-count the worst-case fee).
    ///
    /// Verify: `cargo test -p oic-service-chain-rpc --test evm_l2_testnets -- --include-ignored --test-threads 1`.
    pub fn connect(cfg: EvmRpcConfig) -> OicResult<Self> {
        let rpc = Endpoint::new(cfg.url.clone(), cfg.timeout)?;
        let chain_id = quantity_u64(&rpc.call_value("eth_chainId", json!([]))?, "eth_chainId")?;
        check_expected_chain_id(cfg.expected_chain_id, chain_id)?;
        crate::network::require_enabled(crate::network::evm_network_class(chain_id), cfg.mainnet_enabled, &format!("EVM chain id {chain_id}"))?;
        let block_hash = |height: u64| -> OicResult<Option<[u8; 32]>> {
            let block = rpc.call_value("eth_getBlockByNumber", json!([format!("0x{height:x}"), false]))?;
            if block.is_null() {
                return Ok(None);
            }
            Ok(Some(data_fixed(&block["hash"], "block hash")?))
        };
        let genesis_hash = match evm_chain(chain_id) {
            Some(chain) => {
                if cfg.fee_model != chain.fee_model {
                    return Err(OicError::invalid_request(format!(
                        "{} charges fees as {:?}, configured {:?}",
                        chain.name, chain.fee_model, cfg.fee_model
                    )));
                }
                check_anchors(chain, block_hash)?
            }
            None => block_hash(0)?.ok_or_else(|| OicError::stale_evidence("the node has no block 0"))?,
        };
        let network_binding = network_binding(chain_id, genesis_hash, cfg.fee_model)?;
        Ok(EvmRpcClient { rpc, cfg, chain_id, genesis_hash, network_binding })
    }

    /// Hash of the node's block 0, as bound into [`Self::profile`].
    pub fn genesis_hash(&self) -> [u8; 32] {
        self.genesis_hash
    }

    /// The node's `eth_chainId`, as bound into [`Self::profile`].
    pub fn chain_id(&self) -> u64 {
        self.chain_id
    }

    /// The chain profile to enroll for this node: profile id
    /// [`CHAIN_PROFILE_ID`], the EVM adapter, type-2 transactions, the node's
    /// `finalized` tag as finality commitment, and the network binding read
    /// at [`Self::connect`].
    pub fn profile(&self) -> ChainProfile {
        ChainProfile {
            evidence_sources: vec![crate::evidence_key::enrollment(&self.cfg.source_id, self.cfg.evidence_seed, self.cfg.trust_level, &self.cfg.failure_domain)],
            chain_profile_id: ChainProfileId::unchecked(CHAIN_PROFILE_ID),
            adapter_id: AdapterId::unchecked(ADAPTER_ID),
            network_id: self.network_id(),
            network_binding: self.network_binding.clone(),
            display_name: self.cfg.display_name.clone(),
            accepted_versions: vec![VERSION_TYPE2.to_string()],
            finality_commitment: FINALITY_COMMITMENT.to_string(),
            finality_depth: self.cfg.finality_depth,
            max_evidence_age_seconds: oic_chain_simulator::PROFILE_MAX_EVIDENCE_AGE_SECONDS,
            accepted_trust_levels: vec![self.cfg.trust_level],
        }
    }

    /// Evidence for building or verifying a candidate, read at the
    /// requested view block; the adapter validates everything it reads.
    ///
    /// Every bundle carries `chain_id`, `genesis_hash`, `base_fee` and
    /// `priority_fee` (and `l1_fee_params` under [`EvmFeeModel::OpStack`]).
    /// For each sender it adds `nonce:` and `code:` (the adapter refuses a
    /// sender with code, such as an EIP-7702 delegation); for each contract
    /// it adds `code:`, `code_bytes:`, every slot in `PROXY_SLOTS` and the
    /// `loupe:` probe that reveals an EIP-2535 diamond; with `gas_call` it runs
    /// `eth_estimateGas` for exactly that call and adds `gas_estimate`.
    ///
    /// For an adapter-built transfer pass the wallet as sender, the ERC-20
    /// contract (if any) as contract, and the call from
    /// `oic_adapter_evm::transfer_call(asset, recipient, amount)` as
    /// `gas_call`. A call the node cannot estimate (it would revert, or the
    /// sender cannot pay its value) fails with the node's error as
    /// `StaleEvidence`; there is no fallback gas limit.
    ///
    /// The bundle does not carry the sender's `allowances:` item: a node
    /// cannot list outstanding allowances, so the caller takes the pairs
    /// `oic_service_reconciler::Reconciler::allowance_pairs` indexed from
    /// this client's logs, reads them with [`Self::live_allowance_inventory`]
    /// at the bundle's state, inserts the result under
    /// `oic_adapter_evm::evidence::allowances_key(&sender)` and then calls
    /// [`Self::attest`], because the inserted item is not covered by the
    /// attestation `build_evidence` made. Without it the adapter refuses
    /// with `StaleEvidence`; without the new attestation it refuses the
    /// bundle with `InvalidSignature`.
    pub fn build_evidence(&self, senders: &[Address], contracts: &[Address], gas_call: Option<&EvmGasCall>, commitment: Commitment) -> OicResult<EvidenceBundle> {
        let view = self.block_by_tag(tag(commitment))?;
        let mut items = self.base_items(&view)?;
        for sender in senders {
            items.insert(nonce_key(sender), self.nonce_item(sender, &view)?);
            items.insert(code_key(sender), self.code_item(sender, &view)?);
        }
        for contract in contracts {
            let code = self.code(contract, &view)?;
            items.insert(code_key(contract), Bytes(keccak256(&code).to_vec()));
            items.insert(code_bytes_key(contract), Bytes(code));
            for (slot, _) in PROXY_SLOTS {
                let word: [u8; 32] = data_fixed(
                    &self.rpc.call_value("eth_getStorageAt", json!([to_hex(contract), to_hex(&slot), block_ref(&view)]))?,
                    "eth_getStorageAt",
                )?;
                items.insert(storage_key(contract, &slot), Bytes(word.to_vec()));
            }
            // The probe turns a reverting facetAddresses() into data, so a
            // node error still fails the bundle.
            let call = json!({ "data": to_hex(&loupe_probe(contract)) });
            let probe = data_bytes(&self.rpc.call_value("eth_call", json!([call, block_ref(&view)]))?, "loupe probe")?;
            items.insert(loupe_key(contract), Bytes(probe));
        }
        // Without a gas call there is no gas limit to price the operator fee
        // for; 0 makes the adapter refuse any transaction built on it.
        let mut operator_fee_gas = 0;
        if let Some(call) = gas_call {
            let request = json!({ "from": to_hex(&call.from), "to": to_hex(&call.to), "value": format!("0x{:x}", call.value), "data": to_hex(&call.data) });
            let gas = quantity_u64(&self.rpc.call_value("eth_estimateGas", json!([request, block_ref(&view)]))?, "eth_estimateGas")?;
            let est = GasEstimate { from: Bytes(call.from.to_vec()), to: Bytes(call.to.to_vec()), value: Amount(call.value), data: Bytes(call.data.clone()), gas };
            items.insert(KEY_GAS_ESTIMATE.to_string(), Bytes(oic_canonical_encoding::canonical_bytes(&est)?));
            operator_fee_gas = gas_limit_for_estimate(gas).ok_or_else(|| OicError::stale_evidence("eth_estimateGas result overflows"))?;
        }
        if self.cfg.fee_model == EvmFeeModel::OpStack {
            let params = self.l1_fee_params(&view, operator_fee_gas)?;
            items.insert(KEY_L1_FEE_PARAMS.to_string(), Bytes(oic_canonical_encoding::canonical_bytes(&params)?));
        }
        self.bundle(view, commitment, items)
    }

    /// The account's runtime code at the view.
    fn code(&self, account: &Address, view: &BlockHeader) -> OicResult<Vec<u8>> {
        data_bytes(&self.rpc.call_value("eth_getCode", json!([to_hex(account), block_ref(view)]))?, "eth_getCode")
    }

    /// `keccak256` of the account's code at the view.
    fn code_item(&self, account: &Address, view: &BlockHeader) -> OicResult<Bytes> {
        Ok(Bytes(keccak256(&self.code(account, view)?).to_vec()))
    }

    /// One `uint256` read from the OP Stack `GasPriceOracle` at `block`
    /// (an EIP-1898 reference), refused above `u128`.
    fn oracle_read(&self, signature: &str, argument: Option<u64>, block: Value) -> OicResult<u128> {
        let mut data = keccak256(signature.as_bytes())[..4].to_vec();
        if let Some(a) = argument {
            data.extend_from_slice(&[0u8; 24]);
            data.extend_from_slice(&a.to_be_bytes());
        }
        let call = json!({ "to": to_hex(&OP_GAS_PRICE_ORACLE), "data": to_hex(&data) });
        let word: [u8; 32] = data_fixed(&self.rpc.call_value("eth_call", json!([call, block]))?, signature)?;
        if word[..16] != [0u8; 16] {
            return Err(OicError::stale_evidence(format!("GasPriceOracle {signature} exceeds u128")));
        }
        Ok(u128::from_be_bytes(word[16..].try_into().expect("16 bytes")))
    }

    /// OP Stack fee parameters from the `GasPriceOracle` at the view, with
    /// the operator fee priced for `operator_fee_gas`. An oracle without
    /// `getOperatorFee` (a pre-Isthmus chain) fails the call, and so the
    /// bundle: there is no silent zero.
    fn l1_fee_params(&self, view: &BlockHeader, operator_fee_gas: u64) -> OicResult<L1FeeParams> {
        let read = |signature: &str| self.oracle_read(signature, None, block_ref(view));
        let scalar = |signature: &str| -> OicResult<u32> {
            u32::try_from(read(signature)?).map_err(|_| OicError::stale_evidence(format!("GasPriceOracle {signature} exceeds u32")))
        };
        Ok(L1FeeParams {
            l1_base_fee: Amount(read("l1BaseFee()")?),
            base_fee_scalar: scalar("baseFeeScalar()")?,
            blob_base_fee: Amount(read("blobBaseFee()")?),
            blob_base_fee_scalar: scalar("blobBaseFeeScalar()")?,
            operator_fee_gas,
            operator_fee: Amount(self.oracle_read("getOperatorFee(uint256)", Some(operator_fee_gas), block_ref(view))?),
        })
    }

    fn network_id(&self) -> NetworkId {
        NetworkId::unchecked(format!("evm-{}", self.chain_id))
    }

    /// Fee and chain-identity items present in every bundle.
    fn base_items(&self, view: &BlockHeader) -> OicResult<BTreeMap<String, Bytes>> {
        let mut items = BTreeMap::new();
        items.insert(KEY_CHAIN_ID.to_string(), Bytes(self.chain_id.to_be_bytes().to_vec()));
        items.insert(KEY_GENESIS_HASH.to_string(), Bytes(self.genesis_hash.to_vec()));
        items.insert(KEY_BASE_FEE.to_string(), Bytes(view.base_fee.to_be_bytes().to_vec()));
        let priority = quantity_u128(&self.rpc.call_value("eth_maxPriorityFeePerGas", json!([]))?, "eth_maxPriorityFeePerGas")?;
        items.insert(KEY_PRIORITY_FEE.to_string(), Bytes(priority.to_be_bytes().to_vec()));
        Ok(items)
    }

    fn nonce_item(&self, sender: &Address, view: &BlockHeader) -> OicResult<Bytes> {
        let nonce = quantity_u64(
            &self.rpc.call_value("eth_getTransactionCount", json!([to_hex(sender), block_ref(view)]))?,
            "eth_getTransactionCount",
        )?;
        Ok(Bytes(nonce.to_be_bytes().to_vec()))
    }

    fn account_nonce(&self, sender: &Address, view: &BlockHeader) -> OicResult<u64> {
        Ok(u64::from_be_bytes(self.nonce_item(sender, view)?.as_slice().try_into().expect("8 bytes")))
    }

    fn bundle(&self, view: BlockHeader, commitment: Commitment, items: BTreeMap<String, Bytes>) -> OicResult<EvidenceBundle> {
        crate::evidence_key::attest(&self.cfg.source_id, self.cfg.evidence_seed, EvidenceBundle {
            attestations: Vec::new(),
            chain_profile_id: ChainProfileId::unchecked(CHAIN_PROFILE_ID),
            network_id: self.network_id(),
            state: StateReference { height: view.height, hash: Bytes(view.hash.to_vec()), commitment: commitment_str(commitment).to_string() },
            sources: vec![self.cfg.source_id.clone()],
            trust_level: self.cfg.trust_level,
            observed_at: wall_clock(),
            max_staleness_seconds: EVIDENCE_MAX_STALENESS_SECONDS,
            verifier_version: VERIFIER_VERSION.to_string(),
            items,
        })
    }

    /// The allowance inventory of `owner` at `state` (a bundle's state),
    /// with every value read from the chain there: `allowance(owner,
    /// spender)` on the token for ERC-20 pairs, and Permit2's
    /// `allowance(owner, token, spender)` amount for Permit2 pairs.
    ///
    /// `pairs` are the reconciler's [`oic_service_reconciler::AllowancePairs`]
    /// as of exactly `state` (`Reconciler::allowance_pairs(.., &state)`), so
    /// every pair a log named up to the evidence block is read; a value
    /// changed without a log (spent by `transferFrom`, raised by a token
    /// that does not emit `Approval`) is then the chain's own. A Permit2
    /// amount counts even after its expiration: an expired allowance is
    /// revoked only by `Lockdown` or a new approval, and the refusal stays
    /// conservative.
    ///
    /// Each read runs through `oic_adapter_evm::evidence::call_probe` with
    /// `ALLOWANCE_READ_GAS` and `ALLOWANCE_READ_MAX_OUT`, so a contract that
    /// reverts, runs out of gas, answers too much or in another shape is
    /// data, not an error: the pair keeps the value its logs had set by the
    /// evidence block. Any contract can emit an `Approval`-shaped log naming
    /// the wallet, and such a log must not fail evidence; the result is
    /// never less than the logs alone show. At most
    /// [`MAX_LIVE_ALLOWANCE_PAIRS`] pairs are read, one bounded `eth_call`
    /// each. Errors: `StaleEvidence` when the pairs are not as of `state` or
    /// a node call fails, `UnsupportedCapability` above the pair bound
    /// (never a partial inventory), `InvalidRequest` for a pair that is not
    /// 20/20/32 bytes. Pairs no log ever named cannot be read;
    /// see `oic_adapter_evm::evidence::AllowanceInventory`. Test:
    /// `live_allowances_follow_the_chain_not_the_logs` (tests/evm_allowances.rs).
    pub fn live_allowance_inventory(&self, owner: &Address, pairs: &oic_service_reconciler::AllowancePairs, state: &StateReference) -> OicResult<AllowanceInventory> {
        if pairs.as_of_height != state.height || pairs.as_of_hash != state.hash {
            return Err(OicError::stale_evidence(format!(
                "allowance pairs are as of block {}, not the evidence block {}",
                pairs.as_of_height, state.height
            )));
        }
        if pairs.pairs.len() > MAX_LIVE_ALLOWANCE_PAIRS {
            return Err(OicError::unsupported(format!(
                "the wallet's logs name {} allowance pairs, above the {MAX_LIVE_ALLOWANCE_PAIRS} one evidence build reads; refusing rather than skipping any",
                pairs.pairs.len()
            )));
        }
        let at = json!({ "blockHash": to_hex(state.hash.as_slice()), "requireCanonical": true });
        let word = |w: &[u8]| -> Vec<u8> { [&[0u8; 12][..], w].concat() };
        let mut entries = Vec::new();
        for p in &pairs.pairs {
            let (Ok(token), Ok(spender)) = (<Address>::try_from(p.token.as_slice()), <Address>::try_from(p.spender.as_slice())) else {
                return Err(OicError::invalid_request("allowance pairs must name 20-byte token and spender addresses"));
            };
            if p.last_logged.len() != 32 {
                return Err(OicError::invalid_request("allowance pair's logged value must be 32 bytes"));
            }
            let (target, data, out_len) = if p.permit2 {
                // allowance(address,address,address) -> (uint160, uint48, uint48)
                (PERMIT2_ADDRESS, [&[0x92, 0x7d, 0xa1, 0x05][..], &word(owner), &word(&token), &word(&spender)].concat(), 96)
            } else {
                // allowance(address,address) -> uint256
                (token, [&[0xdd, 0x62, 0xed, 0x3e][..], &word(owner), &word(&spender)].concat(), 32)
            };
            let call = json!({ "data": to_hex(&call_probe(&target, &data, ALLOWANCE_READ_GAS, ALLOWANCE_READ_MAX_OUT)) });
            let out = data_bytes(&self.rpc.call_value("eth_call", json!([call, at.clone()]))?, "allowance probe")?;
            let amount = match probe_result(&out, ALLOWANCE_READ_MAX_OUT)? {
                ProbeOutcome::Returned(ret) if ret.len() == out_len && !(p.permit2 && ret[..12].iter().any(|b| *b != 0)) => ret[..32].to_vec(),
                // Reverted, out of gas, oversized or not the ABI shape: not
                // readable, keep the value the logs had set by this block.
                _ => p.last_logged.0.clone(),
            };
            if amount.iter().any(|b| *b != 0) {
                entries.push(AllowanceEntry { token: p.token.clone(), spender: p.spender.clone(), amount: Bytes(amount), permit2: p.permit2 });
            }
        }
        Ok(AllowanceInventory { owner: Bytes(owner.to_vec()), as_of_height: state.height, as_of_hash: state.hash.clone(), entries })
    }

    /// Attest `bundle` again as this client's source after the caller added
    /// items this source vouches for, such as the reconciler's allowance
    /// inventory indexed from this node's logs. It signs whatever the
    /// bundle holds, so only the evidence service that owns this client
    /// should call it.
    pub fn attest(&self, bundle: EvidenceBundle) -> OicResult<EvidenceBundle> {
        crate::evidence_key::attest(&self.cfg.source_id, self.cfg.evidence_seed, bundle)
    }

    /// Header of the block a tag or number resolves to right now.
    fn block_by_tag(&self, tag: &str) -> OicResult<BlockHeader> {
        let v = self.rpc.call_value("eth_getBlockByNumber", json!([tag, false]))?;
        if v.is_null() {
            return Err(OicError::stale_evidence(format!("the node has no `{tag}` block")));
        }
        BlockHeader::decode(&v)
    }

    /// Observation of one transaction hash at the view, mirroring the
    /// simulator's semantics: included only when its block is canonical at or
    /// below the view height; otherwise a not-included record whose
    /// `nonce_consumed_by` names a replacing transaction when one is found in
    /// the recent canonical history.
    fn observation(&self, view: &BlockHeader, hash: &[u8; 32], known: &BTreeMap<[u8; 32], (Address, u64)>) -> OicResult<TxObservation> {
        let receipt = self.rpc.call_value("eth_getTransactionReceipt", json!([to_hex(hash)]))?;
        if !receipt.is_null() {
            let height = quantity_u64(&receipt["blockNumber"], "receipt blockNumber")?;
            let block_hash: [u8; 32] = data_fixed(&receipt["blockHash"], "receipt blockHash")?;
            // Canonical at the view: the height is within it and the canonical
            // block at that height is the inclusion block.
            if height <= view.height {
                let canonical = self.block_by_tag(&to_quantity(height))?;
                if canonical.hash == block_hash {
                    return Ok(TxObservation {
                        included: true,
                        block_height: height,
                        block_hash: Bytes(block_hash.to_vec()),
                        success: quantity_u64(&receipt["status"], "receipt status")? == 1,
                        gas_used: quantity_u64(&receipt["gasUsed"], "receipt gasUsed")?,
                        effective_gas_price: Amount(quantity_u128(&receipt["effectiveGasPrice"], "receipt effectiveGasPrice")?),
                        // OP Stack receipts report the L1 data fee; L1 receipts have no such field.
                        l1_fee: match receipt.get("l1Fee").filter(|v| !v.is_null()) {
                            Some(v) => Amount(quantity_u128(v, "receipt l1Fee")?),
                            None => Amount::ZERO,
                        },
                        // Isthmus receipts carry the operator fee parameters only when
                        // one is non-zero; the charge is the oracle's fee for gas used.
                        operator_fee: if ["operatorFeeScalar", "operatorFeeConstant"].iter().any(|k| receipt.get(*k).is_some_and(|v| !v.is_null())) {
                            let gas_used = quantity_u64(&receipt["gasUsed"], "receipt gasUsed")?;
                            let at = json!({ "blockHash": to_hex(&block_hash), "requireCanonical": true });
                            Amount(self.oracle_read("getOperatorFee(uint256)", Some(gas_used), at)?)
                        } else {
                            Amount::ZERO
                        },
                        confirmations: view.height - height + 1,
                        nonce_consumed_by: None,
                    });
                }
            }
        }
        let nonce_consumed_by = match known.get(hash) {
            Some((from, nonce)) if self.account_nonce(from, view)? > *nonce => self.find_nonce_consumer(view, from, *nonce, hash)?,
            _ => None,
        };
        Ok(TxObservation {
            included: false,
            block_height: 0,
            block_hash: Bytes(Vec::new()),
            success: false,
            gas_used: 0,
            effective_gas_price: Amount::ZERO,
            l1_fee: Amount::ZERO,
            operator_fee: Amount::ZERO,
            confirmations: 0,
            nonce_consumed_by,
        })
    }

    /// Bounded scan of recent canonical blocks for the other transaction that
    /// consumed `from`'s `nonce`. `None` when it is outside the window; the
    /// adapter treats the consumed nonce itself as the conflict.
    fn find_nonce_consumer(&self, view: &BlockHeader, from: &Address, nonce: u64, not: &[u8; 32]) -> OicResult<Option<Bytes>> {
        let start = view.height.saturating_sub(NONCE_SCAN_WINDOW);
        for height in start..=view.height {
            let block = self.rpc.call_value("eth_getBlockByNumber", json!([to_quantity(height), true]))?;
            if block.is_null() {
                continue;
            }
            for tx in transactions(&block)? {
                let hash: [u8; 32] = data_fixed(&tx["hash"], "tx hash")?;
                let sender: Address = data_fixed(&tx["from"], "tx from")?;
                if sender == *from && quantity_u64(&tx["nonce"], "tx nonce")? == nonce && hash != *not {
                    return Ok(Some(Bytes(hash.to_vec())));
                }
            }
        }
        Ok(None)
    }
}

impl ChainClient for EvmRpcClient {
    fn network_id(&self) -> NetworkId {
        EvmRpcClient::network_id(self)
    }

    fn sources(&self) -> Vec<EvidenceSourceId> {
        vec![self.cfg.source_id.clone()]
    }

    fn submit(&self, signed: &SignedTransaction) -> OicResult<ChainTxId> {
        let returned: [u8; 32] = data_fixed(
            &self.rpc.call_value("eth_sendRawTransaction", json!([to_hex(signed.signed_bytes.as_slice())]))?,
            "eth_sendRawTransaction",
        )?;
        let local = tx_hash(signed.signed_bytes.as_slice());
        if returned != local {
            return Err(OicError::unverifiable(format!(
                "the node acknowledged hash {} for a transaction whose canonical hash is {}",
                hex::encode(returned),
                hex::encode(local)
            )));
        }
        Ok(tx_id(&returned))
    }

    fn evidence_for_tx(&self, source: &EvidenceSourceId, tx: &ChainTxId, commitment: Commitment) -> OicResult<EvidenceBundle> {
        self.check_source(source)?;
        let hash = parse_tx_id(tx)?;
        let view = self.block_by_tag(tag(commitment))?;
        let mut items = self.base_items(&view)?;
        let obs = self.observation(&view, &hash, &BTreeMap::new())?;
        items.insert(tx_key(&hash), Bytes(oic_canonical_encoding::canonical_bytes(&obs)?));
        self.insert_l2_safety_heads(&view, &mut items)?;
        self.bundle(view, commitment, items)
    }

    fn evidence_for_candidates(&self, source: &EvidenceSourceId, candidates: &[PossiblyIssued], commitment: Commitment) -> OicResult<EvidenceBundle> {
        self.check_source(source)?;
        let view = self.block_by_tag(tag(commitment))?;
        let mut items = self.base_items(&view)?;
        let mut known = BTreeMap::new();
        for c in candidates {
            let bytes = c.signed.signed_bytes.as_slice();
            let (tx, sig) = EvmTx::decode_signed(bytes)?;
            let sender = recover_address(&tx.signing_digest(), &sig)?;
            let hash = tx_hash(bytes);
            known.insert(hash, (sender, tx.nonce()));
            items.insert(nonce_key(&sender), self.nonce_item(&sender, &view)?);
            items.insert(signed_tx_key(c.candidate.candidate_id.as_str(), c.candidate.candidate_revision), Bytes(bytes.to_vec()));
        }
        for hash in known.keys() {
            let obs = self.observation(&view, hash, &known)?;
            items.insert(tx_key(hash), Bytes(oic_canonical_encoding::canonical_bytes(&obs)?));
        }
        self.insert_l2_safety_heads(&view, &mut items)?;
        self.bundle(view, commitment, items)
    }

    fn head(&self) -> StateReference {
        self.state_reference(LATEST_COMMITMENT)
    }

    fn finalized(&self) -> StateReference {
        self.state_reference(FINALITY_COMMITMENT)
    }
}

impl EvmRpcClient {
    /// On a rollup profile, add the node's `safe` and `finalized` heads as
    /// `l2_safety_heads`, from which the adapter reports each inclusion's L1
    /// settlement (`ChainObservation::*::l2_settlement`). Both are clamped
    /// to `view`: the tags are read after the view, and every block at or
    /// below a `finalized` view is final (and so safe) already.
    fn insert_l2_safety_heads(&self, view: &BlockHeader, items: &mut BTreeMap<String, Bytes>) -> OicResult<()> {
        if self.cfg.fee_model == EvmFeeModel::L1 {
            return Ok(());
        }
        let clamp = |b: BlockHeader| if b.height > view.height { (view.height, view.hash) } else { (b.height, b.hash) };
        // Finalized first: the safe head read after it is never below it.
        let (finalized_height, finalized_hash) = clamp(self.block_by_tag("finalized")?);
        let (safe_height, safe_hash) = clamp(self.block_by_tag("safe")?);
        let heads = L2SafetyHeads { safe_height, safe_hash: Bytes(safe_hash.to_vec()), finalized_height, finalized_hash: Bytes(finalized_hash.to_vec()) };
        items.insert(KEY_L2_SAFETY_HEADS.to_string(), Bytes(oic_canonical_encoding::canonical_bytes(&heads)?));
        Ok(())
    }

    fn check_source(&self, source: &EvidenceSourceId) -> OicResult<()> {
        if *source == self.cfg.source_id {
            Ok(())
        } else {
            Err(OicError::invalid_request(format!("evidence source {source} is not configured for this client")))
        }
    }

    /// `head`/`finalized` cannot return errors; an unreachable node reports
    /// height 0 with an empty hash, which no fresh evidence check accepts.
    fn state_reference(&self, tag: &str) -> StateReference {
        match self.block_by_tag(tag) {
            Ok(view) => StateReference { height: view.height, hash: Bytes(view.hash.to_vec()), commitment: tag.to_string() },
            Err(_) => StateReference { height: 0, hash: Bytes(Vec::new()), commitment: tag.to_string() },
        }
    }
}

impl BlockSource for EvmRpcClient {
    fn profile(&self) -> ChainProfile {
        EvmRpcClient::profile(self)
    }

    fn source_id(&self) -> EvidenceSourceId {
        self.cfg.source_id.clone()
    }

    fn now(&self) -> UnixSeconds {
        wall_clock()
    }

    fn head(&self) -> StateReference {
        self.state_reference(LATEST_COMMITMENT)
    }

    fn finalized(&self) -> StateReference {
        self.state_reference(FINALITY_COMMITMENT)
    }

    /// Discover nonzero fee, successful transaction-value, and classic ERC-20
    /// Transfer legs, mirroring the development-simulator source exactly so a
    /// movement is attributed identically whichever source observed it. With
    /// `trace_internal_transfers` on, internal native value legs join them.
    fn block(&self, height: u64) -> OicResult<IndexedBlock> {
        let block = self.rpc.call_value("eth_getBlockByNumber", json!([to_quantity(height), true]))?;
        if block.is_null() {
            return Err(OicError::stale_evidence("missing block; backfill required"));
        }
        let header = BlockHeader::decode(&block)?;
        let receipts = self.rpc.call_value("eth_getBlockReceipts", json!([to_quantity(height)]))?;
        let receipts = receipts
            .as_array()
            .ok_or_else(|| OicError::stale_evidence("eth_getBlockReceipts did not return a list"))?;
        let txs = transactions(&block)?;
        if txs.len() != receipts.len() {
            return Err(OicError::stale_evidence("block transactions and receipts differ in length"));
        }
        let state = StateReference { height, hash: Bytes(header.hash.to_vec()), commitment: LATEST_COMMITMENT.to_string() };
        let mut effects = Vec::new();
        let mut approvals = Vec::new();
        // Per transaction: the first effect index a trace leg may use, past
        // the fee, value and log legs numbered below.
        let mut trace_bases = Vec::with_capacity(txs.len());
        for (tx, receipt) in txs.iter().zip(receipts) {
            let hash: [u8; 32] = data_fixed(&tx["hash"], "tx hash")?;
            // The two reads race a reorg: bind every receipt to this exact
            // block and transaction before pairing their fields.
            if data_fixed::<32>(&receipt["blockHash"], "receipt blockHash")? != header.hash
                || data_fixed::<32>(&receipt["transactionHash"], "receipt transactionHash")? != hash
            {
                return Err(OicError::stale_evidence("receipts belong to a different block; backfill required"));
            }
            let id = tx_id(&hash);
            let from: Address = data_fixed(&tx["from"], "tx from")?;
            let to: Address = match &tx["to"] {
                Value::Null => [0; 20],
                v => data_fixed(v, "tx to")?,
            };
            let value = quantity_u128(&tx["value"], "tx value")?;
            let success = quantity_u64(&receipt["status"], "receipt status")? == 1;
            let fee = u128::from(quantity_u64(&receipt["gasUsed"], "receipt gasUsed")?)
                .checked_mul(quantity_u128(&receipt["effectiveGasPrice"], "receipt effectiveGasPrice")?)
                .ok_or_else(|| OicError::unverifiable("fee overflows u128"))?;
            let mut push = |index, address: Address, counterparty: Address, direction, asset, amount, mechanism, kind| {
                if amount > 0 {
                    effects.push(ChainEffect {
                        tx_id: id.clone(),
                        index,
                        address: Bytes(address.to_vec()),
                        counterparty: Bytes(counterparty.to_vec()),
                        direction,
                        asset,
                        amount: Amount(amount),
                        mechanism,
                        kind,
                    });
                }
            };
            push(0, from, [0; 20], MovementDirection::Outbound, AssetKind::Native, fee, DiscoveryMechanism::EvmTransactionValue, EffectKind::Fee);
            let log_count = receipt["logs"].as_array().map(Vec::len).unwrap_or(0);
            trace_bases.push(
                u32::try_from(log_count)
                    .ok()
                    .and_then(|n| n.checked_mul(2))
                    .and_then(|n| n.checked_add(3))
                    .ok_or_else(|| OicError::unverifiable("too many logs"))?,
            );
            if success {
                push(1, from, to, MovementDirection::Outbound, AssetKind::Native, value, DiscoveryMechanism::EvmTransactionValue, EffectKind::Transfer);
                push(2, to, from, MovementDirection::Inbound, AssetKind::Native, value, DiscoveryMechanism::EvmTransactionValue, EffectKind::Transfer);
                let logs = receipt["logs"].as_array().ok_or_else(|| OicError::stale_evidence("receipt logs is not a list"))?;
                for (i, log) in logs.iter().enumerate() {
                    let topics = log["topics"].as_array().ok_or_else(|| OicError::stale_evidence("log topics is not a list"))?;
                    let words = topics.iter().map(|t| data_fixed::<32>(t, "log topic")).collect::<OicResult<Vec<_>>>()?;
                    let emitter: Address = data_fixed(&log["address"], "log address")?;
                    if let Some(a) = parse_approval_log(&emitter, &words, &data_bytes(&log["data"], "log data")?)? {
                        approvals.push(a);
                        continue;
                    }
                    if topics.len() != 3 || data_fixed::<32>(&topics[0], "log topic0")? != transfer_topic0() {
                        continue;
                    }
                    let data = data_bytes(&log["data"], "log data")?;
                    let t1: [u8; 32] = data_fixed(&topics[1], "log topic1")?;
                    let t2: [u8; 32] = data_fixed(&topics[2], "log topic2")?;
                    if data.len() != 32 || data[..16].iter().any(|b| *b != 0) || t1[..12].iter().chain(&t2[..12]).any(|b| *b != 0) {
                        return Err(OicError::unverifiable("malformed Transfer log"));
                    }
                    let log_from: Address = t1[12..].try_into().expect("20 bytes");
                    let log_to: Address = t2[12..].try_into().expect("20 bytes");
                    let amount = u128::from_be_bytes(data[16..].try_into().expect("16 bytes"));
                    let contract: Address = data_fixed(&log["address"], "log address")?;
                    let asset = AssetKind::Erc20 { contract: Bytes(contract.to_vec()) };
                    let index = u32::try_from(i)
                        .ok()
                        .and_then(|i| i.checked_mul(2))
                        .and_then(|i| i.checked_add(3))
                        .ok_or_else(|| OicError::unverifiable("too many logs"))?;
                    push(index, log_from, log_to, MovementDirection::Outbound, asset.clone(), amount, DiscoveryMechanism::EvmErc20TransferLog, EffectKind::Transfer);
                    push(index + 1, log_to, log_from, MovementDirection::Inbound, asset, amount, DiscoveryMechanism::EvmErc20TransferLog, EffectKind::Transfer);
                }
            }
        }
        if self.cfg.trace_internal_transfers {
            self.trace_effects(txs, &trace_bases, &mut effects)?;
        }
        Ok(IndexedBlock { state, parent_hash: Bytes(header.parent_hash.to_vec()), effects, approvals })
    }

    /// Header-only read (`eth_getBlockByNumber` without transactions).
    fn block_hash(&self, height: u64) -> OicResult<Bytes> {
        let block = self.rpc.call_value("eth_getBlockByNumber", json!([to_quantity(height), false]))?;
        if block.is_null() {
            return Err(OicError::stale_evidence("missing block; backfill required"));
        }
        let header = BlockHeader::decode(&block)?;
        if header.height != height {
            return Err(OicError::stale_evidence("block header height does not match the requested height"));
        }
        Ok(Bytes(header.hash.to_vec()))
    }
    fn balance(&self, state: &StateReference, address: &Bytes, asset: &AssetKind) -> OicResult<Amount> {
        let address: Address = address
            .as_slice()
            .try_into()
            .map_err(|_| OicError::invalid_request("EVM address length"))?;
        let at = json!({ "blockHash": to_hex(state.hash.as_slice()), "requireCanonical": true });
        match asset {
            AssetKind::Native => Ok(Amount(quantity_u128(
                &self.rpc.call_value("eth_getBalance", json!([to_hex(&address), at]))?,
                "eth_getBalance",
            )?)),
            AssetKind::Erc20 { contract } => {
                // balanceOf(address): selector 70a08231 + left-padded address.
                let mut data = vec![0x70, 0xa0, 0x82, 0x31];
                data.extend_from_slice(&[0; 12]);
                data.extend_from_slice(&address);
                let call = json!({ "to": to_hex(contract.as_slice()), "input": to_hex(&data) });
                let out = data_bytes(&self.rpc.call_value("eth_call", json!([call, at]))?, "eth_call")?;
                let word: [u8; 32] = out
                    .as_slice()
                    .try_into()
                    .map_err(|_| OicError::unverifiable("balanceOf returned a non-word value"))?;
                if word[..16].iter().any(|b| *b != 0) {
                    return Err(OicError::unverifiable("balanceOf exceeds u128"));
                }
                Ok(Amount(u128::from_be_bytes(word[16..].try_into().expect("16 bytes"))))
            }
            AssetKind::SplToken { .. } => Err(OicError::unsupported("SPL tokens are not an EVM asset")),
        }
    }
}

impl EvmRpcClient {
    /// Native value moved by successful internal frames, from each
    /// transaction's callTracer trace. `debug_traceTransaction` is the most
    /// widely supported trace API and binds every trace to its hash. Loud by
    /// design: a node that refuses a call or returns a malformed trace fails
    /// the whole read - partial effect lists would quietly turn real
    /// movements invisible again.
    ///
    /// Counted frames: CALL, CREATE, CREATE2 and SELFDESTRUCT with nonzero
    /// value, outside reverted subtrees. The root frame is the transaction
    /// itself, already discovered as transaction value. DELEGATECALL,
    /// STATICCALL and CALLCODE move no value between distinct accounts (some
    /// nodes still echo a value field on them), so they are skipped.
    fn trace_effects(&self, txs: &[Value], bases: &[u32], effects: &mut Vec<ChainEffect>) -> OicResult<()> {
        for (tx, base) in txs.iter().zip(bases) {
            let hash: [u8; 32] = data_fixed(&tx["hash"], "tx hash")?;
            let root = self
                .rpc
                .call_value("debug_traceTransaction", json!([to_hex(&hash), { "tracer": "callTracer" }]))?;
            // A node that ignores the tracer argument answers with struct
            // logs; silence on that shape would hide real movements.
            if root.get("type").and_then(Value::as_str).is_none() {
                return Err(OicError::unverifiable("the node did not honor the callTracer"));
            }
            if root.get("error").is_some_and(|e| !e.is_null()) {
                continue; // the whole transaction reverted; nothing persisted
            }
            let root = &root;
            let id = tx_id(&hash);
            let mut next = *base;
            // Iterative walk: a hostile node must not pick our stack depth.
            let mut frames: Vec<&Value> = subcalls(root)?.iter().rev().collect();
            while let Some(frame) = frames.pop() {
                if frame.get("error").is_some_and(|e| !e.is_null()) {
                    continue; // reverted subtree: its effects were rolled back
                }
                let kind = frame["type"].as_str().ok_or_else(|| OicError::unverifiable("trace frame has no type"))?;
                let value = match frame.get("value") {
                    None | Some(Value::Null) => 0,
                    Some(v) => quantity_u128(v, "frame value")?,
                };
                if matches!(kind, "CALL" | "CREATE" | "CREATE2" | "SELFDESTRUCT") && value > 0 {
                    let from: Address = data_fixed(&frame["from"], "frame from")?;
                    let to: Address = data_fixed(&frame["to"], "frame to")?;
                    for (index, address, counterparty, direction) in
                        [(next, from, to, MovementDirection::Outbound), (next + 1, to, from, MovementDirection::Inbound)]
                    {
                        effects.push(ChainEffect {
                            tx_id: id.clone(),
                            index,
                            address: Bytes(address.to_vec()),
                            counterparty: Bytes(counterparty.to_vec()),
                            direction,
                            asset: AssetKind::Native,
                            amount: Amount(value),
                            mechanism: DiscoveryMechanism::EvmInternalCallValue,
                            kind: EffectKind::Transfer,
                        });
                    }
                    next = next.checked_add(2).ok_or_else(|| OicError::unverifiable("too many internal transfers"))?;
                }
                for child in subcalls(frame)?.iter().rev() {
                    frames.push(child);
                }
            }
        }
        Ok(())
    }
}

fn tag(commitment: Commitment) -> &'static str {
    commitment_str(commitment)
}

fn commitment_str(commitment: Commitment) -> &'static str {
    match commitment {
        Commitment::Latest => LATEST_COMMITMENT,
        Commitment::Finalized => FINALITY_COMMITMENT,
    }
}

fn wall_clock() -> UnixSeconds {
    UnixSeconds(SystemTime::now().duration_since(UNIX_EPOCH).expect("time went backwards").as_secs())
}

/// Most allowance pairs [`EvmRpcClient::live_allowance_inventory`] reads for
/// one evidence build. A wallet with more is refused: reading a subset
/// could miss a live allowance. Only the owner's own Permit2 approvals,
/// registered assets and non-zero logs count
/// (`Reconciler::allowance_pairs`), and any non-zero `Approval`-shaped log
/// was refused before live reads existed, so a zero-value log cannot reach
/// the bound; it only keeps the work per build fixed.
pub const MAX_LIVE_ALLOWANCE_PAIRS: usize = 128;

/// EIP-1898 block reference pinning reads to the view block by hash.
fn block_ref(view: &BlockHeader) -> Value {
    json!({ "blockHash": to_hex(&view.hash), "requireCanonical": true })
}

fn transactions(block: &Value) -> OicResult<&Vec<Value>> {
    block["transactions"]
        .as_array()
        .ok_or_else(|| OicError::stale_evidence("block transactions is not a list"))
}

/// A callTracer frame's child frames; absent means none.
fn subcalls(frame: &Value) -> OicResult<&[Value]> {
    match frame.get("calls") {
        None | Some(Value::Null) => Ok(&[]),
        Some(Value::Array(calls)) => Ok(calls),
        Some(_) => Err(OicError::unverifiable("trace calls is not a list")),
    }
}

/// The header fields this client reads from `eth_getBlockByNumber`.
struct BlockHeader {
    height: u64,
    hash: [u8; 32],
    parent_hash: [u8; 32],
    base_fee: u128,
}

impl BlockHeader {
    fn decode(v: &Value) -> OicResult<Self> {
        Ok(BlockHeader {
            height: quantity_u64(&v["number"], "block number")?,
            hash: data_fixed(&v["hash"], "block hash")?,
            parent_hash: data_fixed(&v["parentHash"], "block parentHash")?,
            base_fee: quantity_u128(&v["baseFeePerGas"], "block baseFeePerGas")?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_sepolia() -> &'static EvmChain {
        evm_chain(84_532).expect("Base Sepolia is pinned")
    }

    /// A pruned node that refuses block 0 but serves the checkpoint binds
    /// the pinned genesis hash, not the checkpoint's.
    #[test]
    fn network_binding_base_sepolia_pruned_node_binds_pinned_genesis() {
        let chain = base_sepolia();
        // Like sepolia.base.org since Dec 2026: nothing below 56,500,000.
        let checkpoint = *chain.anchors.last().unwrap();
        let served = |h: u64| chain.anchors.iter().find(|(height, _)| *height == h && h >= 56_500_000).map(|(_, hash)| *hash);
        let bound = check_anchors(chain, |h| served(h).map(Some).ok_or_else(|| OicError::stale_evidence("pruned"))).unwrap();
        assert_eq!(bound, chain.anchors[0].1);
        assert_ne!(bound, checkpoint.1);
    }

    /// Any served anchor that differs from its pin refuses the node, even
    /// when another anchor matches; a node serving none is stale.
    #[test]
    fn network_binding_base_sepolia_wrong_or_missing_anchor_is_refused() {
        let chain = base_sepolia();
        let genesis = chain.anchors[0].1;
        let err = check_anchors(chain, |h| Ok(Some(if h == 0 { genesis } else { [7u8; 32] }))).unwrap_err();
        assert_eq!(err.code, ErrorCode::ScopeMismatch, "{}", err.detail);
        let err = check_anchors(chain, |_| Ok(None)).unwrap_err();
        assert_eq!(err.code, ErrorCode::StaleEvidence, "{}", err.detail);
    }

    /// Each chain id appears once, testnets are the ids `network` classes as
    /// testnets, and the named config takes the pinned fee model.
    #[test]
    fn network_binding_named_profiles_are_consistent() {
        for (i, c) in EVM_CHAINS.iter().enumerate() {
            assert!(EVM_CHAINS[i + 1..].iter().all(|o| o.chain_id != c.chain_id), "{} listed twice", c.name);
            let testnet = c.name.contains("testnet") || c.name.contains("Sepolia") || c.name.contains("Amoy");
            assert_eq!(crate::network::evm_network_class(c.chain_id) == crate::network::NetworkClass::Testnet, testnet, "{}", c.name);
            assert_eq!(EvmRpcConfig::named(c.chain_id, "http://x").unwrap().fee_model, c.fee_model);
        }
        assert_eq!(EvmRpcConfig::named(31_337, "http://x").err().map(|e| e.code), Some(ErrorCode::InvalidRequest));
    }

    /// A named Base Sepolia config pointed at an endpoint that reports OP
    /// Sepolia (same fee model) is refused, not bound under the wrong name.
    ///
    /// Verify: `cargo test -p oic-service-chain-rpc --lib network_binding_named_config_refuses_another_chain_id`.
    #[test]
    fn network_binding_named_config_refuses_another_chain_id() {
        let cfg = EvmRpcConfig::named(84_532, "http://x").unwrap();
        assert_eq!(cfg.expected_chain_id, Some(84_532));
        let err = check_expected_chain_id(cfg.expected_chain_id, 11_155_420).unwrap_err();
        assert_eq!(err.code, ErrorCode::ScopeMismatch, "{}", err.detail);
        check_expected_chain_id(cfg.expected_chain_id, 84_532).unwrap();
        check_expected_chain_id(EvmRpcConfig::development("http://x").expected_chain_id, 11_155_420).unwrap();
    }
}

impl EvmRpcClient {
    /// `eth_call` of a no-argument or one-address view function at `latest`.
    fn view_call(&self, contract: &Address, signature: &str, argument: Option<&Address>) -> OicResult<Vec<u8>> {
        let mut data = keccak256(signature.as_bytes())[..4].to_vec();
        if let Some(a) = argument {
            data.extend_from_slice(&[0u8; 12]);
            data.extend_from_slice(a);
        }
        let call = json!({ "to": to_hex(contract), "data": to_hex(&data) });
        data_bytes(&self.rpc.call_value("eth_call", json!([call, LATEST_COMMITMENT]))?, signature)
    }
}

/// A `0x`-prefixed, 20-byte hex address.
fn parse_address(address: &str) -> OicResult<Address> {
    let hex_part = address.trim().strip_prefix("0x").ok_or_else(|| OicError::invalid_request("an EVM address starts with 0x"))?;
    let bytes = hex::decode(hex_part).map_err(|_| OicError::invalid_request("an EVM address is hex"))?;
    bytes.try_into().map_err(|_| OicError::invalid_request("an EVM address is 20 bytes"))
}

/// The `symbol()` return: an ABI `string`, or a `bytes32` as older tokens
/// such as MKR return.
fn decode_symbol(out: &[u8]) -> Option<String> {
    if out.len() == 32 {
        return crate::tokens::clean_symbol(out);
    }
    let word = |i: usize| -> Option<usize> {
        let w = out.get(i * 32..i * 32 + 32)?;
        w[..24].iter().all(|b| *b == 0).then(|| u64::from_be_bytes(w[24..].try_into().expect("8 bytes")) as usize)
    };
    // Offsets come from the contract: every sum is checked, so malformed
    // output is `None`, never a panic.
    let offset = word(0)?;
    let start = offset.checked_add(32)?;
    let len = usize::try_from(u64::from_be_bytes(out.get(offset.checked_add(24)?..start)?.try_into().ok()?)).ok()?;
    crate::tokens::clean_symbol(out.get(start..start.checked_add(len)?)?)
}

#[cfg(test)]
mod symbol_tests {
    use super::decode_symbol;

    fn word(n: u64) -> Vec<u8> {
        let mut w = vec![0u8; 24];
        w.extend_from_slice(&n.to_be_bytes());
        w
    }

    #[test]
    fn symbol_decodes_strings_and_bytes32_and_refuses_malformed_offsets() {
        let abi = [word(32), word(4), b"MEME".iter().copied().chain([0u8; 28]).collect()].concat();
        assert_eq!(decode_symbol(&abi).as_deref(), Some("MEME"));
        let bytes32: Vec<u8> = b"MKR".iter().copied().chain([0u8; 29]).collect();
        assert_eq!(decode_symbol(&bytes32).as_deref(), Some("MKR"));
        // An offset or length near u64::MAX is malformed output, not a panic.
        assert_eq!(decode_symbol(&[word(u64::MAX), word(4)].concat()), None);
        assert_eq!(decode_symbol(&[word(32), word(u64::MAX)].concat()), None);
    }
}

impl crate::tokens::TokenDirectory for EvmRpcClient {
    fn token_network(&self) -> NetworkId {
        EvmRpcClient::network_id(self)
    }

    /// Reads `decimals()` (must fit a uint8) and `symbol()` from the
    /// contract. The chain cannot say whether a token charges fees on
    /// transfer, rebases, pauses or is upgradeable, so the note asks the
    /// admins to check before they approve enrolling it.
    fn token_facts(&self, address: &str) -> OicResult<crate::tokens::TokenFacts> {
        let contract = parse_address(address)?;
        let code = data_bytes(&self.rpc.call_value("eth_getCode", json!([to_hex(&contract), LATEST_COMMITMENT]))?, "eth_getCode")?;
        if code.is_empty() {
            return Err(OicError::invalid_request(format!("no contract at {} on this network", oic_adapter_evm::address::eip55(&contract))));
        }
        let decimals = self.view_call(&contract, "decimals()", None)?;
        if decimals.len() != 32 || decimals[..31].iter().any(|b| *b != 0) {
            return Err(OicError::invalid_request("decimals() did not return a uint8; this does not look like an ERC-20 contract"));
        }
        let symbol = self.view_call(&contract, "symbol()", None).ok().and_then(|out| decode_symbol(&out));
        Ok(crate::tokens::TokenFacts {
            network_id: EvmRpcClient::network_id(self),
            asset: AssetKind::Erc20 { contract: Bytes(contract.to_vec()) },
            decimals: decimals[31],
            symbol,
            behavior: AssetBehaviorProfile::Standard,
            note: Some("Read from chain: decimals() and symbol() only. Check the contract for transfer fees, rebasing, pausing and upgrades before approving it".into()),
        })
    }

    /// The native balance from `eth_getBalance`, or `balanceOf(owner)`, at
    /// `latest`; refused above `u128`.
    fn balance(&self, owner: &Bytes, asset: &AssetKind) -> OicResult<Amount> {
        let owner: Address = oic_adapter_evm::address::to_address(owner.as_slice(), "owner")?;
        match asset {
            AssetKind::Native => Ok(Amount(quantity_u128(&self.rpc.call_value("eth_getBalance", json!([to_hex(&owner), LATEST_COMMITMENT]))?, "eth_getBalance")?)),
            AssetKind::Erc20 { contract } => {
                let contract: Address = oic_adapter_evm::address::to_address(contract.as_slice(), "contract")?;
                let word = self.view_call(&contract, "balanceOf(address)", Some(&owner))?;
                if word.len() != 32 || word[..16].iter().any(|b| *b != 0) {
                    return Err(OicError::stale_evidence("balanceOf did not return a uint256 that fits u128"));
                }
                Ok(Amount(u128::from_be_bytes(word[16..].try_into().expect("16 bytes"))))
            }
            AssetKind::SplToken { .. } => Err(OicError::scope("an SPL asset is not on an EVM network")),
        }
    }
}
