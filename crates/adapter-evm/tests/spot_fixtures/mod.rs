//! Isolated spot fixtures for O03 (0xTheSingularity/uvm#2146).
//!
//! Token, router, factory, messenger and portal addresses are the real
//! mainnet deployments, so derived pools can be compared with their known
//! addresses. Executor keys, funded contracts, evidence and amounts are
//! synthetic test values: no real keys, no funded accounts, no live chain.
#![allow(dead_code)]

use k256::ecdsa::SigningKey;
use oic_adapter_api::ChainProfile;
use oic_adapter_evm::address::{address_from_sec1, Address};
use oic_adapter_evm::evidence::*;
use oic_adapter_evm::spot::action::{encode_approve, encode_k02_action, ExecutorCall, K02Action};
use oic_adapter_evm::spot::assets::{AssetExpectation, Representation, UthAssetEntry, UthManifest, UTH_MANIFEST_SCHEMA_VERSION};
use oic_adapter_evm::spot::envelope::{native_balance_key, EnvelopeExpectation};
use oic_adapter_evm::spot::order_account::{encode_execute_burn, encode_execute_deposit, encode_execute_swap, signature_bytes, BurnMandate, DepositMandate, ExecuteBurn, ExecuteDeposit, ExecuteSwap, ExecutorAction, ExecutorOrder, Mandate, KIND_SWAP_ROUTER_02};
use oic_adapter_evm::spot::profile::*;
use oic_adapter_evm::spot::swap::{encode_exact_input_single, encode_swap_exact_tokens_for_tokens, ExactInputSingle, SwapExactTokensForTokens};
use oic_adapter_evm::spot::*;
use oic_adapter_evm::tx::{Eip1559Tx, EvmTx};
use oic_adapter_evm::{network_binding, EvmFeeModel, VERSION_TYPE2};
use oic_domain_types::*;
use std::collections::BTreeMap;

pub fn addr(s: &str) -> Address {
    hex::decode(s.trim_start_matches("0x")).unwrap().try_into().unwrap()
}

// Ethereum mainnet.
pub const ETH_USDC: &str = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48";
pub const ETH_WETH: &str = "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2";
pub const ETH_SWAP_ROUTER02: &str = "0x68b3465833fb72A70ecDF485E0e4C7bD8665Fc45";
pub const ETH_V3_FACTORY: &str = "0x1F98431c8aD98523631AE4a59f267346ea31F984";
/// The known USDC/WETH 0.05% pool on Ethereum.
pub const ETH_USDC_WETH_500: &str = "0x88e6A0c2dDD26FEEb64F039a2c41296FcB3f5640";
/// OptimismPortal for Base, on Ethereum.
pub const BASE_PORTAL_ON_L1: &str = "0x49048044D57e1C92A77f79988d3026a7f8f878c9";
// Base mainnet.
pub const BASE_USDC: &str = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
/// Bridged USDbC: same symbol family, a different representation.
pub const BASE_USDBC: &str = "0xd9aAEc86B65D86f6A7B5B1b0c42FFA531710b6CA";
pub const BASE_WETH: &str = "0x4200000000000000000000000000000000000006";
pub const BASE_SWAP_ROUTER02: &str = "0x2626664c2603336E57B271c5C0b26F421741e481";
pub const BASE_V3_FACTORY: &str = "0x33128a8fC17869897dcE68Ed026d694621f6FDfD";
/// The known USDC/WETH 0.05% pool on Base.
pub const BASE_USDC_WETH_500: &str = "0xd0b53D9277642d899DF5C87A3966A349A798F224";
pub const TOKEN_MESSENGER_V2: &str = "0x28b5a0e9C621a5BadaA536219b3a228C8168cf5d";
// BNB Smart Chain.
pub const BNB_WBNB: &str = "0xbb4CdB9CBd36B01bD1cBaEBF2De08d9173bc095c";
pub const BNB_USDT: &str = "0x55d398326f99059fF775485246999027B3197955";
pub const PANCAKE_V2_ROUTER: &str = "0x10ED43C718714eb63d5aA57B78B54704E256024E";
pub const PANCAKE_V2_FACTORY: &str = "0xcA143Ce32Fe78f1f7019d7d551a6402fC5350c73";
/// The known WBNB/USDT PancakeSwap v2 pair.
pub const PANCAKE_WBNB_USDT: &str = "0x16b9a82891338f9bA80E2D6970FddA79D1eb0daE";
/// PancakeSwap V3 SmartRouter: the `exactInputSingle` shape K02 calls on BNB.
pub const PANCAKE_V3_SMART_ROUTER: &str = "0x13f4EA83D0bd40E75C8222255bc855a974568Dd4";
/// PancakeSwap V3 PoolDeployer, the CREATE2 deployer of V3 pools.
pub const PANCAKE_V3_POOL_DEPLOYER: &str = "0x41ff9AA7e16B8B1a8a8dc4f0eFacd93D02d071c9";
/// The known USDT/WBNB 0.05% PancakeSwap V3 pool.
pub const PANCAKE_V3_USDT_WBNB_500: &str = "0x36696169C63e42cd08ce11f5deeBbCeBae652050";

/// Uniswap v3 SwapRouter (the original, with a deadline in its structs).
pub const ETH_SWAP_ROUTER_V1: &str = "0xE592427A0AEce92De3Edee1F18E0157C05861564";
/// Uniswap Universal Router on Ethereum.
pub const ETH_UNIVERSAL_ROUTER: &str = "0x66a9893cC07D91D95644AEDD05D03f95e1dBA8Af";
/// Aerodrome router, pool factory and pool implementation on Base.
pub const AERODROME_ROUTER: &str = "0xcF77a3Ba9A5CA399B7c97c74d54e5b1Beb874E43";
pub const AERODROME_FACTORY: &str = "0x420DD381b31aEf6683db6B902084cB0FFECe40Da";
pub const AERODROME_POOL_IMPL: &str = "0xA4e46b4f701c62e14DF11B48dCe76A7d793CD6d7";
/// The known Aerodrome USDC/WETH volatile pool on Base.
pub const AERODROME_USDC_WETH_VOLATILE: &str = "0xcDAC0d6c6C59727a65F871236188350531885C43";

pub const UNISWAP_V3_POOL_INIT_CODE_HASH: &str = "e34f199b19b2b4f47f68442619d555527d244f78a3297ea89325f843f87b8b54";
pub const PANCAKE_V2_PAIR_INIT_CODE_HASH: &str = "00fb7f630766e6a796048ea87d01acd3068e8ff67d078148a3fa3f4a84f69bd5";
pub const PANCAKE_V3_POOL_INIT_CODE_HASH: &str = "6ce8eb472fa82df5469c6ab6d485f17c3ad13c8cd7af59b3d4a8026c5ce0f7e2";

pub fn h32(s: &str) -> Hash32 {
    Hash32(hex::decode(s).unwrap().try_into().unwrap())
}

pub const NONCE: u64 = 7;
pub const GAS_LIMIT: u64 = 300_000;
pub const BASE_FEE: u128 = 1_000_000_000;
pub const PRIORITY_FEE: u128 = 100_000_000;
pub const MAX_FEE: u128 = 2 * BASE_FEE + PRIORITY_FEE;
pub const FEE_BUDGET: u128 = 10u128.pow(16);
pub const DEADLINE: u64 = 1_800_000_000;
pub const RESERVATION: [u8; 32] = [0x52; 32];
pub const EXECUTOR_EPOCH: u64 = 3;
pub const GENERATION: u32 = 4;
pub const FUNDED_CODE: &[u8] = b"K02 funded contract runtime (fixture)";
pub const POOL_CODE: &[u8] = b"venue pool runtime (fixture)";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Net {
    Ethereum,
    Base,
    Bnb,
}

impl Net {
    pub fn chain_id(self) -> u64 {
        match self {
            Net::Ethereum => 1,
            Net::Base => 8453,
            Net::Bnb => 56,
        }
    }
    pub fn network_id(self) -> NetworkId {
        NetworkId::unchecked(format!("evm-{}", self.chain_id()))
    }
    pub fn fee_model(self) -> EvmFeeModel {
        if self == Net::Base {
            EvmFeeModel::OpStack
        } else {
            EvmFeeModel::L1
        }
    }
    /// Fixture genesis hash; distinct per network.
    pub fn genesis(self) -> [u8; 32] {
        [self.chain_id() as u8; 32]
    }
    /// Synthetic funded contract, distinct per network.
    pub fn funded(self) -> Address {
        [0xf0 | (self.chain_id() % 15) as u8; 20]
    }
}

pub fn executor_sk(net: Net) -> SigningKey {
    let mut b = [0x31u8; 32];
    b[0] = net.chain_id() as u8 | 1;
    SigningKey::from_bytes(&b.into()).unwrap()
}

pub fn executor_key(net: Net) -> KeyDescriptor {
    let pubkey = executor_sk(net).verifying_key().to_encoded_point(true).as_bytes().to_vec();
    KeyDescriptor {
        key_id: KeyId::unchecked(format!("executor-{}", net.chain_id())),
        key_epoch: Epoch(EXECUTOR_EPOCH),
        scheme: SchemeId::EcdsaSecp256k1Keccak256Prehashed,
        public_key: PublicKey { scheme: SchemeId::EcdsaSecp256k1Keccak256Prehashed, bytes: Bytes(pubkey) },
        backend_id: "dev".into(),
        backend_commit: "dev".into(),
        participants: vec![],
        threshold: 1,
        institution_id: InstitutionId::unchecked("inst"),
        environment_id: EnvironmentId::unchecked("isolated"),
        networks: vec![net.network_id()],
        recovery_profile: "none".into(),
    }
}

pub fn executor(net: Net) -> Address {
    address_from_sec1(executor_key(net).public_key.bytes.as_slice()).unwrap()
}

pub fn chain_profile(net: Net) -> ChainProfile {
    ChainProfile {
        evidence_sources: Vec::new(),
        chain_profile_id: ChainProfileId::unchecked(format!("evm-{}-spot", net.chain_id())),
        adapter_id: AdapterId::unchecked("evm"),
        network_id: net.network_id(),
        network_binding: network_binding(net.chain_id(), net.genesis(), net.fee_model()).unwrap(),
        display_name: format!("{net:?}"),
        accepted_versions: vec![VERSION_TYPE2.to_string()],
        finality_commitment: "finalized".into(),
        finality_depth: 1,
        max_evidence_age_seconds: 120,
        accepted_trust_levels: vec![EvidenceTrustLevel::DevelopmentSimulator],
    }
}

pub fn venue(net: Net, action: SpotActionKind) -> VenueDeployment {
    match (net, action) {
        (Net::Ethereum, SpotActionKind::UniswapV3ExactInputSingle) => VenueDeployment::UniswapV3 {
            router: Bytes(addr(ETH_SWAP_ROUTER02).to_vec()),
            factory: Bytes(addr(ETH_V3_FACTORY).to_vec()),
            pool_init_code_hash: h32(UNISWAP_V3_POOL_INIT_CODE_HASH),
        },
        (Net::Base, SpotActionKind::UniswapV3ExactInputSingle) => VenueDeployment::UniswapV3 {
            router: Bytes(addr(BASE_SWAP_ROUTER02).to_vec()),
            factory: Bytes(addr(BASE_V3_FACTORY).to_vec()),
            pool_init_code_hash: h32(UNISWAP_V3_POOL_INIT_CODE_HASH),
        },
        // PancakeSwap V3 shares SwapRouter02's call; `factory` is its CREATE2 deployer.
        (Net::Bnb, SpotActionKind::UniswapV3ExactInputSingle) => VenueDeployment::UniswapV3 {
            router: Bytes(addr(PANCAKE_V3_SMART_ROUTER).to_vec()),
            factory: Bytes(addr(PANCAKE_V3_POOL_DEPLOYER).to_vec()),
            pool_init_code_hash: h32(PANCAKE_V3_POOL_INIT_CODE_HASH),
        },
        (Net::Bnb, SpotActionKind::PancakeV2ExactTokensForTokens) => VenueDeployment::UniswapV2 {
            router: Bytes(addr(PANCAKE_V2_ROUTER).to_vec()),
            factory: Bytes(addr(PANCAKE_V2_FACTORY).to_vec()),
            pair_init_code_hash: h32(PANCAKE_V2_PAIR_INIT_CODE_HASH),
            fee_bps: 25,
        },
        (Net::Base, SpotActionKind::CctpV2DepositForBurn) => {
            VenueDeployment::CctpV2 { token_messenger: Bytes(addr(TOKEN_MESSENGER_V2).to_vec()), burn_token: Bytes(addr(BASE_USDC).to_vec()) }
        }
        (Net::Ethereum, SpotActionKind::OpPortalDeposit) => VenueDeployment::OpPortal { portal: Bytes(addr(BASE_PORTAL_ON_L1).to_vec()), l2_chain_id: 8453 },
        _ => VenueDeployment::None,
    }
}

pub fn spot_profile(net: Net, action: SpotActionKind) -> SpotProfile {
    SpotProfile {
        schema_version: SPOT_PROFILE_SCHEMA_VERSION,
        profile_id: format!("{net:?}-{action:?}-v1").to_lowercase(),
        network_id: net.network_id(),
        chain_id: net.chain_id(),
        executor: Bytes(executor(net).to_vec()),
        executor_epoch: EXECUTOR_EPOCH,
        funded_contract: Bytes(net.funded().to_vec()),
        funded_contract_code_hash: Hash32(oic_adapter_evm::code_hash(FUNDED_CODE)),
        venue: venue(net, action),
        router_family: match venue(net, action) {
            VenueDeployment::UniswapV3 { .. } => Some(oic_adapter_evm::spot::routers::RouterFamily::SwapRouter02),
            VenueDeployment::UniswapV2 { .. } => Some(oic_adapter_evm::spot::routers::RouterFamily::UniswapV2Router02),
            _ => None,
        },
        actions: vec![action],
        max_gas_limit: 500_000,
        enabled: true,
        reviewed_revision: "oic@r0/pkg-oic-o03 fixture".into(),
        order_account: None,
    }
}

pub fn profile_ref(p: &SpotProfile) -> SpotProfileRef {
    SpotProfileRef { profile_id: p.profile_id.clone(), profile_digest: p.digest().unwrap() }
}

pub fn entry(net: Net, token: &str, representation: Representation, mint: &str, decimals: u8, uth_decimals: u8) -> UthAssetEntry {
    UthAssetEntry {
        generation: GENERATION,
        network_id: net.network_id(),
        contract: Bytes(addr(token).to_vec()),
        representation,
        uth_mint: mint.into(),
        decimals,
        uth_decimals,
        accountable_owner: "fixture-desk".into(),
    }
}

/// The isolated D02-style manifest every spot fixture is authorized under.
pub fn manifest() -> UthManifest {
    UthManifest {
        schema_version: UTH_MANIFEST_SCHEMA_VERSION,
        generation: GENERATION,
        entries: vec![
            entry(Net::Ethereum, ETH_USDC, Representation::Native, "uth:usdc", 6, 6),
            entry(Net::Ethereum, ETH_WETH, Representation::WrappedGas, "uth:eth", 18, 18),
            entry(Net::Base, BASE_USDC, Representation::Native, "uth:usdc", 6, 6),
            entry(Net::Base, BASE_USDBC, Representation::Bridged { bridge: "base-standard-bridge".into() }, "uth:usdc", 6, 6),
            entry(Net::Base, BASE_WETH, Representation::WrappedGas, "uth:eth", 18, 18),
            entry(Net::Bnb, BNB_WBNB, Representation::WrappedGas, "uth:bnb", 18, 18),
            entry(Net::Bnb, BNB_USDT, Representation::Native, "uth:usdt", 18, 6),
        ],
    }
}

pub fn want(net: Net, token: &str, representation: Representation, mint: &str, decimals: u8) -> AssetExpectation {
    AssetExpectation { network_id: net.network_id(), contract: addr(token), generation: GENERATION, representation, uth_mint: mint.into(), decimals }
}

pub fn put(items: &mut BTreeMap<String, Bytes>, k: String, v: impl Into<Vec<u8>>) {
    items.insert(k, Bytes(v.into()));
}

/// Finalized evidence at block 2000 for `net`: fees, executor nonce and
/// balance, funded contract code and empty allowance inventory, token
/// decimals, and code at every pool the fixtures derive.
pub fn evidence(net: Net) -> EvidenceBundle {
    let profile = chain_profile(net);
    let ex = executor(net);
    let funded = net.funded();
    let mut items = BTreeMap::new();
    put(&mut items, KEY_CHAIN_ID.into(), net.chain_id().to_be_bytes());
    put(&mut items, KEY_GENESIS_HASH.into(), net.genesis());
    put(&mut items, KEY_BASE_FEE.into(), BASE_FEE.to_be_bytes());
    put(&mut items, KEY_PRIORITY_FEE.into(), PRIORITY_FEE.to_be_bytes());
    put(&mut items, nonce_key(&ex), NONCE.to_be_bytes());
    put(&mut items, code_key(&ex), EMPTY_CODE_HASH);
    put(&mut items, native_balance_key(&ex), (10u128.pow(17)).to_be_bytes());
    put(&mut items, code_key(&funded), oic_adapter_evm::code_hash(FUNDED_CODE));
    let inv = AllowanceInventory { owner: Bytes(funded.to_vec()), as_of_height: 2000, as_of_hash: Bytes(vec![9; 32]), entries: vec![] };
    put(&mut items, allowances_key(&funded), oic_canonical_encoding::canonical_bytes(&inv).unwrap());
    for e in manifest().entries.iter().filter(|e| e.network_id == net.network_id()) {
        let a: Address = e.contract.as_slice().try_into().unwrap();
        put(&mut items, token_decimals_key(&a), vec![e.decimals]);
    }
    for pool in [ETH_USDC_WETH_500, BASE_USDC_WETH_500, PANCAKE_WBNB_USDT, PANCAKE_V3_USDT_WBNB_500, AERODROME_USDC_WETH_VOLATILE] {
        put(&mut items, code_key(&addr(pool)), oic_adapter_evm::code_hash(POOL_CODE));
    }
    if net == Net::Base {
        let p = L1FeeParams {
            l1_base_fee: Amount(20_000_000_000),
            base_fee_scalar: 1368,
            blob_base_fee: Amount(3),
            blob_base_fee_scalar: 810_949,
            operator_fee_gas: 500_000,
            operator_fee: Amount(0),
        };
        put(&mut items, KEY_L1_FEE_PARAMS.into(), oic_canonical_encoding::canonical_bytes(&p).unwrap());
    }
    EvidenceBundle {
        attestations: Vec::new(),
        chain_profile_id: profile.chain_profile_id.clone(),
        network_id: profile.network_id.clone(),
        state: StateReference { height: 2000, hash: Bytes(vec![9; 32]), commitment: "finalized".into() },
        sources: vec![EvidenceSourceId::unchecked("fixture-simulator")],
        trust_level: EvidenceTrustLevel::DevelopmentSimulator,
        observed_at: UnixSeconds(1_700_000_000),
        max_staleness_seconds: 60,
        verifier_version: "test".into(),
        items,
    }
}

pub fn envelope_expectation() -> EnvelopeExpectation {
    EnvelopeExpectation { nonce: NONCE, value: 0, gas_limit: GAS_LIMIT, max_fee_per_gas: MAX_FEE, max_priority_fee_per_gas: PRIORITY_FEE, max_native_fee: FEE_BUDGET }
}

pub fn outer_tx(net: Net, data: Vec<u8>) -> Eip1559Tx {
    Eip1559Tx {
        chain_id: net.chain_id(),
        nonce: NONCE,
        max_priority_fee_per_gas: PRIORITY_FEE,
        max_fee_per_gas: MAX_FEE,
        gas_limit: GAS_LIMIT,
        to: net.funded(),
        value: 0,
        data,
        access_list: vec![],
    }
}

/// The approve, use, clear sequence around `use_call`.
pub fn atomic(token: Address, spender: Address, amount: u128, use_data: Vec<u8>) -> K02Action {
    K02Action {
        reservation_id: RESERVATION,
        deadline: DEADLINE,
        calls: vec![
            ExecutorCall { target: token, value: 0, data: encode_approve(&spender, amount) },
            ExecutorCall { target: spender, value: 0, data: use_data },
            ExecutorCall { target: token, value: 0, data: encode_approve(&spender, 0) },
        ],
    }
}

/// One spot scenario: everything `verify_spot_action` reads, editable.
#[derive(Clone)]
pub struct Scenario {
    pub net: Net,
    pub chain: ChainProfile,
    pub enrolled: Vec<SpotProfile>,
    pub key: KeyDescriptor,
    pub manifest: UthManifest,
    pub order: SpotOrder,
    pub evidence: EvidenceBundle,
    pub action: K02Action,
    pub tx: Eip1559Tx,
    pub policy: SpotPolicy,
    /// The K02 `OrderAccount.executeSwap` call.
    pub swap: Option<ExecuteSwap>,
    /// The K02 `OrderAccount.executeBurn` call. With neither, the
    /// scenario sends the legacy `action`.
    pub burn: Option<ExecuteBurn>,
}

impl Scenario {
    pub fn bytes(&self) -> Vec<u8> {
        let mut tx = self.tx.clone();
        tx.data = match (&self.swap, &self.burn) {
            (Some(call), _) => encode_execute_swap(call),
            (None, Some(call)) => encode_execute_burn(call),
            (None, None) => encode_k02_action(&self.action),
        };
        EvmTx::Type2(tx).encode_unsigned()
    }

    pub fn verify(&self) -> OicResult<VerifiedSpot> {
        verify_spot_action(&self.bytes(), &self.chain, &self.enrolled, &self.key, &self.manifest, &self.order, &self.evidence, &self.policy)
    }

    /// The use call's calldata.
    pub fn use_data(&mut self) -> &mut Vec<u8> {
        &mut self.action.calls[1].data
    }

    /// The mandate, for edits; call [`Self::resign`] afterwards to keep
    /// the desk signature valid.
    pub fn mandate(&mut self) -> &mut Mandate {
        &mut self.swap.as_mut().expect("an OrderAccount scenario").mandate
    }

    /// The OrderAccount venue call.
    pub fn venue_call(&mut self) -> &mut Vec<u8> {
        &mut self.swap.as_mut().expect("an OrderAccount scenario").venue_call
    }

    /// Wrap the (edited) mandate in a fresh [`k02_order`], sign it with the
    /// owner key, and reserve that order (D97).
    pub fn resign(&mut self) {
        let digest = match (&self.swap, &self.burn) {
            (Some(call), _) => call.mandate.digest(),
            (None, Some(call)) => call.mandate.digest(),
            (None, None) => return,
        };
        let order = k02_order(digest);
        let signature = sign_order(&desk_sk(), &order);
        if let Some(terms) = self.order.order_account.as_mut() {
            terms.order_digest = order.digest();
        }
        if let Some(call) = self.swap.as_mut() {
            (call.order, call.signature) = (order, signature);
        } else if let Some(call) = self.burn.as_mut() {
            (call.order, call.signature) = (order, signature);
        }
    }

    /// The order the call carries, for edits; it is not re-signed.
    pub fn executor_order(&mut self) -> &mut ExecutorOrder {
        match (self.swap.as_mut(), self.burn.as_mut()) {
            (Some(call), _) => &mut call.order,
            (None, Some(call)) => &mut call.order,
            (None, None) => panic!("an OrderAccount scenario"),
        }
    }

    /// The order signature the call carries.
    pub fn order_signature(&mut self) -> &mut Vec<u8> {
        match (self.swap.as_mut(), self.burn.as_mut()) {
            (Some(call), _) => &mut call.signature,
            (None, Some(call)) => &mut call.signature,
            (None, None) => panic!("an OrderAccount scenario"),
        }
    }

    /// The burn mandate, for edits; call [`Self::resign`] afterwards.
    pub fn burn_mandate(&mut self) -> &mut BurnMandate {
        &mut self.burn.as_mut().expect("an OrderAccount burn scenario").mandate
    }

    /// Edit the reserved OrderAccount terms.
    pub fn oa_terms(&mut self) -> &mut OrderAccountTerms {
        self.order.order_account.as_mut().expect("an OrderAccount scenario")
    }
}

#[allow(clippy::too_many_arguments)]
fn scenario(net: Net, action: SpotActionKind, input: AssetExpectation, input_units: u64, terms: SpotTerms, use_call: Vec<u8>, spender: Address, amount_in: u128) -> Scenario {
    let p = spot_profile(net, action);
    let m = manifest();
    let order = SpotOrder {
        profile_ref: Some(profile_ref(&p)),
        action,
        manifest_digest: m.digest().unwrap(),
        envelope: envelope_expectation(),
        reservation_id: RESERVATION,
        deadline: DEADLINE,
        input: input.clone(),
        input_units,
        terms,
        order_account: None,
    };
    Scenario {
        net,
        chain: chain_profile(net),
        enrolled: vec![p],
        key: executor_key(net),
        manifest: m,
        order,
        evidence: evidence(net),
        action: atomic(input.contract, spender, amount_in, use_call),
        tx: outer_tx(net, vec![]),
        // These scenarios send the legacy `execute` batch.
        policy: SpotPolicy { k02_abi: K02Abi::LegacyExecuteBatch, ..SpotPolicy::default() },
        swap: None,
        burn: None,
    }
}

/// 100 USDC into WETH with a floor of 0.03 WETH through the 0.05% pool.
pub const SWAP_IN_UNITS: u64 = 100_000_000;
pub const SWAP_MIN_OUT_UNITS: u64 = 30_000_000_000_000_000;

/// O03.06: USDC to WETH on Ethereum or Base via SwapRouter02.
pub fn uniswap_scenario(net: Net) -> Scenario {
    let (usdc, weth, router) = match net {
        Net::Ethereum => (ETH_USDC, ETH_WETH, ETH_SWAP_ROUTER02),
        Net::Base => (BASE_USDC, BASE_WETH, BASE_SWAP_ROUTER02),
        Net::Bnb => panic!("no Uniswap fixture on BNB"),
    };
    let call = encode_exact_input_single(&ExactInputSingle {
        token_in: addr(usdc),
        token_out: addr(weth),
        fee: 500,
        recipient: net.funded(),
        amount_in: u128::from(SWAP_IN_UNITS),
        amount_out_minimum: u128::from(SWAP_MIN_OUT_UNITS),
        sqrt_price_limit: [0; 32],
    });
    let terms = SpotTerms::Swap {
        output: want(net, weth, Representation::WrappedGas, "uth:eth", 18),
        min_output_units: SWAP_MIN_OUT_UNITS,
        recipient: net.funded(),
        fee_tier: 500,
        sqrt_price_limit: [0; 32],
    };
    scenario(
        net,
        SpotActionKind::UniswapV3ExactInputSingle,
        want(net, usdc, Representation::Native, "uth:usdc", 6),
        SWAP_IN_UNITS,
        terms,
        call,
        addr(router),
        u128::from(SWAP_IN_UNITS),
    )
}

/// 0.5 WBNB into USDT (18 decimals) with a floor of 300 USDT.
pub const BNB_IN_UNITS: u64 = 500_000_000_000_000_000;
pub const BNB_MIN_OUT_UNITS: u64 = 300_000_000;
pub const BNB_MIN_OUT_NATIVE: u128 = 300_000_000 * 1_000_000_000_000;

/// O03.07: WBNB to USDT on BNB via PancakeSwap v2.
pub fn pancake_scenario() -> Scenario {
    let net = Net::Bnb;
    let call = encode_swap_exact_tokens_for_tokens(&SwapExactTokensForTokens {
        amount_in: u128::from(BNB_IN_UNITS),
        amount_out_min: BNB_MIN_OUT_NATIVE,
        path: vec![addr(BNB_WBNB), addr(BNB_USDT)],
        to: net.funded(),
        deadline: DEADLINE,
    });
    let terms = SpotTerms::Swap {
        output: want(net, BNB_USDT, Representation::Native, "uth:usdt", 18),
        min_output_units: BNB_MIN_OUT_UNITS,
        recipient: net.funded(),
        fee_tier: 0,
        sqrt_price_limit: [0; 32],
    };
    scenario(
        net,
        SpotActionKind::PancakeV2ExactTokensForTokens,
        want(net, BNB_WBNB, Representation::WrappedGas, "uth:bnb", 18),
        BNB_IN_UNITS,
        terms,
        call,
        addr(PANCAKE_V2_ROUTER),
        u128::from(BNB_IN_UNITS),
    )
}

/// O03.08: a Base CCTP burn of `amount` USDC with `call` as the
/// recorded or encoded `depositForBurn` calldata.
pub fn cctp_scenario(amount: u64, call: Vec<u8>, terms: oic_adapter_evm::spot::cctp::BurnTerms) -> Scenario {
    let net = Net::Base;
    scenario(
        net,
        SpotActionKind::CctpV2DepositForBurn,
        want(net, BASE_USDC, Representation::Native, "uth:usdc", 6),
        amount,
        SpotTerms::Burn(terms),
        call,
        addr(TOKEN_MESSENGER_V2),
        u128::from(amount),
    )
}

/// Sign `digest` with `sk`: 65 bytes r || s || v.
pub fn sign(sk: &SigningKey, digest: &[u8; 32]) -> oic_adapter_evm::tx::RawSignature {
    let (sig, recid) = sk.sign_prehash_recoverable(digest).unwrap();
    let b = sig.to_bytes();
    oic_adapter_evm::tx::RawSignature { y_parity: recid.to_byte(), r: b[..32].try_into().unwrap(), s: b[32..].try_into().unwrap() }
}

/// K02's public test desk key, `keccak256("k02-desk")`; its address is
/// the owner in uvm `contracts/evm/test/vectors/order_account_mandate_v0.json`.
pub fn desk_sk() -> SigningKey {
    SigningKey::from_bytes(&oic_adapter_evm::address::keccak256(b"k02-desk").into()).unwrap()
}

pub fn desk() -> Address {
    address_from_sec1(desk_sk().verifying_key().to_encoded_point(true).as_bytes()).unwrap()
}

/// Synthetic enrolled exit destination, distinct per network.
pub fn destination(net: Net) -> Address {
    let mut a = [0xde; 20];
    a[19] = net.chain_id() as u8;
    a
}

pub const FEE_RECIPIENT: Address = [0xfe; 20];
pub const MAPPING_DIGEST: [u8; 32] = [0x6d; 32];
pub const GRANT_ID: u64 = 1;
pub const BRANCH: [u8; 32] = [0xb7; 32];
pub const ORDER_NONCE: u64 = 7;

/// One OrderAccount order's figures in UTH units.
#[derive(Clone, Copy)]
pub struct OaFigures {
    pub input: u64,
    pub min_out: u64,
    pub net_min_out: u64,
    pub outside: u64,
    pub fee: u64,
    pub max_fee: u64,
}

/// K02's X02 figures: 99.4 USDC in, 0.033 WETH token floor, 0.03285 WETH
/// net floor plus 0.00012 WETH outside cost, 0.10 USDC fee under 0.15.
pub const OA_USDC_WETH: OaFigures = OaFigures {
    input: 99_400_000,
    min_out: 33_000_000_000_000_000,
    net_min_out: 32_850_000_000_000_000,
    outside: 120_000_000_000_000,
    fee: 100_000,
    max_fee: 150_000,
};

/// 100 USDT (18 native decimals) into WBNB with a 0.15 WBNB floor.
pub const OA_USDT_WBNB: OaFigures = OaFigures {
    input: 100_000_000,
    min_out: 150_000_000_000_000_000,
    net_min_out: 149_000_000_000_000_000,
    outside: 500_000_000_000_000,
    fee: 100_000,
    max_fee: 150_000,
};

/// O03.05-O03.07 under K02 `OrderAccount.executeSwap`: USDC to WETH via
/// SwapRouter02 on Ethereum and Base, USDT to WBNB via PancakeSwap V3 on
/// BNB, proceeds to the account.
pub fn order_account_scenario(net: Net) -> Scenario {
    let (tin, tout, rin, rout, min_in, mint_out, f) = match net {
        Net::Ethereum => (ETH_USDC, ETH_WETH, Representation::Native, Representation::WrappedGas, "uth:usdc", "uth:eth", OA_USDC_WETH),
        Net::Base => (BASE_USDC, BASE_WETH, Representation::Native, Representation::WrappedGas, "uth:usdc", "uth:eth", OA_USDC_WETH),
        Net::Bnb => (BNB_USDT, BNB_WBNB, Representation::Native, Representation::WrappedGas, "uth:usdt", "uth:bnb", OA_USDT_WBNB),
    };
    let action = SpotActionKind::UniswapV3ExactInputSingle;
    let m = manifest();
    let input = want(net, tin, rin, min_in, 18);
    let output = want(net, tout, rout, mint_out, 18);
    let entry_in = m.entries.iter().find(|e| e.contract.as_slice() == addr(tin)).unwrap().clone();
    let entry_out = m.entries.iter().find(|e| e.contract.as_slice() == addr(tout)).unwrap().clone();
    let input = AssetExpectation { decimals: entry_in.decimals, ..input };
    let output = AssetExpectation { decimals: entry_out.decimals, ..output };
    let to_in = |u: u64| oic_adapter_evm::spot::assets::uth_to_native(u, &entry_in).unwrap();
    let to_out = |u: u64| oic_adapter_evm::spot::assets::uth_to_native(u, &entry_out).unwrap();
    let VenueDeployment::UniswapV3 { router, factory, pool_init_code_hash } = venue(net, action) else { unreachable!() };
    let router: Address = router.as_slice().try_into().unwrap();
    let pool = oic_adapter_evm::spot::swap::uniswap_v3_pool(&factory.as_slice().try_into().unwrap(), &pool_init_code_hash.0, &addr(tin), &addr(tout), 500).unwrap();
    let mut profile = spot_profile(net, action);
    profile.order_account = Some(OrderAccountDeployment {
        owner: Bytes(desk().to_vec()),
        destination: Bytes(destination(net).to_vec()),
        l1_counterpart: (net == Net::Base).then(|| Bytes(Net::Ethereum.funded().to_vec())),
        burns: vec![],
        portals: vec![],
        venues: vec![OrderAccountVenue {
            kind: KIND_SWAP_ROUTER_02,
            router: Bytes(router.to_vec()),
            spender: Bytes(router.to_vec()),
            pool: Bytes(pool.to_vec()),
            token_in: Bytes(addr(tin).to_vec()),
            token_out: Bytes(addr(tout).to_vec()),
            fee: 500,
            mapping_digest: Hash32(MAPPING_DIGEST),
        }],
    });
    let mandate = Mandate {
        network: net.chain_id(),
        account: net.funded(),
        grant_id: GRANT_ID,
        entitlement: RESERVATION,
        branch: BRANCH,
        order_nonce: ORDER_NONCE,
        venue_kind: KIND_SWAP_ROUTER_02,
        mapping_digest: MAPPING_DIGEST,
        router,
        spender: router,
        pool,
        token_in: addr(tin),
        token_out: addr(tout),
        fee: 500,
        recipient: net.funded(),
        max_in: to_in(f.input),
        max_fee: to_in(f.max_fee),
        fee_recipient: FEE_RECIPIENT,
        min_out: to_out(f.min_out),
        net_min_out: to_out(f.net_min_out),
        max_outside_cost: to_out(f.outside),
        deadline: DEADLINE,
    };
    let venue_call = encode_exact_input_single(&ExactInputSingle {
        token_in: addr(tin),
        token_out: addr(tout),
        fee: 500,
        recipient: net.funded(),
        amount_in: to_in(f.input),
        amount_out_minimum: mandate.output_floor().unwrap(),
        sqrt_price_limit: [0; 32],
    });
    let fee = to_in(f.fee);
    let order = SpotOrder {
        profile_ref: Some(profile_ref(&profile)),
        action,
        manifest_digest: m.digest().unwrap(),
        envelope: envelope_expectation(),
        reservation_id: RESERVATION,
        deadline: DEADLINE,
        input,
        input_units: f.input,
        terms: SpotTerms::Swap { output, min_output_units: f.min_out, recipient: net.funded(), fee_tier: 500, sqrt_price_limit: [0; 32] },
        order_account: Some(OrderAccountTerms {
            order_digest: [0; 32],
            grant_id: GRANT_ID,
            branch: BRANCH,
            order_nonce: ORDER_NONCE,
            mapping_digest: MAPPING_DIGEST,
            fee_units: f.fee,
            max_fee_units: f.max_fee,
            fee_recipient: FEE_RECIPIENT,
            net_min_out_units: f.net_min_out,
            max_outside_cost_units: f.outside,
        }),
    };
    let mut s = Scenario {
        net,
        chain: chain_profile(net),
        enrolled: vec![profile],
        key: executor_key(net),
        manifest: m,
        order,
        evidence: evidence(net),
        action: K02Action { reservation_id: RESERVATION, deadline: DEADLINE, calls: vec![] },
        tx: outer_tx(net, vec![]),
        policy: SpotPolicy::default(),
        swap: Some(ExecuteSwap { order: k02_order([0; 32]), mandate, signature: vec![], fee, venue_call }),
        burn: None,
    };
    s.resign();
    s
}

/// K02's synthetic order for one action (`OrderAccountFixture._orderWith`
/// at uvm `4a5332209`): one EVM action whose payload digest is the
/// mandate digest, `uihRoot` the order id (the reservation).
pub fn k02_order(mandate: [u8; 32]) -> ExecutorOrder {
    use oic_adapter_evm::address::keccak256;
    ExecutorOrder {
        operation: "op-k02-order-account".into(),
        wallet: keccak256(b"k02 synthetic wallet"),
        wallet_revision: 1,
        mandate,
        uih_root: RESERVATION,
        grant_id: "k02-grant-synthetic".into(),
        action_expiry_height: 1000,
        actions: vec![ExecutorAction { role: 1, executor: keccak256(b"k02 evm executor"), payload_digest: mandate, nonce_slot: [0; 32] }],
    }
}

/// `r || s || v` (v 27 or 28) over the order digest.
pub fn sign_order(sk: &SigningKey, order: &ExecutorOrder) -> Vec<u8> {
    signature_bytes(&sign(sk, &order.digest()))
}

/// Re-pin the scenario's reservation to its (edited) first profile.
pub fn repin(s: &mut Scenario) {
    s.order.profile_ref = Some(profile_ref(&s.enrolled[0]));
}

/// Synthetic authenticated Solana destination for K02 burns.
pub fn burn_recipient() -> oic_adapter_evm::spot::cctp::SolanaRecipient {
    oic_adapter_evm::spot::cctp::SolanaRecipient { owner: [0x0a; 32], mint: [0x55; 32], token_program: [0x06; 32], token_account: [0x27; 32], account_exists: true }
}

/// A relay an order may pin as destination caller (non-default since D113).
pub const RELAY: [u8; 32] = [0xc8; 32];
pub const BURN_UNITS: u64 = 99_400_000;
pub const BURN_MAX_FEE: u128 = 10_000;

pub fn burn_terms() -> oic_adapter_evm::spot::cctp::BurnTerms {
    use oic_adapter_evm::spot::cctp::*;
    BurnTerms {
        amount: u128::from(BURN_UNITS),
        destination_domain: SOLANA_DOMAIN,
        recipient: burn_recipient(),
        approved_mint: [0x55; 32],
        caller: CallerPolicy::Anyone,
        max_fee_ceiling: BURN_MAX_FEE,
        finality_threshold: 1000,
        account_creation_permitted: false,
    }
}

/// O03.08 under K02 `OrderAccount.executeBurn`: 99.4 USDC burned on Base
/// to the authenticated Solana token account, destination caller zero (D113 (c)).
pub fn order_account_burn_scenario() -> Scenario {
    let net = Net::Base;
    let mut s = cctp_scenario(BURN_UNITS, vec![], burn_terms());
    s.policy = SpotPolicy::default();
    let p = &mut s.enrolled[0];
    p.order_account = Some(OrderAccountDeployment {
        owner: Bytes(desk().to_vec()),
        destination: Bytes(destination(net).to_vec()),
        l1_counterpart: Some(Bytes(Net::Ethereum.funded().to_vec())),
        venues: vec![],
        burns: vec![OrderAccountBurnRoute {
            messenger: Bytes(addr(TOKEN_MESSENGER_V2).to_vec()),
            burn_token: Bytes(addr(BASE_USDC).to_vec()),
            destination_domain: 5,
            mint_recipient: Hash32([0x27; 32]),
            destination_caller: Hash32([0; 32]),
        }],
        portals: vec![],
    });
    repin(&mut s);
    s.order.order_account = Some(OrderAccountTerms {
        order_digest: [0; 32],
        grant_id: GRANT_ID,
        branch: BRANCH,
        order_nonce: ORDER_NONCE,
        mapping_digest: [0; 32],
        fee_units: 0,
        max_fee_units: 0,
        fee_recipient: [0; 20],
        net_min_out_units: 0,
        max_outside_cost_units: 0,
    });
    let mandate = BurnMandate {
        network: net.chain_id(),
        account: net.funded(),
        grant_id: GRANT_ID,
        entitlement: RESERVATION,
        branch: BRANCH,
        order_nonce: ORDER_NONCE,
        messenger: addr(TOKEN_MESSENGER_V2),
        burn_token: addr(BASE_USDC),
        amount: u128::from(BURN_UNITS),
        destination_domain: 5,
        mint_recipient: [0x27; 32],
        destination_caller: [0; 32],
        max_fee: BURN_MAX_FEE,
        min_finality_threshold: 1000,
        deadline: DEADLINE,
    };
    s.burn = Some(ExecuteBurn { order: k02_order([0; 32]), mandate, signature: vec![] });
    s.resign();
    s
}

/// O03.10 under K02 `OrderAccount.executeDeposit`: the L1 account deposits
/// the Base `executeSwap` of [`order_account_scenario`] through the portal.
#[derive(Clone)]
pub struct DepositScenario {
    /// The L1 profile, with the portal route to the Base account.
    pub l1: SpotProfile,
    pub plan: fallback::FallbackPlan,
    pub refs: fallback::DepositRefs,
    pub mandate: DepositMandate,
}

impl DepositScenario {
    /// `executeDeposit` calldata carrying `order`.
    pub fn calldata(&self, order: ExecutorOrder, signature: Vec<u8>) -> Vec<u8> {
        encode_execute_deposit(&ExecuteDeposit { order, mandate: self.mandate.clone(), signature, data: self.plan.authorized_payload.as_slice().to_vec() })
    }
}

/// The deposit lane's reservation id.
pub const DEPOSIT_RESERVATION: [u8; 32] = [0x53; 32];

pub fn order_account_deposit_scenario() -> DepositScenario {
    use fallback::*;
    let base = order_account_scenario(Net::Base);
    let payload = encode_execute_swap(base.swap.as_ref().unwrap());
    let lane = |l, id| LaneReservation { lane: l, reservation_id: Hash32(id), parent: Hash32([0x50; 32]), fee_budget: Amount(10u128.pow(16)) };
    let mut l1 = spot_profile(Net::Ethereum, SpotActionKind::OpPortalDeposit);
    l1.order_account = Some(OrderAccountDeployment {
        owner: Bytes(desk().to_vec()),
        destination: Bytes(destination(Net::Ethereum).to_vec()),
        l1_counterpart: None,
        venues: vec![],
        burns: vec![],
        portals: vec![OrderAccountPortalRoute {
            portal: Bytes(addr(BASE_PORTAL_ON_L1).to_vec()),
            to: Bytes(Net::Base.funded().to_vec()),
            l1_counterpart: base.enrolled[0].order_account.as_ref().unwrap().l1_counterpart.clone(),
        }],
    });
    let mandate = DepositMandate {
        network: 1,
        account: Net::Ethereum.funded(),
        grant_id: GRANT_ID,
        entitlement: DEPOSIT_RESERVATION,
        branch: BRANCH,
        order_nonce: 9,
        portal: addr(BASE_PORTAL_ON_L1),
        to: Net::Base.funded(),
        value: 0,
        gas_limit: 300_000,
        data_hash: oic_adapter_evm::address::keccak256(&payload),
        deadline: DEADLINE,
    };
    DepositScenario {
        l1,
        plan: FallbackPlan {
            parent: Hash32([0x50; 32]),
            principal_units: Amount(99_400_000),
            lanes: vec![lane(Lane::Direct, RESERVATION), lane(Lane::NonceBurn, [0x51; 32]), lane(Lane::OperationDeposit, DEPOSIT_RESERVATION)],
            base_executor: Bytes(executor(Net::Base).to_vec()),
            base_chain_id: 8453,
            disputed_nonce: NONCE,
            base_funded_contract: Bytes(Net::Base.funded().to_vec()),
            l1_funded_contract: Bytes(Net::Ethereum.funded().to_vec()),
            authorized_payload: Bytes(payload),
            deadline: DEADLINE,
            deposit_gas_limit: 300_000,
        },
        refs: DepositRefs { order_digest: k02_order(mandate.digest()).digest(), grant_id: GRANT_ID, branch: BRANCH, order_nonce: 9 },
        mandate,
    }
}
