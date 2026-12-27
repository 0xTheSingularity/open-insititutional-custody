//! Live public-testnet chains for the testnet stack profile.
//!
//! **Not audited; never use with real funds.** Testnet coins only.
//!
//! How to use it:
//!
//! 1. [`LiveConfig::from_env`] reads the RPC endpoints. Each defaults to a
//!    public testnet endpoint; set `OIC_SEPOLIA_RPC_URL`,
//!    `OIC_SOLANA_DEVNET_RPC_URL`, `OIC_BITCOIN_SIGNET_ESPLORA_URL` or
//!    `OIC_XRPL_TESTNET_RPC_URL` to use a provider URL that carries an API key. Keys stay in the environment;
//!    clients redact them from errors and nothing writes them to disk.
//! 2. [`LiveChains::connect`] connects the EVM, Solana and Bitcoin clients,
//!    and the XRPL client for an install whose ceremony has an XRPL key. Each client's own
//!    `mainnet_enabled` check (`oic_service_chain_rpc::network`) refuses a
//!    mainnet endpoint, and [`LiveChains::connect`] also refuses any network
//!    other than the one each profile names, so a mainnet URL fails closed.
//! 3. Register the clients with the broadcaster (they are `ChainClient`s),
//!    the builder (through [`EvmRpcEvidence`], [`SolanaRpcEvidence`],
//!    [`BitcoinRpcEvidence`] and [`XrplRpcEvidence`]) and the reconciler (through [`Paced`] block
//!    sources; Solana through [`SolanaWatchedBlocks`] as well).
//!
//! Verify: `cargo test -p oic-service-local-stack --test testnet_live -- --ignored`
//! (reads the live public testnets; needs network access).
use oic_adapter_solana::address::{associated_token_address, from_base58, to_base58, to_pubkey, Pubkey};
use oic_chain_simulator::evm::EvmGasCall;
use crate::provision::NetworkKind;
use oic_domain_types::*;
use oic_service_broadcaster::Commitment;
use oic_service_builder::{EvidenceCommitment, EvidenceRequest, EvidenceSource};
use oic_service_chain_rpc::bitcoin::{BitcoinNetwork, BitcoinRpcClient, BitcoinRpcConfig};
use oic_service_chain_rpc::evm::{EvmRpcClient, EvmRpcConfig};
use oic_service_chain_rpc::jsonrpc::Endpoint;
use oic_service_chain_rpc::solana::{SolanaRpcClient, SolanaRpcConfig};
use oic_service_chain_rpc::xrpl::{XrplNetwork, XrplRpcClient, XrplRpcConfig};
use oic_service_api::ScanMover;
use oic_service_reconciler::{BlockSource, IndexedBlock, Reconciler};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Public Ethereum Sepolia JSON-RPC endpoint used when `OIC_SEPOLIA_RPC_URL` is unset.
pub const DEFAULT_SEPOLIA_RPC: &str = "https://ethereum-sepolia-rpc.publicnode.com";
/// Public Solana devnet JSON-RPC endpoint used when `OIC_SOLANA_DEVNET_RPC_URL` is unset.
pub const DEFAULT_SOLANA_DEVNET_RPC: &str = "https://api.devnet.solana.com";

/// Singularity JSON-RPC endpoint used when `OIC_SINGULARITY_RPC_URL` is unset.
pub const DEFAULT_SINGULARITY_RPC: &str = "https://rpc.thesingularity.so";

/// The networks a live install expects each endpoint to serve.
#[derive(Clone, Debug)]
pub struct Expected {
    pub evm_chain_id: u64,
    pub evm_name: &'static str,
    pub solana_genesis: String,
    pub solana_name: &'static str,
    pub solana_symbol: &'static str,
    pub bitcoin: BitcoinNetwork,
    pub bitcoin_name: &'static str,
    pub xrpl: XrplNetwork,
    pub xrpl_name: &'static str,
}

impl Expected {
    /// Sepolia, Solana devnet, Bitcoin signet and the XRPL testnet for
    /// [`NetworkKind::Testnet`]; Ethereum, Solana mainnet-beta, Bitcoin and
    /// the XRP Ledger for [`NetworkKind::Mainnet`]. A testnet install with
    /// [`crate::testnet::singularity_genesis`] has that chain, not devnet.
    pub fn for_kind(kind: NetworkKind) -> OicResult<Self> {
        let (solana_genesis, solana_name, solana_symbol) = match (kind, crate::testnet::singularity_genesis()?) {
            (NetworkKind::Mainnet, _) => (oic_service_chain_rpc::network::SOLANA_MAINNET_GENESIS.into(), "Solana mainnet-beta (REAL FUNDS)", "SOL"),
            (_, Some(genesis)) => (genesis, "Singularity (internal testnet)", "SING"),
            (_, None) => (crate::testnet::SOLANA_DEVNET_GENESIS.into(), "Solana devnet (testnet)", "SOL"),
        };
        match kind {
            NetworkKind::Testnet => Ok(Expected {
                evm_chain_id: 11_155_111,
                evm_name: "Ethereum Sepolia (testnet)",
                solana_genesis,
                solana_name,
                solana_symbol,
                bitcoin: BitcoinNetwork::Signet,
                bitcoin_name: "Bitcoin signet (testnet)",
                xrpl: XrplNetwork::Testnet,
                xrpl_name: "XRPL testnet (testnet)",
            }),
            NetworkKind::Mainnet => Ok(Expected {
                evm_chain_id: 1,
                evm_name: "Ethereum mainnet (REAL FUNDS)",
                solana_genesis,
                solana_name,
                solana_symbol,
                bitcoin: BitcoinNetwork::Mainnet,
                bitcoin_name: "Bitcoin mainnet (REAL FUNDS)",
                xrpl: XrplNetwork::Mainnet,
                xrpl_name: "XRP Ledger mainnet (REAL FUNDS)",
            }),
            NetworkKind::Simulator => Err(OicError::invalid_request("the simulator profile has no live endpoints")),
        }
    }
}

/// RPC endpoints of a live profile. Never serialized: a URL may embed a
/// provider key.
#[derive(Clone)]
pub struct LiveConfig {
    pub kind: NetworkKind,
    pub sepolia_rpc: String,
    pub solana_devnet_rpc: String,
    pub bitcoin_signet_esplora: String,
    pub xrpl_testnet_rpc: String,
    /// Passed to every client's own mainnet refusal; `true` only through the
    /// compiled, reviewed gate (`crate::network`).
    pub mainnet_enabled: bool,
}

impl LiveConfig {
    /// Endpoints from the environment, defaulting to public RPCs. Testnet
    /// reads `OIC_SEPOLIA_RPC_URL`, `OIC_SOLANA_DEVNET_RPC_URL`,
    /// `OIC_BITCOIN_SIGNET_ESPLORA_URL` and `OIC_XRPL_TESTNET_RPC_URL`, and
    /// `OIC_SINGULARITY_RPC_URL` instead of the devnet one when
    /// `OIC_SINGULARITY_GENESIS` is set;
    /// mainnet reads `OIC_ETHEREUM_RPC_URL`, `OIC_SOLANA_MAINNET_RPC_URL`,
    /// `OIC_BITCOIN_ESPLORA_URL` and `OIC_XRPL_RPC_URL`.
    pub fn from_env(kind: NetworkKind, mainnet_enabled: bool) -> Self {
        let var = |name: &str, default: &str| std::env::var(name).ok().filter(|v| !v.is_empty()).unwrap_or_else(|| default.to_string());
        let (evm, sol, btc, xrp) = if kind == NetworkKind::Mainnet {
            (
                var("OIC_ETHEREUM_RPC_URL", "https://ethereum-rpc.publicnode.com"),
                var("OIC_SOLANA_MAINNET_RPC_URL", "https://api.mainnet-beta.solana.com"),
                var("OIC_BITCOIN_ESPLORA_URL", BitcoinNetwork::Mainnet.public_url()),
                var("OIC_XRPL_RPC_URL", XrplNetwork::Mainnet.public_url()),
            )
        } else {
            (
                var("OIC_SEPOLIA_RPC_URL", DEFAULT_SEPOLIA_RPC),
                // A malformed genesis is refused by `Expected::for_kind` before any connection.
                match crate::testnet::singularity_genesis() {
                    Ok(None) => var("OIC_SOLANA_DEVNET_RPC_URL", DEFAULT_SOLANA_DEVNET_RPC),
                    _ => var("OIC_SINGULARITY_RPC_URL", DEFAULT_SINGULARITY_RPC),
                },
                var("OIC_BITCOIN_SIGNET_ESPLORA_URL", BitcoinNetwork::Signet.public_url()),
                var("OIC_XRPL_TESTNET_RPC_URL", XrplNetwork::Testnet.public_url()),
            )
        };
        LiveConfig { kind, sepolia_rpc: evm, solana_devnet_rpc: sol, bitcoin_signet_esplora: btc, xrpl_testnet_rpc: xrp, mainnet_enabled }
    }
}

/// Refuse a provider URL that would send its API key in clear text: live
/// endpoints must be `https://`, except a node on this machine
/// (`127.0.0.1`, `localhost`, `[::1]`). Checked before any request, since
/// the first request already carries the key.
pub fn require_https(url: &str) -> OicResult<()> {
    // Parse as the HTTP client will (WHATWG rules), so the host checked is
    // the host connected to: `http://evil.example\@localhost/` is evil.example.
    let parsed = reqwest::Url::parse(url).map_err(|_| OicError::invalid_request("a live chain endpoint is not a valid URL"))?;
    let loopback = parsed.host_str().is_some_and(|h| {
        h == "localhost" || h.trim_start_matches('[').trim_end_matches(']').parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
    });
    if parsed.scheme() == "https" || (parsed.scheme() == "http" && loopback) {
        Ok(())
    } else {
        Err(OicError::invalid_request("live chain endpoints must use https:// (plain http is allowed only for a node on 127.0.0.1, localhost or [::1]); the URL may carry a provider key"))
    }
}

/// The connected live clients.
pub struct LiveChains {
    pub evm: Arc<EvmRpcClient>,
    pub solana: Arc<SolanaRpcClient>,
    pub bitcoin: Arc<BitcoinRpcClient>,
    /// `None` for an install from a ceremony without an XRPL key, which
    /// never reads the XRPL endpoint.
    pub xrpl: Option<Arc<XrplRpcClient>>,
    pub config: LiveConfig,
}

impl LiveChains {
    /// Connect the clients (XRPL only `with_xrpl`) and refuse (`ScopeMismatch`) an endpoint
    /// that serves any network other than [`Expected::for_kind`] names, so a
    /// mainnet or wrong-cluster URL in a testnet install never reaches a
    /// signer.
    ///
    /// `keys` are the install's evidence keys ([`crate::testnet::evidence_keys`]);
    /// each client enrolls its key in its profile and attests its evidence
    /// with it. `with_xrpl` needs `keys.xrpl`.
    pub fn connect(config: LiveConfig, keys: &crate::testnet::EvidenceKeys, with_xrpl: bool) -> OicResult<Self> {
        let want = Expected::for_kind(config.kind)?;
        for url in [&config.sepolia_rpc, &config.solana_devnet_rpc, &config.bitcoin_signet_esplora, &config.xrpl_testnet_rpc] {
            require_https(url)?;
        }
        let mut evm = EvmRpcConfig::development(config.sepolia_rpc.clone());
        evm.display_name = want.evm_name.into();
        evm.source_id = EvidenceSourceId::unchecked("evm-rpc");
        evm.finality_depth = 2;
        evm.timeout = Duration::from_secs(20);
        evm.mainnet_enabled = config.mainnet_enabled;
        evm.evidence_seed = keys.evm;
        let evm = EvmRpcClient::connect(evm)?;
        if evm.chain_id() != want.evm_chain_id {
            return Err(OicError::scope(format!("the EVM endpoint serves chain id {}, not {} ({})", evm.chain_id(), want.evm_chain_id, want.evm_name)));
        }
        let mut solana = SolanaRpcConfig::development(config.solana_devnet_rpc.clone());
        solana.display_name = want.solana_name.into();
        solana.source_id = EvidenceSourceId::unchecked("solana-rpc");
        solana.timeout = Duration::from_secs(20);
        solana.mainnet_enabled = config.mainnet_enabled;
        solana.evidence_seed = keys.solana;
        let solana = SolanaRpcClient::connect(solana)?;
        if to_base58(&solana.genesis_hash()) != want.solana_genesis {
            return Err(OicError::scope(format!("the Solana endpoint does not serve {}", want.solana_name)));
        }
        let mut bitcoin = BitcoinRpcConfig::public(want.bitcoin);
        bitcoin.url = config.bitcoin_signet_esplora.clone();
        bitcoin.display_name = want.bitcoin_name.into();
        bitcoin.mainnet_enabled = config.mainnet_enabled;
        bitcoin.finality_depth = 3;
        bitcoin.evidence_seed = keys.bitcoin;
        let bitcoin = BitcoinRpcClient::connect(bitcoin)?;
        let xrpl = if with_xrpl {
            // `connect` refuses an endpoint serving another NetworkID.
            let mut xrpl = XrplRpcConfig::public(want.xrpl);
            xrpl.url = config.xrpl_testnet_rpc.clone();
            xrpl.display_name = want.xrpl_name.into();
            xrpl.mainnet_enabled = config.mainnet_enabled;
            xrpl.evidence_seed = keys.xrpl.ok_or_else(|| OicError::new(ErrorCode::RecoveryRequired, "evidence-keys.json has no XRPL key, but the key ceremony has an XRPL key; restore evidence-keys.json from your copy of the state directory"))?;
            Some(Arc::new(XrplRpcClient::connect(xrpl)?))
        } else {
            None
        };
        Ok(LiveChains { evm: Arc::new(evm), solana: Arc::new(solana), bitcoin: Arc::new(bitcoin), xrpl, config })
    }

    /// The connected clients as block sources, in wallet order: EVM,
    /// Solana, Bitcoin, then XRPL when connected.
    pub fn block_sources(&self) -> Vec<&dyn BlockSource> {
        let mut v: Vec<&dyn BlockSource> = vec![self.evm.as_ref(), self.solana.as_ref(), self.bitcoin.as_ref()];
        v.extend(self.xrpl.as_ref().map(|x| x.as_ref() as &dyn BlockSource));
        v
    }

    /// The profiles the connected endpoints serve, in wallet order.
    pub fn profiles(&self) -> Vec<oic_adapter_api::ChainProfile> {
        self.block_sources().iter().map(|s| s.profile()).collect()
    }

    /// The connected clients as broadcaster chain clients, in wallet order.
    pub fn clients(&self) -> Vec<Arc<dyn oic_service_broadcaster::ChainClient>> {
        let mut v: Vec<Arc<dyn oic_service_broadcaster::ChainClient>> = vec![self.evm.clone(), self.solana.clone(), self.bitcoin.clone()];
        v.extend(self.xrpl.clone().map(|x| x as Arc<dyn oic_service_broadcaster::ChainClient>));
        v
    }
}

fn evm_address(b: &Bytes, what: &str) -> OicResult<[u8; 20]> {
    b.as_slice().try_into().map_err(|_| OicError::scope(format!("{what} must be a 20-byte EVM address")))
}

fn commitment(c: EvidenceCommitment) -> Commitment {
    match c {
        EvidenceCommitment::Latest => Commitment::Latest,
        EvidenceCommitment::Finalized => Commitment::Finalized,
    }
}

fn check_profile(req: &EvidenceRequest, served: &oic_adapter_api::ChainProfile) -> OicResult<()> {
    if req.profile.hash()? != served.hash()? || req.wallet.chain_profile_id != served.chain_profile_id {
        return Err(OicError::scope("evidence requested for another chain profile"));
    }
    if req.asset.network_id != served.network_id || req.destination.network_id != served.network_id {
        return Err(OicError::scope("asset or destination is registered on another network"));
    }
    Ok(())
}

/// Sepolia evidence: the client's bundle for the exact transfer call, plus
/// the sender's ERC-20 and Permit2 allowance inventory: every pair the
/// reconciler indexed (synced past the evidence block first) read live at
/// the evidence block.
pub struct EvmRpcEvidence {
    pub client: Arc<EvmRpcClient>,
    pub blocks: Arc<Paced>,
    pub reconciler: Arc<Reconciler>,
}

impl EvidenceSource for EvmRpcEvidence {
    fn evidence(&self, req: &EvidenceRequest) -> OicResult<EvidenceBundle> {
        check_profile(req, &self.client.profile())?;
        if !req.lookup_tables.is_empty() {
            return Err(OicError::invalid_request("EVM evidence has no address lookup tables"));
        }
        let sender = evm_address(&req.wallet.address, "wallet address")?;
        let recipient = evm_address(&req.destination.address, "destination address")?;
        let mut contracts = Vec::new();
        if let AssetKind::Erc20 { contract } = &req.asset.asset {
            contracts.push(evm_address(contract, "ERC-20 contract")?);
        }
        // A cancellation is estimated as itself: the transfer may now revert.
        let gas = if req.cancellation {
            EvmGasCall { from: sender, to: sender, value: 0, data: vec![] }
        } else {
            let call = oic_adapter_evm::transfer_call(&req.asset.asset, &recipient, req.amount_base_units.0)?;
            EvmGasCall { from: sender, to: call.to, value: call.value, data: call.data }
        };
        let mut bundle = self.client.build_evidence(&[sender], &contracts, Some(&gas), commitment(req.commitment))?;
        // Catch the reconciler up to (at least) the evidence block.
        let mut last = OicError::stale_evidence("the reconciler has not scanned the evidence block yet; retry");
        for _ in 0..64 {
            self.blocks.scan(&self.reconciler)?;
            // StaleEvidence until the reconciler has indexed the evidence block.
            match self.reconciler.allowance_pairs(&req.wallet.chain_profile_id, &sender, &bundle.state) {
                Err(e) if e.code == ErrorCode::StaleEvidence => last = e,
                Err(e) => return Err(e),
                Ok(pairs) => {
                    // Every pair a log named by the evidence block, read there.
                    let inventory = self.client.live_allowance_inventory(&sender, &pairs, &bundle.state)?;
                    bundle.items.insert(
                        oic_adapter_evm::evidence::allowances_key(&sender),
                        Bytes(oic_canonical_encoding::canonical_bytes(&inventory)?),
                    );
                    // The inventory comes from this node's logs and state; the source vouches for it.
                    return self.client.attest(bundle);
                }
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        Err(last)
    }
}

/// Solana devnet evidence: blockhash, fees and rent, plus for SPL the
/// wallet's token account, the destination's token account when it exists
/// (otherwise the adapter adds a strictly checked ATA creation) and the mint.
pub struct SolanaRpcEvidence {
    pub client: Arc<SolanaRpcClient>,
    pub rpc: Endpoint,
}

impl SolanaRpcEvidence {
    fn exists(&self, account: &Pubkey) -> OicResult<bool> {
        let v = self.rpc.call_value("getAccountInfo", json!([to_base58(account), { "encoding": "base64", "commitment": "finalized" }]))?;
        Ok(!v["value"].is_null())
    }

    /// The wallet's associated token account for `mint`, the only account
    /// transfers spend from. A wallet without one holds nothing it can
    /// send: that is a request error (fund it first), not stale evidence.
    fn source_token_account(&self, wallet: &Pubkey, mint: &Pubkey, program: &Pubkey) -> OicResult<Pubkey> {
        let source = associated_token_address(wallet, mint, program)?;
        if !self.exists(&source)? {
            return Err(OicError::invalid_request(
                "the wallet has no associated token account for this mint, so it holds none to send; fund it (tokens sent to the wallet address go there) and wait for the balance",
            ));
        }
        Ok(source)
    }
}

impl EvidenceSource for SolanaRpcEvidence {
    fn evidence(&self, req: &EvidenceRequest) -> OicResult<EvidenceBundle> {
        check_profile(req, &self.client.profile())?;
        if !req.lookup_tables.is_empty() {
            return Err(OicError::unsupported("the testnet profile builds legacy messages without lookup tables"));
        }
        let (mut accounts, mut mints) = (Vec::new(), Vec::new());
        match &req.asset.asset {
            AssetKind::Native => {}
            AssetKind::SplToken { mint, token_program } => {
                let wallet = to_pubkey(req.wallet.address.as_slice(), "wallet address")?;
                let owner = to_pubkey(req.destination.address.as_slice(), "destination address")?;
                let mint = to_pubkey(mint.as_slice(), "asset mint")?;
                let program = to_pubkey(token_program.as_slice(), "asset token program")?;
                accounts.push(self.source_token_account(&wallet, &mint, &program)?);
                let destination = associated_token_address(&owner, &mint, &program)?;
                if self.exists(&destination)? {
                    accounts.push(destination);
                }
                mints.push(mint);
            }
            other => return Err(OicError::unsupported(format!("asset kind {other:?} is not a Solana asset"))),
        }
        self.client.build_evidence(&accounts, &mints, commitment(req.commitment))
    }
}

/// Bitcoin signet evidence: genesis, fee rate and the wallet script's
/// confirmed unspent outputs.
pub struct BitcoinRpcEvidence {
    pub client: Arc<BitcoinRpcClient>,
}

impl EvidenceSource for BitcoinRpcEvidence {
    fn evidence(&self, req: &EvidenceRequest) -> OicResult<EvidenceBundle> {
        check_profile(req, &self.client.profile())?;
        if !req.lookup_tables.is_empty() || req.asset.asset != AssetKind::Native {
            return Err(OicError::unsupported("Bitcoin transfers are native BTC without lookup tables"));
        }
        // A replacement spends the stuck transaction's inputs again, which a
        // plain UTXO listing omits while that transaction is in the mempool.
        let mut replaced = Vec::new();
        for r in &req.replaced {
            if let NativeResource::BitcoinUtxo { txid, vout, .. } = r {
                let txid: [u8; 32] = txid.as_slice().try_into().map_err(|_| OicError::invalid_request("replaced Bitcoin outpoint txid is not 32 bytes"))?;
                replaced.push(oic_adapter_bitcoin::tx::OutPoint { txid, vout: *vout });
            }
        }
        self.client.fee_bump_evidence(std::slice::from_ref(&req.wallet.address.0), &replaced, commitment(req.commitment))
    }
}

/// XRPL testnet evidence: network id, the validated ledger's fees and
/// reserves, and the account roots of the wallet and the destination (the
/// adapter checks a new destination against the account reserve).
pub struct XrplRpcEvidence {
    pub client: Arc<XrplRpcClient>,
}

impl EvidenceSource for XrplRpcEvidence {
    fn evidence(&self, req: &EvidenceRequest) -> OicResult<EvidenceBundle> {
        check_profile(req, &self.client.profile())?;
        if !req.lookup_tables.is_empty() || req.asset.asset != AssetKind::Native {
            return Err(OicError::unsupported("XRPL transfers are native XRP without lookup tables"));
        }
        let sender: [u8; 20] = req.wallet.address.as_slice().try_into().map_err(|_| OicError::scope("wallet address must be a 20-byte XRPL AccountID"))?;
        let (destination, _) = oic_adapter_xrpl::address::split_destination(req.destination.address.as_slice())?;
        self.client.build_evidence(&[sender, destination], commitment(req.commitment))
    }
}

/// A block source whose head and finality stay fixed between
/// [`Paced::refresh`] calls, and whose head is optionally capped.
///
/// What it is for: `Reconciler::sync` scans every height up to the head in
/// one commit and then refuses if the source's head moved meanwhile. A live
/// chain moves every few seconds, so syncing it directly never commits once
/// it falls behind. Call [`Paced::refresh`] before each sync; it reads the
/// inner head and finality once and holds them.
pub struct Paced {
    inner: Arc<dyn BlockSource>,
    view: Mutex<Option<(oic_domain_types::StateReference, oic_domain_types::StateReference)>>,
    /// Serializes [`Paced::scan`] and records the last committed height.
    scanned: Mutex<Option<u64>>,
    step: u64,
}

/// Most blocks one [`Paced::scan`] commits, so a long backlog persists
/// progress in bounded steps.
pub const SCAN_STEP: u64 = 64;

impl Paced {
    pub fn new(inner: Arc<dyn BlockSource>) -> Self {
        Paced { inner, view: Mutex::new(None), scanned: Mutex::new(None), step: SCAN_STEP }
    }

    /// Commit at most `step` blocks per [`Paced::scan`] instead of
    /// [`SCAN_STEP`]; use a large step for a source whose empty blocks cost
    /// no RPC call, such as [`SolanaWatchedBlocks`].
    pub fn with_step(mut self, step: u64) -> Self {
        self.step = step.max(1);
        self
    }

    /// Continue from `height`, the last height the reconciler committed for
    /// this profile (its cursor, or the anchor of a new install).
    pub fn resume_from(self, height: u64) -> Self {
        *self.scanned.lock().expect("fresh lock") = Some(height);
        self
    }

    /// Sync `reconciler` at most `step` blocks past the last height
    /// this source committed; returns `true` once it reached the chain head.
    /// Concurrent callers take turns, so one never moves the other's view.
    pub fn scan(&self, reconciler: &Reconciler) -> OicResult<bool> {
        let mut scanned = self.scanned.lock().map_err(|_| OicError::internal("paced scan lock"))?;
        let tip = self.inner.head();
        // A head below what this source already committed is a lagging or
        // failing endpoint, not a fork: retry next sync instead of letting
        // the reconciler reverse committed movements.
        if scanned.is_some_and(|h| tip.height < h) {
            return Err(OicError::stale_evidence("the chain endpoint reported a head below the last committed height; retry at the next sync"));
        }
        let cap = scanned.map(|h| h + self.step).filter(|c| *c < tip.height);
        self.refresh_above(cap, *scanned)?;
        let cursor = reconciler.sync(self)?;
        *scanned = cursor.last_scanned_height;
        Ok(cap.is_none())
    }

    /// Scan again from `from` to the last committed height.
    fn rescan(&self, reconciler: &Reconciler, from: u64) -> OicResult<()> {
        let scanned = self.scanned.lock().map_err(|_| OicError::internal("paced scan lock"))?;
        let tip = scanned.ok_or_else(|| OicError::internal("rescan before any scan"))?;
        self.refresh_above(Some(tip), Some(tip))?;
        match reconciler.backfill(self, from, tip)?.state {
            oic_domain_types::BackfillState::Failed { reason } => Err(OicError::stale_evidence(format!("rescan from slot {from} for a late transfer: {reason}"))),
            _ => Ok(()),
        }
    }

    /// Read the inner head and finality and hold them; with `cap`, hold the
    /// block at `cap` as the head when the chain is further ahead, so one
    /// sync scans a bounded range.
    pub fn refresh(&self, cap: Option<u64>) -> OicResult<()> {
        self.refresh_above(cap, None)
    }

    /// [`Paced::refresh`], refusing (and holding nothing) when the head it
    /// reads is below `floor`, the last committed height: a lagging or
    /// failing endpoint, not a fork, so the reconciler never reverses
    /// committed movements because of it.
    fn refresh_above(&self, cap: Option<u64>, floor: Option<u64>) -> OicResult<()> {
        let mut head = self.inner.head();
        if head.hash.0.is_empty() {
            return Err(OicError::stale_evidence("the chain endpoint did not answer"));
        }
        if floor.is_some_and(|f| head.height < f) {
            return Err(OicError::stale_evidence("the chain endpoint reported a head below the last committed height; retry at the next sync"));
        }
        if let Some(cap) = cap.filter(|c| *c < head.height) {
            head = self.inner.block(cap)?.state;
        }
        let mut finalized = self.inner.finalized();
        if finalized.height > head.height {
            if cap.is_none() {
                // Tiers are read separately; a finalized block above the
                // head read just before it is still canonical, so scan up to it.
                head = self.inner.block(finalized.height)?.state;
            } else {
                // A capped head below finality is itself final. Hold it as
                // finality too: the reconciler refuses a head below its
                // finalized height, which would stall catch-up at the cap.
                finalized = head.clone();
            }
        }
        *self.view.lock().map_err(|_| OicError::internal("paced view lock"))? = Some((head, finalized));
        Ok(())
    }

    fn view(&self) -> (oic_domain_types::StateReference, oic_domain_types::StateReference) {
        self.view.lock().ok().and_then(|v| v.clone()).unwrap_or_else(|| (self.inner.head(), self.inner.finalized()))
    }
}

impl BlockSource for Paced {
    fn profile(&self) -> oic_adapter_api::ChainProfile {
        self.inner.profile()
    }
    fn source_id(&self) -> EvidenceSourceId {
        self.inner.source_id()
    }
    fn now(&self) -> UnixSeconds {
        self.inner.now()
    }
    fn head(&self) -> oic_domain_types::StateReference {
        self.view().0
    }
    fn finalized(&self) -> oic_domain_types::StateReference {
        self.view().1
    }
    fn block(&self, height: u64) -> OicResult<IndexedBlock> {
        self.inner.block(height)
    }
    fn block_hash(&self, height: u64) -> OicResult<Bytes> {
        self.inner.block_hash(height)
    }
    fn balance(&self, state: &oic_domain_types::StateReference, address: &Bytes, asset: &AssetKind) -> OicResult<Amount> {
        self.inner.balance(state, address, asset)
    }
}

/// Solana block source that reads only slots touching watched accounts.
///
/// What it is for: devnet produces 2.5 slots a second, many of them skipped,
/// and a full `getBlock` per slot exceeds public RPC limits. This source
/// lists the watched accounts' signatures (`getSignaturesForAddress`) after
/// the anchor slot and fetches full blocks only at those slots. Every other
/// slot is an empty block that carries the previous relevant block's hash,
/// so the reconciler's contiguity check still links each fetched block to
/// the previous fetched block (or the anchor).
///
/// It reads only `finalized` history: signatures are listed at finalized
/// commitment and the head is the finalized slot, so no cached block can be
/// orphaned later. Deposits show up about 13 s after they confirm.
///
/// The signature list is not trusted to be complete up to the finalized
/// slot: Singularity ignores `minContextSlot` and can list a transfer after
/// its slot was already scanned. Every refresh lists [`RELIST_SLOTS`] again,
/// and [`SolanaWatchedBlocks::repair`] rescans from a slot that appears late.
///
/// It watches the wallet and its associated token account (ATA) for each
/// registered mint, the account transfers spend from. Token effects and
/// token balances cover exactly those ATAs, so tokens moved to another
/// account of the same wallet count as an outflow on both sides. Tokens in
/// other accounts the wallet owns are not custody holdings here; move them
/// into the ATA first.
///
/// The set grows when a token or a wallet, such as a super-wallet user's,
/// is enrolled after bootstrap ([`SolanaWatchedBlocks::track`]). A new
/// account counts only in slots after the one the source had indexed when
/// it joined; that slot is saved in
/// [`SOLANA_WATCH_FILE`], so every reported block hash, including those the
/// reconciler already stored, is the same after a restart.
pub struct SolanaWatchedBlocks {
    client: Arc<SolanaRpcClient>,
    rpc: Endpoint,
    /// The wallet followed by its bootstrap ATAs ([`solana_watch_list`]).
    watched: Vec<Pubkey>,
    /// The bootstrap ATAs alone. With [`WatchState::added`], the only
    /// token accounts whose changes count.
    token_accounts: BTreeSet<Pubkey>,
    /// Where ATAs added later are saved, and the slot the reconciler had
    /// scanned when this process started ([`SolanaWatchedBlocks::with_enrolled`]).
    enrolled: Option<(std::path::PathBuf, u64)>,
    state: Mutex<WatchState>,
}

/// File in the state directory that records each ATA added to the Solana
/// watch set after bootstrap, with the slot after which it counts.
pub const SOLANA_WATCH_FILE: &str = "solana-watch.json";

#[derive(Default)]
struct WatchState {
    /// Slot and hash the scan starts after; only a re-anchor moves it.
    anchor: (u64, Bytes),
    /// ATAs of tokens enrolled after bootstrap, each with the slot after
    /// which its changes count.
    added: BTreeMap<Pubkey, u64>,
    /// Relevant slots, each with the signatures listed for it.
    slots: BTreeMap<u64, BTreeSet<String>>,
    /// Block hashes the reconciler already recorded for relevant slots; they
    /// are not read from the endpoint again.
    known: BTreeMap<u64, Bytes>,
    /// Late slots a signed correction already booked.
    ignored: BTreeSet<u64>,
    blocks: BTreeMap<u64, IndexedBlock>,
    head: Option<oic_domain_types::StateReference>,
    /// Highest finalized slot whose signatures a successful refresh listed.
    /// Blocks above it are refused.
    covered: u64,
    /// Whether the endpoint agreed with a stored block hash.
    anchor_checked: bool,
    /// The last successful [`SolanaWatchedBlocks::refresh_to_finalized`],
    /// reused for [`REFRESH_REUSE`] so one sync does not repeat it.
    refreshed: Option<(std::time::Instant, oic_domain_types::StateReference)>,
}

/// How long a finalized-history refresh is reused. Public devnet answers
/// HTTP 429 when every head, finality and balance read lists signatures.
const REFRESH_REUSE: Duration = Duration::from_secs(5);

/// How far behind the covered slot every refresh lists signatures again.
/// A transfer listed later than this is found at the next restart, which
/// lists everything after the anchor; until then the balance check reports it.
pub const RELIST_SLOTS: u64 = 20_000;

impl SolanaWatchedBlocks {
    /// Watch `wallet` and its associated token accounts for the SPL mints in `assets`.
    pub fn new(client: Arc<SolanaRpcClient>, rpc: Endpoint, wallet: &[u8], assets: &[Asset], anchor: (u64, Bytes)) -> OicResult<Self> {
        let watched = solana_watch_list(wallet, assets)?;
        let token_accounts = watched[1..].iter().copied().collect();
        let state = Mutex::new(WatchState { anchor, ..Default::default() });
        Ok(SolanaWatchedBlocks { client, rpc, watched, token_accounts, enrolled: None, state })
    }

    /// How to let tokens enrolled after bootstrap join the watch set: name
    /// the file that records them ([`SOLANA_WATCH_FILE`] in the state
    /// directory) and the slot the reconciler has scanned up to, then call
    /// [`Self::track`] before each scan. ATAs already in the file keep the
    /// slot they joined at.
    ///
    /// Verify: `cargo test -p oic-service-local-stack --lib a_token_enrolled_later`
    pub fn with_enrolled(mut self, file: std::path::PathBuf, scanned: u64) -> OicResult<Self> {
        if file.exists() {
            let saved: BTreeMap<String, u64> = crate::storage::read(&file)?;
            let added = saved.iter().map(|(k, since)| Ok((from_base58(k)?, *since))).collect::<OicResult<_>>()?;
            self.lock()?.added = added;
        }
        self.enrolled = Some((file, scanned));
        Ok(self)
    }

    /// How to keep the watch set in step with the reconciler: pass
    /// `Reconciler::export` read before the scan, outside the reconciler's
    /// store lock. It watches the ATA of every SPL token on this network
    /// that is not watched yet, and the address of every wallet enrolled on
    /// this network after bootstrap, such as a super-wallet user's (user
    /// wallets hold the native coin only). Each counts only after the slot
    /// indexed now. Blocks at or below that slot keep the hashes the
    /// reconciler may already hold; a balance held before it shows as a
    /// checkpoint difference until a signed correction posts it, as for any
    /// token enrolled later. The new set is saved before it is used.
    ///
    /// Verify: `cargo test -p oic-service-local-stack --lib enrolled_later`
    pub fn track(&self, export: &oic_service_reconciler::OperationsExport) -> OicResult<()> {
        let (file, scanned) = self.enrolled.as_ref().ok_or_else(|| OicError::internal("track needs with_enrolled"))?;
        let network = self.client.profile().network_id;
        let mine: Vec<Asset> = export.assets.values().filter(|a| a.network_id == network).cloned().collect();
        let mut wallets = Vec::new();
        for e in export.enrollments.values().filter(|e| e.address.network_id == network) {
            wallets.push(to_pubkey(e.address.address.as_slice(), "enrolled address")?);
        }
        let mut s = self.lock()?;
        let since = s.covered.max(*scanned).max(s.anchor.0);
        let mut added = s.added.clone();
        let atas = solana_watch_list(&self.watched[0], &mine)?.into_iter().skip(1);
        // A system account never carries token balances, so a wallet
        // address in the token scope of `fetch` adds no token effects.
        for account in atas.chain(wallets) {
            if !self.watched.contains(&account) {
                added.entry(account).or_insert(since);
            }
        }
        if added != s.added {
            let saved: BTreeMap<String, u64> = added.iter().map(|(k, v)| (to_base58(k), *v)).collect();
            crate::storage::replace(file, &saved)?;
            s.added = added;
        }
        Ok(())
    }

    fn lock(&self) -> OicResult<std::sync::MutexGuard<'_, WatchState>> {
        self.state.lock().map_err(|_| OicError::internal("solana watch lock"))
    }

    /// List the recent signatures of every watched account and record their
    /// slots.
    ///
    /// Every read carries `minContextSlot: min_slot`, which a node that
    /// honors it uses to refuse an older view. Nothing is stored until every
    /// read succeeded, so a failed refresh leaves the last good index
    /// untouched.
    fn refresh_slots(&self, s: &mut WatchState, min_slot: u64) -> OicResult<()> {
        let recent = s.covered.saturating_sub(RELIST_SLOTS);
        let mut slots: Vec<(u64, String)> = Vec::new();
        // An added ATA lists only slots after the one it joined at.
        let anchor = s.anchor.0;
        let accounts: Vec<(Pubkey, u64)> = self.watched.iter().map(|a| (*a, anchor)).chain(s.added.iter().map(|(a, since)| (*a, anchor.max(*since)))).collect();
        for (account, joined) in &accounts {
            let floor = recent.max(*joined);
            let mut before: Option<String> = None;
            loop {
                let mut opts = json!({ "commitment": "finalized", "limit": 1000, "minContextSlot": min_slot });
                if let Some(b) = &before {
                    opts["before"] = json!(b);
                }
                let page = self.rpc.call_value("getSignaturesForAddress", json!([to_base58(account), opts]))?;
                let page = page.as_array().ok_or_else(|| OicError::stale_evidence("getSignaturesForAddress did not return a list"))?;
                for entry in page {
                    let slot = entry["slot"].as_u64().ok_or_else(|| OicError::stale_evidence("signature without slot"))?;
                    let sig = entry["signature"].as_str().ok_or_else(|| OicError::stale_evidence("signature entry without signature"))?;
                    if slot > floor {
                        slots.push((slot, sig.to_string()));
                    }
                }
                let reached_floor = page.last().and_then(|e| e["slot"].as_u64()).is_some_and(|slot| slot <= floor);
                if page.len() < 1000 || reached_floor {
                    break;
                }
                before = page.last().and_then(|e| e["signature"].as_str()).map(str::to_string);
            }
        }
        for (slot, sig) in slots {
            if !s.ignored.contains(&slot) {
                s.slots.entry(slot).or_default().insert(sig);
            }
        }
        Ok(())
    }

    /// Take over what the reconciler already recorded, then return the
    /// earliest relevant slot it scanned as empty: a transfer the endpoint
    /// listed after its slot was passed.
    ///
    /// A recorded block hash that differs from the one before it is a block
    /// that was read; an empty slot repeats it. A slot at or below a signed
    /// correction is left alone, because the correction may already have
    /// booked that transfer and counting it again would double the money.
    fn resume(&self, export: &oic_service_reconciler::OperationsExport) -> OicResult<Option<u64>> {
        let profile = self.client.profile().chain_profile_id;
        let Some(recorded) = export.scanned_blocks.get(&profile) else { return Ok(None) };
        let Some(&tip) = recorded.keys().next_back() else { return Ok(None) };
        let booked = export
            .journal
            .iter()
            .map(|e| &e.body)
            .filter(|b| matches!(b.kind, oic_domain_types::JournalEntryKind::ExternalAdjustment { .. }))
            .filter(|b| export.enrollments.values().any(|e| e.address.chain_profile_id == profile && e.address.chain_wallet_id.as_ref() == Some(&b.chain_wallet_id)))
            .map(|b| b.posted_at_state.height)
            .max();
        let mut s = self.lock()?;
        let anchor = s.anchor.0;
        s.known = recorded
            .iter()
            .filter(|(h, hash)| **h > anchor && recorded.get(&(**h - 1)).is_some_and(|before| before != *hash))
            .map(|(h, hash)| (*h, hash.clone()))
            .collect();
        // Already counted, so kept even when the endpoint stops listing them.
        let counted: Vec<u64> = s.known.keys().copied().collect();
        for slot in counted {
            s.slots.entry(slot).or_default();
        }
        self.refresh_to_finalized(&mut s)?;
        loop {
            let late = s.slots.range(anchor + 1..).map(|(h, _)| *h).take_while(|h| *h <= tip).find(|h| !s.known.contains_key(h));
            match late {
                Some(slot) if booked.is_some_and(|b| slot <= b) => {
                    eprintln!("oic-local-stack: slot {slot} was listed after a signed correction covering it; not counted again. Compare the wallet's chain and journal balances");
                    s.slots.remove(&slot);
                    s.ignored.insert(slot);
                }
                late => {
                    // `head` keeps its last value when the endpoint fails, so
                    // fail here instead of reporting a wallet that stopped
                    // counting as caught up.
                    self.check_anchor(&mut s)?;
                    let next = s.covered + 1;
                    self.carried(&mut s, next)?;
                    return Ok(late);
                }
            }
        }
    }

    /// Rescan from a transfer listed late, so it is counted exactly once
    /// (a movement is identified by its transaction, so what the rescan reads
    /// again is not posted again). Call it before [`Paced::scan`].
    ///
    /// Verify: `cargo test -p oic-service-local-stack --lib listed_late`
    pub fn repair(&self, paced: &Paced, reconciler: &Reconciler, export: &oic_service_reconciler::OperationsExport) -> OicResult<()> {
        match self.resume(export)? {
            Some(from) => paced.rescan(reconciler, from),
            None => Ok(()),
        }
    }

    /// Read the finalized slot, then list signatures up to it, and record it
    /// as covered. Returns the finalized reference the refresh covers.
    fn refresh_to_finalized(&self, s: &mut WatchState) -> OicResult<oic_domain_types::StateReference> {
        if let Some((at, f)) = &s.refreshed {
            if at.elapsed() < REFRESH_REUSE {
                return Ok(f.clone());
            }
        }
        let f = BlockSource::finalized(self.client.as_ref());
        if f.hash.0.is_empty() {
            return Err(OicError::stale_evidence("Solana endpoint reported no finalized slot"));
        }
        self.refresh_slots(s, f.height)?;
        s.covered = s.covered.max(f.height);
        s.refreshed = Some((std::time::Instant::now(), f.clone()));
        Ok(f)
    }

    /// Refuse to scan an endpoint that agrees with neither the anchor nor
    /// the newest block this installation read. Either one proves the same
    /// history; an endpoint that serves old slots wrongly after a restart is
    /// still recognised by the newer one. Retried at every sync.
    fn check_anchor(&self, s: &mut WatchState) -> OicResult<()> {
        if s.anchor_checked {
            return Ok(());
        }
        let points = std::iter::once(s.anchor.clone()).chain(s.known.iter().next_back().map(|(h, hash)| (*h, hash.clone())));
        let mut refused = Vec::new();
        for (slot, hash) in points {
            match BlockSource::block_hash(self.client.as_ref(), slot) {
                Ok(served) if served == hash => {
                    s.anchor_checked = true;
                    return Ok(());
                }
                Ok(_) => refused.push(format!("slot {slot} has another block hash")),
                Err(e) => refused.push(format!("slot {slot}: {}", e.detail)),
            }
        }
        Err(OicError::scope(format!(
            "deposits are not being counted: the RPC endpoint does not agree with this wallet's records ({}). It serves wrong or missing history, or another cluster. Nothing was changed; counting resumes when the endpoint answers correctly",
            refused.join("; ")
        )))
    }

    /// Hash of the last relevant block strictly below `height`, or the anchor's.
    fn carried(&self, s: &mut WatchState, height: u64) -> OicResult<Bytes> {
        match s.slots.range(s.anchor.0 + 1..height).next_back().map(|(h, _)| *h) {
            Some(slot) => match s.known.get(&slot) {
                Some(hash) => Ok(hash.clone()),
                None => Ok(self.fetch(s, slot)?.state.hash),
            },
            None => Ok(s.anchor.1.clone()),
        }
    }

    /// Refuse a balance read answered at `answered` when a watched account
    /// changed after the checkpoint slot `at`: the value would not be the
    /// balance at `at`. The next sync retries at a newer checkpoint.
    fn unchanged_since(&self, at: u64, answered: u64) -> OicResult<()> {
        let mut s = self.lock()?;
        // The index lists every watched signature up to `covered`; list
        // again only when the reply is newer than that.
        if answered > s.covered {
            self.refresh_slots(&mut s, answered)?;
            s.covered = s.covered.max(answered);
        }
        let changed = answered > at && s.slots.range(at + 1..=answered).next().is_some();
        if answered < at || changed {
            return Err(OicError::stale_evidence("a watched Solana account changed after the checkpoint slot; retry at the next sync"));
        }
        Ok(())
    }

    fn fetch(&self, s: &mut WatchState, slot: u64) -> OicResult<IndexedBlock> {
        if let Some(b) = s.blocks.get(&slot) {
            return Ok(b.clone());
        }
        let mut accounts = self.token_accounts.clone();
        accounts.extend(s.added.iter().filter(|(_, since)| **since < slot).map(|(a, _)| *a));
        // The listed signatures must be in the block, so a wrong block served
        // for the slot is refused instead of recorded as the transfer's.
        let listed = s.slots.get(&slot).cloned().unwrap_or_default();
        let block = self.client.block_listing(slot, Some(&accounts), &listed)?;
        s.blocks.insert(slot, block.clone());
        Ok(block)
    }
}

fn at_anchor(s: &WatchState) -> oic_domain_types::StateReference {
    oic_domain_types::StateReference { height: s.anchor.0, hash: s.anchor.1.clone(), commitment: "finalized".into() }
}

impl BlockSource for SolanaWatchedBlocks {
    fn profile(&self) -> oic_adapter_api::ChainProfile {
        self.client.profile()
    }
    fn source_id(&self) -> EvidenceSourceId {
        BlockSource::source_id(self.client.as_ref())
    }
    fn now(&self) -> UnixSeconds {
        BlockSource::now(self.client.as_ref())
    }
    /// Reads new finalized signatures, then reports the finalized slot with
    /// the carried hash. Wrap in [`Paced`] so one sync sees one head.
    ///
    /// When the index cannot be refreshed it reports the last head it
    /// returned, or an empty hash (unavailable) before the first one, never
    /// the anchor: after a restart the reconciler may already stand past it.
    /// A lagging endpoint whose finalized slot is at or below the anchor
    /// reports the anchor itself.
    fn head(&self) -> oic_domain_types::StateReference {
        let unavailable = || oic_domain_types::StateReference { height: 0, hash: Bytes::default(), commitment: "finalized".into() };
        let Ok(mut s) = self.lock() else { return unavailable() };
        let Ok(tip) = self.refresh_to_finalized(&mut s) else { return s.head.clone().unwrap_or_else(unavailable) };
        if tip.height <= s.anchor.0 {
            return at_anchor(&s);
        }
        let Ok(hash) = self.carried(&mut s, tip.height + 1) else { return s.head.clone().unwrap_or_else(unavailable) };
        let head = oic_domain_types::StateReference { height: tip.height, hash, commitment: tip.commitment };
        s.head = Some(head.clone());
        head
    }
    /// The finalized slot, named by the hash this source reports for it
    /// (the carried hash of the last watched block at or below it), so the
    /// reconciler can match it against the block it scanned. It refreshes
    /// the signature index first; if that fails it reports the last covered
    /// slot, never a slot the index has not listed.
    fn finalized(&self) -> oic_domain_types::StateReference {
        let Ok(mut s) = self.lock() else { return oic_domain_types::StateReference { height: 0, hash: Bytes::default(), commitment: "finalized".into() } };
        let height = match self.refresh_to_finalized(&mut s) {
            Ok(f) => f.height,
            Err(_) => s.covered,
        };
        if height <= s.anchor.0 {
            return at_anchor(&s);
        }
        match self.carried(&mut s, height + 1) {
            Ok(hash) => oic_domain_types::StateReference { height, hash, commitment: "finalized".into() },
            Err(_) => at_anchor(&s),
        }
    }
    fn block(&self, height: u64) -> OicResult<IndexedBlock> {
        let mut s = self.lock()?;
        if height < s.anchor.0 {
            return Err(OicError::stale_evidence("slot is below the scan anchor"));
        }
        self.check_anchor(&mut s)?;
        if height > s.covered.max(s.anchor.0) {
            return Err(OicError::stale_evidence("slot is past the indexed finalized history; retry at the next sync"));
        }
        let parent = if height == s.anchor.0 { s.anchor.1.clone() } else { self.carried(&mut s, height)? };
        if s.slots.contains_key(&height) {
            // A block already recorded posted its movements, so only its
            // hash is needed again.
            if let (None, Some(hash)) = (s.blocks.get(&height), s.known.get(&height)) {
                let state = oic_domain_types::StateReference { height, hash: hash.clone(), commitment: "finalized".into() };
                return Ok(IndexedBlock { state, parent_hash: parent, effects: Vec::new(), approvals: Vec::new() });
            }
            let mut block = self.fetch(&mut s, height)?;
            block.parent_hash = parent;
            return Ok(block);
        }
        Ok(IndexedBlock {
            state: oic_domain_types::StateReference { height, hash: parent.clone(), commitment: "finalized".into() },
            parent_hash: parent,
            effects: Vec::new(),
            approvals: Vec::new(),
        })
    }
    /// Reads the `finalized` balance. A public RPC answers only at its newest
    /// finalized slot, so the read is refused (and retried next sync) when a
    /// watched account changed between `state` and that slot; otherwise the
    /// value equals the balance at `state`.
    fn balance(&self, state: &oic_domain_types::StateReference, address: &Bytes, asset: &AssetKind) -> OicResult<Amount> {
        let owner = to_pubkey(address.as_slice(), "address")?;
        let opts = json!({ "commitment": "finalized", "minContextSlot": state.height });
        let answered = |v: &serde_json::Value| -> OicResult<()> {
            let slot = v["context"]["slot"].as_u64().ok_or_else(|| OicError::stale_evidence("balance reply without context slot"))?;
            self.unchanged_since(state.height, slot)
        };
        match asset {
            AssetKind::Native => {
                let v = self.rpc.call_value("getBalance", json!([to_base58(&owner), opts]))?;
                answered(&v)?;
                Ok(Amount(u128::from(v["value"].as_u64().ok_or_else(|| OicError::stale_evidence("getBalance without value"))?)))
            }
            // The associated token account only: the account transfers spend
            // from and the only token account whose block effects count.
            AssetKind::SplToken { mint, token_program } => {
                let ata = associated_token_address(&owner, &to_pubkey(mint.as_slice(), "mint")?, &to_pubkey(token_program.as_slice(), "token program")?)?;
                let info = self.rpc.call_value("getAccountInfo", json!([to_base58(&ata), { "encoding": "base64", "commitment": "finalized", "minContextSlot": state.height }]))?;
                answered(&info)?;
                // No token account at a finalized slot with no watched
                // change since `state` (the ATA is watched) holds nothing.
                if info["value"].is_null() {
                    return Ok(Amount::ZERO);
                }
                let v = self.rpc.call_value("getTokenAccountBalance", json!([to_base58(&ata), opts]))?;
                answered(&v)?;
                v["value"]["amount"]
                    .as_str()
                    .and_then(|a| a.parse::<u128>().ok())
                    .map(Amount)
                    .ok_or_else(|| OicError::stale_evidence("getTokenAccountBalance without amount"))
            }
            other => Err(OicError::unsupported(format!("asset kind {other:?} is not a Solana asset"))),
        }
    }
}

/// Re-anchors the live Solana scan (see `oic_service_api::ScanMover`).
pub struct SolanaMover {
    /// The watch index, restarted at the new anchor.
    pub watched: Arc<SolanaWatchedBlocks>,
    /// The scan over `watched`, held still while the anchor moves.
    pub paced: Arc<Paced>,
}

impl SolanaMover {
    fn read(&self, method: &str, params: serde_json::Value) -> OicResult<serde_json::Value> {
        self.watched.rpc.call_value(method, params)
    }
}

impl ScanMover for SolanaMover {
    fn genesis(&self) -> OicResult<Bytes> {
        let served = self.read("getGenesisHash", json!([]))?;
        let expected = self.watched.client.genesis_hash();
        if from_base58(served.as_str().unwrap_or_default())? != expected {
            return Err(OicError::scope("the Solana endpoint serves another genesis hash"));
        }
        Ok(Bytes(expected.to_vec()))
    }

    /// From `getSlot`, not `getLatestBlockhash`: Singularity reports the
    /// latter at the next, not yet produced slot, and a transfer landing in
    /// the anchor slot would never be counted.
    fn recent(&self) -> OicResult<oic_domain_types::StateReference> {
        let slot = self.read("getSlot", json!([{ "commitment": "finalized" }]))?;
        let height = slot.as_u64().ok_or_else(|| OicError::stale_evidence("getSlot did not return a slot"))?;
        let hash = BlockSource::block_hash(self.watched.client.as_ref(), height)?;
        Ok(oic_domain_types::StateReference { height, hash, commitment: "finalized".into() })
    }

    /// An endpoint may invent a hash for a block it no longer holds, so
    /// agreeing on the hash is not enough: it must also still be a valid
    /// recent blockhash, which lasts about 150 blocks.
    // shortcut: all signatures must arrive within that window, so a quorum
    // signing on separate devices needs a longer-lived proof of the block.
    fn verify(&self, at: &oic_domain_types::StateReference) -> OicResult<()> {
        if self.recent()?.height < at.height {
            return Err(OicError::stale_evidence("the new anchor is not finalized"));
        }
        if BlockSource::block_hash(self.watched.client.as_ref(), at.height)? != at.hash {
            return Err(OicError::stale_evidence("the endpoint serves another hash for the new anchor"));
        }
        let hash: [u8; 32] = at.hash.as_slice().try_into().map_err(|_| OicError::invalid_request("blockhash length"))?;
        let valid = self.read("isBlockhashValid", json!([to_base58(&hash), { "commitment": "finalized" }]))?;
        if valid["value"].as_bool() != Some(true) {
            return Err(OicError::stale_evidence("the new anchor's hash is not a valid recent blockhash (too old, or a placeholder)"));
        }
        Ok(())
    }

    fn balance(&self, at: &oic_domain_types::StateReference, address: &Bytes, asset: &AssetKind) -> OicResult<Amount> {
        BlockSource::balance(self.watched.as_ref(), at, address, asset)
    }

    fn restart_at(&self, at: &oic_domain_types::StateReference, commit: &mut dyn FnMut() -> OicResult<()>) -> OicResult<()> {
        let mut scanned = self.paced.scanned.lock().map_err(|_| OicError::internal("paced scan lock"))?;
        // Only the scan lock is held across `commit`: a reconciliation holds
        // the reconciler's store while it takes the two locks below.
        commit()?;
        let mut view = self.paced.view.lock().map_err(|_| OicError::internal("paced view lock"))?;
        let mut s = self.watched.lock()?;
        let added = std::mem::take(&mut s.added);
        *s = WatchState { anchor: (at.height, at.hash.clone()), added, covered: at.height, anchor_checked: true, ..Default::default() };
        *scanned = Some(at.height);
        *view = None;
        Ok(())
    }
}

/// The accounts to watch for a Solana wallet: the wallet itself and its
/// associated token account for each SPL asset.
pub fn solana_watch_list(wallet: &[u8], assets: &[Asset]) -> OicResult<Vec<Pubkey>> {
    let wallet = to_pubkey(wallet, "wallet address")?;
    let mut out = vec![wallet];
    for a in assets {
        if let AssetKind::SplToken { mint, token_program } = &a.asset {
            out.push(associated_token_address(&wallet, &to_pubkey(mint.as_slice(), "mint")?, &to_pubkey(token_program.as_slice(), "token program")?)?);
        }
    }
    Ok(out)
}

/// Parse a base58 Solana address into its 32 bytes.
pub fn solana_pubkey(s: &str) -> OicResult<Pubkey> {
    from_base58(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use oic_adapter_solana::address::TOKEN_PROGRAM_ID;
    use std::io::{BufRead, BufReader, Read, Write};

    /// Serve canned JSON-RPC results by method on 127.0.0.1 until the test ends.
    fn mock_rpc(answer: impl Fn(&str, &serde_json::Value) -> serde_json::Value + Send + 'static) -> String {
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
                    if line == "\r\n" || line.is_empty() {
                        break;
                    }
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        length = v.trim().parse().unwrap();
                    }
                }
                let mut body = vec![0; length];
                reader.read_exact(&mut body).unwrap();
                let request: serde_json::Value = serde_json::from_slice(&body).unwrap();
                let reply = match request["method"].as_str().unwrap() {
                    // A Solana cluster has no EVM methods.
                    "eth_chainId" => json!({ "jsonrpc": "2.0", "id": request["id"], "error": { "code": -32601, "message": "Method not found" } }),
                    method => json!({ "jsonrpc": "2.0", "id": request["id"], "result": answer(method, &request["params"]) }),
                }
                .to_string();
                write!(stream, "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{reply}", reply.len()).unwrap();
            }
        });
        url
    }

    /// Serve canned Esplora REST answers (status, body) by path on
    /// 127.0.0.1 until the test ends.
    fn mock_esplora(answer: fn(&str) -> (u16, String)) -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut request = String::new();
                reader.read_line(&mut request).unwrap();
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line == "\r\n" || line.is_empty() {
                        break;
                    }
                }
                let path = request.split_whitespace().nth(1).unwrap().to_string();
                let (status, body) = answer(&path);
                write!(stream, "HTTP/1.1 {status} X\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len()).unwrap();
            }
        });
        url
    }

    /// The stuck transaction spends `REPLACED:0`: confirmed at height 90,
    /// spent only in the mempool, so `/address/:a/utxo` leaves it out.
    const REPLACED: &str = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";
    const BTC_WALLET: [u8; 22] = [0x00, 0x14, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7];

    fn esplora_answer(path: &str) -> (u16, String) {
        let script = BTC_WALLET.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let body = match path {
            "/block-height/0" => BitcoinNetwork::Signet.genesis_display().to_string(),
            "/blocks/tip/height" => "100".into(),
            "/block-height/100" => "bb".repeat(32),
            "/fee-estimates" => json!({ "1": 4.2, "144": 1.0 }).to_string(),
            p if p.starts_with("/address/") && p.ends_with("/utxo") => "[]".into(),
            p if p == format!("/tx/{REPLACED}") => json!({
                "status": { "confirmed": true, "block_height": 90 },
                "vin": [{ "is_coinbase": false }],
                "vout": [{ "value": 50_000, "scriptpubkey": script }],
            })
            .to_string(),
            p if p == format!("/tx/{REPLACED}/outspend/0") => json!({ "spent": true, "txid": "cc".repeat(32), "status": { "confirmed": false } }).to_string(),
            _ => return (404, "not found".into()),
        };
        (200, body)
    }

    /// Codex finding on PR #101: a Bitcoin replacement's evidence holds the
    /// stuck transaction's input, which the plain UTXO listing omits while
    /// that transaction is in the mempool.
    #[test]
    fn bitcoin_replacement_evidence_includes_the_mempool_spent_input() {
        let mut cfg = BitcoinRpcConfig::public(BitcoinNetwork::Signet);
        cfg.url = mock_esplora(esplora_answer);
        let client = Arc::new(BitcoinRpcClient::connect(cfg).unwrap());
        let profile = client.profile();
        let network_id = profile.network_id.clone();
        let asset = Asset {
            asset_id: AssetId::unchecked("btc"),
            network_id: network_id.clone(),
            asset: AssetKind::Native,
            decimals: 8,
            symbol: "sBTC".into(),
            behavior: AssetBehaviorProfile::Standard,
        };
        let wallet = ChainWallet {
            chain_wallet_id: ChainWalletId::unchecked("wallet-btc"),
            vault_id: VaultId::unchecked("vault"),
            chain_profile_id: profile.chain_profile_id.clone(),
            network_id: network_id.clone(),
            key_id: KeyId::unchecked("key-btc"),
            key_epoch: Epoch(1),
            address: Bytes(BTC_WALLET.to_vec()),
            address_display: "wallet".into(),
            active: true,
        };
        let destination = CounterpartyDestination {
            destination_id: DestinationId::unchecked("beneficiary-btc"),
            version: 1,
            network_id: network_id.clone(),
            address: Bytes(BTC_WALLET.to_vec()),
            address_display: "beneficiary".into(),
            display_name: "beneficiary".into(),
            allowed_assets: vec![],
            verification_evidence: "test".into(),
            activation_epoch: Epoch(1),
            administrative_signatures: vec![],
        };
        let mut txid = [0u8; 32];
        for (i, b) in txid.iter_mut().enumerate() {
            *b = u8::from_str_radix(&REPLACED[2 * i..2 * i + 2], 16).unwrap();
        }
        txid.reverse(); // display order to internal byte order
        let mut req = EvidenceRequest {
            profile,
            wallet,
            asset,
            destination,
            commitment: EvidenceCommitment::Latest,
            amount_base_units: Amount(10_000),
            lookup_tables: vec![],
            replaced: vec![],
            cancellation: false,
        };
        let source = BitcoinRpcEvidence { client };
        let utxos = |bundle: &EvidenceBundle| bundle.items.keys().filter(|k| k.starts_with("utxo:")).cloned().collect::<Vec<_>>();
        assert_eq!(utxos(&source.evidence(&req).unwrap()), Vec::<String>::new(), "a first build sees no spendable output");
        req.replaced = vec![NativeResource::BitcoinUtxo { network_id, txid: Bytes(txid.to_vec()), vout: 0 }];
        let key = oic_adapter_bitcoin::evidence::utxo_key(&oic_adapter_bitcoin::tx::OutPoint { txid, vout: 0 });
        assert_eq!(utxos(&source.evidence(&req).unwrap()), vec![key]);
    }

    /// A finalized view at slot 110 with blockhash [2; 32].
    fn finalized_view(method: &str) -> Option<serde_json::Value> {
        match method {
            "getGenesisHash" => Some(json!("EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG")),
            "getBlockHeight" => Some(json!(1000)),
            "getLatestBlockhash" => Some(json!({ "context": { "slot": 110 }, "value": { "blockhash": to_base58(&[2; 32]), "lastValidBlockHeight": 1150 } })),
            _ => None,
        }
    }

    fn source(url: String, assets: &[Asset], anchor: u64) -> SolanaWatchedBlocks {
        let client = Arc::new(SolanaRpcClient::connect(SolanaRpcConfig::development(url.clone())).unwrap());
        SolanaWatchedBlocks::new(client, Endpoint::new(url, Duration::from_secs(5)).unwrap(), &WALLET, assets, (anchor, Bytes(vec![1; 32]))).unwrap()
    }

    fn spl() -> Asset {
        Asset {
            asset_id: AssetId::unchecked("test-spl"),
            network_id: NetworkId::unchecked("solana-test"),
            asset: AssetKind::SplToken { mint: Bytes(MINT.to_vec()), token_program: Bytes(TOKEN_PROGRAM_ID.to_vec()) },
            decimals: 6,
            symbol: "TST".into(),
            behavior: AssetBehaviorProfile::Standard,
        }
    }

    /// CodeRabbit finding on PR #76: an endpoint whose finalized slot is
    /// below the anchor must not panic (and poison the watch lock); the
    /// head is the anchor. Signature reads must carry minContextSlot.
    #[test]
    fn a_finalized_slot_below_the_anchor_reports_the_anchor() {
        let url = mock_rpc(|method, params| {
            finalized_view(method).unwrap_or_else(|| match method {
                "getSignaturesForAddress" if params[1]["minContextSlot"] == json!(110) => json!([]),
                "getSignaturesForAddress" => json!("minContextSlot missing"),
                other => panic!("unexpected RPC call {other}"),
            })
        });
        let source = source(url, &[], 200);
        for _ in 0..2 {
            let head = source.head();
            assert_eq!((head.height, head.hash), (200, Bytes(vec![1; 32])));
        }
    }

    /// CodeRabbit findings on PR #76: a refresh that fails partway publishes
    /// none of what it read, and with no earlier head the source reports an
    /// unavailable head (empty hash), never the anchor.
    #[test]
    fn a_failed_refresh_changes_nothing_and_reports_no_head() {
        let url = mock_rpc(|method, params| {
            let ata = to_base58(&associated_token_address(&WALLET, &MINT, &TOKEN_PROGRAM_ID).unwrap());
            finalized_view(method).unwrap_or_else(|| match method {
                "getSignaturesForAddress" if params[0] == json!(to_base58(&WALLET)) => json!([{ "slot": 105, "signature": "w" }]),
                "getSignaturesForAddress" if params[0] == json!(ata) => json!("HTTP 429"),
                other => panic!("unexpected RPC call {other}"),
            })
        });
        let source = source(url, &[spl()], 100);
        let head = source.head();
        assert!(head.hash.0.is_empty(), "unavailable, not the anchor: {head:?}");
        let s = source.lock().unwrap();
        assert!(s.slots.is_empty(), "nothing from the failed refresh was kept");
    }

    /// A block source whose head drops after its first read, as a lagging
    /// endpoint behind a load balancer does.
    struct Dropping(std::sync::atomic::AtomicU64);
    impl BlockSource for Dropping {
        fn profile(&self) -> oic_adapter_api::ChainProfile {
            unimplemented!()
        }
        fn source_id(&self) -> EvidenceSourceId {
            EvidenceSourceId::unchecked("dropping")
        }
        fn now(&self) -> UnixSeconds {
            UnixSeconds(0)
        }
        fn head(&self) -> oic_domain_types::StateReference {
            let height = self.0.fetch_sub(7, std::sync::atomic::Ordering::SeqCst);
            oic_domain_types::StateReference { height, hash: Bytes(vec![height as u8; 32]), commitment: "finalized".into() }
        }
        fn finalized(&self) -> oic_domain_types::StateReference {
            self.head()
        }
        fn block(&self, _: u64) -> OicResult<IndexedBlock> {
            unimplemented!()
        }
        fn balance(&self, _: &oic_domain_types::StateReference, _: &Bytes, _: &AssetKind) -> OicResult<Amount> {
            unimplemented!()
        }
    }

    /// CodeRabbit follow-up on PR #76: the head [`Paced::scan`] hands the
    /// reconciler is the one `refresh` reads, so that read is checked
    /// against the committed height too, not only the first one.
    #[test]
    fn paced_refuses_a_head_that_drops_below_the_committed_height_between_reads() {
        let paced = Paced::new(Arc::new(Dropping(std::sync::atomic::AtomicU64::new(12)))).resume_from(10);
        assert_eq!(paced.inner.head().height, 12, "the first read is above the cursor");
        let err = paced.refresh_above(None, Some(10)).unwrap_err();
        assert!(err.detail.contains("below the last committed height"), "{}", err.detail);
        assert!(paced.view.lock().unwrap().is_none(), "no view is held for the reconciler");
    }

    /// A chain at head 200 with finality at 150, so a resumed scan is
    /// capped below finality.
    struct Behind;
    impl BlockSource for Behind {
        fn profile(&self) -> oic_adapter_api::ChainProfile {
            unimplemented!()
        }
        fn source_id(&self) -> EvidenceSourceId {
            EvidenceSourceId::unchecked("behind")
        }
        fn now(&self) -> UnixSeconds {
            UnixSeconds(0)
        }
        fn head(&self) -> oic_domain_types::StateReference {
            self.block(200).unwrap().state
        }
        fn finalized(&self) -> oic_domain_types::StateReference {
            self.block(150).unwrap().state
        }
        fn block(&self, height: u64) -> OicResult<IndexedBlock> {
            let state = oic_domain_types::StateReference { height, hash: Bytes(vec![height as u8; 32]), commitment: "block".into() };
            Ok(IndexedBlock { state, parent_hash: Bytes(vec![height.wrapping_sub(1) as u8; 32]), effects: vec![], approvals: vec![] })
        }
        fn balance(&self, _: &oic_domain_types::StateReference, _: &Bytes, _: &AssetKind) -> OicResult<Amount> {
            unimplemented!()
        }
    }

    /// Codex finding on PR #76: a capped head below finality is held as
    /// finality too, so the reconciler accepts the view and catch-up
    /// advances; a cap above finality keeps the real finalized block.
    #[test]
    fn a_capped_head_below_finality_is_held_as_finality() {
        let paced = Paced::new(Arc::new(Behind)).resume_from(10);
        paced.refresh_above(Some(74), Some(10)).unwrap();
        let (head, finalized) = paced.view();
        assert_eq!((head.height, finalized.height), (74, 74));
        assert_eq!(finalized.hash, head.hash);
        paced.refresh_above(Some(180), Some(10)).unwrap();
        let (head, finalized) = paced.view();
        assert_eq!((head.height, finalized.height), (180, 150));
    }

    #[test]
    fn provider_urls_need_https_unless_on_this_machine() {
        for ok in ["https://rpc.example/key", "http://127.0.0.1:8545", "http://localhost:8899/", "http://[::1]:3002", "HTTPS://Upper.example"] {
            assert!(require_https(ok).is_ok(), "{ok}");
        }
        for bad in ["http://rpc.example/key", "http://127.0.0.1.evil.example/", "http://localhost@evil.example/", "http://evil.example\\@localhost/provider-key", "http://user@evil.example", "ws://rpc.example", "rpc.example"] {
            assert!(require_https(bad).is_err(), "{bad}");
        }
    }

    const WALLET: Pubkey = [7; 32];
    const MINT: Pubkey = [9; 32];
    const OTHER: Pubkey = [11; 32];
    const CLOSED: Pubkey = [13; 32];

    /// One block at slot 105 with one transaction: the wallet's ATA goes
    /// from 100 to 40 and another token account the wallet owns from 0 to
    /// 60; a third account of the wallet is drained (25) and closed in the
    /// same transaction, so it has no post balance.
    fn block_json(ata: &str) -> serde_json::Value {
        let token = |index: u64, amount: &str| json!({ "accountIndex": index, "mint": to_base58(&MINT), "owner": to_base58(&WALLET), "uiTokenAmount": { "amount": amount } });
        json!({
            "blockhash": to_base58(&[5; 32]),
            "previousBlockhash": to_base58(&[4; 32]),
            "transactions": [{
                "transaction": { "signatures": ["moved"], "message": { "accountKeys": [to_base58(&WALLET), ata, to_base58(&OTHER), to_base58(&CLOSED)] } },
                "meta": {
                    "fee": 5000,
                    "preBalances": [1_000_000, 2_039_280, 2_039_280, 2_039_280],
                    "postBalances": [995_000, 2_039_280, 2_039_280, 2_039_280],
                    "preTokenBalances": [token(1, "100"), token(2, "0"), token(3, "25")],
                    "postTokenBalances": [token(1, "40"), token(2, "60")],
                },
            }],
        })
    }

    /// Codex finding on PR #76, resolved with one ATA-only scope: tokens
    /// moved from the ATA to another account of the same wallet are an
    /// outflow in both the block effects and the balance (40), and only
    /// the ATA's change is counted.
    #[test]
    fn solana_token_effects_and_balance_cover_the_associated_account_only() {
        let url = mock_rpc(|method, params| {
            let ata = to_base58(&associated_token_address(&WALLET, &MINT, &TOKEN_PROGRAM_ID).unwrap());
            finalized_view(method).unwrap_or_else(|| match method {
                "getSignaturesForAddress" if params[0] == json!(ata) => json!([{ "slot": 105, "signature": "moved" }]),
                "getSignaturesForAddress" => json!([]),
                "getBlock" if params[0] == json!(100) => json!({ "blockhash": to_base58(&[1; 32]) }),
                "getBlock" => block_json(&ata),
                "getAccountInfo" => json!({ "context": { "slot": 110 }, "value": { "data": ["", "base64"] } }),
                "getTokenAccountBalance" => json!({ "context": { "slot": 110 }, "value": { "amount": "40" } }),
                other => panic!("unexpected RPC call {other}"),
            })
        });
        let mint = spl();
        let source = source(url, std::slice::from_ref(&mint), 100);
        assert_eq!(source.head().height, 110);
        let tokens: Vec<_> = source.block(105).unwrap().effects.into_iter().filter(|e| matches!(e.asset, AssetKind::SplToken { .. })).collect();
        assert_eq!(tokens.len(), 1, "only the ATA's change counts: {tokens:?}");
        assert_eq!((tokens[0].direction, tokens[0].amount), (MovementDirection::Outbound, Amount(60)));
        let at = oic_domain_types::StateReference { height: 110, hash: Bytes(vec![5; 32]), commitment: "finalized".into() };
        assert_eq!(source.balance(&at, &Bytes(WALLET.to_vec()), &mint.asset).unwrap(), Amount(40));
    }

    /// CodeRabbit follow-up on PR #76: two sources over the same chain (a
    /// restart rebuilds the index from the anchor) report the same hash for
    /// every slot, and activity in a token account outside the watch set
    /// (OTHER's history is never even requested) changes none of them.
    #[test]
    fn solana_block_hashes_survive_a_restart_and_ignore_other_accounts() {
        let url = mock_rpc(|method, params| {
            let ata = to_base58(&associated_token_address(&WALLET, &MINT, &TOKEN_PROGRAM_ID).unwrap());
            finalized_view(method).unwrap_or_else(|| match method {
                "getSignaturesForAddress" if params[0] == json!(ata) => json!([{ "slot": 105, "signature": "moved" }]),
                "getSignaturesForAddress" if params[0] == json!(to_base58(&WALLET)) => json!([]),
                "getBlock" if params[0] == json!(100) => json!({ "blockhash": to_base58(&[1; 32]) }),
                "getBlock" => block_json(&ata),
                other => panic!("unexpected RPC call {other} {params}"),
            })
        });
        let hashes = |source: &SolanaWatchedBlocks| -> Vec<Bytes> {
            assert_eq!(source.head().height, 110);
            (100..=110).map(|h| source.block(h).unwrap().state.hash).collect()
        };
        let before = hashes(&source(url.clone(), &[spl()], 100));
        let after = hashes(&source(url, &[spl()], 100));
        assert_eq!(before, after);
        assert_eq!(before[5], Bytes(vec![5; 32]), "slot 105 is the watched block");
        assert!(before[6..].iter().all(|h| *h == before[5]), "later empty slots carry its hash");
    }

    /// Codex finding on PR #83: a token enrolled after bootstrap joins the
    /// watch set. Its ATA counts only after the slot indexed when it joined
    /// (110): the earlier change at 105 leaves every stored hash as it was,
    /// the change at 120 is a token effect, and a restart from the saved
    /// file reports the same hashes.
    #[test]
    fn a_token_enrolled_later_counts_from_the_slot_it_joined_and_after_a_restart() {
        static TIP: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(110);
        let tip = || TIP.load(std::sync::atomic::Ordering::SeqCst);
        let url = mock_rpc(|method, params| {
            let tip = TIP.load(std::sync::atomic::Ordering::SeqCst);
            let ata = to_base58(&associated_token_address(&WALLET, &MINT, &TOKEN_PROGRAM_ID).unwrap());
            match method {
                "getGenesisHash" => json!("EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG"),
                "getBlockHeight" => json!(1000),
                "getLatestBlockhash" => json!({ "context": { "slot": tip }, "value": { "blockhash": to_base58(&[2; 32]), "lastValidBlockHeight": 1150 } }),
                "getSignaturesForAddress" if params[0] == json!(ata) => {
                    let late = (tip >= 120).then(|| json!({ "slot": 120, "signature": "late" }));
                    json!(late.into_iter().chain([json!({ "slot": 105, "signature": "early" })]).collect::<Vec<_>>())
                }
                "getSignaturesForAddress" => json!([]),
                "getBlock" if params[0] == json!(100) => json!({ "blockhash": to_base58(&[1; 32]) }),
                "getBlock" => {
                    let mut block = block_json(&ata);
                    block["transactions"][0]["transaction"]["signatures"][0] = json!(if params[0] == json!(120) { "late" } else { "early" });
                    block
                }
                other => panic!("unexpected RPC call {other}"),
            }
        });
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join(SOLANA_WATCH_FILE);
        let hashes = |source: &SolanaWatchedBlocks| -> Vec<Bytes> {
            source.lock().unwrap().refreshed = None;
            assert_eq!(source.head().height, tip());
            (100..=tip()).map(|h| source.block(h).unwrap().state.hash).collect()
        };
        let first = source(url.clone(), &[], 100).with_enrolled(file.clone(), 100).unwrap();
        let before = hashes(&first);
        // The registry's token on this network; one on another is ignored.
        let token = Asset { network_id: first.client.profile().network_id, ..spl() };
        first.track(&export(&[spl()], &[])).unwrap();
        assert!(first.lock().unwrap().added.is_empty(), "a token on another network is not watched");
        first.track(&export(std::slice::from_ref(&token), &[])).unwrap();
        assert_eq!(hashes(&first), before, "slots up to 110 keep their hashes");
        assert!(first.block(105).unwrap().effects.is_empty(), "the change before joining is not counted");
        TIP.store(120, std::sync::atomic::Ordering::SeqCst);
        let grown = hashes(&first);
        let tokens: Vec<_> = first.block(120).unwrap().effects.into_iter().filter(|e| matches!(e.asset, AssetKind::SplToken { .. })).collect();
        assert_eq!(tokens.len(), 1, "the change after joining counts: {tokens:?}");
        let restarted = source(url, &[], 100).with_enrolled(file.clone(), 120).unwrap();
        restarted.track(&export(&[token], &[])).unwrap();
        assert_eq!(hashes(&restarted), grown, "a restart reports the same hashes");
        let saved: BTreeMap<String, u64> = crate::storage::read(&file).unwrap();
        assert_eq!(saved.into_values().collect::<Vec<_>>(), [110], "the ATA keeps the slot it joined at");
    }

    /// CodeRabbit follow-up on PR #76: sending SPL tokens from a wallet with
    /// no associated token account is refused as a request error (fund it
    /// first), not as stale evidence to retry.
    /// The reconciler's export with `assets` and one active enrollment per
    /// `(address, network)` in `wallets`.
    fn export(assets: &[Asset], wallets: &[(Pubkey, NetworkId)]) -> oic_service_reconciler::OperationsExport {
        let enrollment = |(address, network): &(Pubkey, NetworkId)| {
            let id = DepositAddressId::unchecked(to_base58(address));
            let address = DepositAddress {
                deposit_address_id: id.clone(),
                institution_id: crate::provision::inst(),
                environment_id: crate::provision::environment(),
                vault_id: VaultId::unchecked("operating"),
                chain_wallet_id: None,
                chain_profile_id: ChainProfileId::unchecked("solana"),
                network_id: network.clone(),
                address: Bytes(address.to_vec()),
                address_display: to_base58(address),
                custody: AddressCustody::Controlled,
                supported_assets: vec![],
                routing_reference: None,
                state: DepositAddressState::Active,
                created_at: UnixSeconds(0),
                retired_at: None,
            };
            let activation = AddressActivation { deposit_address_id: id.clone(), public_key_agreement: None, asset_network_configuration: None, recovery_metadata: None, monitoring_registration: None };
            (id, oic_service_reconciler::Enrollment { address, activation, dust_threshold: Amount::ZERO })
        };
        let mut out = oic_service_reconciler::OperationsExport::default();
        out.assets = assets.iter().map(|a| (a.asset_id.clone(), a.clone())).collect();
        out.enrollments = wallets.iter().map(enrollment).collect();
        out
    }

    /// Codex finding on PR #76: a wallet enrolled after bootstrap on this
    /// network, such as a super-wallet user's, joins the watch set from the
    /// slot indexed when it joined; the bootstrap wallet and a wallet on
    /// another network do not.
    #[test]
    fn a_wallet_enrolled_later_joins_the_watch_set() {
        let url = mock_rpc(|method, _| match method {
            "getGenesisHash" => json!("EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG"),
            other => panic!("unexpected RPC call {other}"),
        });
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join(SOLANA_WATCH_FILE);
        let source = source(url, &[], 100).with_enrolled(file.clone(), 107).unwrap();
        let here = source.client.profile().network_id;
        let wallets = [(WALLET, here.clone()), (OTHER, here), (CLOSED, NetworkId::unchecked("evm-sepolia"))];
        source.track(&export(&[], &wallets)).unwrap();
        assert_eq!(source.lock().unwrap().added.clone(), BTreeMap::from([(OTHER, 107)]));
        let saved: BTreeMap<String, u64> = crate::storage::read(&file).unwrap();
        assert_eq!(saved, BTreeMap::from([(to_base58(&OTHER), 107)]), "the wallet is saved with the slot it joined at");
    }

    #[test]
    fn an_spl_send_without_a_source_token_account_is_refused() {
        let url = mock_rpc(|method, _| {
            finalized_view(method).unwrap_or_else(|| match method {
                "getAccountInfo" => json!({ "context": { "slot": 110 }, "value": null }),
                other => panic!("unexpected RPC call {other}"),
            })
        });
        let client = Arc::new(SolanaRpcClient::connect(SolanaRpcConfig::development(url.clone())).unwrap());
        let evidence = SolanaRpcEvidence { client, rpc: Endpoint::new(url, Duration::from_secs(5)).unwrap() };
        let err = evidence.source_token_account(&WALLET, &MINT, &TOKEN_PROGRAM_ID).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidRequest, "{}", err.detail);
        assert!(err.detail.contains("no associated token account"), "{}", err.detail);
    }

    /// CodeRabbit follow-up on PR #76: a token account drained and closed
    /// in one transaction has no post balance; the client still debits it.
    #[test]
    fn a_token_account_closed_in_the_transaction_is_debited() {
        let url = mock_rpc(|method, _| {
            finalized_view(method).unwrap_or_else(|| match method {
                "getBlock" => block_json(&to_base58(&associated_token_address(&WALLET, &MINT, &TOKEN_PROGRAM_ID).unwrap())),
                other => panic!("unexpected RPC call {other}"),
            })
        });
        let client = SolanaRpcClient::connect(SolanaRpcConfig::development(url)).unwrap();
        let closed: BTreeSet<Pubkey> = [CLOSED].into();
        let effects = client.block_scoped(105, Some(&closed)).unwrap().effects;
        assert_eq!(effects.iter().filter(|e| matches!(e.asset, AssetKind::SplToken { .. })).map(|e| (e.direction, e.amount)).collect::<Vec<_>>(), [(MovementDirection::Outbound, Amount(25))]);
    }

    /// A chain the test drives: deposits of 1,000 to the wallet exist at
    /// `deposits`, the endpoint lists only those in `listed`, and serves the
    /// slots in `wrong` as some other block.
    #[derive(Default)]
    struct Chain {
        tip: u64,
        deposits: Vec<u64>,
        listed: Vec<u64>,
        wrong: Vec<u64>,
    }

    fn chain_rpc(chain: Arc<Mutex<Chain>>) -> String {
        let hash = |slot: u64| to_base58(&[slot as u8; 32]);
        mock_rpc(move |method, params| {
            let c = chain.lock().unwrap();
            match method {
                "getSlot" => json!(c.tip),
                "getBalance" => json!({ "context": { "slot": c.tip }, "value": 1000 * c.deposits.iter().filter(|d| **d <= c.tip).count() }),
                "getGenesisHash" => json!("EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG"),
                // A placeholder hash ([255; 32]) is never valid.
                "isBlockhashValid" => {
                    let slot = u64::from(from_base58(params[0].as_str().unwrap()).unwrap()[0]);
                    json!({ "context": { "slot": c.tip }, "value": slot != 255 && slot + 151 >= c.tip })
                }
                "getBlockHeight" => json!(1000),
                "getLatestBlockhash" => json!({ "context": { "slot": c.tip }, "value": { "blockhash": hash(c.tip), "lastValidBlockHeight": 1150 } }),
                "getSignaturesForAddress" if params[0] == json!(to_base58(&WALLET)) => {
                    let mut listed = c.listed.clone();
                    listed.sort_unstable_by(|a, b| b.cmp(a));
                    json!(listed.iter().map(|s| json!({ "slot": s, "signature": format!("deposit-{s}") })).collect::<Vec<_>>())
                }
                "getSignaturesForAddress" => json!([]),
                "getBlock" => {
                    let slot = params[0].as_u64().unwrap();
                    if c.wrong.contains(&slot) {
                        return json!({ "blockhash": to_base58(&[255; 32]), "previousBlockhash": hash(0), "transactions": [] });
                    }
                    let transactions: Vec<_> = c.deposits.contains(&slot).then(|| json!({
                        "transaction": { "signatures": [format!("deposit-{slot}")], "message": { "accountKeys": [to_base58(&OTHER), to_base58(&WALLET)] } },
                        "meta": { "fee": 5000, "preBalances": [1_000_000, 0], "postBalances": [994_000, 1000], "preTokenBalances": [], "postTokenBalances": [] },
                    })).into_iter().collect();
                    json!({ "blockhash": hash(slot), "previousBlockhash": hash(slot - 1), "transactions": transactions })
                }
                other => panic!("unexpected RPC call {other}"),
            }
        })
    }

    /// A running wallet over [`chain_rpc`]: its reconciler, and the watched
    /// source, which [`Wallet::restart`] rebuilds as a new process would.
    struct Wallet {
        chain: Arc<Mutex<Chain>>,
        url: String,
        reconciler: Reconciler,
        source: Arc<SolanaWatchedBlocks>,
        paced: Arc<Paced>,
    }

    const ANCHOR: u64 = 100;

    impl Wallet {
        fn new() -> Self {
            let chain = Arc::new(Mutex::new(Chain { tip: ANCHOR, ..Chain::default() }));
            let url = chain_rpc(chain.clone());
            let reconciler = Reconciler::open(
                Arc::new(oic_service_reconciler::OperationsStore::memory()),
                crate::provision::inst(),
                crate::provision::environment(),
                KeyId::unchecked("events"),
                ed25519_dalek::SigningKey::from_bytes(&[3; 32]),
            )
            .unwrap();
            let anchor_source = source(url.clone(), &[], ANCHOR);
            anchor_source.lock().unwrap().anchor.1 = Bytes(vec![ANCHOR as u8; 32]);
            let anchor_source = Arc::new(anchor_source);
            let network = anchor_source.client.profile().network_id;
            let native = Asset { asset_id: AssetId::unchecked("sing"), network_id: network.clone(), asset: AssetKind::Native, decimals: 9, symbol: "SING".into(), behavior: AssetBehaviorProfile::Standard };
            let id = DepositAddressId::unchecked("operating");
            let address = DepositAddress {
                deposit_address_id: id.clone(),
                institution_id: crate::provision::inst(),
                environment_id: crate::provision::environment(),
                vault_id: VaultId::unchecked("operating"),
                chain_wallet_id: Some(ChainWalletId::unchecked("wallet")),
                chain_profile_id: anchor_source.client.profile().chain_profile_id,
                network_id: network,
                address: Bytes(WALLET.to_vec()),
                address_display: to_base58(&WALLET),
                custody: AddressCustody::Controlled,
                supported_assets: vec![native.asset_id.clone()],
                routing_reference: None,
                state: DepositAddressState::Inactive,
                created_at: UnixSeconds(0),
                retired_at: None,
            };
            reconciler.enroll(address, &[native], Amount::ZERO).unwrap();
            let step = || Some(ActivationStep { commitment: Hash32([1; 32]), actor: "test".into(), committed_at: UnixSeconds(0) });
            reconciler
                .activate(AddressActivation { deposit_address_id: id, public_key_agreement: step(), asset_network_configuration: step(), recovery_metadata: step(), monitoring_registration: step() })
                .unwrap();
            reconciler.start_at(anchor_source.as_ref(), ANCHOR).unwrap();
            let paced = Arc::new(Paced::new(anchor_source.clone()).with_step(5_000).resume_from(ANCHOR));
            Wallet { chain, url, reconciler, source: anchor_source, paced }
        }

        fn restart(&mut self) {
            // As `Stack::open` does: the reconciler's anchor, when it has one.
            let anchor = self.reconciler.export().unwrap().anchors.values().next().cloned().unwrap_or((ANCHOR, Bytes(vec![ANCHOR as u8; 32])));
            let next = source(self.url.clone(), &[], anchor.0);
            next.lock().unwrap().anchor = anchor;
            self.source = Arc::new(next);
            let scanned = self.reconciler.export().unwrap().scanned_blocks.values().next().and_then(|b| b.keys().next_back().copied());
            self.paced = Arc::new(Paced::new(self.source.clone()).with_step(5_000).resume_from(scanned.unwrap()));
        }

        /// One sync as `sync_live` runs it, after the chain reaches `tip`.
        fn sync(&self, tip: u64) -> OicResult<()> {
            self.chain.lock().unwrap().tip = tip;
            self.source.lock().unwrap().refreshed = None;
            let export = self.reconciler.export()?;
            self.source.repair(&self.paced, &self.reconciler, &export)?;
            self.paced.scan(&self.reconciler).map(|_| ())
        }

        /// The settled balance and the number of journal entries behind it.
        fn booked(&self) -> (u128, usize) {
            let asset = AssetId::unchecked("sing");
            let settled = self.reconciler.holdings(&ChainWalletId::unchecked("wallet"), &asset, Amount::ZERO).unwrap().settled.0;
            (settled, self.reconciler.export().unwrap().journal.len())
        }

        fn chain(&self) -> std::sync::MutexGuard<'_, Chain> {
            self.chain.lock().unwrap()
        }
    }

    /// The lost deposit: two transfers, the earlier one listed only after its
    /// slot was scanned. It is counted once, whether the list catches up
    /// while running or only after a restart, and also when no later transfer
    /// follows it.
    #[test]
    fn a_transfer_listed_late_is_counted_exactly_once() {
        for restart in [false, true] {
            let mut w = Wallet::new();
            w.chain().deposits = vec![105, 112, 125];
            w.sync(110).unwrap();
            w.chain().listed = vec![112];
            w.sync(130).unwrap();
            assert_eq!(w.booked(), (1000, 1), "the earlier transfer is not listed yet");
            w.chain().listed = vec![112, 105];
            if restart {
                w.restart();
            }
            w.sync(131).unwrap();
            assert_eq!(w.booked(), (2000, 2), "restart={restart}");
            w.chain().listed = vec![112, 105, 125];
            w.sync(132).unwrap();
            assert_eq!(w.booked(), (3000, 3), "the last relevant slot, restart={restart}");
            for tip in [133, 140] {
                w.sync(tip).unwrap();
                w.restart();
                w.sync(tip).unwrap();
            }
            assert_eq!(w.booked(), (3000, 3), "never twice, restart={restart}");
        }
    }

    /// A signed correction after the transfer may already have booked it, so
    /// listing it late must not book it again.
    #[test]
    fn a_transfer_listed_late_after_a_correction_is_not_counted_again() {
        let w = Wallet::new();
        w.chain().deposits = vec![105, 112];
        w.chain().listed = vec![112];
        w.sync(130).unwrap();
        let mut export = w.reconciler.export().unwrap();
        let mut correction = export.journal[0].clone();
        correction.body.kind = oic_domain_types::JournalEntryKind::ExternalAdjustment { case_id: CaseId::unchecked("difference"), authorized_by: vec![], reason: "missed transfer".into() };
        correction.body.posted_at_state.height = 130;
        export.journal.push(correction);
        w.chain().listed = vec![112, 105];
        w.source.lock().unwrap().refreshed = None;
        w.source.repair(&w.paced, &w.reconciler, &export).unwrap();
        w.paced.scan(&w.reconciler).unwrap();
        assert_eq!(w.booked(), (1000, 1));
    }

    /// After a restart the endpoint may serve old slots as other blocks.
    /// Recorded blocks are not read again, one matching block proves the
    /// endpoint, and when none matches the scan stops with a clear error,
    /// changes nothing and resumes by itself.
    #[test]
    fn a_restart_survives_wrong_old_blocks_and_stops_visibly_when_nothing_matches() {
        let mut w = Wallet::new();
        w.chain().deposits = vec![105, 112, 135];
        w.chain().listed = vec![105, 112];
        w.sync(130).unwrap();
        w.restart();
        w.chain().wrong = vec![ANCHOR, 105];
        w.chain().listed = vec![105, 112, 135];
        w.sync(140).unwrap();
        assert_eq!(w.booked(), (3000, 3), "the newest recorded block proves the endpoint");

        w.restart();
        w.chain().wrong = vec![ANCHOR, 135];
        let err = w.sync(150).unwrap_err();
        assert!(err.detail.contains("deposits are not being counted"), "{}", err.detail);
        assert_eq!(w.booked(), (3000, 3), "nothing reversed");
        w.chain().wrong.clear();
        w.sync(150).unwrap();

        // A wrong block for a new transfer is refused, not recorded as empty.
        w.chain().deposits.push(155);
        w.chain().listed.push(155);
        w.chain().wrong = vec![155];
        assert!(w.sync(160).is_err());
        assert_eq!(w.booked(), (3000, 3));
        w.chain().wrong.clear();
        w.sync(160).unwrap();
        assert_eq!(w.booked(), (4000, 4));
    }

    /// Singularity keeps real hashes for its last 151 blocks only: an older
    /// block comes back with an invented hash and no transactions. Nothing is
    /// counted, reversed or re-anchored; if the endpoint serves the real
    /// blocks, a transfer listed late is counted exactly once.
    #[test]
    fn invented_old_blocks_are_refused_until_the_endpoint_serves_the_real_ones() {
        let mut w = Wallet::new();
        w.chain().deposits = vec![105, 112];
        w.chain().listed = vec![105];
        w.sync(130).unwrap();
        assert_eq!(w.booked(), (1000, 1));
        let scanned = w.reconciler.export().unwrap().scanned_blocks;

        w.chain().listed = vec![105, 112];
        w.chain().wrong = (0..=150).collect();
        w.restart();
        for tip in [200, 210] {
            let err = w.sync(tip).unwrap_err();
            assert_eq!(err.code, ErrorCode::ScopeMismatch, "{}", err.detail);
            assert!(err.detail.contains("deposits are not being counted"), "{}", err.detail);
        }
        assert_eq!(w.booked(), (1000, 1));
        assert_eq!(w.reconciler.export().unwrap().scanned_blocks, scanned, "no record changed");

        w.chain().wrong.clear();
        w.sync(220).unwrap();
        w.sync(230).unwrap();
        assert_eq!(w.booked(), (2000, 2));
    }

    /// Old history is gone, so only a re-anchor moves the scan. It refuses a
    /// placeholder or wrong hash; afterwards nothing at or below the new
    /// anchor is ever counted, also after a restart.
    #[test]
    fn a_re_anchor_needs_a_real_block_and_never_counts_what_it_skipped() {
        let mut w = Wallet::new();
        w.chain().deposits = vec![105, 112];
        w.chain().listed = vec![105];
        w.sync(110).unwrap();
        w.chain().wrong = (0..=150).collect();
        w.chain().listed = vec![105, 112];
        w.restart();
        assert!(w.sync(200).is_err(), "stuck: the old blocks are gone");

        let mover = SolanaMover { watched: w.source.clone(), paced: w.paced.clone() };
        mover.genesis().unwrap();
        let at = mover.recent().unwrap();
        assert_eq!(at.height, 200);
        mover.verify(&at).unwrap();
        // Both deposits are on chain though only one is listed in a block.
        assert_eq!(mover.balance(&at, &Bytes(WALLET.to_vec()), &AssetKind::Native).unwrap(), Amount(2000));
        let reference = |height, byte| oic_domain_types::StateReference { height, hash: Bytes(vec![byte; 32]), commitment: "finalized".into() };
        for (bad, why) in [
            (reference(120, 255), "placeholder"),
            (reference(200, 7), "another hash"),
            (reference(201, 201), "not finalized"),
        ] {
            let err = mover.verify(&bad).unwrap_err();
            assert_eq!(err.code, ErrorCode::StaleEvidence, "{why}: {}", err.detail);
            assert!(err.detail.contains(why), "{why}: {}", err.detail);
        }

        let profile = w.source.client.profile().chain_profile_id;
        let last = w.reconciler.export().unwrap().scanned_blocks[&profile].last_key_value().map(|(h, hash)| (*h, hash.clone())).unwrap();
        mover.restart_at(&at, &mut || w.reconciler.reanchor(&profile, last.clone(), (at.height, at.hash.clone()), UnixSeconds(1))).unwrap();
        w.chain().deposits.push(205);
        w.chain().listed.push(205);
        w.sync(210).unwrap();
        assert_eq!(w.booked(), (2000, 2), "105 before, 205 after; 112 was skipped");
        w.restart();
        w.sync(220).unwrap();
        assert_eq!(w.booked(), (2000, 2));
    }
}
