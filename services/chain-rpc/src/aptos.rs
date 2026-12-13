//! Aptos chain client for public networks: the fullnode REST API
//! (`https://fullnode.devnet.aptoslabs.com/v1`) for evidence and
//! submission, and the indexer GraphQL API
//! (`https://api.devnet.aptoslabs.com/v1/graphql`) for deposit detection.
//!
//! Implements the broadcaster's [`ChainClient`] and the reconciler's
//! [`BlockSource`], filling exactly the evidence items the Aptos adapter
//! documents in `oic_adapter_aptos::evidence`. Transaction ids, commitment
//! names and effect shapes reuse the Aptos simulator's, so a movement
//! deduplicates identically whichever source observed it.
//!
//! How to use it:
//!
//! 1. `AptosRpcClient::connect(AptosRpcConfig::public(AptosNetwork::Devnet))`.
//!    `connect` reads the ledger's `chain_id`, refuses mainnet (chain id 1)
//!    unless `mainnet_enabled` is set, and refuses an endpoint that serves
//!    another network than the configured one (`ScopeMismatch`). Devnet
//!    takes a new chain id on every reset, so the profile binds the id read
//!    at connect.
//! 2. Enroll `client.profile()`, derive the wallet with the Aptos adapter
//!    (FROST Ed25519 key, 32-byte address), and build with
//!    `client.build_evidence(&[wallet], Commitment::Latest)`.
//! 3. `client.watch(wallet)` for every address the reconciler monitors,
//!    then pass the client to `Broadcaster::register_network` and to the
//!    reconciler (`Reconciler::start_at` at `BlockSource::finalized`, then
//!    `sync`).
//!
//! Mainnet: [`AptosNetwork::Mainnet`] is a complete profile, but `connect`
//! refuses it unless `mainnet_enabled` is set, and nothing in this
//! repository sets it. Not audited; never use with real funds.
//!
//! Limits, stated plainly:
//!
//! * One fullnode plus its indexer is one evidence source
//!   ([`EvidenceTrustLevel::SingleProvider`]).
//! * A committed Aptos transaction is final (BFT), so `Latest` and
//!   `Finalized` evidence share one view: the newest committed version.
//! * The block source reports only transactions in which a watched
//!   address ([`AptosRpcClient::watch`]) moved APT or paid gas: the public
//!   indexer has no transaction hashes, so each matching transaction costs
//!   one REST call, and the anonymous quotas (fullnode: 40 000 compute
//!   units per 5 minutes per IP; the indexer answers 429 too) do not allow
//!   reading every devnet block. A batch of up to 98 blocks costs:
//!   - one indexer request for the blocks and the first page of versions
//!     touching any watched address (one query covers them all), plus one
//!     more per 100 such versions (a page of exactly 100 asks again, even
//!     when the next page is empty);
//!   - when any version matches, one indexer request per 100 activity rows
//!     of those versions, rounded down, plus one;
//!   - one REST call to check the indexer's block hash against the
//!     fullnode's, one for genesis when the batch starts at block 0 or 1,
//!     and one per matching transaction.
//!
//!   The head is the newest block both indexer processors it reads have
//!   finished: one indexer request plus one REST call that checks its
//!   hash against the fullnode (on the bound chain), reused for 5 seconds.
//! * Effects are native APT only (coin `AptosCoin` and fungible asset `0xa`);
//!   see [`transaction_effects`].
//!
//! Verify: `cargo test -p oic-service-chain-rpc --test aptos_devnet` runs
//! the offline checks; add `-- --include-ignored` to run the live devnet tests.

use crate::jsonrpc::redact;
use crate::network::{aptos_network_class, require_enabled, APTOS_MAINNET_CHAIN_ID};
use oic_adapter_api::{ChainProfile, SignedTransaction};
use oic_adapter_aptos::evidence::{
    account_key, signed_tx_key, tx_key, AccountEvidence, TxLookup, TxObservation, COMMITMENT_FINALIZED, COMMITMENT_LATEST, KEY_CHAIN_ID,
    KEY_GAS_UNIT_PRICE, KEY_LEDGER_TIMESTAMP, KEY_MAX_GAS_AMOUNT,
};
use oic_adapter_aptos::tx::transaction_hash;
use oic_adapter_aptos::{AptosNetworkBinding, ADAPTER_ID, VERSION_RAW_TRANSACTION};
use oic_chain_simulator::aptos::{parse_tx_id, sender_of, tx_id};
use oic_chain_simulator::EVIDENCE_MAX_STALENESS_SECONDS;
use oic_domain_types::*;
use oic_service_broadcaster::{ChainClient, Commitment, PossiblyIssued};
use oic_service_reconciler::{BlockSource, ChainEffect, EffectKind, IndexedBlock};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Version string recorded in produced evidence bundles.
pub const VERIFIER_VERSION: &str = concat!("oic-chain-rpc/", env!("CARGO_PKG_VERSION"));

/// Indexer processors whose tables the block source reads; its head is the
/// newest block all of them have finished.
pub const INDEXER_PROCESSORS: [&str; 2] = ["default_processor", "fungible_asset_processor"];

/// Blocks fetched from the indexer per request: with the parent and the
/// bounding next block, 100 rows, the indexer's anonymous row cap.
const BLOCK_BATCH: u64 = 98;

/// Rows per indexer page: the anonymous row cap.
const PAGE: usize = 100;

/// How long one read of the indexed tip is reused. The anonymous indexer
/// quota answers 429 when every `sync` and `reconcile` call reads it
/// several times, and a tip that moves between `sync` and `reconcile`
/// makes the reconcile stale.
const TIP_TTL: Duration = Duration::from_secs(5);

/// A public Aptos network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AptosNetwork {
    /// Devnet: reset weekly, new chain id each time, captcha-free faucet.
    Devnet,
    /// Testnet: chain id 2.
    Testnet,
    /// Mainnet: chain id 1. Refused unless `mainnet_enabled`.
    Mainnet,
}

impl AptosNetwork {
    /// Profile id, e.g. `aptos-testnet-v1`. Devnet's live profile adds the
    /// chain id; see [`AptosRpcClient::chain_profile_id`].
    pub fn chain_profile_id(self) -> &'static str {
        match self {
            AptosNetwork::Devnet => "aptos-devnet-v1",
            AptosNetwork::Testnet => "aptos-testnet-v1",
            AptosNetwork::Mainnet => "aptos-mainnet-v1",
        }
    }

    /// Network id, e.g. `aptos-devnet`.
    pub fn network_id(self) -> &'static str {
        match self {
            AptosNetwork::Devnet => "aptos-devnet",
            AptosNetwork::Testnet => "aptos-testnet",
            AptosNetwork::Mainnet => "aptos-mainnet",
        }
    }

    /// Aptos Labs' public fullnode REST URL.
    pub fn public_url(self) -> &'static str {
        match self {
            AptosNetwork::Devnet => "https://fullnode.devnet.aptoslabs.com/v1",
            AptosNetwork::Testnet => "https://fullnode.testnet.aptoslabs.com/v1",
            AptosNetwork::Mainnet => "https://fullnode.mainnet.aptoslabs.com/v1",
        }
    }

    /// Aptos Labs' public indexer GraphQL URL.
    pub fn indexer_url(self) -> &'static str {
        match self {
            AptosNetwork::Devnet => "https://api.devnet.aptoslabs.com/v1/graphql",
            AptosNetwork::Testnet => "https://api.testnet.aptoslabs.com/v1/graphql",
            AptosNetwork::Mainnet => "https://api.mainnet.aptoslabs.com/v1/graphql",
        }
    }

    /// Whether a ledger reporting `chain_id` serves this network.
    pub fn accepts_chain_id(self, chain_id: u8) -> bool {
        match self {
            AptosNetwork::Devnet => chain_id != APTOS_MAINNET_CHAIN_ID && chain_id != 2,
            AptosNetwork::Testnet => chain_id == 2,
            AptosNetwork::Mainnet => chain_id == APTOS_MAINNET_CHAIN_ID,
        }
    }
}

/// Configuration for [`AptosRpcClient::connect`]. Start from
/// [`AptosRpcConfig::public`] and override fields as needed.
pub struct AptosRpcConfig {
    /// Fullnode REST base URL (ending in `/v1`). May embed an API key;
    /// errors carry only scheme and host.
    pub url: String,
    /// Indexer GraphQL URL.
    pub indexer_url: String,
    /// The network the endpoint must serve.
    pub network: AptosNetwork,
    /// Must be `true` to connect to mainnet. Off by default.
    pub mainnet_enabled: bool,
    /// Evidence source identity recorded in bundles and movements.
    pub source_id: EvidenceSourceId,
    /// Human-readable name recorded in the profile.
    pub display_name: String,
    /// End-to-end timeout for each request.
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
    /// `max_gas_amount` evidence item. A transfer that creates the
    /// recipient's primary store pays about 10 400 gas units of storage fee.
    pub max_gas_amount: u64,
    /// `max_expiration_secs` of the profile's network binding.
    pub max_expiration_secs: u64,
}

impl AptosRpcConfig {
    /// Single-provider profile for Aptos Labs' public fullnode and indexer
    /// of `network`, mainnet disabled.
    pub fn public(network: AptosNetwork) -> Self {
        AptosRpcConfig {
            url: network.public_url().to_string(),
            indexer_url: network.indexer_url().to_string(),
            network,
            mainnet_enabled: false,
            source_id: EvidenceSourceId::unchecked("aptos-labs-public"),
            display_name: format!("Aptos {} via fullnode REST and indexer", network.network_id()),
            timeout: Duration::from_secs(20),
            trust_level: EvidenceTrustLevel::SingleProvider,
            evidence_seed: crate::evidence_key::random_seed(),
            failure_domain: None,
            max_gas_amount: 20_000,
            max_expiration_secs: 600,
        }
    }
}

/// HTTP to one REST base URL and one GraphQL URL.
struct Http {
    rest: String,
    indexer: String,
    redacted: String,
    http: reqwest::blocking::Client,
    /// The chain id bound at connect; once set, every REST response must
    /// carry it in `X-Aptos-Chain-Id`, so a reset is caught on every path
    /// (evidence, block source and submission), not only in `view`.
    bound: std::sync::OnceLock<u8>,
}

impl Http {
    fn err(&self, what: &str, detail: String) -> OicError {
        let host = if what == "indexer" { redact(&self.indexer) } else { self.redacted.clone() };
        OicError::stale_evidence(format!("{what} against {host}: {detail}"))
    }

    /// `ScopeMismatch` when a REST response names another chain id than
    /// the bound one (a devnet reset), `StaleEvidence` when it names none.
    fn check_chain(&self, what: &str, response: &reqwest::blocking::Response) -> OicResult<()> {
        let Some(bound) = self.bound.get() else { return Ok(()) };
        let served = response.headers().get("x-aptos-chain-id").and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<u8>().ok());
        match served {
            Some(id) if id == *bound => Ok(()),
            Some(id) => Err(OicError::scope(format!("endpoint now serves Aptos chain id {id}, not the bound {bound}: reconnect and enroll the new profile"))),
            None => Err(self.err(what, "response has no X-Aptos-Chain-Id".into())),
        }
    }

    /// GET `path`; `None` for a 404 (the node looked and has no such thing).
    fn get(&self, path: &str) -> OicResult<Option<Value>> {
        let response = self.http.get(format!("{}{path}", self.rest)).send().map_err(|e| self.err(path, format!("transport failure: {}", e.without_url())))?;
        self.check_chain(path, &response)?;
        let status = response.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(self.err(path, format!("HTTP {status}")));
        }
        Ok(Some(response.json().map_err(|e| self.err(path, format!("response is not JSON: {}", e.without_url())))?))
    }

    fn need(&self, path: &str) -> OicResult<Value> {
        self.get(path)?.ok_or_else(|| self.err(path, "not found".into()))
    }

    /// One GraphQL query against the indexer.
    fn graphql(&self, query: &str, variables: Value) -> OicResult<Value> {
        let response = self
            .http
            .post(&self.indexer)
            .json(&json!({ "query": query, "variables": variables }))
            .send()
            .map_err(|e| self.err("indexer", format!("transport failure: {}", e.without_url())))?;
        let status = response.status();
        if !status.is_success() {
            let text = response.text().unwrap_or_default();
            return Err(self.err("indexer", format!("HTTP {status}: {}", text.chars().take(160).collect::<String>())));
        }
        let body: Value = response.json().map_err(|e| self.err("indexer", format!("response is not JSON: {}", e.without_url())))?;
        if let Some(errors) = body.get("errors") {
            return Err(self.err("indexer", format!("errors {errors}")));
        }
        body.get("data").cloned().ok_or_else(|| self.err("indexer", "response has no data".into()))
    }
}

/// One committed ledger view: version, its block's hash, ledger time.
#[derive(Clone, Debug, PartialEq, Eq)]
struct View {
    version: u64,
    hash: [u8; 32],
    timestamp_secs: u64,
}

/// Live Aptos network through a fullnode REST endpoint and its indexer.
pub struct AptosRpcClient {
    http: Http,
    cfg: AptosRpcConfig,
    chain_id: u8,
    /// Watched addresses and a generation that `watch` bumps.
    watched: Mutex<(u64, BTreeSet<[u8; 32]>)>,
    blocks: Mutex<BTreeMap<u64, IndexedBlock>>,
    tip: Mutex<Option<(Instant, u64, [u8; 32])>>,
    /// Transactions seen committed, by this client or (`note_inclusion`) by
    /// the broadcaster's store: a committed transaction is final, so a later
    /// 404 for one is a lagging backend, never absence.
    seen: Mutex<BTreeSet<[u8; 32]>>,
}

impl AptosRpcClient {
    /// Connect and bind to the endpoint's chain id.
    ///
    /// Refuses [`AptosNetwork::Mainnet`] and any endpoint reporting chain
    /// id 1 unless `mainnet_enabled` is set (`InvalidRequest`), and an
    /// endpoint whose chain id is not the configured network's
    /// (`ScopeMismatch`). Fails with `StaleEvidence` when it does not answer.
    pub fn connect(cfg: AptosRpcConfig) -> OicResult<Self> {
        if cfg.network == AptosNetwork::Mainnet {
            require_enabled(aptos_network_class(APTOS_MAINNET_CHAIN_ID), cfg.mainnet_enabled, cfg.network.network_id())?;
        }
        let http = reqwest::blocking::Client::builder()
            .referer(false)
            .timeout(cfg.timeout)
            .connect_timeout(Duration::from_secs(5))
            .build()
            .map_err(|e| OicError::internal(format!("building the Aptos HTTP client failed: {e}")))?;
        let http = Http { rest: cfg.url.trim_end_matches('/').to_string(), indexer: cfg.indexer_url.clone(), redacted: redact(&cfg.url), http, bound: Default::default() };
        let info = http.need("")?;
        let chain_id = u8::try_from(u64_field(&info, "chain_id")?).map_err(|_| OicError::stale_evidence("chain_id exceeds u8"))?;
        require_enabled(aptos_network_class(chain_id), cfg.mainnet_enabled, &format!("Aptos chain id {chain_id}"))?;
        if !cfg.network.accepts_chain_id(chain_id) {
            return Err(OicError::scope(format!("endpoint serves Aptos chain id {chain_id}, not {}", cfg.network.network_id())));
        }
        http.bound.set(chain_id).expect("bound once, at connect");
        Ok(AptosRpcClient { http, cfg, chain_id, watched: Mutex::new((0, BTreeSet::new())), blocks: Mutex::new(BTreeMap::new()), tip: Mutex::new(None), seen: Mutex::new(BTreeSet::new()) })
    }

    /// The chain id read at connect.
    pub fn chain_id(&self) -> u8 {
        self.chain_id
    }

    /// The profile id: devnet's includes the chain id, since every reset
    /// starts a new chain whose blocks must not share the old scan history
    /// (`aptos-devnet-<chain id>-v1`); testnet and mainnet keep theirs.
    pub fn chain_profile_id(&self) -> ChainProfileId {
        match self.cfg.network {
            AptosNetwork::Devnet => ChainProfileId::unchecked(format!("aptos-devnet-{}-v1", self.chain_id)),
            n => ChainProfileId::unchecked(n.chain_profile_id()),
        }
    }

    /// The chain profile to enroll: adapter `aptos`, the simulator's
    /// `finalized` commitment at depth 0 (committed is final), and the
    /// live chain id as network binding.
    pub fn profile(&self) -> ChainProfile {
        let binding = AptosNetworkBinding { chain_id: self.chain_id, max_expiration_secs: self.cfg.max_expiration_secs };
        ChainProfile {
            evidence_sources: vec![crate::evidence_key::enrollment(&self.cfg.source_id, self.cfg.evidence_seed, self.cfg.trust_level, &self.cfg.failure_domain)],
            chain_profile_id: self.chain_profile_id(),
            adapter_id: AdapterId::unchecked(ADAPTER_ID),
            network_id: NetworkId::unchecked(self.cfg.network.network_id()),
            network_binding: binding.to_profile_bytes().expect("binding encodes"),
            display_name: self.cfg.display_name.clone(),
            accepted_versions: vec![VERSION_RAW_TRANSACTION.to_string()],
            finality_commitment: COMMITMENT_FINALIZED.to_string(),
            finality_depth: 0,
            max_evidence_age_seconds: oic_chain_simulator::PROFILE_MAX_EVIDENCE_AGE_SECONDS,
            accepted_trust_levels: vec![self.cfg.trust_level],
        }
    }

    /// Report effects of transactions touching `address` from now on.
    /// Clears blocks fetched before, so a later `block` call sees it.
    pub fn watch(&self, address: [u8; 32]) {
        let mut w = lock(&self.watched);
        w.0 += 1;
        w.1.insert(address);
        lock(&self.blocks).clear();
    }

    /// Build evidence: chain id, ledger time, gas price estimate, max gas,
    /// and the `account:` item of each of `accounts` at the newest committed
    /// version (omitted when the node has no account resource and does not
    /// report a stateless default).
    pub fn build_evidence(&self, accounts: &[[u8; 32]], commitment: Commitment) -> OicResult<EvidenceBundle> {
        let view = self.view()?;
        let mut items = self.base_items(&view)?;
        for a in accounts {
            if let Some(acct) = self.account(a, view.version)? {
                items.insert(account_key(a), canon(&acct)?);
            }
        }
        self.bundle(&view, commitment, items)
    }

    /// Octas of APT `account` holds at the newest committed version.
    pub fn balance_now(&self, account: &[u8; 32]) -> OicResult<u64> {
        let view = self.view()?;
        self.apt_balance(account, view.version)
    }

    /// The newest committed version, its block hash and ledger time.
    fn view(&self) -> OicResult<View> {
        let info = self.http.need("")?;
        let chain_id = u64_field(&info, "chain_id")?;
        if chain_id != u64::from(self.chain_id) {
            return Err(OicError::scope(format!(
                "endpoint now serves Aptos chain id {chain_id}, not the bound {}: reconnect and enroll the new profile",
                self.chain_id
            )));
        }
        let version = u64_field(&info, "ledger_version")?;
        let block = self.http.need(&format!("/blocks/by_version/{version}"))?;
        Ok(View { version, hash: hash_field(&block, "block_hash")?, timestamp_secs: u64_field(&info, "ledger_timestamp")? / 1_000_000 })
    }

    fn account(&self, a: &[u8; 32], version: u64) -> OicResult<Option<AccountEvidence>> {
        let Some(r) = self.http.get(&format!("/accounts/{}?ledger_version={version}", addr(a)))? else { return Ok(None) };
        Ok(Some(AccountEvidence { sequence_number: u64_field(&r, "sequence_number")?, authentication_key: Bytes(hash_field(&r, "authentication_key")?.to_vec()) }))
    }

    fn apt_balance(&self, a: &[u8; 32], version: u64) -> OicResult<u64> {
        let r = self.http.need(&format!("/accounts/{}/balance/0x1::aptos_coin::AptosCoin?ledger_version={version}", addr(a)))?;
        as_u64(&r).ok_or_else(|| OicError::stale_evidence("balance is not an integer"))
    }

    fn base_items(&self, view: &View) -> OicResult<BTreeMap<String, Bytes>> {
        let price = u64_field(&self.http.need("/estimate_gas_price")?, "gas_estimate")?;
        let mut items = BTreeMap::new();
        items.insert(KEY_CHAIN_ID.to_string(), Bytes(vec![self.chain_id]));
        items.insert(KEY_LEDGER_TIMESTAMP.to_string(), Bytes(view.timestamp_secs.to_be_bytes().to_vec()));
        items.insert(KEY_GAS_UNIT_PRICE.to_string(), Bytes(price.to_be_bytes().to_vec()));
        items.insert(KEY_MAX_GAS_AMOUNT.to_string(), Bytes(self.cfg.max_gas_amount.to_be_bytes().to_vec()));
        Ok(items)
    }

    fn bundle(&self, view: &View, commitment: Commitment, items: BTreeMap<String, Bytes>) -> OicResult<EvidenceBundle> {
        crate::evidence_key::attest(&self.cfg.source_id, self.cfg.evidence_seed, EvidenceBundle {
            attestations: Vec::new(),
            chain_profile_id: self.chain_profile_id(),
            network_id: NetworkId::unchecked(self.cfg.network.network_id()),
            state: StateReference { height: view.version, hash: Bytes(view.hash.to_vec()), commitment: commitment_str(commitment).into() },
            sources: vec![self.cfg.source_id.clone()],
            trust_level: self.cfg.trust_level,
            observed_at: wall_clock(),
            max_staleness_seconds: EVIDENCE_MAX_STALENESS_SECONDS,
            verifier_version: VERIFIER_VERSION.to_string(),
            items,
        })
    }

    /// Status of `hash` as of `view`: committed only at or below its version.
    /// Committed above the view means the view came from a backend behind
    /// the one that answered (a committed transaction is final), so that is
    /// `StaleEvidence`, never "not found", which would read as a reorg.
    fn observation(&self, view: &View, hash: &[u8; 32]) -> OicResult<TxLookup> {
        let committed = self.http.get(&format!("/transactions/by_hash/0x{}", hex::encode(hash)))?.filter(|t| t["type"].as_str() == Some("user_transaction"));
        let Some(t) = committed else {
            // Missing or pending, yet seen committed: a lagging backend.
            if lock(&self.seen).contains(hash) {
                return Err(OicError::stale_evidence("a transaction seen committed is missing or pending at this backend; retry"));
            }
            return Ok(TxLookup::NotFound);
        };
        let version = u64_field(&t, "version")?;
        if version > view.version {
            return Err(OicError::stale_evidence(format!("transaction committed at version {version}, above the view's {}; retry", view.version)));
        }
        let block = self.http.need(&format!("/blocks/by_version/{version}"))?;
        lock(&self.seen).insert(*hash);
        Ok(TxLookup::Committed(TxObservation {
            version,
            block_hash: Bytes(hash_field(&block, "block_hash")?.to_vec()),
            success: t["success"].as_bool().ok_or_else(|| OicError::stale_evidence("transaction has no success flag"))?,
            gas_used: u64_field(&t, "gas_used")?,
            gas_unit_price: u64_field(&t, "gas_unit_price")?,
            storage_refund: storage_refund(&t)?,
        }))
    }

    fn check_source(&self, source: &EvidenceSourceId) -> OicResult<()> {
        if *source == self.cfg.source_id {
            Ok(())
        } else {
            Err(OicError::invalid_request(format!("evidence source {source} is not configured for this client")))
        }
    }

    fn version_reference(&self, commitment: Commitment) -> StateReference {
        match self.view() {
            Ok(v) => StateReference { height: v.version, hash: Bytes(v.hash.to_vec()), commitment: commitment_str(commitment).to_string() },
            Err(_) => StateReference { height: 0, hash: Bytes(Vec::new()), commitment: commitment_str(commitment).to_string() },
        }
    }

    /// The newest block every processor in [`INDEXER_PROCESSORS`] has
    /// finished: the block before the one whose metadata transaction is
    /// the newest version they all processed. Reused for [`TIP_TTL`].
    fn indexed_tip(&self) -> OicResult<(u64, [u8; 32])> {
        if let Some((at, height, hash)) = *lock(&self.tip) {
            if at.elapsed() < TIP_TTL {
                return Ok((height, hash));
            }
        }
        let (height, hash) = self.read_indexed_tip()?;
        // The indexer must serve the bound chain: its tip is the fullnode's
        // block at that height, and the fullnode's answer carries the bound
        // chain id (checked in `get`). Blocks cached before were read under
        // that same binding, and the profile is per chain id, so they stay.
        let block = self.http.need(&format!("/blocks/by_height/{height}"))?;
        if hash_field(&block, "block_hash")? != hash {
            return Err(OicError::scope(format!("the indexer's tip {height} is not the fullnode's block: they serve different chains")));
        }
        Ok(keep_newer(&mut lock(&self.tip), height, hash))
    }

    /// One request: every processor's progress and the newest blocks.
    fn read_indexed_tip(&self) -> OicResult<(u64, [u8; 32])> {
        let d = self.http.graphql(
            "query($p: [String!]) { processor_status(where: {processor: {_in: $p}}) { processor last_success_version } \
             block_metadata_transactions(order_by: {version: desc}, limit: 50) { block_height version id } }",
            json!({ "p": INDEXER_PROCESSORS }),
        )?;
        let rows = d["processor_status"].as_array().ok_or_else(|| OicError::stale_evidence("indexer has no processor_status"))?;
        if rows.len() != INDEXER_PROCESSORS.len() {
            return Err(OicError::stale_evidence("indexer does not report every processor the block source reads"));
        }
        let mut done = u64::MAX;
        for r in rows {
            done = done.min(u64_field(r, "last_success_version")?);
        }
        let blocks = d["block_metadata_transactions"].as_array().ok_or_else(|| OicError::stale_evidence("indexer returned no blocks"))?;
        // The first block whose metadata version is processed; its parent is complete.
        let started = blocks.iter().position(|b| as_u64(&b["version"]).is_some_and(|v| v <= done));
        let parent = started.and_then(|i| blocks.get(i + 1)).ok_or_else(|| OicError::stale_evidence("indexer lags more than 50 blocks behind its own head"))?;
        Ok((u64_field(parent, "block_height")?, hash_field(parent, "id")?))
    }

    fn block_reference(&self, commitment: &str) -> StateReference {
        match self.indexed_tip() {
            Ok((height, hash)) => StateReference { height, hash: Bytes(hash.to_vec()), commitment: commitment.to_string() },
            Err(_) => StateReference { height: 0, hash: Bytes(Vec::new()), commitment: commitment.to_string() },
        }
    }

    /// Fetch blocks `from..` (up to [`BLOCK_BATCH`], not past the indexed
    /// tip) with the effects of every transaction in which a watched
    /// address's APT moved or which a watched address paid gas for (the
    /// indexer files a sponsored transaction's gas row under the sender and
    /// names the sponsor in `gas_fee_payer_address`). One indexer request
    /// per batch, more only when a watched address appears or a page fills,
    /// then one REST call per such transaction for its hash.
    fn fetch_blocks(&self, from: u64) -> OicResult<(u64, Vec<IndexedBlock>)> {
        let (tip, _) = self.indexed_tip()?;
        if from > tip {
            return Err(OicError::stale_evidence(format!("block {from} is above the indexed tip {tip}")));
        }
        let to = tip.min(from + BLOCK_BATCH - 1);
        let (generation, watched) = {
            let w = lock(&self.watched);
            (w.0, w.1.iter().map(addr).collect::<Vec<String>>())
        };
        let touched = format!(
            "fungible_asset_activities(where: {{_or: [{{owner_address: {{_in: $a}}}}, {{gas_fee_payer_address: {{_in: $a}}}}], block_height: {{_gte: $from, _lte: $to}}}}, \
             distinct_on: transaction_version, order_by: {{transaction_version: asc}}, limit: {PAGE}, offset: $offset) {{ transaction_version }}"
        );
        let vars = json!({ "lo": from.saturating_sub(1), "hi": to + 1, "from": from, "to": to, "a": watched, "offset": 0 });
        let d = self.http.graphql(
            &format!(
                "query($lo: bigint, $hi: bigint, $from: bigint, $to: bigint, $a: [String!], $offset: Int) {{ \
                 block_metadata_transactions(where: {{block_height: {{_gte: $lo, _lte: $hi}}}}, order_by: {{block_height: asc}}) {{ block_height version id }} {touched} }}"
            ),
            vars.clone(),
        )?;
        let mut meta = BTreeMap::new();
        for r in rows(&d, "block_metadata_transactions")? {
            meta.insert(u64_field(&r, "block_height")?, (u64_field(&r, "version")?, hash_field(&r, "id")?));
        }
        // Block 0 holds the genesis transaction and has no metadata row.
        if from <= 1 && !meta.contains_key(&0) {
            let genesis = self.http.need("/blocks/by_height/0")?;
            meta.insert(0, (u64_field(&genesis, "first_version")?, hash_field(&genesis, "block_hash")?));
        }
        // Block `to + 1` bounds the batch's last version; at the tip it may
        // not be indexed yet, so stop one block earlier.
        let to = if meta.contains_key(&(to + 1)) { to } else { to.saturating_sub(1) };
        for h in from.saturating_sub(1)..=to + 1 {
            if !meta.contains_key(&h) {
                return Err(OicError::stale_evidence(format!("indexer is missing block {h}")));
            }
        }
        // The indexer must serve the fullnode's chain: one hash per batch.
        let anchor = self.http.need(&format!("/blocks/by_height/{to}"))?;
        if hash_field(&anchor, "block_hash")? != meta[&to].1 {
            return Err(OicError::scope(format!("the indexer's block {to} is not the fullnode's: they serve different chains")));
        }
        let first = rows(&d, "fungible_asset_activities")?;
        let touched = self.pages(&format!("query($from: bigint, $to: bigint, $a: [String!], $offset: Int) {{ {touched} }}"), vars, Some(first))?;
        // Versions of blocks `from..=to`: from the first block's metadata
        // transaction up to, not including, block `to + 1`'s.
        let (lo, hi) = (meta[&from].0, meta[&(to + 1)].0);
        let mut versions = BTreeSet::new();
        for a in &touched {
            let v = u64_field(a, "transaction_version")?;
            if (lo..hi).contains(&v) {
                versions.insert(v);
            }
        }
        let mut by_block: BTreeMap<u64, Vec<ChainEffect>> = BTreeMap::new();
        for (version, activities) in self.activities(&versions)? {
            // Discovered, so the indexer has rows for it: none means a lagging
            // or partial answer, not a transaction that moved nothing.
            if activities.is_empty() {
                return Err(OicError::stale_evidence(format!("indexer has no activity rows for discovered version {version}")));
            }
            let Some(t) = self.http.get(&format!("/transactions/by_version/{version}"))? else {
                return Err(OicError::stale_evidence(format!("fullnode has no transaction at version {version}")));
            };
            if t["type"].as_str() != Some("user_transaction") {
                continue;
            }
            let height = meta.range(from..=to).rev().find(|(_, (v, _))| *v <= version).map(|(h, _)| *h).expect("version is within the batch");
            by_block.entry(height).or_default().extend(transaction_effects(&t, &activities)?);
        }
        let blocks = (from..=to)
            .map(|h| IndexedBlock {
                state: StateReference { height: h, hash: Bytes(meta[&h].1.to_vec()), commitment: COMMITMENT_LATEST.into() },
                parent_hash: Bytes(if h == 0 { vec![0; 32] } else { meta[&(h - 1)].1.to_vec() }),
                effects: by_block.remove(&h).unwrap_or_default(),
                approvals: Vec::new(),
            })
            .collect();
        Ok((generation, blocks))
    }

    /// Every row of the one `fungible_asset_activities` selection in
    /// `query`, [`PAGE`] rows at a time, so a full page is never an error the
    /// next sync repeats. `first` is the page at offset 0 when the caller
    /// already has it.
    fn pages(&self, query: &str, mut vars: Value, first: Option<Vec<Value>>) -> OicResult<Vec<Value>> {
        let mut all = match first {
            Some(rows) => rows,
            None => rows(&self.http.graphql(query, vars.clone())?, "fungible_asset_activities")?,
        };
        let mut last = all.len();
        while last == PAGE {
            vars["offset"] = json!(all.len());
            let page = rows(&self.http.graphql(query, vars.clone())?, "fungible_asset_activities")?;
            last = page.len();
            all.extend(page);
        }
        Ok(all)
    }

    /// Every fungible asset activity of each of `versions`, in event order.
    fn activities(&self, versions: &BTreeSet<u64>) -> OicResult<BTreeMap<u64, Vec<Value>>> {
        let mut out: BTreeMap<u64, Vec<Value>> = versions.iter().map(|v| (*v, Vec::new())).collect();
        if out.is_empty() {
            return Ok(out);
        }
        let query = format!(
            "query($v: [bigint!], $offset: Int) {{ fungible_asset_activities(where: {{transaction_version: {{_in: $v}}}}, \
             order_by: [{{transaction_version: asc}}, {{event_index: asc}}], limit: {PAGE}, offset: $offset) \
             {{ transaction_version event_index owner_address amount type asset_type is_gas_fee is_transaction_success gas_fee_payer_address storage_refund_amount }} }}"
        );
        let rows = self.pages(&query, json!({ "v": versions, "offset": 0 }), None)?;
        for a in rows {
            if let Some(list) = out.get_mut(&u64_field(&a, "transaction_version")?) {
                list.push(a);
            }
        }
        Ok(out)
    }
}

impl ChainClient for AptosRpcClient {
    fn network_id(&self) -> NetworkId {
        NetworkId::unchecked(self.cfg.network.network_id())
    }

    fn sources(&self) -> Vec<EvidenceSourceId> {
        vec![self.cfg.source_id.clone()]
    }

    /// POST the BCS signed transaction. 202 is mempool admission, not
    /// inclusion. A 400 answer (sequence number too old, bad signature,
    /// expired) is the node refusing these bytes (`ResourceConflict`);
    /// anything else, such as 429 or a full mempool, is `StaleEvidence`.
    fn submit(&self, signed: &SignedTransaction) -> OicResult<ChainTxId> {
        let bytes = signed.signed_bytes.as_slice();
        if tx_id(&transaction_hash(bytes)) != signed.chain_tx_id {
            return Err(OicError::invalid_request("chain_tx_id is not the hash of the signed transaction"));
        }
        let response = self
            .http
            .http
            .post(format!("{}/transactions", self.http.rest))
            .header("content-type", "application/x.aptos.signed_transaction+bcs")
            .body(bytes.to_vec())
            .send()
            .map_err(|e| self.http.err("submit", format!("transport failure: {}", e.without_url())))?;
        self.http.check_chain("submit", &response)?;
        let status = response.status();
        if status.is_success() {
            // A fullnode answers 202 with the pending transaction; anything
            // else (a proxy's generic 200) is no acknowledgement.
            let body: Value = response.json().map_err(|e| self.http.err("submit", format!("response is not JSON: {}", e.without_url())))?;
            if body["hash"].as_str().map(|h| h.to_ascii_lowercase()) != Some(format!("0x{}", hex::encode(transaction_hash(bytes)))) {
                return Err(self.http.err("submit", "the answer does not acknowledge this transaction's hash".into()));
            }
            return Ok(signed.chain_tx_id.clone());
        }
        let body: Value = response.json().unwrap_or(Value::Null);
        let why = format!("{} {}: {}", body["error_code"].as_str().unwrap_or(""), body["vm_error_code"], body["message"].as_str().unwrap_or(""));
        if status == reqwest::StatusCode::BAD_REQUEST && body["error_code"].as_str() != Some("mempool_is_full") {
            Err(OicError::resource_conflict(format!("the fullnode refused the transaction: {why}")))
        } else {
            Err(self.http.err("submit", format!("HTTP {status} {why}")))
        }
    }

    fn evidence_for_tx(&self, source: &EvidenceSourceId, tx: &ChainTxId, commitment: Commitment) -> OicResult<EvidenceBundle> {
        self.check_source(source)?;
        let hash = parse_tx_id(tx)?;
        let view = self.view()?;
        let mut items = self.base_items(&view)?;
        items.insert(tx_key(&hash), canon(&self.observation(&view, &hash)?)?);
        self.bundle(&view, commitment, items)
    }

    /// For each candidate: its sender's `account:` item, its hash's status
    /// and its signed bytes, which is what `prove_invalidation` reads.
    fn evidence_for_candidates(&self, source: &EvidenceSourceId, candidates: &[PossiblyIssued], commitment: Commitment) -> OicResult<EvidenceBundle> {
        self.check_source(source)?;
        let view = self.view()?;
        let mut items = self.base_items(&view)?;
        for c in candidates {
            let bytes = c.signed.signed_bytes.as_slice();
            let sender = sender_of(bytes)?;
            if let Some(acct) = self.account(&sender, view.version)? {
                items.insert(account_key(&sender), canon(&acct)?);
            }
            let hash = transaction_hash(bytes);
            items.insert(tx_key(&hash), canon(&self.observation(&view, &hash)?)?);
            items.insert(signed_tx_key(c.candidate.candidate_id.as_str(), c.candidate.candidate_revision), Bytes(bytes.to_vec()));
        }
        self.bundle(&view, commitment, items)
    }

    fn head(&self) -> StateReference {
        self.version_reference(Commitment::Latest)
    }

    fn finalized(&self) -> StateReference {
        self.version_reference(Commitment::Finalized)
    }

    /// A transaction the store saw committed is final: a later miss is a
    /// lagging backend (`StaleEvidence`), never a reorg.
    fn note_inclusion(&self, tx: &ChainTxId, _state: &StateReference) {
        if let Ok(hash) = parse_tx_id(tx) {
            lock(&self.seen).insert(hash);
        }
    }
}

impl BlockSource for AptosRpcClient {
    fn profile(&self) -> ChainProfile {
        AptosRpcClient::profile(self)
    }

    fn source_id(&self) -> EvidenceSourceId {
        self.cfg.source_id.clone()
    }

    fn now(&self) -> UnixSeconds {
        wall_clock()
    }

    /// The indexed tip as a block height (the reconciler's cursor unit).
    fn head(&self) -> StateReference {
        self.block_reference(COMMITMENT_LATEST)
    }

    /// Same block as `head`: committed Aptos blocks are final.
    fn finalized(&self) -> StateReference {
        self.block_reference(COMMITMENT_FINALIZED)
    }

    /// Block `height` with the effects of watched transactions; fetched in
    /// batches of [`BLOCK_BATCH`] and kept, since committed blocks never change.
    fn block(&self, height: u64) -> OicResult<IndexedBlock> {
        if let Some(b) = lock(&self.blocks).get(&height) {
            return Ok(b.clone());
        }
        loop {
            let (generation, fetched) = self.fetch_blocks(height)?;
            // Hold the watch lock while publishing, so a `watch` cannot slip
            // between the check and the insert; a batch read with an older
            // watch set is read again.
            let w = lock(&self.watched);
            if w.0 != generation {
                continue;
            }
            let mut cache = lock(&self.blocks);
            for b in fetched {
                cache.insert(b.state.height, b);
            }
            return cache.get(&height).cloned().ok_or_else(|| OicError::stale_evidence(format!("block {height} was not fetched")));
        }
    }

    /// Octas of APT held by `address` at the last version of block
    /// `state.height`, after checking the block hash (`StaleEvidence` otherwise).
    fn balance(&self, state: &StateReference, address: &Bytes, asset: &AssetKind) -> OicResult<Amount> {
        if *asset != AssetKind::Native {
            return Err(OicError::unsupported("this Aptos client reports native APT balances only"));
        }
        let a: [u8; 32] = address.as_slice().try_into().map_err(|_| OicError::invalid_request("Aptos address length"))?;
        let block = self.http.need(&format!("/blocks/by_height/{}", state.height))?;
        if hash_field(&block, "block_hash")?.as_slice() != state.hash.as_slice() {
            return Err(OicError::stale_evidence("block hash does not match the state reference"));
        }
        Ok(Amount(u128::from(self.apt_balance(&a, u64_field(&block, "last_version")?)?)))
    }
}

/// Whether an indexer `asset_type` is APT: the coin type or the paired
/// fungible asset at `0xa`.
fn is_apt(asset_type: &str) -> bool {
    asset_type == "0x1::aptos_coin::AptosCoin" || asset_type.strip_prefix("0x").is_some_and(|h| h.trim_start_matches('0') == "a")
}

/// Reconciler effects of one user transaction: `tx` is the REST
/// transaction (`hash`, `sender`, `success`, `gas_used`, `gas_unit_price`)
/// and `activities` its indexer `fungible_asset_activities` rows.
///
/// * index 0: the fee, `gas_used * gas_unit_price` less any storage
///   refund, charged to the fee payer (the sender unless the gas fee row
///   names another), `AptosGasFee`. A refund above the charge emits no fee
///   and adds the excess to the payer's net change below;
/// * index 1: the sender's net APT change excluding the fee, outbound or
///   inbound by its sign, counterparty the other owner when exactly one
///   other owner's APT changed;
/// * index 2 onward: every other owner's net APT change, counterparty the
///   sender, in first-activity order.
///
/// Legs are net per owner, so the faucet's mint-then-send moves one leg
/// per owner. Zero changes emit nothing; a failed transaction moves only
/// the fee (or the payer's refund excess). For a plain `0x1::aptos_account::transfer` this is exactly the
/// simulator source's shape (`oic_service_reconciler::AptosBlocks`);
/// a transfer to oneself nets to zero and emits only the fee. Other assets
/// are not reported.
///
/// Verify: `cargo test -p oic-service-chain-rpc --test aptos_devnet aptos_transaction_effects`
pub fn transaction_effects(tx: &Value, activities: &[Value]) -> OicResult<Vec<ChainEffect>> {
    let hash = hash_field(tx, "hash")?;
    let id = tx_id(&hash);
    let sender = hash_field(tx, "sender")?;
    let gas = activities.iter().find(|a| a["is_gas_fee"].as_bool() == Some(true));
    let payer = match gas.and_then(|g| g["gas_fee_payer_address"].as_str()) {
        Some(p) => parse_addr(p)?,
        None => sender,
    };
    // The REST fee statement, as the broadcaster's observation reads it, so
    // the journal and the fee budget settle the same net fee.
    let refund = storage_refund(tx)?;
    let charge = u128::from(u64_field(tx, "gas_used")?) * u128::from(u64_field(tx, "gas_unit_price")?);
    let fee = charge.saturating_sub(u128::from(refund));
    // A refund above the charge is a net credit to the payer, deposited
    // without a fungible asset event of its own.
    let excess = u128::from(refund).saturating_sub(charge);
    let mut effects = Vec::new();
    let leg = |index: u32, address: [u8; 32], counterparty: Vec<u8>, amount: i128, mechanism, kind| ChainEffect {
        tx_id: id.clone(),
        index,
        address: Bytes(address.to_vec()),
        counterparty: Bytes(counterparty),
        direction: if amount < 0 { MovementDirection::Outbound } else { MovementDirection::Inbound },
        asset: AssetKind::Native,
        amount: Amount(amount.unsigned_abs()),
        mechanism,
        kind,
    };
    if fee > 0 {
        effects.push(leg(0, payer, Vec::new(), -(fee as i128), DiscoveryMechanism::AptosGasFee, EffectKind::Fee));
    }
    let mut order: Vec<[u8; 32]> = Vec::new();
    let mut net: BTreeMap<[u8; 32], i128> = BTreeMap::new();
    let success = tx["success"].as_bool() == Some(true);
    for a in activities {
        if !success || a["is_gas_fee"].as_bool() == Some(true) || !a["asset_type"].as_str().is_some_and(is_apt) {
            continue;
        }
        let kind = a["type"].as_str().unwrap_or("");
        // Fungible asset events, the coin module's handle events, and its
        // module events (`coin::CoinDeposit`, `coin::CoinWithdraw`).
        let sign = if kind.ends_with("::Deposit") || kind.ends_with("::DepositEvent") || kind.ends_with("::CoinDeposit") {
            1
        } else if kind.ends_with("::Withdraw") || kind.ends_with("::WithdrawEvent") || kind.ends_with("::CoinWithdraw") {
            -1
        } else {
            continue;
        };
        let owner = parse_addr(a["owner_address"].as_str().ok_or_else(|| OicError::stale_evidence("activity has no owner"))?)?;
        let amount = i128::from(as_u64(&a["amount"]).ok_or_else(|| OicError::stale_evidence("activity amount is not an integer"))?);
        if !order.contains(&owner) {
            order.push(owner);
        }
        *net.entry(owner).or_default() += sign * amount;
    }
    if excess > 0 {
        if !order.contains(&payer) {
            order.push(payer);
        }
        *net.entry(payer).or_default() += excess as i128;
    }
    let others: Vec<[u8; 32]> = order.iter().copied().filter(|o| *o != sender && net[o] != 0).collect();
    let sender_net = net.get(&sender).copied().unwrap_or(0);
    if sender_net != 0 {
        let counterparty = if others.len() == 1 { others[0].to_vec() } else { Vec::new() };
        effects.push(leg(1, sender, counterparty, sender_net, DiscoveryMechanism::AptosFungibleAssetEvent, EffectKind::Transfer));
    }
    for (i, o) in others.iter().enumerate() {
        effects.push(leg(2 + i as u32, *o, sender.to_vec(), net[o], DiscoveryMechanism::AptosFungibleAssetEvent, EffectKind::Transfer));
    }
    Ok(effects)
}

/// Octas of storage refunded to the fee payer of REST transaction `tx`:
/// `storage_fee_refund_octas` of its `0x1::transaction_fee::FeeStatement`
/// event. A transaction without that event (older than the fee statement)
/// refunds 0 here, which overstates its fee rather than understating it.
///
/// Verify: `cargo test -p oic-service-chain-rpc --test aptos_devnet aptos_fee_statement`
pub fn storage_refund(tx: &Value) -> OicResult<u64> {
    let events = tx["events"].as_array().ok_or_else(|| OicError::stale_evidence("transaction has no events list"))?;
    match events.iter().find(|e| e["type"].as_str() == Some("0x1::transaction_fee::FeeStatement")) {
        Some(e) => u64_field(&e["data"], "storage_fee_refund_octas"),
        None => Ok(0),
    }
}

/// The list `key` of an indexer answer; `StaleEvidence` when it is missing
/// or not a list (an empty list is valid), so a malformed page never reads
/// as "no activity".
fn rows(d: &Value, key: &str) -> OicResult<Vec<Value>> {
    d[key].as_array().cloned().ok_or_else(|| OicError::stale_evidence(format!("indexer answer has no `{key}` list")))
}

/// Cache the tip `(height, hash)` just read unless `slot` holds a higher
/// one, and return the tip to use, so a slower concurrent read never moves
/// the head back. An equal height refreshes the cache time.
fn keep_newer(slot: &mut Option<(Instant, u64, [u8; 32])>, height: u64, hash: [u8; 32]) -> (u64, [u8; 32]) {
    if let Some((_, cached, cached_hash)) = *slot {
        if cached > height {
            return (cached, cached_hash);
        }
    }
    *slot = Some((Instant::now(), height, hash));
    (height, hash)
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn addr(a: &[u8; 32]) -> String {
    format!("0x{}", hex::encode(a))
}

/// A `0x` address, left-padded to 32 bytes (the indexer and REST may
/// print short forms such as `0x1`).
fn parse_addr(s: &str) -> OicResult<[u8; 32]> {
    let h = s.strip_prefix("0x").unwrap_or(s);
    if h.is_empty() || h.len() > 64 {
        return Err(OicError::stale_evidence(format!("`{s}` is not an Aptos address")));
    }
    let padded = format!("{h:0>64}");
    hex::decode(&padded).ok().and_then(|v| v.try_into().ok()).ok_or_else(|| OicError::stale_evidence(format!("`{s}` is not an Aptos address")))
}

/// An integer that REST prints as a string and GraphQL as a number.
fn as_u64(v: &Value) -> Option<u64> {
    v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok()))
}

fn u64_field(v: &Value, k: &str) -> OicResult<u64> {
    as_u64(&v[k]).ok_or_else(|| OicError::stale_evidence(format!("field `{k}` is missing or not an integer")))
}

fn hash_field(v: &Value, k: &str) -> OicResult<[u8; 32]> {
    parse_addr(v[k].as_str().ok_or_else(|| OicError::stale_evidence(format!("field `{k}` is missing")))?)
}

fn commitment_str(c: Commitment) -> &'static str {
    match c {
        Commitment::Latest => COMMITMENT_LATEST,
        Commitment::Finalized => COMMITMENT_FINALIZED,
    }
}

fn canon<T: serde::Serialize>(v: &T) -> OicResult<Bytes> {
    Ok(Bytes(oic_canonical_encoding::canonical_bytes(v)?))
}

fn wall_clock() -> UnixSeconds {
    UnixSeconds(SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two tip reads finish in either order; the newer one wins both times.
    #[test]
    fn aptos_tip_cache_keeps_the_newer_read_in_either_completion_order() {
        let (old, new) = ((9, [9; 32]), (10, [10; 32]));
        let mut slot = None;
        assert_eq!(keep_newer(&mut slot, new.0, new.1), new);
        assert_eq!(keep_newer(&mut slot, old.0, old.1), new, "a late older read returns the cached newer tip");
        assert_eq!(slot.map(|(_, h, x)| (h, x)), Some(new), "and leaves it cached");

        let mut slot = None;
        assert_eq!(keep_newer(&mut slot, old.0, old.1), old);
        assert_eq!(keep_newer(&mut slot, new.0, new.1), new, "a later newer read replaces the older tip");
        assert_eq!(slot.map(|(_, h, x)| (h, x)), Some(new));

        let before = slot.unwrap().0;
        assert_eq!(keep_newer(&mut slot, new.0, new.1), new);
        assert!(slot.unwrap().0 >= before, "an equal height refreshes the cache time");
    }
}
