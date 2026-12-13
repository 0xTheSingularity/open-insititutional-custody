//! Sui chain client for public networks over the Sui GraphQL RPC
//! (`https://graphql.devnet.sui.io/graphql`); the JSON-RPC fullnode API is
//! deprecated.
//!
//! Implements the broadcaster's [`ChainClient`] and the reconciler's
//! [`BlockSource`], filling exactly the evidence items the Sui adapter
//! documents in `oic_adapter_sui::evidence`. Transaction ids, commitment
//! names and effect shapes reuse the Sui simulator's, so a movement
//! deduplicates identically whichever source observed it.
//!
//! How to use it:
//!
//! 1. `SuiRpcClient::connect(SuiRpcConfig::public(SuiNetwork::Devnet))`.
//!    `connect` reads the chain identifier (genesis checkpoint digest),
//!    refuses mainnet unless `mainnet_enabled` is set, and refuses an
//!    endpoint that serves another network than the configured one
//!    (`ScopeMismatch`). Devnet takes a new identifier on every reset, so
//!    the profile binds the one read at connect.
//! 2. Enroll `client.profile()`, derive the wallet with the Sui adapter
//!    (FROST Ed25519 key, 32-byte address), and build with
//!    `client.build_evidence(&[wallet], Commitment::Latest)`: the first 50
//!    SUI coins the wallet owns at one checkpoint become `object:` items,
//!    which the builder spends as gas. A wallet whose first 50 coins do not
//!    cover payment and gas cannot build a transfer; merge its coins first.
//! 3. `client.watch(wallet)` for every address the reconciler monitors,
//!    then pass the client to `Broadcaster::register_network` and to the
//!    reconciler (`Reconciler::start_at` at `BlockSource::finalized`, then
//!    `sync`).
//!
//! Mainnet: [`SuiNetwork::Mainnet`] is a complete profile, but `connect`
//! refuses it unless `mainnet_enabled` is set, and nothing in this
//! repository sets it. Not audited; never use with real funds.
//!
//! Limits, stated plainly:
//!
//! * One GraphQL endpoint is one evidence source
//!   ([`EvidenceTrustLevel::SingleProvider`]).
//! * A transaction in a certified checkpoint is final, so `Latest` and
//!   `Finalized` evidence share one view: the newest indexed checkpoint.
//! * The block source reports only transactions that affect a watched
//!   address ([`SuiRpcClient::watch`]); devnet makes about five checkpoints
//!   a second. A batch of up to 50 checkpoints (the page cap) costs one
//!   request for the checkpoints, then for each watched address one request
//!   per 50 transactions affecting it, rounded down, plus one, and for each
//!   such transaction with more than 50 balance changes one more request
//!   per further 50. The tip is one request, reused for 5 seconds.
//! * Effects are native SUI only; see [`transaction_effects`]. At most 50
//!   SUI coins per wallet become evidence.
//!
//! Verify: `cargo test -p oic-service-chain-rpc --test sui_devnet` runs the
//! offline checks; add `-- --include-ignored` to run the live devnet tests.

use crate::jsonrpc::redact;
use crate::network::{require_enabled, sui_network_class, SUI_MAINNET_CHAIN_IDENTIFIER, SUI_TESTNET_CHAIN_IDENTIFIER};
use base64::Engine as _;
use oic_adapter_api::{ChainProfile, SignedTransaction};
use oic_adapter_sui::evidence::{
    object_key, signed_tx_key, tx_key, ObjectEvidence, ObjectOwner, TxLookup, TxObservation, COMMITMENT_FINALIZED, COMMITMENT_LATEST,
    KEY_CHAIN_IDENTIFIER, KEY_EPOCH, KEY_GAS_BUDGET, KEY_REFERENCE_GAS_PRICE, SUI_COIN_TYPE,
};
use oic_adapter_sui::tx::{transaction_digest, SignedTransaction as SuiSigned};
use oic_adapter_sui::{SuiNetworkBinding, ADAPTER_ID, VERSION_TRANSACTION_DATA_V1};
use oic_chain_simulator::sui::{inputs_of, parse_tx_id, tx_id};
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

/// Long form of [`SUI_COIN_TYPE`], as GraphQL prints Move types.
const SUI_COIN_TYPE_LONG: &str =
    "0x0000000000000000000000000000000000000000000000000000000000000002::coin::Coin<0x0000000000000000000000000000000000000000000000000000000000000002::sui::SUI>";
/// Long form of the SUI coin's type argument.
const SUI_TYPE_LONG: &str = "0x0000000000000000000000000000000000000000000000000000000000000002::sui::SUI";

/// Checkpoints read per request: the GraphQL page cap.
const CHECKPOINT_BATCH: u64 = 50;

/// How long one read of the indexed tip is reused, so `sync` and the
/// `reconcile` after it see the same tip.
/// Checkpoints kept in memory (four batches); the reconciler keeps its own
/// scan history, so older ones are only refetched if asked for again.
const CACHED_CHECKPOINTS: u64 = 4 * CHECKPOINT_BATCH;

const TIP_TTL: Duration = Duration::from_secs(5);

/// Fields of an object the evidence needs.
const OBJECT_FIELDS: &str = "address version digest owner { __typename ... on AddressOwner { address { address } } \
    ... on ObjectOwner { address { address } } ... on Shared { initialSharedVersion } } contents { json type { repr } }";

/// Fields of a transaction the effects need.
const TX_FIELDS: &str = "digest sender { address } gasInput { gasSponsor { address } } effects { status checkpoint { sequenceNumber digest } \
    gasEffects { gasSummary { computationCost storageCost storageRebate } } balanceChanges(first: 50) { pageInfo { hasNextPage endCursor } nodes { owner { address } amount coinType { repr } } } }";

/// A public Sui network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SuiNetwork {
    /// Devnet: reset regularly, new chain identifier each time, captcha-free faucet.
    Devnet,
    /// Testnet: chain identifier [`SUI_TESTNET_CHAIN_IDENTIFIER`].
    Testnet,
    /// Mainnet: refused unless `mainnet_enabled`.
    Mainnet,
}

impl SuiNetwork {
    /// Profile id, e.g. `sui-testnet-v1`. Devnet's live profile adds the
    /// chain identifier; see [`SuiRpcClient::chain_profile_id`].
    pub fn chain_profile_id(self) -> &'static str {
        match self {
            SuiNetwork::Devnet => "sui-devnet-v1",
            SuiNetwork::Testnet => "sui-testnet-v1",
            SuiNetwork::Mainnet => "sui-mainnet-v1",
        }
    }

    /// Network id, e.g. `sui-devnet`.
    pub fn network_id(self) -> &'static str {
        match self {
            SuiNetwork::Devnet => "sui-devnet",
            SuiNetwork::Testnet => "sui-testnet",
            SuiNetwork::Mainnet => "sui-mainnet",
        }
    }

    /// Mysten Labs' public GraphQL URL.
    pub fn public_url(self) -> &'static str {
        match self {
            SuiNetwork::Devnet => "https://graphql.devnet.sui.io/graphql",
            SuiNetwork::Testnet => "https://graphql.testnet.sui.io/graphql",
            SuiNetwork::Mainnet => "https://graphql.mainnet.sui.io/graphql",
        }
    }

    /// Whether an endpoint reporting base58 chain identifier `id` serves this network.
    pub fn accepts_identifier(self, id: &str) -> bool {
        match self {
            SuiNetwork::Devnet => id != SUI_MAINNET_CHAIN_IDENTIFIER && id != SUI_TESTNET_CHAIN_IDENTIFIER,
            SuiNetwork::Testnet => id == SUI_TESTNET_CHAIN_IDENTIFIER,
            SuiNetwork::Mainnet => id == SUI_MAINNET_CHAIN_IDENTIFIER,
        }
    }
}

/// Configuration for [`SuiRpcClient::connect`]. Start from
/// [`SuiRpcConfig::public`] and override fields as needed.
pub struct SuiRpcConfig {
    /// GraphQL URL. May embed an API key; errors carry only scheme and host.
    pub url: String,
    /// The network the endpoint must serve.
    pub network: SuiNetwork,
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
    /// `gas_budget` evidence item, in MIST. A transfer that creates the
    /// recipient's coin costs about 2 000 000 MIST at a price of 1 000.
    pub gas_budget: u64,
    /// `max_expiration_epochs` of the profile's network binding.
    pub max_expiration_epochs: u64,
}

impl SuiRpcConfig {
    /// Single-provider profile for Mysten Labs' public GraphQL endpoint of
    /// `network`, mainnet disabled.
    pub fn public(network: SuiNetwork) -> Self {
        SuiRpcConfig {
            url: network.public_url().to_string(),
            network,
            mainnet_enabled: false,
            source_id: EvidenceSourceId::unchecked("sui-graphql-public"),
            display_name: format!("Sui {} via GraphQL", network.network_id()),
            timeout: Duration::from_secs(20),
            trust_level: EvidenceTrustLevel::SingleProvider,
            evidence_seed: crate::evidence_key::random_seed(),
            failure_domain: None,
            gas_budget: 10_000_000,
            max_expiration_epochs: 2,
        }
    }
}

/// A GraphQL answer: data, or the errors the server reported after it looked.
enum Answer {
    Ok(Value),
    Errors(String),
}

struct Gql {
    url: String,
    redacted: String,
    http: reqwest::blocking::Client,
}

impl Gql {
    fn err(&self, detail: String) -> OicError {
        OicError::stale_evidence(format!("GraphQL against {}: {detail}", self.redacted))
    }

    fn answer(&self, query: &str, variables: Value) -> OicResult<Answer> {
        let response = self
            .http
            .post(&self.url)
            .json(&json!({ "query": query, "variables": variables }))
            .send()
            .map_err(|e| self.err(format!("transport failure: {}", e.without_url())))?;
        let status = response.status();
        if !status.is_success() {
            let text = response.text().unwrap_or_default();
            return Err(self.err(format!("HTTP {status}: {}", text.chars().take(160).collect::<String>())));
        }
        let body: Value = response.json().map_err(|e| self.err(format!("response is not JSON: {}", e.without_url())))?;
        if let Some(errors) = body.get("errors").and_then(Value::as_array).filter(|e| !e.is_empty()) {
            let msgs: Vec<&str> = errors.iter().filter_map(|e| e["message"].as_str()).collect();
            return Ok(Answer::Errors(msgs.join("; ")));
        }
        body.get("data").cloned().map(Answer::Ok).ok_or_else(|| self.err("response has no data".into()))
    }

    /// Data, or `StaleEvidence` for any error answer.
    fn query(&self, query: &str, variables: Value) -> OicResult<Value> {
        match self.answer(query, variables)? {
            Answer::Ok(v) => Ok(v),
            Answer::Errors(e) => Err(self.err(format!("errors: {e}"))),
        }
    }
}

/// One checkpoint view: sequence number, digest, epoch and its gas price.
#[derive(Clone, Debug)]
struct View {
    sequence: u64,
    digest: [u8; 32],
    epoch: u64,
    reference_gas_price: u64,
}

/// Live Sui network through a GraphQL endpoint.
pub struct SuiRpcClient {
    gql: Gql,
    cfg: SuiRpcConfig,
    chain_identifier: [u8; 32],
    /// Watched addresses and a generation that `watch` bumps.
    watched: Mutex<(u64, BTreeSet<[u8; 32]>)>,
    blocks: Mutex<BTreeMap<u64, IndexedBlock>>,
    tip: Mutex<Option<(Instant, View)>>,
    /// Transactions seen executed, by this client or (`note_inclusion`) by
    /// the broadcaster's store: an executed transaction is final, so a later
    /// miss is a lagging backend, never absence.
    seen: Mutex<BTreeSet<[u8; 32]>>,
}

impl SuiRpcClient {
    /// Connect and bind to the endpoint's chain identifier.
    ///
    /// Refuses [`SuiNetwork::Mainnet`] and any endpoint reporting the
    /// mainnet identifier unless `mainnet_enabled` is set (`InvalidRequest`),
    /// and an endpoint whose identifier is not the configured network's
    /// (`ScopeMismatch`). Fails with `StaleEvidence` when it does not answer.
    pub fn connect(cfg: SuiRpcConfig) -> OicResult<Self> {
        if cfg.network == SuiNetwork::Mainnet {
            require_enabled(sui_network_class(SUI_MAINNET_CHAIN_IDENTIFIER), cfg.mainnet_enabled, cfg.network.network_id())?;
        }
        let http = reqwest::blocking::Client::builder()
            .referer(false)
            .timeout(cfg.timeout)
            .connect_timeout(Duration::from_secs(5))
            .build()
            .map_err(|e| OicError::internal(format!("building the Sui HTTP client failed: {e}")))?;
        let gql = Gql { url: cfg.url.clone(), redacted: redact(&cfg.url), http };
        let d = gql.query("{ chainIdentifier }", json!({}))?;
        let id = d["chainIdentifier"].as_str().ok_or_else(|| gql.err("no chainIdentifier".into()))?.to_string();
        require_enabled(sui_network_class(&id), cfg.mainnet_enabled, &format!("Sui chain {id}"))?;
        if !cfg.network.accepts_identifier(&id) {
            return Err(OicError::scope(format!("endpoint serves Sui chain {id}, not {}", cfg.network.network_id())));
        }
        let chain_identifier = digest(&id)?;
        Ok(SuiRpcClient { gql, cfg, chain_identifier, watched: Mutex::new((0, BTreeSet::new())), blocks: Mutex::new(BTreeMap::new()), tip: Mutex::new(None), seen: Mutex::new(BTreeSet::new()) })
    }

    /// The profile id: devnet's includes the whole chain identifier (hex),
    /// since every reset starts a new chain whose checkpoints
    /// must not share the old scan history (`sui-devnet-<hex>-v1`); testnet
    /// and mainnet keep theirs.
    pub fn chain_profile_id(&self) -> ChainProfileId {
        match self.cfg.network {
            SuiNetwork::Devnet => ChainProfileId::unchecked(format!("sui-devnet-{}-v1", hex::encode(self.chain_identifier))),
            n => ChainProfileId::unchecked(n.chain_profile_id()),
        }
    }

    /// The 32-byte chain identifier read at connect.
    pub fn chain_identifier(&self) -> [u8; 32] {
        self.chain_identifier
    }

    /// The chain profile to enroll: adapter `sui`, the simulator's
    /// `finalized` commitment at depth 0 (a certified checkpoint is final),
    /// and the live chain identifier as network binding.
    pub fn profile(&self) -> ChainProfile {
        let binding = SuiNetworkBinding { chain_identifier: Bytes(self.chain_identifier.to_vec()), max_expiration_epochs: self.cfg.max_expiration_epochs };
        ChainProfile {
            evidence_sources: vec![crate::evidence_key::enrollment(&self.cfg.source_id, self.cfg.evidence_seed, self.cfg.trust_level, &self.cfg.failure_domain)],
            chain_profile_id: self.chain_profile_id(),
            adapter_id: AdapterId::unchecked(ADAPTER_ID),
            network_id: NetworkId::unchecked(self.cfg.network.network_id()),
            network_binding: binding.to_profile_bytes().expect("binding encodes"),
            display_name: self.cfg.display_name.clone(),
            accepted_versions: vec![VERSION_TRANSACTION_DATA_V1.to_string()],
            finality_commitment: COMMITMENT_FINALIZED.to_string(),
            finality_depth: 0,
            max_evidence_age_seconds: oic_chain_simulator::PROFILE_MAX_EVIDENCE_AGE_SECONDS,
            accepted_trust_levels: vec![self.cfg.trust_level],
        }
    }

    /// Report effects of transactions affecting `address` from now on.
    /// Clears checkpoints fetched before, so a later `block` call sees it.
    pub fn watch(&self, address: [u8; 32]) {
        let mut w = lock(&self.watched);
        w.0 += 1;
        w.1.insert(address);
        lock(&self.blocks).clear();
    }

    /// Build evidence at the newest indexed checkpoint: chain identifier,
    /// epoch, reference gas price, gas budget, and an `object:` item for
    /// each of the first 50 SUI coins each of `owners` holds there (one
    /// page; see the module walkthrough).
    pub fn build_evidence(&self, owners: &[[u8; 32]], commitment: Commitment) -> OicResult<EvidenceBundle> {
        let view = self.view(true)?;
        let mut items = self.base_items(&view);
        for o in owners {
            let d = self.gql.query(
                &format!("query($a: SuiAddress!, $c: UInt53!, $t: String!) {{ address(address: $a, atCheckpoint: $c) {{ objects(first: 50, filter: {{type: $t}}) {{ nodes {{ {OBJECT_FIELDS} }} }} }} }}"),
                json!({ "a": addr(o), "c": view.sequence, "t": SUI_COIN_TYPE }),
            )?;
            for n in nodes(&d["address"]["objects"])? {
                let (id, ev) = object_evidence(&n)?;
                items.insert(object_key(&id), canon(&ev)?);
            }
        }
        self.bundle(&view, commitment, items)
    }

    /// MIST of SUI `owner` holds at the newest indexed checkpoint.
    pub fn balance_now(&self, owner: &[u8; 32]) -> OicResult<u64> {
        let d = self.gql.query("query($a: SuiAddress!) { address(address: $a) { balance(coinType: \"0x2::sui::SUI\") { totalBalance } } }", json!({ "a": addr(owner) }))?;
        total_balance(&d)
    }

    /// The newest indexed checkpoint, reused for [`TIP_TTL`] unless `fresh`.
    fn view(&self, fresh: bool) -> OicResult<View> {
        if !fresh {
            if let Some((at, v)) = lock(&self.tip).as_ref() {
                if at.elapsed() < TIP_TTL {
                    return Ok(v.clone());
                }
            }
        }
        let d = self.gql.query("{ chainIdentifier checkpoint { sequenceNumber digest epoch { epochId referenceGasPrice } } }", json!({}))?;
        if digest_field(&d, "chainIdentifier")? != self.chain_identifier {
            return Err(OicError::scope("endpoint now serves another Sui chain than the bound one (a devnet reset): reconnect and enroll the new profile"));
        }
        let c = &d["checkpoint"];
        let v = View {
            sequence: u64_field(c, "sequenceNumber")?,
            digest: digest_field(c, "digest")?,
            epoch: u64_field(&c["epoch"], "epochId")?,
            reference_gas_price: u64_field(&c["epoch"], "referenceGasPrice")?,
        };
        keep_newer(&mut lock(&self.tip), v)
    }

    fn base_items(&self, view: &View) -> BTreeMap<String, Bytes> {
        let mut items = BTreeMap::new();
        items.insert(KEY_CHAIN_IDENTIFIER.to_string(), Bytes(self.chain_identifier.to_vec()));
        items.insert(KEY_EPOCH.to_string(), Bytes(view.epoch.to_be_bytes().to_vec()));
        items.insert(KEY_REFERENCE_GAS_PRICE.to_string(), Bytes(view.reference_gas_price.to_be_bytes().to_vec()));
        items.insert(KEY_GAS_BUDGET.to_string(), Bytes(self.cfg.gas_budget.to_be_bytes().to_vec()));
        items
    }

    fn bundle(&self, view: &View, commitment: Commitment, items: BTreeMap<String, Bytes>) -> OicResult<EvidenceBundle> {
        crate::evidence_key::attest(&self.cfg.source_id, self.cfg.evidence_seed, EvidenceBundle {
            attestations: Vec::new(),
            chain_profile_id: self.chain_profile_id(),
            network_id: NetworkId::unchecked(self.cfg.network.network_id()),
            state: StateReference { height: view.sequence, hash: Bytes(view.digest.to_vec()), commitment: commitment_str(commitment).into() },
            sources: vec![self.cfg.source_id.clone()],
            trust_level: self.cfg.trust_level,
            observed_at: wall_clock(),
            max_staleness_seconds: EVIDENCE_MAX_STALENESS_SECONDS,
            verifier_version: VERIFIER_VERSION.to_string(),
            items,
        })
    }

    /// Status of `d` as of `view`: executed only in a checkpoint at or below it.
    fn observation(&self, view: &View, d: &[u8; 32]) -> OicResult<TxLookup> {
        let r = self.gql.query(
            "query($d: String!) { transaction(digest: $d) { effects { status checkpoint { sequenceNumber digest } \
             gasEffects { gasSummary { computationCost storageCost storageRebate } } } } }",
            json!({ "d": bs58::encode(d).into_string() }),
        )?;
        let e = &r["transaction"]["effects"];
        let cp = &e["checkpoint"];
        if cp.is_null() {
            if lock(&self.seen).contains(d) {
                return Err(OicError::stale_evidence("a transaction seen executed is missing at this backend; retry"));
            }
            return Ok(TxLookup::NotFound);
        }
        let sequence = u64_field(cp, "sequenceNumber")?;
        // Certified execution is final: remember it before anything else, so
        // a later miss at a lagging backend is never read as absence.
        lock(&self.seen).insert(*d);
        // Executed in a checkpoint above the view (the cached tip, or a
        // backend behind the one that answered): an executed transaction is
        // final, so this is `StaleEvidence`, never "not found", which would
        // read as a reorg.
        if sequence > view.sequence {
            return Err(OicError::stale_evidence(format!("transaction executed in checkpoint {sequence}, above the view's {}; retry", view.sequence)));
        }
        let success = match e["status"].as_str() {
            Some("SUCCESS") => true,
            Some("FAILURE") => false,
            other => return Err(OicError::stale_evidence(format!("transaction status {other:?} is neither SUCCESS nor FAILURE"))),
        };
        Ok(TxLookup::Executed(TxObservation {
            checkpoint: sequence,
            checkpoint_digest: Bytes(digest_field(cp, "digest")?.to_vec()),
            success,
            gas_charged: u64::try_from(gas_charged(&e["gasEffects"]["gasSummary"])?).map_err(|_| OicError::stale_evidence("gas charged exceeds u64"))?,
        }))
    }

    /// The live version of object `id` at `view`, `None` when it no longer exists.
    fn object(&self, id: &[u8; 32], view: &View) -> OicResult<Option<ObjectEvidence>> {
        let d = self.gql.query(&format!("query($a: SuiAddress!, $c: UInt53!) {{ object(address: $a, atCheckpoint: $c) {{ {OBJECT_FIELDS} }} }}"), json!({ "a": addr(id), "c": view.sequence }))?;
        if d["object"].is_null() {
            return Ok(None);
        }
        Ok(Some(object_evidence(&d["object"])?.1))
    }

    fn check_source(&self, source: &EvidenceSourceId) -> OicResult<()> {
        if *source == self.cfg.source_id {
            Ok(())
        } else {
            Err(OicError::invalid_request(format!("evidence source {source} is not configured for this client")))
        }
    }

    fn reference(&self, commitment: &str) -> StateReference {
        match self.view(false) {
            Ok(v) => StateReference { height: v.sequence, hash: Bytes(v.digest.to_vec()), commitment: commitment.to_string() },
            Err(_) => StateReference { height: 0, hash: Bytes(Vec::new()), commitment: commitment.to_string() },
        }
    }

    /// Checkpoints `from..` (up to [`CHECKPOINT_BATCH`], not past the tip)
    /// with the effects of every transaction affecting a watched address;
    /// the module doc counts its requests.
    fn fetch_checkpoints(&self, from: u64) -> OicResult<(u64, Vec<IndexedBlock>)> {
        let tip = self.view(false)?.sequence;
        if from > tip {
            return Err(OicError::stale_evidence(format!("checkpoint {from} is above the indexed tip {tip}")));
        }
        let to = tip.min(from + CHECKPOINT_BATCH - 1);
        // Filters are exclusive; checkpoint 0 has nothing before it.
        let after = from.checked_sub(1);
        let d = self.gql.query(
            "query($n: Int, $after: UInt53, $before: UInt53) { checkpoints(first: $n, filter: {afterCheckpoint: $after, beforeCheckpoint: $before}) { nodes { sequenceNumber digest previousCheckpointDigest } } }",
            json!({ "n": to - from + 1, "after": after, "before": to + 1 }),
        )?;
        let mut cps = BTreeMap::new();
        for c in nodes(&d["checkpoints"])? {
            let c = &c;
            let prev = match c["previousCheckpointDigest"].as_str() {
                Some(p) => digest(p)?,
                None => [0; 32],
            };
            cps.insert(u64_field(c, "sequenceNumber")?, (digest_field(c, "digest")?, prev));
        }
        if (from..=to).any(|h| !cps.contains_key(&h)) {
            return Err(OicError::stale_evidence(format!("indexer is missing checkpoints in {from}..={to}")));
        }
        let mut seen = BTreeSet::new();
        let mut by_cp: BTreeMap<u64, Vec<ChainEffect>> = BTreeMap::new();
        let (generation, watched) = {
            let w = lock(&self.watched);
            (w.0, w.1.iter().copied().collect::<Vec<[u8; 32]>>())
        };
        for w in watched {
            let mut cursor: Option<String> = None;
            let mut cursors = BTreeSet::new();
            loop {
                let r = self.gql.query(
                    &format!(
                        "query($a: SuiAddress!, $after: UInt53, $before: UInt53, $cursor: String) {{ transactions(first: 50, after: $cursor, \
                         filter: {{affectedAddress: $a, afterCheckpoint: $after, beforeCheckpoint: $before}}) {{ pageInfo {{ hasNextPage endCursor }} nodes {{ {TX_FIELDS} }} }} }}"
                    ),
                    json!({ "a": addr(&w), "after": after, "before": to + 1, "cursor": cursor }),
                )?;
                let page = &r["transactions"];
                for t in nodes(page)? {
                    let t = &t;
                    let d = digest_field(t, "digest")?;
                    if !seen.insert(d) {
                        continue;
                    }
                    let mut t = t.clone();
                    self.complete_balance_changes(&mut t, &d)?;
                    // Bind the transaction to the checkpoints read above: a
                    // backend switch between the two queries cannot attach
                    // another chain's effects to these digests.
                    let cp = u64_field(&t["effects"]["checkpoint"], "sequenceNumber")?;
                    match cps.get(&cp) {
                        Some((digest, _)) if *digest == digest_field(&t["effects"]["checkpoint"], "digest")? => {}
                        Some(_) => return Err(OicError::stale_evidence(format!("transaction names another checkpoint {cp} than the one read; retry"))),
                        None => return Err(OicError::stale_evidence(format!("transaction checkpoint {cp} is outside {from}..={to}"))),
                    }
                    by_cp.entry(cp).or_default().extend(transaction_effects(&t)?);
                }
                match next_cursor(page)? {
                    Some(c) if !cursors.insert(c.clone()) => return Err(OicError::stale_evidence("a page repeated its continuation cursor")),
                    Some(c) => cursor = Some(c),
                    None => break,
                }
            }
        }
        let blocks = (from..=to)
            .map(|h| IndexedBlock {
                state: StateReference { height: h, hash: Bytes(cps[&h].0.to_vec()), commitment: COMMITMENT_LATEST.into() },
                parent_hash: Bytes(cps[&h].1.to_vec()),
                effects: by_cp.remove(&h).unwrap_or_default(),
                approvals: Vec::new(),
            })
            .collect();
        Ok((generation, blocks))
    }
}

impl SuiRpcClient {
    /// Append every further page of `t`'s `balanceChanges` (50 per page), so
    /// a transaction with many coin types never reports a partial set.
    fn complete_balance_changes(&self, t: &mut Value, d: &[u8; 32]) -> OicResult<()> {
        let mut cursor = next_cursor(&t["effects"]["balanceChanges"])?;
        let mut cursors = BTreeSet::new();
        while let Some(c) = cursor {
            if !cursors.insert(c.clone()) {
                return Err(OicError::stale_evidence("a balance change page repeated its continuation cursor"));
            }
            let r = self.gql.query(
                "query($d: String!, $c: String) { transaction(digest: $d) { effects { balanceChanges(first: 50, after: $c) { \
                 pageInfo { hasNextPage endCursor } nodes { owner { address } amount coinType { repr } } } } } }",
                json!({ "d": bs58::encode(d).into_string(), "c": c }),
            )?;
            let page = &r["transaction"]["effects"]["balanceChanges"];
            let more = nodes(page)?;
            t["effects"]["balanceChanges"]["nodes"].as_array_mut().ok_or_else(|| OicError::stale_evidence("balance changes are not a list"))?.extend(more);
            cursor = next_cursor(page)?;
        }
        Ok(())
    }
}

/// Cache the tip `read` and return it, unless `slot` holds a higher
/// checkpoint: then the read came from a backend behind the cached one, and
/// is `StaleEvidence` (the cache is kept), so the head never moves back and
/// an old view is never stamped as freshly observed. An equal checkpoint
/// refreshes the cache time.
fn keep_newer(slot: &mut Option<(Instant, View)>, read: View) -> OicResult<View> {
    if let Some((_, cached)) = slot.as_ref() {
        if cached.sequence > read.sequence {
            return Err(OicError::stale_evidence(format!("tip read {} is behind the {} already seen; retry", read.sequence, cached.sequence)));
        }
    }
    *slot = Some((Instant::now(), read.clone()));
    Ok(read)
}

/// `totalBalance` of `address.balance`; an unfunded address reports "0",
/// so a missing or malformed amount is `StaleEvidence`, never zero.
fn total_balance(d: &Value) -> OicResult<u64> {
    as_u64(&d["address"]["balance"]["totalBalance"]).ok_or_else(|| OicError::stale_evidence("balance has no valid totalBalance"))
}

/// The `nodes` of a GraphQL connection; `StaleEvidence` when they are
/// missing or not a list (an empty list is valid), so a malformed page never
/// reads as "nothing happened".
fn nodes(connection: &Value) -> OicResult<Vec<Value>> {
    connection["nodes"].as_array().cloned().ok_or_else(|| OicError::stale_evidence("GraphQL connection has no `nodes` list"))
}

/// The cursor of a GraphQL connection's next page, `None` on the last page.
fn next_cursor(connection: &Value) -> OicResult<Option<String>> {
    let info = &connection["pageInfo"];
    match info["hasNextPage"].as_bool() {
        Some(false) => return Ok(None),
        Some(true) => {}
        None => return Err(OicError::stale_evidence("a page has no boolean hasNextPage")),
    }
    info["endCursor"].as_str().map(|c| Some(c.to_string())).ok_or_else(|| OicError::stale_evidence("a page reports more but no end cursor"))
}

impl ChainClient for SuiRpcClient {
    fn network_id(&self) -> NetworkId {
        NetworkId::unchecked(self.cfg.network.network_id())
    }

    fn sources(&self) -> Vec<EvidenceSourceId> {
        vec![self.cfg.source_id.clone()]
    }

    /// `executeTransaction` with the BCS transaction data and signatures,
    /// base64. The node executes before it answers, but the answer is an
    /// acknowledgement: confirmation comes from a checkpoint. An error
    /// answer (stale object version, bad signature, insufficient gas) is
    /// the node refusing these bytes (`ResourceConflict`); a transport or
    /// HTTP failure is `StaleEvidence`.
    fn submit(&self, signed: &SignedTransaction) -> OicResult<ChainTxId> {
        let (st, _) = SuiSigned::decode(signed.signed_bytes.as_slice())?;
        if tx_id(&transaction_digest(&st.tx_bcs)) != signed.chain_tx_id {
            return Err(OicError::invalid_request("chain_tx_id is not the digest of the signed transaction"));
        }
        let b64 = base64::engine::general_purpose::STANDARD;
        let sigs: Vec<String> = st.signatures.iter().map(|s| b64.encode(s)).collect();
        match self.gql.answer(
            "mutation($tx: Base64!, $sigs: [Base64!]!) { executeTransaction(transactionDataBcs: $tx, signatures: $sigs) { effects { status } } }",
            json!({ "tx": b64.encode(&st.tx_bcs), "sigs": sigs }),
        )? {
            // Acknowledged only with executed effects; a bare success with
            // no result leaves the outcome unknown.
            Answer::Ok(d) if d["executeTransaction"]["effects"]["status"].is_string() => Ok(signed.chain_tx_id.clone()),
            Answer::Ok(_) => Err(self.gql.err("executeTransaction returned no effects".into())),
            Answer::Errors(e) => Err(OicError::resource_conflict(format!("the node refused the transaction: {e}"))),
        }
    }

    fn evidence_for_tx(&self, source: &EvidenceSourceId, tx: &ChainTxId, commitment: Commitment) -> OicResult<EvidenceBundle> {
        self.check_source(source)?;
        let d = parse_tx_id(tx)?;
        let view = self.view(true)?;
        let mut items = self.base_items(&view);
        items.insert(tx_key(&d), canon(&self.observation(&view, &d)?)?);
        self.bundle(&view, commitment, items)
    }

    /// For each candidate: every gas coin's `object:` item, its digest's
    /// status and its signed bytes, which is what `prove_invalidation` reads.
    fn evidence_for_candidates(&self, source: &EvidenceSourceId, candidates: &[PossiblyIssued], commitment: Commitment) -> OicResult<EvidenceBundle> {
        self.check_source(source)?;
        let view = self.view(true)?;
        let mut items = self.base_items(&view);
        for c in candidates {
            let bytes = c.signed.signed_bytes.as_slice();
            let (_, gas) = inputs_of(bytes)?;
            for id in gas {
                if let Some(o) = self.object(&id, &view)? {
                    items.insert(object_key(&id), canon(&o)?);
                }
            }
            let (st, _) = SuiSigned::decode(bytes)?;
            let d = transaction_digest(&st.tx_bcs);
            items.insert(tx_key(&d), canon(&self.observation(&view, &d)?)?);
            items.insert(signed_tx_key(c.candidate.candidate_id.as_str(), c.candidate.candidate_revision), Bytes(bytes.to_vec()));
        }
        self.bundle(&view, commitment, items)
    }

    fn head(&self) -> StateReference {
        self.reference(COMMITMENT_LATEST)
    }

    fn finalized(&self) -> StateReference {
        self.reference(COMMITMENT_FINALIZED)
    }

    /// A transaction the store saw executed is final: a later miss is a
    /// lagging backend (`StaleEvidence`), never a reorg.
    fn note_inclusion(&self, tx: &ChainTxId, _state: &StateReference) {
        if let Ok(d) = parse_tx_id(tx) {
            lock(&self.seen).insert(d);
        }
    }
}

impl BlockSource for SuiRpcClient {
    fn profile(&self) -> ChainProfile {
        SuiRpcClient::profile(self)
    }

    fn source_id(&self) -> EvidenceSourceId {
        self.cfg.source_id.clone()
    }

    fn now(&self) -> UnixSeconds {
        wall_clock()
    }

    fn head(&self) -> StateReference {
        self.reference(COMMITMENT_LATEST)
    }

    /// Same checkpoint as `head`: certified checkpoints are final.
    fn finalized(&self) -> StateReference {
        self.reference(COMMITMENT_FINALIZED)
    }

    /// Checkpoint `height` with the effects of watched transactions;
    /// fetched in batches and kept, since certified checkpoints never change.
    fn block(&self, height: u64) -> OicResult<IndexedBlock> {
        if let Some(b) = lock(&self.blocks).get(&height) {
            return Ok(b.clone());
        }
        loop {
            let (generation, fetched) = self.fetch_checkpoints(height)?;
            // Hold the watch lock while publishing; a batch read with an
            // older watch set is read again.
            let w = lock(&self.watched);
            if w.0 != generation {
                continue;
            }
            let mut cache = lock(&self.blocks);
            for b in fetched {
                cache.insert(b.state.height, b);
            }
            let found = cache.get(&height).cloned();
            // Keep only the newest batches; an evicted one is fetched again.
            while cache.len() as u64 > CACHED_CHECKPOINTS {
                cache.pop_first();
            }
            return found.ok_or_else(|| OicError::stale_evidence(format!("checkpoint {height} was not fetched")));
        }
    }

    /// MIST of SUI held by `address` at checkpoint `state.height`, after
    /// checking its digest (`StaleEvidence` otherwise).
    fn balance(&self, state: &StateReference, address: &Bytes, asset: &AssetKind) -> OicResult<Amount> {
        if *asset != AssetKind::Native {
            return Err(OicError::unsupported("this Sui client reports native SUI balances only"));
        }
        let a: [u8; 32] = address.as_slice().try_into().map_err(|_| OicError::invalid_request("Sui address length"))?;
        let d = self.gql.query(
            "query($a: SuiAddress!, $c: UInt53!) { checkpoint(sequenceNumber: $c) { digest } address(address: $a, atCheckpoint: $c) { balance(coinType: \"0x2::sui::SUI\") { totalBalance } } }",
            json!({ "a": addr(&a), "c": state.height }),
        )?;
        if d["checkpoint"].is_null() || digest_field(&d["checkpoint"], "digest")?.as_slice() != state.hash.as_slice() {
            return Err(OicError::stale_evidence("checkpoint digest does not match the state reference"));
        }
        Ok(Amount(u128::from(total_balance(&d)?)))
    }
}

/// Net gas charged from a GraphQL `gasSummary`: computation + storage -
/// rebate, floored at 0, as the adapter's `TxObservation` defines it.
fn gas_charged(summary: &Value) -> OicResult<u128> {
    let cost = u128::from(u64_field(summary, "computationCost")?) + u128::from(u64_field(summary, "storageCost")?);
    Ok(cost.saturating_sub(u128::from(u64_field(summary, "storageRebate")?)))
}

/// Reconciler effects of one transaction as GraphQL reports it (`digest`,
/// `sender`, `gasInput.gasSponsor`, `effects.status`, `gasSummary`,
/// `balanceChanges`).
///
/// * index 0: the net gas charged ([`gas_charged`]) to the gas owner (the
///   sponsor, else the sender), `SuiBalanceChange`;
/// * index 1: the sender's SUI balance change excluding that fee, outbound
///   or inbound by its sign, counterparty the other owner when exactly one
///   other owner's SUI changed;
/// * index 2 onward: every other owner's SUI change (a sponsor's excluding
///   the fee), counterparty the sender, in `balanceChanges` order.
///
/// Zero changes emit nothing, so a failed transaction moves only its fee.
/// For a plain transfer this is exactly the simulator source's shape
/// (`oic_service_reconciler::SuiBlocks`). Other coin types are not reported.
///
/// Verify: `cargo test -p oic-service-chain-rpc --test sui_devnet sui_transaction_effects`
pub fn transaction_effects(tx: &Value) -> OicResult<Vec<ChainEffect>> {
    let id = tx_id(&digest_field(tx, "digest")?);
    let sender = parse_addr(tx["sender"]["address"].as_str().ok_or_else(|| OicError::stale_evidence("transaction has no sender"))?)?;
    let payer = match tx["gasInput"]["gasSponsor"]["address"].as_str() {
        Some(p) => parse_addr(p)?,
        None => sender,
    };
    let e = &tx["effects"];
    let fee = gas_charged(&e["gasEffects"]["gasSummary"])?;
    let mut order: Vec<[u8; 32]> = Vec::new();
    let mut net: BTreeMap<[u8; 32], i128> = BTreeMap::new();
    for c in nodes(&e["balanceChanges"])? {
        let c = &c;
        if c["coinType"]["repr"].as_str() != Some(SUI_TYPE_LONG) {
            continue;
        }
        let Some(owner) = c["owner"]["address"].as_str() else { continue };
        let owner = parse_addr(owner)?;
        let amount: i128 = c["amount"].as_str().and_then(|s| s.parse().ok()).ok_or_else(|| OicError::stale_evidence("balance change amount is not an integer"))?;
        if !order.contains(&owner) {
            order.push(owner);
        }
        *net.entry(owner).or_default() += amount;
    }
    *net.entry(payer).or_default() += fee as i128;
    // Sui omits zero balance changes: a sponsor reimbursed exactly its gas
    // has none, but restoring the fee leaves it a transfer leg.
    if !order.contains(&payer) {
        order.push(payer);
    }
    let leg = |index: u32, address: [u8; 32], counterparty: Vec<u8>, amount: i128, kind| ChainEffect {
        tx_id: id.clone(),
        index,
        address: Bytes(address.to_vec()),
        counterparty: Bytes(counterparty),
        direction: if amount < 0 { MovementDirection::Outbound } else { MovementDirection::Inbound },
        asset: AssetKind::Native,
        amount: Amount(amount.unsigned_abs()),
        mechanism: DiscoveryMechanism::SuiBalanceChange,
        kind,
    };
    let mut effects = Vec::new();
    if fee > 0 {
        effects.push(leg(0, payer, Vec::new(), -(fee as i128), EffectKind::Fee));
    }
    let others: Vec<[u8; 32]> = order.iter().copied().filter(|o| *o != sender && net[o] != 0).collect();
    let sender_net = net.get(&sender).copied().unwrap_or(0);
    if sender_net != 0 {
        let counterparty = if others.len() == 1 { others[0].to_vec() } else { Vec::new() };
        effects.push(leg(1, sender, counterparty, sender_net, EffectKind::Transfer));
    }
    for (i, o) in others.iter().enumerate() {
        effects.push(leg(2 + i as u32, *o, sender.to_vec(), net[o], EffectKind::Transfer));
    }
    Ok(effects)
}

/// An object's id and evidence from GraphQL object fields.
fn object_evidence(n: &Value) -> OicResult<([u8; 32], ObjectEvidence)> {
    let id = parse_addr(n["address"].as_str().ok_or_else(|| OicError::stale_evidence("object has no address"))?)?;
    let o = &n["owner"];
    let owner = match o["__typename"].as_str() {
        Some("AddressOwner") => ObjectOwner::Address(Bytes(parse_addr(o["address"]["address"].as_str().unwrap_or(""))?.to_vec())),
        Some("ObjectOwner") => ObjectOwner::Object(Bytes(parse_addr(o["address"]["address"].as_str().unwrap_or(""))?.to_vec())),
        Some("Shared") => ObjectOwner::Shared { initial_shared_version: u64_field(o, "initialSharedVersion")? },
        Some("Immutable") => ObjectOwner::Immutable,
        other => return Err(OicError::stale_evidence(format!("object owner kind {other:?} is not supported"))),
    };
    let repr = n["contents"]["type"]["repr"].as_str().unwrap_or("");
    let is_sui = repr == SUI_COIN_TYPE_LONG;
    Ok((
        id,
        ObjectEvidence {
            version: u64_field(n, "version")?,
            digest: Bytes(digest_field(n, "digest")?.to_vec()),
            owner,
            object_type: if is_sui { SUI_COIN_TYPE.to_string() } else { repr.to_string() },
            balance: if is_sui { as_u64(&n["contents"]["json"]["balance"]).ok_or_else(|| OicError::stale_evidence("coin has no balance"))? } else { 0 },
        },
    ))
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn addr(a: &[u8; 32]) -> String {
    format!("0x{}", hex::encode(a))
}

/// A `0x` address, left-padded to 32 bytes.
fn parse_addr(s: &str) -> OicResult<[u8; 32]> {
    let h = s.strip_prefix("0x").unwrap_or(s);
    if h.is_empty() || h.len() > 64 {
        return Err(OicError::stale_evidence(format!("`{s}` is not a Sui address")));
    }
    hex::decode(format!("{h:0>64}")).ok().and_then(|v| v.try_into().ok()).ok_or_else(|| OicError::stale_evidence(format!("`{s}` is not a Sui address")))
}

/// A base58 32-byte digest.
fn digest(s: &str) -> OicResult<[u8; 32]> {
    bs58::decode(s).into_vec().ok().and_then(|v| v.try_into().ok()).ok_or_else(|| OicError::stale_evidence(format!("`{s}` is not a base58 digest")))
}

fn digest_field(v: &Value, k: &str) -> OicResult<[u8; 32]> {
    digest(v[k].as_str().ok_or_else(|| OicError::stale_evidence(format!("field `{k}` is missing")))?)
}

/// An integer GraphQL prints as a number or a string.
fn as_u64(v: &Value) -> Option<u64> {
    v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok()))
}

fn u64_field(v: &Value, k: &str) -> OicResult<u64> {
    as_u64(&v[k]).ok_or_else(|| OicError::stale_evidence(format!("field `{k}` is missing or not an integer")))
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

    fn view(sequence: u64) -> View {
        View { sequence, digest: [sequence as u8; 32], epoch: 1, reference_gas_price: 1000 }
    }

    /// Partial or malformed answers are `StaleEvidence`, never "the end"
    /// or "zero": the scan and the reconciler would accept them as complete.
    #[test]
    fn sui_pages_and_balances_are_parsed_strictly() {
        assert_eq!(next_cursor(&json!({ "pageInfo": { "hasNextPage": false } })).unwrap(), None);
        assert_eq!(next_cursor(&json!({ "pageInfo": { "hasNextPage": true, "endCursor": "c" } })).unwrap(), Some("c".into()));
        assert_eq!(next_cursor(&json!({ "pageInfo": {} })).unwrap_err().code, ErrorCode::StaleEvidence, "no hasNextPage");
        assert_eq!(nodes(&json!({ "nodes": [] })).unwrap(), Vec::<Value>::new(), "an empty page is valid");
        assert_eq!(nodes(&json!({ "nodes": null })).unwrap_err().code, ErrorCode::StaleEvidence);
        // An unfunded devnet address answers totalBalance "0".
        assert_eq!(total_balance(&json!({ "address": { "balance": { "totalBalance": "0" } } })).unwrap(), 0);
        for bad in [json!({ "address": { "balance": {} } }), json!({ "address": { "balance": { "totalBalance": "x" } } }), json!({ "address": null })] {
            assert_eq!(total_balance(&bad).unwrap_err().code, ErrorCode::StaleEvidence, "{bad}");
        }
    }

    /// Two tip reads finish in either order; the newer one is kept both
    /// times, and a late older read is stale rather than re-stamped.
    #[test]
    fn sui_tip_cache_keeps_the_newer_read_in_either_completion_order() {
        let mut slot = None;
        assert_eq!(keep_newer(&mut slot, view(10)).unwrap().sequence, 10);
        let cached_at = slot.as_ref().unwrap().0;
        assert_eq!(keep_newer(&mut slot, view(9)).unwrap_err().code, ErrorCode::StaleEvidence, "a late older read is stale, not re-stamped");
        assert_eq!(slot.as_ref().map(|(at, v)| (*at, v.sequence)), Some((cached_at, 10)), "and leaves the cached tip and its time");

        let mut slot = None;
        assert_eq!(keep_newer(&mut slot, view(9)).unwrap().sequence, 9);
        assert_eq!(keep_newer(&mut slot, view(10)).unwrap().digest, [10; 32], "a later newer read replaces the older tip");
        assert_eq!(slot.as_ref().map(|(_, v)| v.sequence), Some(10));

        let before = slot.as_ref().unwrap().0;
        keep_newer(&mut slot, view(10)).unwrap();
        assert!(slot.as_ref().unwrap().0 >= before, "an equal checkpoint refreshes the cache time");
    }
}
