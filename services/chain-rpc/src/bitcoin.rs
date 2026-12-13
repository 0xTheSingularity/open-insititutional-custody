//! Bitcoin chain client for public networks, over the Esplora REST API
//! (mempool.space, blockstream.info, or a self-hosted `electrs`).
//!
//! Implements the broadcaster's [`ChainClient`] and the reconciler's
//! [`BlockSource`], filling exactly the evidence items the Bitcoin adapter
//! documents in `oic_adapter_bitcoin::evidence`. Transaction ids, commitment
//! names and block effects reuse the Bitcoin simulator's formats, so a
//! movement deduplicates identically whichever source observed it.
//!
//! How to use it:
//!
//! 1. `BitcoinRpcClient::connect(BitcoinRpcConfig::public(BitcoinNetwork::Signet))`
//!    (or `Testnet4`). `connect` reads block 0 from the endpoint and refuses
//!    an endpoint whose genesis hash is not the configured network's, so a
//!    URL that points at another network fails with `ScopeMismatch`.
//! 2. Enroll `client.profile()`, derive the wallet with the Bitcoin adapter
//!    (its address bytes are the P2WPKH scriptPubKey), and build with
//!    `client.build_evidence(&[script], Commitment::Latest)`: genesis hash,
//!    fee rate and the wallet's confirmed unspent outputs.
//! 3. Pass the client to `Broadcaster::register_network` and to the
//!    reconciler, like the EVM and Solana clients in this crate.
//!
//! Mainnet: [`BitcoinNetwork::Mainnet`] is a complete profile, but `connect`
//! refuses it unless `mainnet_enabled` is set, and nothing in this
//! repository sets it. Not audited; never use with real funds.
//!
//! Limits, stated plainly:
//!
//! * One endpoint is one evidence source ([`EvidenceTrustLevel::SingleProvider`]
//!   by default). A public Esplora is someone else's node.
//! * `utxo:` items list outputs confirmed at or below the view that the
//!   endpoint still reports unspent. An output spent after the view is left
//!   out, which can only make a build fail, never admit a spent input.
//! * `block()` reads every transaction of a block (25 per request), so
//!   scanning a busy block costs several requests; start the reconciler near
//!   the wallet's first deposit, not at genesis.
//! * The fee rate is the endpoint's `/fee-estimates` for
//!   `fee_target_blocks`, rounded up to whole sat/vB, at least 1.
//!
//! Verify: `cargo test -p oic-service-chain-rpc --test bitcoin_esplora` runs
//! the offline checks; add `-- --ignored` to run the live signet and
//! testnet4 tests.

use crate::jsonrpc::redact;
use crate::network::NetworkClass;
use oic_adapter_api::{ChainProfile, SignedTransaction};
use oic_adapter_bitcoin::address::{script_to_address, AddressNetwork};
use oic_adapter_bitcoin::evidence::{spent_key, tx_key, utxo_key, SpendObservation, TxObservation, UtxoEvidence, KEY_FEE_RATE, KEY_GENESIS_HASH};
use oic_adapter_bitcoin::psbt::Psbt;
use oic_adapter_bitcoin::tx::{txid_display, txid_from_display, OutPoint, Transaction};
use oic_adapter_bitcoin::{finality_view_anchor, network_binding_for_genesis, ADAPTER_ID, VERSION_PSBT_P2WPKH};
use oic_chain_simulator::bitcoin::{parse_tx_id, tx_id, FINALITY_COMMITMENT, LATEST_COMMITMENT};
use oic_chain_simulator::EVIDENCE_MAX_STALENESS_SECONDS;
use oic_domain_types::*;
use oic_service_broadcaster::{ChainClient, Commitment, PossiblyIssued};
use oic_service_reconciler::{BlockSource, ChainEffect, EffectKind, IndexedBlock};
use serde_json::Value;
use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Confirmations a coinbase output needs before a transaction in the next
/// block may spend it (consensus coinbase maturity).
pub const COINBASE_MATURITY: u64 = 100;
/// Version string recorded in produced evidence bundles.
pub const VERIFIER_VERSION: &str = concat!("oic-chain-rpc/", env!("CARGO_PKG_VERSION"));
/// Esplora returns block and address transactions in pages of this size.
const PAGE: usize = 25;
/// Upper bound on address-history pages `balance` reads (25 transactions each).
const MAX_HISTORY_PAGES: usize = 400;

/// A Bitcoin network this client can bind to, identified by its genesis hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BitcoinNetwork {
    /// The default signet (BIP-325).
    Signet,
    /// testnet4 (BIP-94).
    Testnet4,
    /// Bitcoin mainnet. Refused by [`BitcoinRpcClient::connect`] unless
    /// [`BitcoinRpcConfig::mainnet_enabled`] is set.
    Mainnet,
}

impl BitcoinNetwork {
    /// Genesis block hash in display (reversed) order, as explorers print it.
    pub fn genesis_display(self) -> &'static str {
        match self {
            BitcoinNetwork::Signet => "00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6",
            BitcoinNetwork::Testnet4 => "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043",
            BitcoinNetwork::Mainnet => "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f",
        }
    }

    /// `chain_profile_id` of the profile and of every bundle. Each network
    /// has its own, so one broadcaster can register signet and testnet4
    /// side by side.
    pub fn chain_profile_id(self) -> &'static str {
        match self {
            BitcoinNetwork::Signet => "bitcoin-esplora-signet-v1",
            BitcoinNetwork::Testnet4 => "bitcoin-esplora-testnet4-v1",
            BitcoinNetwork::Mainnet => "bitcoin-esplora-mainnet-v1",
        }
    }

    /// `network_id` of the profile and of every bundle.
    pub fn network_id(self) -> &'static str {
        match self {
            BitcoinNetwork::Signet => "bitcoin-signet",
            BitcoinNetwork::Testnet4 => "bitcoin-testnet4",
            BitcoinNetwork::Mainnet => "bitcoin-mainnet",
        }
    }

    /// Address prefixes (`tb` for both test networks, `bc` for mainnet).
    pub fn address_network(self) -> AddressNetwork {
        match self {
            BitcoinNetwork::Mainnet => AddressNetwork::Mainnet,
            _ => AddressNetwork::Testnet,
        }
    }

    /// Public mempool.space Esplora base URL for this network.
    pub fn public_url(self) -> &'static str {
        match self {
            BitcoinNetwork::Signet => "https://mempool.space/signet/api",
            BitcoinNetwork::Testnet4 => "https://mempool.space/testnet4/api",
            BitcoinNetwork::Mainnet => "https://mempool.space/api",
        }
    }

    /// Whether this network holds real value.
    pub fn class(self) -> NetworkClass {
        match self {
            BitcoinNetwork::Mainnet => NetworkClass::Mainnet,
            _ => NetworkClass::Testnet,
        }
    }
}

/// Configuration for [`BitcoinRpcClient::connect`].
///
/// Start from [`BitcoinRpcConfig::public`] and override fields as needed.
pub struct BitcoinRpcConfig {
    /// Esplora base URL, without a trailing slash (for example
    /// `https://mempool.space/signet/api`). May embed an API key; errors
    /// carry only scheme and host.
    pub url: String,
    /// The network the endpoint must serve.
    pub network: BitcoinNetwork,
    /// Must be `true` to connect to [`BitcoinNetwork::Mainnet`]. Off by
    /// default; real funds wait for the specialist cryptography review.
    pub mainnet_enabled: bool,
    /// Evidence source identity recorded in bundles and movements.
    pub source_id: EvidenceSourceId,
    /// Human-readable name recorded in the profile.
    pub display_name: String,
    /// End-to-end timeout for each HTTP request.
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
    /// Confirmations that make a transaction final; the finality view sits
    /// `finality_depth - 1` blocks behind the head.
    pub finality_depth: u64,
    /// Confirmation target (blocks) whose `/fee-estimates` rate builds pay.
    pub fee_target_blocks: u16,
}

impl BitcoinRpcConfig {
    /// Single-provider profile for the public mempool.space endpoint of
    /// `network`: 6-block finality, 6-block fee target, mainnet disabled.
    pub fn public(network: BitcoinNetwork) -> Self {
        BitcoinRpcConfig {
            url: network.public_url().to_string(),
            network,
            mainnet_enabled: false,
            source_id: EvidenceSourceId::unchecked("esplora-mempool-space"),
            display_name: format!("Bitcoin {} via Esplora", network.network_id()),
            timeout: Duration::from_secs(20),
            trust_level: EvidenceTrustLevel::SingleProvider,
            evidence_seed: crate::evidence_key::random_seed(),
            failure_domain: None,
            finality_depth: 6,
            fee_target_blocks: 6,
        }
    }
}

/// Blocking Esplora REST client with the same error discipline as the
/// JSON-RPC endpoint: every failure is `StaleEvidence` naming only the host.
struct Rest {
    base: String,
    redacted: String,
    http: reqwest::blocking::Client,
}

impl Rest {
    fn new(base: &str, timeout: Duration) -> OicResult<Self> {
        let http = reqwest::blocking::Client::builder()
            .timeout(timeout)
            .connect_timeout(Duration::from_secs(5))
            // Never follow a redirect: it could carry a provider key in
            // the URL (and Referer) to another origin.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| OicError::internal(format!("building the Esplora HTTP client failed: {e}")))?;
        let base = base.trim_end_matches('/').to_string();
        Ok(Rest { redacted: redact(&base), base, http })
    }

    fn err(&self, path: &str, detail: String) -> OicError {
        // The path names a public resource (a block, txid or address), never a secret.
        OicError::stale_evidence(format!("GET {path} against {}: {detail}", self.redacted))
    }

    fn text(&self, path: &str) -> OicResult<String> {
        let response = self
            .http
            .get(format!("{}{path}", self.base))
            .send()
            .map_err(|e| self.err(path, format!("transport failure: {}", e.without_url())))?;
        let status = response.status();
        let body = response.text().map_err(|e| self.err(path, format!("unreadable body: {}", e.without_url())))?;
        if !status.is_success() {
            return Err(self.err(path, format!("HTTP {status}: {}", body.chars().take(200).collect::<String>())));
        }
        Ok(body)
    }

    fn json(&self, path: &str) -> OicResult<Value> {
        serde_json::from_str(&self.text(path)?).map_err(|e| self.err(path, format!("response is not JSON: {e}")))
    }

    /// `POST /tx`: Esplora answers with the txid, or an HTTP 400 carrying
    /// the node's rejection reason.
    fn post_tx(&self, hex: String) -> OicResult<String> {
        let response = self
            .http
            .post(format!("{}/tx", self.base))
            .body(hex)
            .send()
            .map_err(|e| OicError::stale_evidence(format!("POST /tx against {}: transport failure: {}", self.redacted, e.without_url())))?;
        let status = response.status();
        let body = response.text().unwrap_or_default();
        if status.is_success() {
            Ok(body.trim().to_string())
        } else if status.is_client_error() {
            // The node looked at the bytes and refused them: that is an
            // answer about this transaction, not an outage.
            Err(OicError::resource_conflict(format!("the node rejected the transaction: {}", body.chars().take(300).collect::<String>())))
        } else {
            Err(OicError::stale_evidence(format!("POST /tx against {}: HTTP {status}", self.redacted)))
        }
    }
}

/// Live Bitcoin network through an Esplora endpoint.
pub struct BitcoinRpcClient {
    rest: Rest,
    cfg: BitcoinRpcConfig,
    /// Genesis hash in internal byte order (the profile's network binding).
    genesis: [u8; 32],
}

/// Header fields read from `/block/:hash`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct View {
    height: u64,
    /// Internal byte order.
    hash: [u8; 32],
}

impl BitcoinRpcClient {
    /// Connect and bind to the endpoint's network.
    ///
    /// Refuses [`BitcoinNetwork::Mainnet`] unless `mainnet_enabled` is set
    /// (`InvalidRequest`), and refuses an endpoint whose block 0 is not the
    /// configured network's genesis (`ScopeMismatch`). Fails with
    /// `StaleEvidence` when the endpoint does not answer.
    pub fn connect(cfg: BitcoinRpcConfig) -> OicResult<Self> {
        crate::network::require_enabled(cfg.network.class(), cfg.mainnet_enabled, cfg.network.network_id())?;
        let rest = Rest::new(&cfg.url, cfg.timeout)?;
        let served = rest.text("/block-height/0")?;
        let served = served.trim();
        if served != cfg.network.genesis_display() {
            return Err(OicError::scope(format!(
                "endpoint genesis {served} is not {} genesis {}",
                cfg.network.network_id(),
                cfg.network.genesis_display()
            )));
        }
        let genesis = txid_from_display(served)?;
        Ok(BitcoinRpcClient { rest, cfg, genesis })
    }

    /// The network this client is bound to.
    pub fn network(&self) -> BitcoinNetwork {
        self.cfg.network
    }

    /// Genesis hash in internal byte order, as bound into [`Self::profile`].
    pub fn genesis_hash(&self) -> [u8; 32] {
        self.genesis
    }

    /// The chain profile to enroll: adapter `bitcoin`, P2WPKH PSBTs, the
    /// simulator's `depth-final` finality commitment, and the genesis hash
    /// read at [`Self::connect`] as network binding.
    pub fn profile(&self) -> ChainProfile {
        ChainProfile {
            evidence_sources: vec![crate::evidence_key::enrollment(&self.cfg.source_id, self.cfg.evidence_seed, self.cfg.trust_level, &self.cfg.failure_domain)],
            chain_profile_id: ChainProfileId::unchecked(self.cfg.network.chain_profile_id()),
            adapter_id: AdapterId::unchecked(ADAPTER_ID),
            network_id: NetworkId::unchecked(self.cfg.network.network_id()),
            network_binding: network_binding_for_genesis(&self.genesis),
            display_name: self.cfg.display_name.clone(),
            accepted_versions: vec![VERSION_PSBT_P2WPKH.to_string()],
            finality_commitment: FINALITY_COMMITMENT.to_string(),
            finality_depth: self.cfg.finality_depth,
            max_evidence_age_seconds: oic_chain_simulator::PROFILE_MAX_EVIDENCE_AGE_SECONDS,
            accepted_trust_levels: vec![self.cfg.trust_level],
        }
    }

    /// Fee rate builds pay, in whole sat/vB: the endpoint's estimate for
    /// `fee_target_blocks` (or the nearest faster target it publishes),
    /// rounded up, at least 1.
    pub fn fee_rate(&self) -> OicResult<u64> {
        let estimates = self.rest.json("/fee-estimates")?;
        let map = estimates.as_object().ok_or_else(|| OicError::stale_evidence("/fee-estimates is not an object"))?;
        let mut targets: Vec<(u16, f64)> = Vec::new();
        for (k, v) in map {
            let target: u16 = k.parse().map_err(|_| OicError::stale_evidence(format!("/fee-estimates target `{k}` is not a number")))?;
            let rate = v.as_f64().filter(|r| r.is_finite() && *r >= 0.0).ok_or_else(|| OicError::stale_evidence("/fee-estimates rate is not a number"))?;
            targets.push((target, rate));
        }
        // The slowest published target that still meets the configured one.
        let rate = targets
            .iter()
            .filter(|(t, _)| *t <= self.cfg.fee_target_blocks)
            .max_by_key(|(t, _)| *t)
            .map(|(_, r)| *r)
            .ok_or_else(|| OicError::stale_evidence(format!("/fee-estimates has no target at or below {} blocks", self.cfg.fee_target_blocks)))?;
        if rate > 100_000.0 {
            return Err(OicError::stale_evidence(format!("/fee-estimates rate {rate} sat/vB is implausible")));
        }
        Ok((rate.ceil() as u64).max(1))
    }

    /// Attest `bundle` again as this client's source after the caller
    /// changed items this source vouches for (for example a fee rate it
    /// chose). It signs whatever the bundle holds, so only the service
    /// that owns this client should call it.
    pub fn attest(&self, bundle: EvidenceBundle) -> OicResult<EvidenceBundle> {
        crate::evidence_key::attest(&self.cfg.source_id, self.cfg.evidence_seed, bundle)
    }

    /// Evidence for building or verifying a transfer from `scripts` (the
    /// wallet's P2WPKH scriptPubKeys): `genesis_hash`, `fee_rate`, and one
    /// `utxo:` item per spendable confirmed output paying a script, at the
    /// view. A coinbase output is left out until [`coinbase_spendable`]
    /// says a transaction in the next block may spend it.
    pub fn build_evidence(&self, scripts: &[Vec<u8>], commitment: Commitment) -> OicResult<EvidenceBundle> {
        self.fee_bump_evidence(scripts, &[], commitment)
    }

    /// [`Self::build_evidence`] for a BIP-125 fee bump: also one `utxo:`
    /// item for each outpoint in `replaced` (the inputs of the transaction
    /// being replaced) that is confirmed at the view and not spent by a
    /// confirmed transaction. Esplora's `/address/:a/utxo` leaves out
    /// outputs already spent in its mempool, which is exactly where the
    /// stuck transaction spends them; a mempool spend does not consume an
    /// output, so the replacement may spend it again.
    ///
    /// Use: pass the result to
    /// `oic_adapter_bitcoin::BitcoinAdapter::build_fee_replacement`. An
    /// input spent by a confirmed transaction is left out, so the bump
    /// fails rather than signing over a consumed input. The test
    /// `bitcoin_live_fee_bump_replacement_accepted_with_txids` in
    /// `tests/bitcoin_fee_bump.rs` uses it.
    pub fn fee_bump_evidence(&self, scripts: &[Vec<u8>], replaced: &[OutPoint], commitment: Commitment) -> OicResult<EvidenceBundle> {
        let view = self.view(commitment)?;
        let mut items = self.base_items()?;
        for o in replaced {
            let display = txid_display(&o.txid);
            let tx = self.rest.json(&format!("/tx/{display}"))?;
            let status = &tx["status"];
            if status["confirmed"].as_bool() != Some(true) || u64_field(status, "block_height")? > view.height {
                continue;
            }
            let height = u64_field(status, "block_height")?;
            let confirmations = view.height - height + 1;
            let is_coinbase = tx["vin"][0]["is_coinbase"].as_bool().ok_or_else(|| OicError::stale_evidence("Esplora field `is_coinbase` is missing"))?;
            if is_coinbase && !coinbase_spendable(confirmations) {
                continue;
            }
            // Only an explicit answer counts: unspent, spent in the mempool
            // (the stuck transaction), or spent in a block (left out).
            let spend = self.rest.json(&format!("/tx/{display}/outspend/{}", o.vout))?;
            let spent = spend["spent"].as_bool().ok_or_else(|| OicError::stale_evidence("Esplora field `spent` is missing"))?;
            if spent && spend["status"]["confirmed"].as_bool().ok_or_else(|| OicError::stale_evidence("Esplora field `status.confirmed` is missing"))? {
                continue;
            }
            let out = &tx["vout"][o.vout as usize];
            let e = UtxoEvidence { value: u64_field(out, "value")?, script_pubkey: Bytes(hex_field(out, "scriptpubkey")?), height, confirmations };
            items.insert(utxo_key(o), canon(&e)?);
        }
        let mut coinbase: BTreeMap<String, bool> = BTreeMap::new();
        for script in scripts {
            let address = script_to_address(script, self.cfg.network.address_network())?;
            let utxos = self.rest.json(&format!("/address/{address}/utxo"))?;
            for u in utxos.as_array().ok_or_else(|| OicError::stale_evidence("/utxo is not a list"))? {
                let status = &u["status"];
                if status["confirmed"].as_bool() != Some(true) {
                    continue;
                }
                let height = u64_field(status, "block_height")?;
                if height > view.height {
                    continue;
                }
                let txid = str_field(u, "txid")?;
                let confirmations = view.height - height + 1;
                let is_coinbase = match coinbase.get(txid) {
                    Some(c) => *c,
                    None => {
                        let tx = self.rest.json(&format!("/tx/{txid}"))?;
                        let c = tx["vin"][0]["is_coinbase"].as_bool().ok_or_else(|| OicError::stale_evidence("Esplora field `is_coinbase` is missing"))?;
                        coinbase.insert(txid.to_string(), c);
                        c
                    }
                };
                if is_coinbase && !coinbase_spendable(confirmations) {
                    continue;
                }
                let o = OutPoint { txid: txid_from_display(txid)?, vout: u32_field(u, "vout")? };
                let e = UtxoEvidence { value: u64_field(u, "value")?, script_pubkey: Bytes(script.clone()), height, confirmations };
                items.insert(utxo_key(&o), canon(&e)?);
            }
        }
        self.bundle(&view, commitment, items)
    }

    /// The canonical block hash at `height`, internal byte order.
    fn hash_at(&self, height: u64) -> OicResult<[u8; 32]> {
        txid_from_display(self.rest.text(&format!("/block-height/{height}"))?.trim())
    }

    fn tip(&self) -> OicResult<View> {
        let height: u64 = self
            .rest
            .text("/blocks/tip/height")?
            .trim()
            .parse()
            .map_err(|_| OicError::stale_evidence("/blocks/tip/height is not a number"))?;
        Ok(View { height, hash: self.hash_at(height)? })
    }

    fn view(&self, commitment: Commitment) -> OicResult<View> {
        let tip = self.tip()?;
        match commitment {
            Commitment::Latest => Ok(tip),
            Commitment::Finalized => {
                let height = finality_view_anchor(tip.height, self.cfg.finality_depth);
                Ok(View { height, hash: self.hash_at(height)? })
            }
        }
    }

    fn base_items(&self) -> OicResult<BTreeMap<String, Bytes>> {
        let mut items = BTreeMap::new();
        items.insert(KEY_GENESIS_HASH.to_string(), Bytes(self.genesis.to_vec()));
        items.insert(KEY_FEE_RATE.to_string(), Bytes(self.fee_rate()?.to_be_bytes().to_vec()));
        Ok(items)
    }

    /// Every bundle is checked last against the chain: if the view block is
    /// no longer canonical at its height (a reorg between the reads), items
    /// may mix two branches, so the bundle fails with `StaleEvidence`.
    fn bundle(&self, view: &View, commitment: Commitment, items: BTreeMap<String, Bytes>) -> OicResult<EvidenceBundle> {
        if self.hash_at(view.height)? != view.hash {
            return Err(OicError::stale_evidence("the view block was reorged out while evidence was read; read again"));
        }
        crate::evidence_key::attest(&self.cfg.source_id, self.cfg.evidence_seed, EvidenceBundle {
            attestations: Vec::new(),
            chain_profile_id: ChainProfileId::unchecked(self.cfg.network.chain_profile_id()),
            network_id: NetworkId::unchecked(self.cfg.network.network_id()),
            state: StateReference { height: view.height, hash: Bytes(view.hash.to_vec()), commitment: commitment_str(commitment).to_string() },
            sources: vec![self.cfg.source_id.clone()],
            trust_level: self.cfg.trust_level,
            observed_at: wall_clock(),
            max_staleness_seconds: EVIDENCE_MAX_STALENESS_SECONDS,
            verifier_version: VERIFIER_VERSION.to_string(),
            items,
        })
    }

    /// Status of `txid` at the view, with the simulator's semantics:
    /// included only when its block is on the best chain at or below the view.
    fn observation(&self, view: &View, txid: &[u8; 32]) -> OicResult<TxObservation> {
        let not_included = TxObservation { included: false, block_height: 0, block_hash: Bytes(vec![]), confirmations: 0, fee_sats: 0 };
        let tx = match self.rest.json(&format!("/tx/{}", txid_display(txid))) {
            Ok(tx) => tx,
            // Esplora answers 404 for a transaction it has never seen.
            Err(e) if e.detail.contains("HTTP 404") => return Ok(not_included),
            Err(e) => return Err(e),
        };
        let status = &tx["status"];
        if status["confirmed"].as_bool() != Some(true) {
            return Ok(not_included);
        }
        let height = u64_field(status, "block_height")?;
        let block_hash = txid_from_display(str_field(status, "block_hash")?)?;
        if height > view.height || self.hash_at(height)? != block_hash {
            return Ok(not_included);
        }
        Ok(TxObservation {
            included: true,
            block_height: height,
            block_hash: Bytes(block_hash.to_vec()),
            confirmations: view.height - height + 1,
            fee_sats: u64_field(&tx, "fee")?,
        })
    }

    /// Who spent `o` as of the view, if anyone: a confirmed spender at or
    /// below the view, or (only when the view is the tip) a mempool spender.
    fn spend(&self, view: &View, tip_height: u64, o: &OutPoint) -> OicResult<Option<SpendObservation>> {
        let s = self.rest.json(&format!("/tx/{}/outspend/{}", txid_display(&o.txid), o.vout))?;
        if s["spent"].as_bool() != Some(true) {
            return Ok(None);
        }
        let spender = txid_from_display(str_field(&s, "txid")?)?;
        let status = &s["status"];
        if status["confirmed"].as_bool() == Some(true) {
            let height = u64_field(status, "block_height")?;
            if height <= view.height {
                return Ok(Some(SpendObservation { spending_txid: Bytes(spender.to_vec()), confirmations: view.height - height + 1 }));
            }
            return Ok(None);
        }
        if view.height == tip_height {
            return Ok(Some(SpendObservation { spending_txid: Bytes(spender.to_vec()), confirmations: 0 }));
        }
        Ok(None)
    }

    fn check_source(&self, source: &EvidenceSourceId) -> OicResult<()> {
        if *source == self.cfg.source_id {
            Ok(())
        } else {
            Err(OicError::invalid_request(format!("evidence source {source} is not configured for this client")))
        }
    }

    /// `head`/`finalized` cannot return errors; an unreachable endpoint
    /// reports height 0 with an empty hash, which no freshness check accepts.
    fn state_reference(&self, commitment: Commitment) -> StateReference {
        match self.view(commitment) {
            Ok(v) => StateReference { height: v.height, hash: Bytes(v.hash.to_vec()), commitment: commitment_str(commitment).to_string() },
            Err(_) => StateReference { height: 0, hash: Bytes(Vec::new()), commitment: commitment_str(commitment).to_string() },
        }
    }

    /// Every transaction of the block `hash`, in block order, with prevouts.
    fn block_txs(&self, hash: &[u8; 32], tx_count: usize) -> OicResult<Vec<Value>> {
        let mut txs = Vec::with_capacity(tx_count);
        let display = txid_display(hash);
        while txs.len() < tx_count {
            let page = self.rest.json(&format!("/block/{display}/txs/{}", txs.len()))?;
            let page = page.as_array().ok_or_else(|| OicError::stale_evidence("block txs page is not a list"))?;
            if page.is_empty() || page.len() > PAGE {
                return Err(OicError::stale_evidence("block txs page has an unexpected length"));
            }
            txs.extend(page.iter().cloned());
        }
        if txs.len() != tx_count {
            return Err(OicError::stale_evidence("block txs do not add up to tx_count"));
        }
        Ok(txs)
    }
}

impl ChainClient for BitcoinRpcClient {
    fn network_id(&self) -> NetworkId {
        NetworkId::unchecked(self.cfg.network.network_id())
    }

    fn sources(&self) -> Vec<EvidenceSourceId> {
        vec![self.cfg.source_id.clone()]
    }

    /// Broadcast the signed transaction. The endpoint's acknowledged txid
    /// must equal the txid of the bytes; a node rejection (HTTP 4xx) is
    /// `ResourceConflict` carrying the node's reason.
    fn submit(&self, signed: &SignedTransaction) -> OicResult<ChainTxId> {
        let bytes = signed.signed_bytes.as_slice();
        let tx = Transaction::decode(bytes)?;
        if tx.encode() != bytes {
            return Err(OicError::unverifiable("transaction bytes are not canonical"));
        }
        let local = tx.txid();
        let returned = self.rest.post_tx(hex::encode(bytes))?;
        if returned != txid_display(&local) {
            return Err(OicError::unverifiable(format!(
                "the node acknowledged txid {returned} for a transaction whose txid is {}",
                txid_display(&local)
            )));
        }
        Ok(tx_id(&local))
    }

    fn evidence_for_tx(&self, source: &EvidenceSourceId, tx: &ChainTxId, commitment: Commitment) -> OicResult<EvidenceBundle> {
        self.check_source(source)?;
        let txid = parse_tx_id(tx)?;
        let view = self.view(commitment)?;
        let mut items = self.base_items()?;
        items.insert(tx_key(&txid), canon(&self.observation(&view, &txid)?)?);
        self.bundle(&view, commitment, items)
    }

    /// `tx:` for every candidate and `spent:` for every input it spends,
    /// which is what the adapter's `prove_invalidation` reads.
    fn evidence_for_candidates(&self, source: &EvidenceSourceId, candidates: &[PossiblyIssued], commitment: Commitment) -> OicResult<EvidenceBundle> {
        self.check_source(source)?;
        let tip = self.tip()?;
        let view = match commitment {
            Commitment::Latest => tip.clone(),
            Commitment::Finalized => {
                let height = finality_view_anchor(tip.height, self.cfg.finality_depth);
                View { height, hash: self.hash_at(height)? }
            }
        };
        let mut items = self.base_items()?;
        for c in candidates {
            let tx = Psbt::decode_canonical(c.candidate.native_unsigned_bytes.as_slice())?.tx;
            let txid = tx.txid();
            items.insert(tx_key(&txid), canon(&self.observation(&view, &txid)?)?);
            for input in &tx.inputs {
                if let Some(s) = self.spend(&view, tip.height, &input.prevout)? {
                    items.insert(spent_key(&input.prevout), canon(&s)?);
                }
            }
        }
        self.bundle(&view, commitment, items)
    }

    fn head(&self) -> StateReference {
        self.state_reference(Commitment::Latest)
    }

    fn finalized(&self) -> StateReference {
        self.state_reference(Commitment::Finalized)
    }
}

impl BlockSource for BitcoinRpcClient {
    fn profile(&self) -> ChainProfile {
        BitcoinRpcClient::profile(self)
    }

    fn source_id(&self) -> EvidenceSourceId {
        self.cfg.source_id.clone()
    }

    fn now(&self) -> UnixSeconds {
        wall_clock()
    }

    fn head(&self) -> StateReference {
        self.state_reference(Commitment::Latest)
    }

    fn finalized(&self) -> StateReference {
        self.state_reference(Commitment::Finalized)
    }

    /// The block's effects, computed exactly as the simulator source does
    /// (`oic_service_reconciler::BitcoinBlocks`): per transaction, the fee
    /// (index 0) against the first input's script, then one net transfer
    /// per script in first-appearance order. See [`block_effects`].
    fn block(&self, height: u64) -> OicResult<IndexedBlock> {
        let hash = self.hash_at(height)?;
        let header = self.rest.json(&format!("/block/{}", txid_display(&hash)))?;
        if u64_field(&header, "height")? != height {
            return Err(OicError::stale_evidence("block header height does not match the requested height"));
        }
        let parent = match header.get("previousblockhash") {
            Some(Value::String(p)) => txid_from_display(p)?,
            _ if height == 0 => [0u8; 32],
            _ => return Err(OicError::stale_evidence("block header has no previousblockhash")),
        };
        let tx_count = usize::try_from(u64_field(&header, "tx_count")?).map_err(|_| OicError::stale_evidence("tx_count overflows"))?;
        let txs = self.block_txs(&hash, tx_count)?;
        let mut parsed = Vec::with_capacity(txs.len());
        for tx in &txs {
            parsed.push(EsploraTx::decode(tx)?);
        }
        Ok(IndexedBlock {
            state: StateReference { height, hash: Bytes(hash.to_vec()), commitment: LATEST_COMMITMENT.into() },
            parent_hash: Bytes(parent.to_vec()),
            effects: block_effects(&parsed)?,
            approvals: Vec::new(),
        })
    }

    /// Hash-only read (`/block-height/{height}`), no transaction pages.
    fn block_hash(&self, height: u64) -> OicResult<Bytes> {
        Ok(Bytes(self.hash_at(height)?.to_vec()))
    }
    /// Native balance of the scriptPubKey `address` at `state`: outputs
    /// paying it minus outputs it spent, over its confirmed history at or
    /// below `state.height`. `state.hash` must still be the canonical block
    /// at that height (`StaleEvidence` otherwise).
    fn balance(&self, state: &StateReference, address: &Bytes, asset: &AssetKind) -> OicResult<Amount> {
        if *asset != AssetKind::Native {
            return Err(OicError::unsupported("Bitcoin has only the native asset"));
        }
        if state.hash.as_slice() != self.hash_at(state.height)? {
            return Err(OicError::stale_evidence("balance state is not the canonical block at its height"));
        }
        let script = address.as_slice();
        let display = script_to_address(script, self.cfg.network.address_network())?;
        let mut total: i128 = 0;
        let mut last: Option<String> = None;
        for _ in 0..MAX_HISTORY_PAGES {
            let path = match &last {
                None => format!("/address/{display}/txs/chain"),
                Some(t) => format!("/address/{display}/txs/chain/{t}"),
            };
            let page = self.rest.json(&path)?;
            let page = page.as_array().ok_or_else(|| OicError::stale_evidence("address history is not a list"))?;
            for tx in page {
                if u64_field(&tx["status"], "block_height")? > state.height {
                    continue;
                }
                let t = EsploraTx::decode(tx)?;
                for (s, v) in &t.outputs {
                    if s == script {
                        total += i128::from(*v);
                    }
                }
                for (s, v) in &t.spent {
                    if s == script {
                        total -= i128::from(*v);
                    }
                }
            }
            if page.len() < PAGE {
                return u128::try_from(total).map(Amount).map_err(|_| OicError::unverifiable("address history spends more than it received"));
            }
            last = Some(str_field(page.last().expect("non-empty page"), "txid")?.to_string());
        }
        Err(OicError::stale_evidence("address history exceeds the page bound"))
    }
}

/// Whether a coinbase output with `confirmations` may be spent by a
/// transaction in the next block: it needs [`COINBASE_MATURITY`]
/// confirmations at the view.
pub fn coinbase_spendable(confirmations: u64) -> bool {
    confirmations >= COINBASE_MATURITY
}

/// One transaction as Esplora reports it, reduced to what effects need.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EsploraTx {
    /// Internal byte order.
    pub txid: [u8; 32],
    /// `(prevout scriptPubKey, value)` per non-coinbase input.
    pub spent: Vec<(Vec<u8>, u64)>,
    /// `(scriptPubKey, value)` per output.
    pub outputs: Vec<(Vec<u8>, u64)>,
    /// Fee in satoshis (0 for a coinbase).
    pub fee: u64,
}

impl EsploraTx {
    /// Decode an Esplora transaction object (`/tx/:txid`, `/block/:hash/txs`).
    pub fn decode(tx: &Value) -> OicResult<EsploraTx> {
        let txid = txid_from_display(str_field(tx, "txid")?)?;
        let mut spent = Vec::new();
        for vin in tx["vin"].as_array().ok_or_else(|| OicError::stale_evidence("tx vin is not a list"))? {
            if vin["is_coinbase"].as_bool() == Some(true) {
                continue;
            }
            let prevout = &vin["prevout"];
            spent.push((hex_field(prevout, "scriptpubkey")?, u64_field(prevout, "value")?));
        }
        let mut outputs = Vec::new();
        for vout in tx["vout"].as_array().ok_or_else(|| OicError::stale_evidence("tx vout is not a list"))? {
            outputs.push((hex_field(vout, "scriptpubkey")?, u64_field(vout, "value")?));
        }
        Ok(EsploraTx { txid, spent, outputs, fee: u64_field(tx, "fee")? })
    }
}

/// Reconciler effects of a block's transactions, identical to the Bitcoin
/// simulator source: per transaction, the fee (index 0, `Fee`) against the
/// first spent input's script, then one net `Transfer` per script in
/// first-appearance order (inputs, then outputs), outbound
/// `BitcoinUtxoSpend` when the script lost value beyond its fee, inbound
/// `BitcoinUtxoOutput` when it gained. A script whose net change is zero
/// (change returning to the spender) emits nothing.
pub fn block_effects(txs: &[EsploraTx]) -> OicResult<Vec<ChainEffect>> {
    let bad = || OicError::unverifiable("Bitcoin value arithmetic overflow");
    let mut effects = Vec::new();
    for tx in txs {
        let id = tx_id(&tx.txid);
        let mut net: Vec<(Vec<u8>, i128)> = Vec::new();
        let mut add = |script: &[u8], delta: i128| -> OicResult<()> {
            match net.iter_mut().find(|(s, _)| s.as_slice() == script) {
                Some((_, v)) => *v = v.checked_add(delta).ok_or_else(bad)?,
                None => net.push((script.to_vec(), delta)),
            }
            Ok(())
        };
        for (script, value) in &tx.spent {
            add(script, -i128::from(*value))?;
        }
        for (script, value) in &tx.outputs {
            add(script, i128::from(*value))?;
        }
        if let Some((payer, _)) = tx.spent.first().filter(|_| tx.fee > 0) {
            effects.push(ChainEffect {
                tx_id: id.clone(),
                index: 0,
                address: Bytes(payer.clone()),
                counterparty: Bytes::default(),
                direction: MovementDirection::Outbound,
                asset: AssetKind::Native,
                amount: Amount(u128::from(tx.fee)),
                mechanism: DiscoveryMechanism::BitcoinUtxoSpend,
                kind: EffectKind::Fee,
            });
            let entry = net.iter_mut().find(|(s, _)| s == payer).expect("payer spent an input");
            entry.1 = entry.1.checked_add(i128::from(tx.fee)).ok_or_else(bad)?;
        }
        for (i, (script, delta)) in net.into_iter().enumerate() {
            if delta == 0 {
                continue;
            }
            let index = u32::try_from(i + 1).map_err(|_| OicError::unverifiable("too many scripts"))?;
            effects.push(ChainEffect {
                tx_id: id.clone(),
                index,
                address: Bytes(script),
                counterparty: Bytes::default(),
                direction: if delta < 0 { MovementDirection::Outbound } else { MovementDirection::Inbound },
                asset: AssetKind::Native,
                amount: Amount(delta.unsigned_abs()),
                mechanism: if delta < 0 { DiscoveryMechanism::BitcoinUtxoSpend } else { DiscoveryMechanism::BitcoinUtxoOutput },
                kind: EffectKind::Transfer,
            });
        }
    }
    Ok(effects)
}

fn commitment_str(commitment: Commitment) -> &'static str {
    match commitment {
        Commitment::Latest => LATEST_COMMITMENT,
        Commitment::Finalized => FINALITY_COMMITMENT,
    }
}

fn canon<T: serde::Serialize>(v: &T) -> OicResult<Bytes> {
    Ok(Bytes(oic_canonical_encoding::canonical_bytes(v)?))
}

fn wall_clock() -> UnixSeconds {
    UnixSeconds(SystemTime::now().duration_since(UNIX_EPOCH).expect("time went backwards").as_secs())
}

fn str_field<'a>(v: &'a Value, key: &str) -> OicResult<&'a str> {
    v[key].as_str().ok_or_else(|| OicError::stale_evidence(format!("Esplora field `{key}` is not a string")))
}

fn u64_field(v: &Value, key: &str) -> OicResult<u64> {
    v[key].as_u64().ok_or_else(|| OicError::stale_evidence(format!("Esplora field `{key}` is not an unsigned integer")))
}

fn u32_field(v: &Value, key: &str) -> OicResult<u32> {
    u32::try_from(u64_field(v, key)?).map_err(|_| OicError::stale_evidence(format!("Esplora field `{key}` exceeds u32")))
}

fn hex_field(v: &Value, key: &str) -> OicResult<Vec<u8>> {
    hex::decode(str_field(v, key)?).map_err(|_| OicError::stale_evidence(format!("Esplora field `{key}` is not hex")))
}
