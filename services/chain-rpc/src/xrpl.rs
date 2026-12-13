//! XRP Ledger chain client for public networks, over rippled's JSON-RPC
//! (`https://s.altnet.rippletest.net:51234` for testnet, devnet, or a
//! self-hosted rippled or Clio).
//!
//! Implements the broadcaster's [`ChainClient`] and the reconciler's
//! [`BlockSource`], filling exactly the evidence items the XRPL adapter
//! documents in `oic_adapter_xrpl::evidence`. Transaction ids, commitment
//! names and ledger effects reuse the XRPL simulator's formats, so a
//! movement deduplicates identically whichever source observed it.
//!
//! How to use it:
//!
//! 1. `XrplRpcClient::connect(XrplRpcConfig::public(XrplNetwork::Testnet))`.
//!    `connect` reads `server_state` and refuses an endpoint whose
//!    `network_id` is not the configured network's (`ScopeMismatch`).
//! 2. Enroll `client.profile()`, derive the wallet with the XRPL adapter
//!    (FROST Ed25519 key, AccountID bytes) and build with
//!    `client.build_evidence(&[wallet, destination], Commitment::Latest)`:
//!    network id, the validated ledger's fees and reserves, and each
//!    account root at that validated ledger.
//! 3. Pass the client to `Broadcaster::register_network` and to the
//!    reconciler, like the other clients in this crate.
//! 4. Before the first deposit, enroll every address with the reconciler,
//!    then anchor it with `Reconciler::start_at(&client,
//!    client.finalized().height)`. Without an anchor the first `sync` asks
//!    for ledger 0, which a public node with pruned history cannot serve;
//!    effects at or below the anchor are never discovered.
//!
//! Mainnet: [`XrplNetwork::Mainnet`] (NetworkID 0) is a complete profile,
//! but `connect` refuses it unless `mainnet_enabled` is set, and nothing in
//! this repository sets it. A server reporting no `network_id`, or one this
//! client does not know, is classified as mainnet (fail closed). Not
//! audited; never use with real funds.
//!
//! Limits, stated plainly:
//!
//! * One endpoint is one evidence source ([`EvidenceTrustLevel::SingleProvider`]).
//! * Ledger effects are every transaction's fee and every XRP balance change
//!   read from AccountRoot nodes (see [`ledger_effects`]); issued-currency
//!   amounts are not reported.
//! * Public test servers keep only recent history (`complete_ledgers`);
//!   older ledgers return `StaleEvidence`.
//! * Every `server_state` read (each evidence build and submission)
//!   rechecks the served `network_id`, and evidence is refused when the
//!   validated ledger closed more than the evidence staleness limit ago.
//! * "Not found" for a transaction is reported only when the node proves it
//!   searched the last [`TX_SEARCH_LEDGERS`] ledgers; otherwise
//!   `StaleEvidence`. A closed ledger is validated within seconds, so an
//!   inclusion older than that window is already final.
//! * Transactions with a `Sponsor` (fee sponsorship, not active on any
//!   network this client was tested on) are refused (`UnverifiableTransaction`)
//!   rather than given guessed fee legs.
//!
//! Verify: `cargo test -p oic-service-chain-rpc --test xrpl_testnet` runs
//! the offline checks; add `-- --ignored` to run the live testnet tests.

use crate::jsonrpc::redact;
use crate::network::{xrpl_network_class, NetworkClass};
use oic_adapter_api::{ChainProfile, SignedTransaction};
use oic_adapter_xrpl::address::{decode_classic, encode_classic};
use oic_adapter_xrpl::codec::{tx_hash, tx_hash_display, tx_hash_from_display, Payment};
use oic_adapter_xrpl::evidence::{account_key, tx_key, AccountEvidence, LedgerEvidence, TxObservation, KEY_LEDGER, KEY_NETWORK_ID};
use oic_adapter_xrpl::{network_binding_for, ADAPTER_ID, VERSION_PAYMENT};
use oic_chain_simulator::xrpl::{tx_id, CURRENT_COMMITMENT, FINALITY_COMMITMENT};
use oic_chain_simulator::EVIDENCE_MAX_STALENESS_SECONDS;
use oic_domain_types::*;
use oic_service_broadcaster::{ChainClient, Commitment, PossiblyIssued};
use oic_service_reconciler::{BlockSource, ChainEffect, EffectKind, IndexedBlock};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Ledgers a "not found" transaction lookup must cover: the public testnet
/// servers prove a complete search (`searched_all`) for about 16 ledgers,
/// not for 32 or more.
pub const TX_SEARCH_LEDGERS: u32 = 16;

/// Seconds between the Unix epoch and the Ripple epoch (2000-01-01).
const RIPPLE_EPOCH_OFFSET: u64 = 946_684_800;

/// Version string recorded in produced evidence bundles.
pub const VERIFIER_VERSION: &str = concat!("oic-chain-rpc/", env!("CARGO_PKG_VERSION"));

/// An XRP Ledger network, identified by its NetworkID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XrplNetwork {
    /// The public XRPL testnet (NetworkID 1).
    Testnet,
    /// The public XRPL devnet (NetworkID 2).
    Devnet,
    /// XRPL mainnet (NetworkID 0). Refused by [`XrplRpcClient::connect`]
    /// unless [`XrplRpcConfig::mainnet_enabled`] is set.
    Mainnet,
}

impl XrplNetwork {
    /// The NetworkID the server must report.
    pub fn network_id_value(self) -> u32 {
        match self {
            XrplNetwork::Mainnet => 0,
            XrplNetwork::Testnet => 1,
            XrplNetwork::Devnet => 2,
        }
    }

    /// `chain_profile_id` of the profile and of every bundle.
    pub fn chain_profile_id(self) -> &'static str {
        match self {
            XrplNetwork::Testnet => "xrpl-rippled-testnet-v1",
            XrplNetwork::Devnet => "xrpl-rippled-devnet-v1",
            XrplNetwork::Mainnet => "xrpl-rippled-mainnet-v1",
        }
    }

    /// `network_id` of the profile and of every bundle.
    pub fn network_id(self) -> &'static str {
        match self {
            XrplNetwork::Testnet => "xrpl-testnet",
            XrplNetwork::Devnet => "xrpl-devnet",
            XrplNetwork::Mainnet => "xrpl-mainnet",
        }
    }

    /// Public JSON-RPC URL operated by Ripple for this network.
    pub fn public_url(self) -> &'static str {
        match self {
            XrplNetwork::Testnet => "https://s.altnet.rippletest.net:51234",
            XrplNetwork::Devnet => "https://s.devnet.rippletest.net:51234",
            XrplNetwork::Mainnet => "https://xrplcluster.com",
        }
    }

    /// Whether this network holds real value.
    pub fn class(self) -> NetworkClass {
        xrpl_network_class(Some(self.network_id_value()))
    }
}

/// Configuration for [`XrplRpcClient::connect`]. Start from
/// [`XrplRpcConfig::public`] and override fields as needed.
pub struct XrplRpcConfig {
    /// JSON-RPC URL. May embed an API key; errors carry only scheme and host.
    pub url: String,
    /// The network the endpoint must serve.
    pub network: XrplNetwork,
    /// Must be `true` to connect to [`XrplNetwork::Mainnet`]. Off by default.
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
}

impl XrplRpcConfig {
    /// Single-provider profile for Ripple's public server of `network`,
    /// mainnet disabled.
    pub fn public(network: XrplNetwork) -> Self {
        XrplRpcConfig {
            url: network.public_url().to_string(),
            network,
            mainnet_enabled: false,
            source_id: EvidenceSourceId::unchecked("rippled-public"),
            display_name: format!("XRPL {} via rippled JSON-RPC", network.network_id()),
            timeout: Duration::from_secs(20),
            trust_level: EvidenceTrustLevel::SingleProvider,
            evidence_seed: crate::evidence_key::random_seed(),
            failure_domain: None,
        }
    }
}

/// rippled JSON-RPC: `{"method", "params": [obj]}`, errors inside `result`.
struct Rpc {
    url: String,
    redacted: String,
    http: reqwest::blocking::Client,
}

/// A rippled error answer: the server looked and said no (`actNotFound`,
/// `txnNotFound`, `lgrNotFound`), as opposed to an outage.
enum Answer {
    Ok(Value),
    /// The error code and the whole error result.
    Error(String, Value),
}

impl Rpc {
    fn new(url: &str, timeout: Duration) -> OicResult<Self> {
        // No Referer and no redirects: a keyed URL never leaks to another
        // host, and a signed blob is only ever sent to the checked endpoint.
        let http = reqwest::blocking::Client::builder()
            .referer(false)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(timeout)
            .connect_timeout(Duration::from_secs(5))
            .build()
            .map_err(|e| OicError::internal(format!("building the rippled HTTP client failed: {e}")))?;
        Ok(Rpc { url: url.to_string(), redacted: redact(url), http })
    }

    fn err(&self, method: &str, detail: String) -> OicError {
        OicError::stale_evidence(format!("{method} against {}: {detail}", self.redacted))
    }

    fn answer(&self, method: &str, mut params: Value) -> OicResult<Answer> {
        params["api_version"] = json!(2);
        let response = self
            .http
            .post(&self.url)
            .json(&json!({ "method": method, "params": [params] }))
            .send()
            .map_err(|e| self.err(method, format!("transport failure: {}", e.without_url())))?;
        let status = response.status();
        if !status.is_success() {
            return Err(self.err(method, format!("HTTP {status}")));
        }
        let body: Value = response.json().map_err(|e| self.err(method, format!("response is not JSON: {}", e.without_url())))?;
        let result = body.get("result").cloned().ok_or_else(|| self.err(method, "response has no result".into()))?;
        match result["status"].as_str() {
            Some("success") => Ok(Answer::Ok(result)),
            Some("error") => Ok(Answer::Error(result["error"].as_str().unwrap_or("unknown").to_string(), result)),
            _ => Err(self.err(method, "result has no status".into())),
        }
    }

    /// A successful result, or `StaleEvidence` for any error answer.
    fn call(&self, method: &str, params: Value) -> OicResult<Value> {
        match self.answer(method, params)? {
            Answer::Ok(v) => Ok(v),
            Answer::Error(e, _) => Err(self.err(method, format!("node error `{e}`"))),
        }
    }
}

/// The `network_id` a `server_state` answer reports: `None` when omitted
/// (mainnet's servers omit it), `StaleEvidence` when present but not a u32,
/// `null` included.
fn served_network(state: &Value) -> OicResult<Option<u32>> {
    match state["state"].get("network_id") {
        None => Ok(None),
        Some(n) => n.as_u64().and_then(|n| u32::try_from(n).ok()).map(Some).ok_or_else(|| OicError::stale_evidence(format!("server_state network_id {n} is not a u32"))),
    }
}

/// One ledger view: index and hash.
#[derive(Clone, Debug, PartialEq, Eq)]
struct View {
    index: u32,
    hash: [u8; 32],
}

/// Live XRP Ledger network through a rippled JSON-RPC endpoint.
pub struct XrplRpcClient {
    rpc: Rpc,
    cfg: XrplRpcConfig,
    /// Ledger index at which each transaction was last seen included, so a
    /// later "not found" must prove that ledger too. In memory: after a
    /// restart the broadcaster hands the stored inclusion back through
    /// `note_inclusion`.
    seen: Mutex<BTreeMap<[u8; 32], u32>>,
}

impl XrplRpcClient {
    /// Connect and bind to the endpoint's network.
    ///
    /// Refuses [`XrplNetwork::Mainnet`] unless `mainnet_enabled` is set
    /// (`InvalidRequest`), and an endpoint whose reported `network_id` is
    /// not the configured network's (`ScopeMismatch`); a mainnet server
    /// reached through a testnet config is refused by the switch too.
    /// Fails with `StaleEvidence` when the endpoint does not answer.
    pub fn connect(cfg: XrplRpcConfig) -> OicResult<Self> {
        crate::network::require_enabled(cfg.network.class(), cfg.mainnet_enabled, cfg.network.network_id())?;
        let rpc = Rpc::new(&cfg.url, cfg.timeout)?;
        let client = XrplRpcClient { rpc, cfg, seen: Mutex::new(BTreeMap::new()) };
        client.server_state()?;
        Ok(client)
    }

    /// `server_state`, refused unless the endpoint still serves the bound
    /// network: the switch refuses mainnet unless enabled, and another
    /// network id is `ScopeMismatch`.
    fn server_state(&self) -> OicResult<Value> {
        let state = self.rpc.call("server_state", json!({}))?;
        let served = served_network(&state)?;
        crate::network::require_enabled(xrpl_network_class(served), self.cfg.mainnet_enabled, &format!("XRPL network id {served:?}"))?;
        if served.unwrap_or(0) != self.cfg.network.network_id_value() {
            return Err(OicError::scope(format!(
                "endpoint serves XRPL network id {served:?}, not {} ({})",
                self.cfg.network.network_id_value(),
                self.cfg.network.network_id()
            )));
        }
        Ok(state)
    }

    /// The network this client is bound to.
    pub fn network(&self) -> XrplNetwork {
        self.cfg.network
    }

    /// The chain profile to enroll: adapter `xrpl`, native Ed25519
    /// payments, the simulator's `validated` finality commitment, and the
    /// NetworkID as network binding.
    pub fn profile(&self) -> ChainProfile {
        ChainProfile {
            evidence_sources: vec![crate::evidence_key::enrollment(&self.cfg.source_id, self.cfg.evidence_seed, self.cfg.trust_level, &self.cfg.failure_domain)],
            chain_profile_id: ChainProfileId::unchecked(self.cfg.network.chain_profile_id()),
            adapter_id: AdapterId::unchecked(ADAPTER_ID),
            network_id: NetworkId::unchecked(self.cfg.network.network_id()),
            network_binding: network_binding_for(self.cfg.network.network_id_value()),
            display_name: self.cfg.display_name.clone(),
            accepted_versions: vec![VERSION_PAYMENT.to_string()],
            finality_commitment: FINALITY_COMMITMENT.to_string(),
            finality_depth: 1,
            max_evidence_age_seconds: oic_chain_simulator::PROFILE_MAX_EVIDENCE_AGE_SECONDS,
            accepted_trust_levels: vec![self.cfg.trust_level],
        }
    }

    /// Build evidence: network id, the validated ledger's fee schedule, and
    /// each account root of `accounts` at that same validated ledger
    /// (`exists: false` for an account the ledger does not have). The bundle
    /// is anchored at `commitment`'s view.
    pub fn build_evidence(&self, accounts: &[[u8; 20]], commitment: Commitment) -> OicResult<EvidenceBundle> {
        let (validated, ledger, closed_at) = self.validated_ledger()?;
        let view = match commitment {
            Commitment::Finalized => validated.clone(),
            Commitment::Latest => self.latest_from(&validated)?,
        };
        let mut items = self.base_items(&ledger)?;
        for a in accounts {
            items.insert(account_key(a), canon(&self.account(a, &validated)?)?);
        }
        self.bundle(&view, commitment, items, closed_at)
    }

    /// XRP drops held by `account` at the latest validated ledger, 0 when
    /// the account does not exist.
    pub fn validated_balance(&self, account: &[u8; 20]) -> OicResult<u64> {
        let (validated, _, _) = self.validated_ledger()?;
        Ok(self.account(account, &validated)?.balance_drops)
    }

    /// The validated ledger and its fee schedule, from `server_state` (drops).
    /// Also the ledger's close time in Unix seconds, from which [`Self::bundle`]
    /// bounds the evidence's freshness window.
    fn validated_ledger(&self) -> OicResult<(View, LedgerEvidence, u64)> {
        let state = self.server_state()?;
        let v = &state["state"]["validated_ledger"];
        let closed_at = u64_field(v, "close_time")?.saturating_add(RIPPLE_EPOCH_OFFSET);

        let index = u32_field(v, "seq")?;
        let view = View { index, hash: hash_field(v, "hash")? };
        let ledger = LedgerEvidence {
            validated_ledger_index: index,
            base_fee_drops: u64_field(v, "base_fee")?,
            reserve_base_drops: u64_field(v, "reserve_base")?,
            reserve_increment_drops: u64_field(v, "reserve_inc")?,
        };
        Ok((view, ledger, closed_at))
    }

    /// A ledger header by `key` (`ledger_index` or `ledger_hash`).
    fn header(&self, key: &str, selector: Value) -> OicResult<(View, [u8; 32])> {
        let mut params = json!({ "transactions": false });
        params[key] = selector;
        let r = self.rpc.call("ledger", params)?;
        let l = &r["ledger"];
        Ok((View { index: u32_field(l, "ledger_index")?, hash: hash_field(l, "ledger_hash")? }, hash_field(l, "parent_hash")?))
    }

    /// The last closed ledger (`Latest` view).
    fn closed(&self) -> OicResult<View> {
        Ok(self.header("ledger_index", json!("closed"))?.0)
    }

    /// The `Latest` view for evidence built on `validated`: the last closed
    /// ledger, or `validated` itself when the closed ledger came from a
    /// server behind the one that reported `validated` (public endpoints
    /// balance requests across servers), so Latest is never below it.
    fn latest_from(&self, validated: &View) -> OicResult<View> {
        let closed = self.closed()?;
        Ok(if closed.index < validated.index { validated.clone() } else { closed })
    }

    fn view(&self, commitment: Commitment) -> OicResult<View> {
        match commitment {
            Commitment::Latest => self.closed(),
            Commitment::Finalized => Ok(self.validated_ledger()?.0),
        }
    }

    fn account(&self, a: &[u8; 20], at: &View) -> OicResult<AccountEvidence> {
        let params = json!({ "account": encode_classic(a), "ledger_hash": hex::encode_upper(at.hash), "signer_lists": true });
        let r = match self.rpc.answer("account_info", params)? {
            Answer::Ok(r) => r,
            Answer::Error(e, _) if e == "actNotFound" => {
                return Ok(AccountEvidence { exists: false, balance_drops: 0, sequence: 0, owner_count: 0, flags: 0, regular_key: None, signer_list: false });
            }
            Answer::Error(e, _) => return Err(self.rpc.err("account_info", format!("node error `{e}`"))),
        };
        let d = &r["account_data"];
        let regular_key = match d.get("RegularKey").and_then(Value::as_str) {
            Some(k) => Some(Bytes(decode_classic(k).map_err(|_| OicError::stale_evidence("RegularKey is not a classic address"))?.to_vec())),
            None => None,
        };
        let signer_list = r["signer_lists"].as_array().is_some_and(|l| !l.is_empty());
        Ok(AccountEvidence {
            exists: true,
            balance_drops: drops_field(d, "Balance")?,
            sequence: u32_field(d, "Sequence")?,
            owner_count: u32_field(d, "OwnerCount")?,
            flags: u32_field(d, "Flags")?,
            regular_key,
            signer_list,
        })
    }

    fn base_items(&self, ledger: &LedgerEvidence) -> OicResult<BTreeMap<String, Bytes>> {
        let mut items = BTreeMap::new();
        items.insert(KEY_NETWORK_ID.to_string(), Bytes(self.cfg.network.network_id_value().to_be_bytes().to_vec()));
        items.insert(KEY_LEDGER.to_string(), canon(ledger)?);
        Ok(items)
    }

    /// The bundle, observed now. It stays fresh only while the validated
    /// ledger `closed_at` (Unix seconds) is younger than
    /// `EVIDENCE_MAX_STALENESS_SECONDS`: the scope check accepts up to and
    /// including `observed_at + max_staleness_seconds`, so that deadline is
    /// set one second inside the ledger's window, measured from the same
    /// timestamp as `observed_at`. `StaleEvidence` when the ledger is
    /// already too old.
    fn bundle(&self, view: &View, commitment: Commitment, items: BTreeMap<String, Bytes>, closed_at: u64) -> OicResult<EvidenceBundle> {
        let observed_at = wall_clock();
        let age = observed_at.0.saturating_sub(closed_at);
        if age >= EVIDENCE_MAX_STALENESS_SECONDS {
            return Err(self.rpc.err("server_state", format!("validated ledger closed {age}s ago")));
        }
        crate::evidence_key::attest(&self.cfg.source_id, self.cfg.evidence_seed, EvidenceBundle {
            attestations: Vec::new(),
            chain_profile_id: ChainProfileId::unchecked(self.cfg.network.chain_profile_id()),
            network_id: NetworkId::unchecked(self.cfg.network.network_id()),
            state: StateReference { height: u64::from(view.index), hash: Bytes(view.hash.to_vec()), commitment: commitment_str(commitment).into() },
            sources: vec![self.cfg.source_id.clone()],
            trust_level: self.cfg.trust_level,
            observed_at,
            max_staleness_seconds: EVIDENCE_MAX_STALENESS_SECONDS - age - 1,
            verifier_version: VERIFIER_VERSION.to_string(),
            items,
        })
    }

    /// Status of `hash` as of `view`: found only when it is in a ledger at
    /// or below the view, as the simulator reports it. "Not found" needs
    /// proof: the node must report it searched every ledger of the last
    /// [`TX_SEARCH_LEDGERS`] up to the view, and the ledger this client last
    /// saw it included in, else `StaleEvidence`, so a node missing history
    /// never reads as a reorg.
    ///
    /// Found above a `Latest` view means the view came from a server behind
    /// the one that answered `tx` (public endpoints balance across servers):
    /// `StaleEvidence`, never "not found". Above a `Finalized` view it is
    /// simply not validated yet.
    fn observation(&self, view: &View, commitment: Commitment, hash: &[u8; 32]) -> OicResult<TxObservation> {
        let not_found = TxObservation { found: false, validated: false, ledger_index: 0, ledger_hash: Bytes(vec![]), result: String::new(), fee_drops: 0, delivered_drops: 0 };
        let r = match self.rpc.answer("tx", json!({ "transaction": tx_hash_display(hash), "binary": false }))? {
            Answer::Ok(r) => r,
            Answer::Error(e, _) if e == "txnNotFound" => {
                let recorded = lock(&self.seen).get(hash).copied();
                // A Latest view below the recorded inclusion cannot prove
                // absence there (a lagging server answered the view). A
                // validated view may trail an unvalidated inclusion: there the
                // search below proves only "not validated yet".
                if let Some(at) = recorded.filter(|at| *at > view.index && commitment == Commitment::Latest) {
                    return Err(self.rpc.err("tx", format!("view {} is below the recorded inclusion at ledger {at}; retry", view.index)));
                }
                let recent = view.index.saturating_sub(TX_SEARCH_LEDGERS - 1);
                let min = recorded.map_or(recent, |seen| recent.min(seen)).max(1);
                // rippled searches at most 1000 ledgers per request.
                if view.index - min >= 1000 {
                    return Err(self.rpc.err("tx", format!("cannot prove absence since ledger {min}, where it was included")));
                }
                let params = json!({ "transaction": tx_hash_display(hash), "binary": false, "min_ledger": min, "max_ledger": view.index });
                return match self.rpc.answer("tx", params)? {
                    Answer::Error(e, r) if e == "txnNotFound" && r["searched_all"].as_bool() == Some(true) => Ok(not_found),
                    Answer::Error(e, _) if e == "txnNotFound" => Err(self.rpc.err("tx", format!("node cannot prove it searched ledgers {min}..={}", view.index))),
                    // Found between the two reads: the next poll reads it.
                    Answer::Ok(_) => Err(self.rpc.err("tx", "transaction appeared during the lookup; retry".into())),
                    Answer::Error(e, _) => Err(self.rpc.err("tx", format!("node error `{e}`"))),
                };
            }
            Answer::Error(e, _) => return Err(self.rpc.err("tx", format!("node error `{e}`"))),
        };
        // API v2 gives the top-level `ledger_index` only for a validated
        // transaction; a closed, unvalidated one still names its ledger by
        // hash. With neither it is in no ledger yet, unless this client saw
        // it included, in which case the answer is inconclusive.
        let index = match (r["ledger_index"].as_u64(), r.get("ledger_hash").and_then(Value::as_str)) {
            (Some(index), _) => u32::try_from(index).map_err(|_| OicError::stale_evidence("ledger_index exceeds u32"))?,
            (None, Some(h)) => self.header("ledger_hash", json!(h))?.0.index,
            (None, None) if lock(&self.seen).contains_key(hash) => {
                return Err(self.rpc.err("tx", "transaction seen included is now in no ledger; retry".into()));
            }
            (None, None) => return Ok(not_found),
        };
        if index > view.index && commitment == Commitment::Latest {
            return Err(self.rpc.err("tx", format!("found in ledger {index}, above the latest view {}; retry", view.index)));
        }
        if index > view.index || r["meta"].is_null() {
            return Ok(not_found);
        }
        let ledger_hash = match r.get("ledger_hash").and_then(Value::as_str) {
            Some(_) => hash_field(&r, "ledger_hash")?,
            None => self.header("ledger_index", json!(index))?.0.hash,
        };
        // At the view's own height the ledger must be the view's: a closed
        // ledger replaced between the two reads is not the one the bundle names.
        if index == view.index && ledger_hash != view.hash {
            return Err(OicError::stale_evidence("the ledger at the view's height was replaced during the lookup; retry"));
        }
        lock(&self.seen).insert(*hash, index);
        Ok(TxObservation {
            found: true,
            validated: r["validated"].as_bool() == Some(true),
            ledger_index: index,
            ledger_hash: Bytes(ledger_hash.to_vec()),
            result: str_field(&r["meta"], "TransactionResult")?.to_string(),
            fee_drops: charged_fee(&r)?,
            delivered_drops: native_drops(&r["meta"]["delivered_amount"])?.unwrap_or(0),
        })
    }

    fn check_source(&self, source: &EvidenceSourceId) -> OicResult<()> {
        if *source == self.cfg.source_id {
            Ok(())
        } else {
            Err(OicError::invalid_request(format!("evidence source {source} is not configured for this client")))
        }
    }

    fn state_reference(&self, commitment: Commitment) -> StateReference {
        match self.view(commitment) {
            Ok(v) => StateReference { height: u64::from(v.index), hash: Bytes(v.hash.to_vec()), commitment: commitment_str(commitment).to_string() },
            Err(_) => StateReference { height: 0, hash: Bytes(Vec::new()), commitment: commitment_str(commitment).to_string() },
        }
    }
}

impl ChainClient for XrplRpcClient {
    fn network_id(&self) -> NetworkId {
        NetworkId::unchecked(self.cfg.network.network_id())
    }

    fn sources(&self) -> Vec<EvidenceSourceId> {
        vec![self.cfg.source_id.clone()]
    }

    /// `submit` with the signed blob. `tes`, `ter` (queued or held) and
    /// `tec` (applied, fee claimed) answers are acknowledgements;
    /// `tem`/`tef` (malformed, past sequence, already applied) are the
    /// server refusing these bytes (`ResourceConflict`); `tel` and other
    /// answers are this server's local state (`StaleEvidence`).
    fn submit(&self, signed: &SignedTransaction) -> OicResult<ChainTxId> {
        let bytes = signed.signed_bytes.as_slice();
        let hash = tx_hash(bytes);
        if tx_id(&hash) != signed.chain_tx_id {
            return Err(OicError::invalid_request("chain_tx_id is not the rippled hash of the signed blob"));
        }
        // Recheck the served network before sending signed bytes.
        self.server_state()?;
        let r = self.rpc.call("submit", json!({ "tx_blob": hex::encode_upper(bytes) }))?;
        let engine = str_field(&r, "engine_result")?;
        match engine.get(..3).unwrap_or("") {
            "tes" | "ter" | "tec" => Ok(signed.chain_tx_id.clone()),
            "tem" | "tef" => Err(OicError::resource_conflict(format!("rippled refused the transaction: {engine}: {}", r["engine_result_message"].as_str().unwrap_or("")))),
            _ => Err(OicError::stale_evidence(format!("rippled answered {engine}: {}", r["engine_result_message"].as_str().unwrap_or("")))),
        }
    }

    fn evidence_for_tx(&self, source: &EvidenceSourceId, tx: &ChainTxId, commitment: Commitment) -> OicResult<EvidenceBundle> {
        self.check_source(source)?;
        let hash = tx_hash_from_display(tx.as_str())?;
        let (validated, ledger, closed_at) = self.validated_ledger()?;
        let view = if commitment == Commitment::Finalized { validated } else { self.latest_from(&validated)? };
        let mut items = self.base_items(&ledger)?;
        items.insert(tx_key(&hash), canon(&self.observation(&view, commitment, &hash)?)?);
        self.bundle(&view, commitment, items, closed_at)
    }

    /// For each candidate: its sender's account root at the validated
    /// ledger (sequence, for `prove_invalidation`) and its hash's status.
    fn evidence_for_candidates(&self, source: &EvidenceSourceId, candidates: &[PossiblyIssued], commitment: Commitment) -> OicResult<EvidenceBundle> {
        self.check_source(source)?;
        let (validated, ledger, closed_at) = self.validated_ledger()?;
        let view = if commitment == Commitment::Finalized { validated.clone() } else { self.latest_from(&validated)? };
        let mut items = self.base_items(&ledger)?;
        for c in candidates {
            let bytes = c.signed.signed_bytes.as_slice();
            let p = Payment::decode(bytes)?;
            items.insert(account_key(&p.account), canon(&self.account(&p.account, &validated)?)?);
            let hash = tx_hash(bytes);
            items.insert(tx_key(&hash), canon(&self.observation(&view, commitment, &hash)?)?);
        }
        self.bundle(&view, commitment, items, closed_at)
    }

    fn head(&self) -> StateReference {
        self.state_reference(Commitment::Latest)
    }

    fn finalized(&self) -> StateReference {
        self.state_reference(Commitment::Finalized)
    }

    /// Remember the stored inclusion (the lowest one seen), so after a
    /// restart "not found" still has to prove that ledger.
    fn note_inclusion(&self, tx: &ChainTxId, state: &StateReference) {
        if let (Ok(hash), Ok(index)) = (tx_hash_from_display(tx.as_str()), u32::try_from(state.height)) {
            let mut seen = lock(&self.seen);
            let at = seen.entry(hash).or_insert(index);
            *at = (*at).min(index);
        }
    }
}

impl BlockSource for XrplRpcClient {
    fn profile(&self) -> ChainProfile {
        XrplRpcClient::profile(self)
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

    /// The ledger's effects, computed exactly as the simulator source does
    /// (`oic_service_reconciler::XrplBlocks`); see [`ledger_effects`].
    fn block(&self, height: u64) -> OicResult<IndexedBlock> {
        let index = u32::try_from(height).map_err(|_| OicError::invalid_request("XRPL ledger index exceeds u32"))?;
        let r = self.rpc.call("ledger", json!({ "ledger_index": index, "transactions": true, "expand": true }))?;
        let l = &r["ledger"];
        if u32_field(l, "ledger_index")? != index || l["closed"].as_bool() != Some(true) {
            return Err(OicError::stale_evidence(format!("ledger {index} is not closed")));
        }
        let txs = l["transactions"].as_array().ok_or_else(|| OicError::stale_evidence("ledger transactions are not a list"))?;
        Ok(IndexedBlock {
            state: StateReference { height, hash: Bytes(hash_field(l, "ledger_hash")?.to_vec()), commitment: CURRENT_COMMITMENT.into() },
            parent_hash: Bytes(hash_field(l, "parent_hash")?.to_vec()),
            effects: ledger_effects(txs)?,
            approvals: Vec::new(),
        })
    }

    /// XRP drops held by the AccountID `address` at ledger `state` (read
    /// by its hash, so a replaced ledger is `StaleEvidence`); 0 for an
    /// account the ledger does not have.
    fn balance(&self, state: &StateReference, address: &Bytes, asset: &AssetKind) -> OicResult<Amount> {
        if *asset != AssetKind::Native {
            return Err(OicError::unsupported("this XRPL client reports native XRP balances only"));
        }
        let a: [u8; 20] = address.as_slice().try_into().map_err(|_| OicError::invalid_request("XRPL AccountID length"))?;
        let hash: [u8; 32] = state.hash.as_slice().try_into().map_err(|_| OicError::stale_evidence("state hash must be 32 bytes"))?;
        let index = u32::try_from(state.height).map_err(|_| OicError::invalid_request("XRPL ledger index exceeds u32"))?;
        Ok(Amount(u128::from(self.account(&a, &View { index, hash })?.balance_drops)))
    }
}

/// The XRP fee a validated transaction actually charged its `Account`, from
/// its `tx_json` and `meta` (rippled `tx` or expanded `ledger`, API v2).
/// It is the declared `Fee`, except for a `tec` result: those apply nothing
/// but the fee, and `tecINSUFF_FEE` destroys whatever balance is left, which
/// can be less than `Fee`, so the charge is the sender's XRP loss capped at
/// `Fee`. [`ledger_effects`] and the `tx:` evidence item use this one rule,
/// so the budget settles the same fee the journal records.
///
/// Verify: `cargo test -p oic-service-chain-rpc --test xrpl_testnet xrpl_ledger_effects`
pub fn charged_fee(t: &Value) -> OicResult<u64> {
    refuse_sponsored(t)?;
    let account = decode_classic(str_field(&t["tx_json"], "Account")?)?;
    let raw = xrp_deltas(&t["meta"])?.into_iter().find(|(a, _)| *a == account).map(|(_, d)| d).unwrap_or(0);
    Ok(charged_fee_from(drops_field(&t["tx_json"], "Fee")?, raw, str_field(&t["meta"], "TransactionResult")?))
}

/// `Unverifiable` for a transaction with a `Sponsor`: another account may
/// pay its fee, and this client does not attribute sponsored fees.
fn refuse_sponsored(t: &Value) -> OicResult<()> {
    if t["tx_json"].get("Sponsor").is_some() {
        return Err(OicError::unverifiable("sponsored XRPL transactions are not supported: the fee payer is not attributed"));
    }
    Ok(())
}

fn charged_fee_from(declared: u64, sender_delta: i128, result: &str) -> u64 {
    if result.starts_with("tec") {
        u64::try_from(sender_delta.clamp(-i128::from(declared), 0).unsigned_abs()).expect("bounded by the declared fee")
    } else {
        declared
    }
}

/// Reconciler effects of a ledger's transactions (rippled `ledger` with
/// `expand`, API v2). Every XRP leg comes from the AccountRoot balance
/// changes in `meta.AffectedNodes`, never from `delivered_amount`: a
/// cross-currency payment may deliver XRP while the sender spends an issued
/// currency, so the destination's credit says nothing about the sender's
/// XRP debit.
///
/// Per transaction, whatever its type or result:
///
/// * index 0: the fee charged to `Account` (`Fee`, `XrplAccountRootDelta`):
///   the declared `Fee`, except for a `tec` result, where it is the
///   sender's XRP loss capped at `Fee` (`tecINSUFF_FEE` charges what is left);
/// * index 1: `Account`'s XRP change excluding the fee, outbound or inbound
///   by its sign, counterparty `Destination` when there is one;
/// * index 2: `Destination`'s XRP change, counterparty `Account`
///   (`XrplDeliveredAmount` for a Payment, as the simulator labels it);
/// * index 3 onward: every other account whose XRP balance changed (offer
///   owners crossed on a path), in `AffectedNodes` order.
///
/// Zero changes emit nothing. For a plain native Payment this is exactly
/// the simulator source's shape (`oic_service_reconciler::XrplBlocks`); a
/// `tec` result moves only the fee. Issued-currency balances (trust lines)
/// are not reported.
///
/// Verify: `cargo test -p oic-service-chain-rpc --test xrpl_testnet xrpl_ledger_effects`
pub fn ledger_effects(txs: &[Value]) -> OicResult<Vec<ChainEffect>> {
    let mut effects = Vec::new();
    for t in txs {
        refuse_sponsored(t)?;
        let id = tx_id(&tx_hash_from_display(str_field(t, "hash")?)?);
        let tx = &t["tx_json"];
        let account = decode_classic(str_field(tx, "Account")?)?;
        let fee = drops_field(tx, "Fee")?;
        let destination = match tx.get("Destination").and_then(Value::as_str) {
            Some(d) => Some(decode_classic(d)?),
            None => None,
        };
        let is_payment = tx["TransactionType"].as_str() == Some("Payment");
        let mut deltas = xrp_deltas(&t["meta"])?;
        let mut take = |a: &[u8; 20]| deltas.iter().position(|(x, _)| x == a).map(|i| deltas.remove(i).1).unwrap_or(0);
        let raw = take(&account);
        let fee = charged_fee_from(fee, raw, str_field(&t["meta"], "TransactionResult")?);
        let account_delta = raw.checked_add(i128::from(fee)).ok_or_else(|| OicError::unverifiable("XRP arithmetic overflow"))?;
        let dest_delta = match &destination {
            Some(d) if *d != account => take(d),
            _ => 0,
        };
        let mut push = |index: u32, address: [u8; 20], counterparty: [u8; 20], delta: i128, mechanism, kind| {
            if delta != 0 {
                effects.push(ChainEffect {
                    tx_id: id.clone(),
                    index,
                    address: Bytes(address.to_vec()),
                    counterparty: Bytes(counterparty.to_vec()),
                    direction: if delta < 0 { MovementDirection::Outbound } else { MovementDirection::Inbound },
                    asset: AssetKind::Native,
                    amount: Amount(delta.unsigned_abs()),
                    mechanism,
                    kind,
                });
            }
        };
        let none = [0u8; 20];
        push(0, account, none, -i128::from(fee), DiscoveryMechanism::XrplAccountRootDelta, EffectKind::Fee);
        let delivered_mechanism = if is_payment { DiscoveryMechanism::XrplDeliveredAmount } else { DiscoveryMechanism::XrplAccountRootDelta };
        push(1, account, destination.unwrap_or(none), account_delta, delivered_mechanism, EffectKind::Transfer);
        if let Some(d) = destination {
            push(2, d, account, dest_delta, delivered_mechanism, EffectKind::Transfer);
        }
        for (i, (other, delta)) in deltas.into_iter().enumerate() {
            let index = u32::try_from(i + 3).map_err(|_| OicError::unverifiable("too many accounts"))?;
            push(index, other, none, delta, DiscoveryMechanism::XrplAccountRootDelta, EffectKind::Transfer);
        }
    }
    Ok(effects)
}

/// `(account, final - previous)` drops for every AccountRoot in
/// `meta.AffectedNodes` whose balance changed, in node order. A created
/// account starts from 0; a deleted one ends at its final balance.
fn xrp_deltas(meta: &Value) -> OicResult<Vec<([u8; 20], i128)>> {
    let nodes = meta["AffectedNodes"].as_array().ok_or_else(|| OicError::stale_evidence("transaction meta has no AffectedNodes"))?;
    let mut out = Vec::new();
    for node in nodes {
        let (kind, body) = node.as_object().and_then(|o| o.iter().next()).ok_or_else(|| OicError::stale_evidence("affected node is not an object"))?;
        if body["LedgerEntryType"].as_str() != Some("AccountRoot") {
            continue;
        }
        // rippled omits default-valued fields from `NewFields`, so a created
        // AccountRoot holding no XRP (an AMM of two issued currencies) has
        // no `Balance`: that is zero, not malformed metadata.
        // A modified or deleted AccountRoot whose balance did not change has
        // no `PreviousFields.Balance`; a threading-only modification may
        // carry neither `PreviousFields` nor `FinalFields`. Skip those before
        // reading anything else (rippled#3420).
        let (fields, previous, now) = match kind.as_str() {
            "CreatedNode" => (&body["NewFields"], 0, native_drops(&body["NewFields"]["Balance"])?.unwrap_or(0)),
            "ModifiedNode" | "DeletedNode" => {
                let Some(previous) = native_drops(&body["PreviousFields"]["Balance"])? else { continue };
                (&body["FinalFields"], previous, drops_field(&body["FinalFields"], "Balance")?)
            }
            other => return Err(OicError::stale_evidence(format!("unknown affected node kind `{other}`"))),
        };
        let account = decode_classic(str_field(fields, "Account")?)?;
        let delta = i128::from(now) - i128::from(previous);
        if delta != 0 {
            out.push((account, delta));
        }
    }
    Ok(out)
}

/// A native amount (a decimal drops string) as drops; `None` for an
/// issued-currency object or `unavailable`.
fn native_drops(v: &Value) -> OicResult<Option<u64>> {
    match v {
        Value::String(s) if s == "unavailable" => Ok(None),
        Value::String(s) => s.parse().map(Some).map_err(|_| OicError::stale_evidence(format!("XRP amount `{s}` is not drops"))),
        Value::Object(_) | Value::Null => Ok(None),
        _ => Err(OicError::stale_evidence("amount is neither drops nor an issued amount")),
    }
}

fn commitment_str(commitment: Commitment) -> &'static str {
    match commitment {
        Commitment::Latest => CURRENT_COMMITMENT,
        Commitment::Finalized => FINALITY_COMMITMENT,
    }
}

fn canon<T: serde::Serialize>(v: &T) -> OicResult<Bytes> {
    Ok(Bytes(oic_canonical_encoding::canonical_bytes(v)?))
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn wall_clock() -> UnixSeconds {
    UnixSeconds(SystemTime::now().duration_since(UNIX_EPOCH).expect("time went backwards").as_secs())
}

fn str_field<'a>(v: &'a Value, key: &str) -> OicResult<&'a str> {
    v[key].as_str().ok_or_else(|| OicError::stale_evidence(format!("rippled field `{key}` is not a string")))
}

fn u64_field(v: &Value, key: &str) -> OicResult<u64> {
    v[key].as_u64().ok_or_else(|| OicError::stale_evidence(format!("rippled field `{key}` is not an unsigned integer")))
}

fn u32_field(v: &Value, key: &str) -> OicResult<u32> {
    u32::try_from(u64_field(v, key)?).map_err(|_| OicError::stale_evidence(format!("rippled field `{key}` exceeds u32")))
}

fn drops_field(v: &Value, key: &str) -> OicResult<u64> {
    native_drops(&v[key])?.ok_or_else(|| OicError::stale_evidence(format!("rippled field `{key}` is not an XRP amount")))
}

fn hash_field(v: &Value, key: &str) -> OicResult<[u8; 32]> {
    let b = hex::decode(str_field(v, key)?).map_err(|_| OicError::stale_evidence(format!("rippled field `{key}` is not hex")))?;
    b.try_into().map_err(|_| OicError::stale_evidence(format!("rippled field `{key}` is not 32 bytes")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xrpl_server_state_network_id_is_parsed_strictly() {
        assert_eq!(served_network(&json!({ "state": { "network_id": 1 } })).unwrap(), Some(1));
        assert_eq!(served_network(&json!({ "state": {} })).unwrap(), None, "mainnet servers omit it");
        // Present but not a u32: refused, never read as mainnet's 0.
        for bad in [json!(4_294_967_296u64), json!(-1), json!("1"), Value::Null] {
            assert_eq!(served_network(&json!({ "state": { "network_id": bad } })).unwrap_err().code, ErrorCode::StaleEvidence, "{bad}");
        }
    }
}
