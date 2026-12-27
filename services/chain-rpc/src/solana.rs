//! Solana JSON-RPC chain client for live development networks
//! (`solana-test-validator`, devnet).
//!
//! Implements the broadcaster's [`ChainClient`] and the reconciler's
//! [`BlockSource`] against the standard Solana RPC API, assembling the
//! [`EvidenceBundle`] items the Solana adapter documents in
//! `oic_adapter_solana::evidence`. This is the genuinely threshold-signed
//! path: FROST Ed25519 shares aggregate to the standard signature Solana
//! verifies.
//!
//! Honest limits, stated rather than papered over:
//! - A validity height for an arbitrary old blockhash is not queryable over
//!   RPC, so only the view blockhash gets its own `blockhash_last_valid_height:`
//!   item; the adapter's documented fallback to the bundle-wide key covers the
//!   rest.
//! - `lastValidBlockHeight` is a block height while evidence states carry
//!   slots, and public clusters skip slots. Every bundle therefore carries
//!   the view's `block_height` (read before the blockhash), and the adapter
//!   compares expiry against it, never against the slot.
//! - Historical balances are not queryable over plain RPC. [`BlockSource::balance`]
//!   answers only while the node still stands at the checkpoint's slot and
//!   returns `StaleEvidence` otherwise.
//! - Address lookup tables are not resolved yet; evidence for a candidate that
//!   needs one reports `UnsupportedCapability`.

use crate::jsonrpc::{quantity_u64, Endpoint};
use oic_adapter_api::{ChainProfile, SignedTransaction};
use oic_adapter_solana::address::{from_base58, to_base58, Pubkey, TOKEN_PROGRAM_ID};
use oic_adapter_solana::evidence::{
    last_valid_height_key, mint_key, signed_tx_key, token_account_key, tx_key, MintEvidence, TokenAccountEvidence, TxObservation, COMMITMENT_CONFIRMED,
    COMMITMENT_FINALIZED, COMMITMENT_PROCESSED, KEY_BLOCKHASH_LAST_VALID_HEIGHT, KEY_BLOCK_HEIGHT, KEY_GENESIS_HASH, KEY_LAMPORTS_PER_COMPUTE_UNIT,
    KEY_LAMPORTS_PER_SIGNATURE,
    KEY_RECENT_BLOCKHASH, KEY_RENT_TOKEN_ACCOUNT,
};
use oic_adapter_solana::message::Transaction;
use oic_adapter_solana::{ADAPTER_ID, VERSION_LEGACY, VERSION_V0};
use oic_chain_simulator::solana::{parse_tx_id, tx_id, MintData, MINT_LEN, TOKEN_ACCOUNT_LEN};
use oic_chain_simulator::{EVIDENCE_MAX_STALENESS_SECONDS, PROFILE_MAX_EVIDENCE_AGE_SECONDS};
use oic_domain_types::*;
use oic_service_broadcaster::{ChainClient, Commitment, PossiblyIssued};
use oic_service_reconciler::{BlockSource, ChainEffect, EffectKind, IndexedBlock};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Chain profile id for a live Solana endpoint.
pub const CHAIN_PROFILE_ID: &str = "solana-rpc-v1";
/// Highest transaction version this client asks the node to return. Public
/// clusters already carry version-1 transactions; with a lower value the node
/// refuses the whole block or transaction instead of returning it. Discovery
/// and observation read only `meta` balances, `accountKeys` and
/// `loadedAddresses`, which every version reports the same way.
const MAX_TX_VERSION: u64 = 1;
/// Version string recorded in produced evidence bundles.
pub const VERIFIER_VERSION: &str = concat!("oic-chain-rpc/", env!("CARGO_PKG_VERSION"));

/// What Singularity charges per compute unit used, on top of the signature
/// fee; its `getFeeForMessage` leaves this out.
/// shortcut: fixed at the release-0 rate, read it from the node if the chain ever changes it.
const SINGULARITY_LAMPORTS_PER_COMPUTE_UNIT: u64 = 1;

/// Configuration for [`SolanaRpcClient::connect`].
///
/// Start from [`SolanaRpcConfig::development`] and override fields as needed.
pub struct SolanaRpcConfig {
    /// JSON-RPC HTTP URL of the node. May embed an API key; errors redact it.
    pub url: String,
    /// Evidence source identity recorded in bundles and movements.
    pub source_id: EvidenceSourceId,
    /// Human-readable name recorded in the profile.
    pub display_name: String,
    /// End-to-end timeout for each RPC call.
    pub timeout: Duration,
    /// Trust level declared for this endpoint's evidence. Declaring
    /// `ValidatingNode` does not make it true (RFC 0001 §12.3).
    pub trust_level: EvidenceTrustLevel,
    /// Ed25519 secret this endpoint attests its evidence with; `profile()`
    /// enrolls the matching key under `source_id` (`crate::evidence_key`).
    /// The constructors draw a fresh random seed: set a persisted one for a
    /// profile that must outlive the process.
    pub evidence_seed: [u8; 32],
    /// Failure domain enrolled with the source (the operator or provider
    /// behind the endpoint); `None` uses `source_id`.
    pub failure_domain: Option<String>,
    /// `Included -> Finalized` confirmations recorded in the profile.
    pub finality_depth: u64,
    /// Base fee reported as build evidence; verified against observations later.
    pub lamports_per_signature: u64,
    /// Must be `true` to connect to Solana mainnet-beta or Singularity
    /// release-0. Off by default.
    pub mainnet_enabled: bool,
}

impl SolanaRpcConfig {
    /// Single-provider profile for a local test validator.
    pub fn development(url: impl Into<String>) -> Self {
        SolanaRpcConfig {
            url: url.into(),
            source_id: EvidenceSourceId::unchecked("solana-rpc"),
            display_name: "Solana development network".into(),
            timeout: Duration::from_secs(15),
            trust_level: EvidenceTrustLevel::SingleProvider,
            evidence_seed: crate::evidence_key::random_seed(),
            failure_domain: None,
            finality_depth: 4,
            lamports_per_signature: 5_000,
            mainnet_enabled: false,
        }
    }
}

/// Live Solana node speaking standard JSON-RPC.
pub struct SolanaRpcClient {
    rpc: Endpoint,
    cfg: SolanaRpcConfig,
    genesis_hash: [u8; 32],
    network_id: NetworkId,
    /// The node also reports an EVM chain id, which only Singularity does.
    singularity: bool,
}

impl SolanaRpcClient {
    /// Connect and bind to the node's genesis hash, the network identity the
    /// adapter re-checks on every verification. The network id is
    /// `solana-<first 8 base58 chars of the genesis hash>`. Fails with
    /// `StaleEvidence` when the node does not answer, and with
    /// `InvalidRequest` for mainnet-beta, or a Singularity node on any chain
    /// id not listed as a test network, while `mainnet_enabled` is off.
    pub fn connect(cfg: SolanaRpcConfig) -> OicResult<Self> {
        let rpc = Endpoint::new(cfg.url.clone(), cfg.timeout)?;
        let genesis: String = rpc.call("getGenesisHash", json!([]))?;
        // Only a Singularity node answers this; a Solana cluster has no such method.
        let evm_chain_id = rpc.call_if_served("eth_chainId", json!([]))?.map(|v| quantity_u64(&v, "eth_chainId")).transpose()?;
        let what = evm_chain_id.map_or("Solana mainnet-beta".to_string(), |id| format!("Singularity chain id {id}"));
        crate::network::require_enabled(crate::network::solana_network_class(&genesis, evm_chain_id), cfg.mainnet_enabled, &what)?;
        let genesis_hash = from_base58(&genesis)?;
        let network_id = NetworkId::unchecked(format!("solana-{}", &to_base58(&genesis_hash)[..8]));
        Ok(SolanaRpcClient { rpc, cfg, genesis_hash, network_id, singularity: evm_chain_id.is_some() })
    }

    /// The node's genesis hash, as bound into [`Self::profile`].
    pub fn genesis_hash(&self) -> [u8; 32] {
        self.genesis_hash
    }

    /// The chain profile to enroll for this node: profile id
    /// [`CHAIN_PROFILE_ID`], the Solana adapter, legacy and v0 messages,
    /// `finalized` as finality commitment, and the genesis hash as network
    /// binding.
    pub fn profile(&self) -> ChainProfile {
        ChainProfile {
            evidence_sources: vec![crate::evidence_key::enrollment(&self.cfg.source_id, self.cfg.evidence_seed, self.cfg.trust_level, &self.cfg.failure_domain)],
            chain_profile_id: ChainProfileId::unchecked(CHAIN_PROFILE_ID),
            adapter_id: AdapterId::unchecked(ADAPTER_ID),
            network_id: self.network_id.clone(),
            network_binding: Bytes(self.genesis_hash.to_vec()),
            display_name: self.cfg.display_name.clone(),
            accepted_versions: vec![VERSION_LEGACY.to_string(), VERSION_V0.to_string()],
            finality_commitment: COMMITMENT_FINALIZED.to_string(),
            finality_depth: self.cfg.finality_depth,
            max_evidence_age_seconds: PROFILE_MAX_EVIDENCE_AGE_SECONDS,
            accepted_trust_levels: vec![self.cfg.trust_level],
        }
    }

    /// Evidence for building or verifying a candidate: the current
    /// blockhash, fees, rent, the named SPL token accounts, and the named mint
    /// accounts at the requested view.
    ///
    /// For an SPL transfer pass the source and destination associated token
    /// accounts in `token_accounts` and the asset's mint in `mints`; the
    /// adapter refuses an SPL transfer without the `mint:<mint>` item. Fails
    /// with `StaleEvidence` when a named account does not exist, and with
    /// `InvalidRequest` when a token account is not owned by the SPL Token
    /// program or a mint's data is shorter than the 82-byte mint layout. The
    /// mint's owning program is reported as the chain has it, never checked
    /// here: the adapter compares it with the registered program. See
    /// `services/chain-rpc/tests/solana_validator.rs` for a live call.
    pub fn build_evidence(&self, token_accounts: &[Pubkey], mints: &[Pubkey], commitment: Commitment) -> OicResult<EvidenceBundle> {
        let view = self.view(commitment)?;
        let mut items = self.base_items(&view)?;
        for account in token_accounts {
            items.insert(token_account_key(account), Bytes(oic_canonical_encoding::canonical_bytes(&self.token_account(account, commitment)?)?));
        }
        for mint in mints {
            items.insert(mint_key(mint), Bytes(oic_canonical_encoding::canonical_bytes(&self.mint(mint, commitment)?)?));
        }
        self.bundle(view, items)
    }

    /// Mint account at the commitment, with its owning program and data
    /// length as the chain reports them.
    fn mint(&self, mint: &Pubkey, commitment: Commitment) -> OicResult<MintEvidence> {
        let c = Self::commitment_arg(commitment);
        let v = self
            .rpc
            .call_value("getAccountInfo", json!([to_base58(mint), { "encoding": "base64", "commitment": c }]))?;
        let value = &v["value"];
        if value.is_null() {
            return Err(OicError::stale_evidence(format!("mint {} does not exist at {c}", to_base58(mint))));
        }
        let owner = from_base58(value["owner"].as_str().ok_or_else(|| OicError::stale_evidence("account has no owner"))?)?;
        let data = account_data(value)?;
        if data.len() < MINT_LEN {
            return Err(OicError::invalid_request(format!("account {} is too short to be an SPL mint", to_base58(mint))));
        }
        let d = MintData::unpack(&data[..MINT_LEN])?;
        Ok(MintEvidence {
            owner_program: Bytes(owner.to_vec()),
            data_len: data.len() as u64,
            decimals: d.decimals,
            is_initialized: d.is_initialized,
            mint_authority: d.mint_authority.map(|a| Bytes(a.to_vec())),
            freeze_authority: d.freeze_authority.map(|a| Bytes(a.to_vec())),
        })
    }

    fn commitment_arg(commitment: Commitment) -> &'static str {
        match commitment {
            Commitment::Latest => COMMITMENT_PROCESSED,
            Commitment::Finalized => COMMITMENT_FINALIZED,
        }
    }

    /// The view the bundle is anchored at: the latest blockhash at the
    /// commitment, with its slot and validity horizon.
    fn view(&self, commitment: Commitment) -> OicResult<View> {
        self.view_at(Self::commitment_arg(commitment))
    }

    fn view_at(&self, c: &'static str) -> OicResult<View> {
        // Block height first: the blockhash read after it is at least as new,
        // so the reported height never overstates the view's and expiry is
        // never claimed early.
        let block_height: u64 = self.rpc.call("getBlockHeight", json!([{ "commitment": c }]))?;
        let v = self.rpc.call_value("getLatestBlockhash", json!([{ "commitment": c }]))?;
        let slot = v["context"]["slot"]
            .as_u64()
            .ok_or_else(|| OicError::stale_evidence("getLatestBlockhash has no context slot"))?;
        let blockhash = from_base58(
            v["value"]["blockhash"]
                .as_str()
                .ok_or_else(|| OicError::stale_evidence("getLatestBlockhash has no blockhash"))?,
        )?;
        let last_valid = v["value"]["lastValidBlockHeight"]
            .as_u64()
            .ok_or_else(|| OicError::stale_evidence("getLatestBlockhash has no lastValidBlockHeight"))?;
        Ok(View { slot, block_height, blockhash, last_valid, commitment: c })
    }

    fn base_items(&self, view: &View) -> OicResult<BTreeMap<String, Bytes>> {
        let le = |v: u64| Bytes(v.to_le_bytes().to_vec());
        let mut items = BTreeMap::new();
        items.insert(KEY_GENESIS_HASH.to_string(), Bytes(self.genesis_hash.to_vec()));
        items.insert(KEY_RECENT_BLOCKHASH.to_string(), Bytes(view.blockhash.to_vec()));
        items.insert(KEY_BLOCKHASH_LAST_VALID_HEIGHT.to_string(), le(view.last_valid));
        items.insert(KEY_BLOCK_HEIGHT.to_string(), le(view.block_height));
        items.insert(last_valid_height_key(&view.blockhash), le(view.last_valid));
        items.insert(KEY_LAMPORTS_PER_SIGNATURE.to_string(), le(self.cfg.lamports_per_signature));
        if self.singularity {
            items.insert(KEY_LAMPORTS_PER_COMPUTE_UNIT.to_string(), le(SINGULARITY_LAMPORTS_PER_COMPUTE_UNIT));
        }
        let rent: u64 = self.rpc.call("getMinimumBalanceForRentExemption", json!([TOKEN_ACCOUNT_LEN]))?;
        items.insert(KEY_RENT_TOKEN_ACCOUNT.to_string(), le(rent));
        Ok(items)
    }

    fn bundle(&self, view: View, items: BTreeMap<String, Bytes>) -> OicResult<EvidenceBundle> {
        crate::evidence_key::attest(&self.cfg.source_id, self.cfg.evidence_seed, EvidenceBundle {
            attestations: Vec::new(),
            chain_profile_id: ChainProfileId::unchecked(CHAIN_PROFILE_ID),
            network_id: self.network_id.clone(),
            state: StateReference { height: view.slot, hash: Bytes(view.blockhash.to_vec()), commitment: view.commitment.to_string() },
            sources: vec![self.cfg.source_id.clone()],
            trust_level: self.cfg.trust_level,
            observed_at: wall_clock(),
            max_staleness_seconds: EVIDENCE_MAX_STALENESS_SECONDS,
            verifier_version: VERIFIER_VERSION.to_string(),
            items,
        })
    }

    /// Decoded SPL token account at the commitment.
    fn token_account(&self, account: &Pubkey, commitment: Commitment) -> OicResult<TokenAccountEvidence> {
        let c = Self::commitment_arg(commitment);
        let v = self
            .rpc
            .call_value("getAccountInfo", json!([to_base58(account), { "encoding": "base64", "commitment": c }]))?;
        let value = &v["value"];
        if value.is_null() {
            return Err(OicError::stale_evidence(format!("account {} does not exist at {c}", to_base58(account))));
        }
        let owner = value["owner"].as_str().unwrap_or_default();
        if from_base58(owner)? != TOKEN_PROGRAM_ID {
            return Err(OicError::invalid_request(format!("account {} is not an SPL token account", to_base58(account))));
        }
        let data = account_data(value)?;
        decode_spl_token_account(&data)
    }

    /// Observation of one signature; `None` while no supported commitment has it.
    fn observation(&self, signature: &[u8; 64]) -> OicResult<Option<TxObservation>> {
        let sig = to_base58(signature);
        // `getTransaction` serves confirmed and finalized only; a transaction
        // seen merely at `processed` is not yet evidence.
        let v = self
            .rpc
            .call_value("getTransaction", json!([sig, { "commitment": COMMITMENT_CONFIRMED, "maxSupportedTransactionVersion": MAX_TX_VERSION, "encoding": "json" }]))?;
        if v.is_null() {
            return Ok(None);
        }
        let slot = v["slot"].as_u64().ok_or_else(|| OicError::stale_evidence("getTransaction has no slot"))?;
        let meta = &v["meta"];
        let err = &meta["err"];
        let fee = meta["fee"].as_u64().ok_or_else(|| OicError::stale_evidence("getTransaction has no fee"))?;
        let statuses = self
            .rpc
            .call_value("getSignatureStatuses", json!([[sig], { "searchTransactionHistory": true }]))?;
        let commitment = statuses["value"][0]["confirmationStatus"]
            .as_str()
            .unwrap_or(COMMITMENT_CONFIRMED)
            .to_string();
        // The inclusion block's blockhash anchors the observation.
        let block = self
            .rpc
            .call_value("getBlock", json!([slot, { "transactionDetails": "none", "rewards": false, "commitment": COMMITMENT_CONFIRMED, "maxSupportedTransactionVersion": MAX_TX_VERSION }]))?;
        let blockhash = from_base58(
            block["blockhash"]
                .as_str()
                .ok_or_else(|| OicError::stale_evidence("inclusion block has no blockhash"))?,
        )?;
        let post_balances = u64_list(&meta["postBalances"], "postBalances")?;
        let account_funding = created_token_accounts(meta)?
            .into_iter()
            .map(|index| post_balances.get(index).copied().unwrap_or(0))
            .sum();
        Ok(Some(TxObservation {
            slot,
            block_hash: Bytes(blockhash.to_vec()),
            commitment,
            success: err.is_null(),
            fee,
            account_funding: if err.is_null() { account_funding } else { 0 },
            err: if err.is_null() { None } else { Some(err.to_string()) },
        }))
    }
}

/// The resolved anchor of one evidence bundle.
struct View {
    slot: u64,
    /// Block height read just before the blockhash, so never above the view's.
    block_height: u64,
    blockhash: [u8; 32],
    last_valid: u64,
    commitment: &'static str,
}

impl ChainClient for SolanaRpcClient {
    fn network_id(&self) -> NetworkId {
        self.network_id.clone()
    }

    fn sources(&self) -> Vec<EvidenceSourceId> {
        vec![self.cfg.source_id.clone()]
    }

    fn submit(&self, signed: &SignedTransaction) -> OicResult<ChainTxId> {
        let tx = Transaction::decode(signed.signed_bytes.as_slice())?;
        let local = *tx
            .signatures
            .first()
            .ok_or_else(|| OicError::invalid_request("a signed transaction needs a signature"))?;
        let returned: String = self.rpc.call(
            "sendTransaction",
            json!([bs58::encode(signed.signed_bytes.as_slice()).into_string(), { "encoding": "base58", "preflightCommitment": COMMITMENT_PROCESSED }]),
        )?;
        let returned = bs58::decode(&returned)
            .into_vec()
            .ok()
            .and_then(|v| <[u8; 64]>::try_from(v).ok())
            .ok_or_else(|| OicError::unverifiable("the node acknowledged a non-signature id"))?;
        if returned != local {
            return Err(OicError::unverifiable("the node acknowledged a different signature than the transaction's"));
        }
        Ok(tx_id(&local))
    }

    fn evidence_for_tx(&self, source: &EvidenceSourceId, tx: &ChainTxId, commitment: Commitment) -> OicResult<EvidenceBundle> {
        self.check_source(source)?;
        let signature = parse_tx_id(tx)?;
        let view = self.view(commitment)?;
        let mut items = self.base_items(&view)?;
        if let Some(obs) = self.observation(&signature)? {
            items.insert(tx_key(&signature), Bytes(oic_canonical_encoding::canonical_bytes(&obs)?));
        }
        self.bundle(view, items)
    }

    fn evidence_for_candidates(&self, source: &EvidenceSourceId, candidates: &[PossiblyIssued], commitment: Commitment) -> OicResult<EvidenceBundle> {
        self.check_source(source)?;
        let view = self.view(commitment)?;
        let mut items = self.base_items(&view)?;
        for c in candidates {
            let bytes = c.signed.signed_bytes.as_slice();
            let tx = Transaction::decode(bytes)?;
            if !tx.message.address_table_lookups.is_empty() {
                return Err(OicError::unsupported("address lookup tables are not resolved by this client yet"));
            }
            items.insert(signed_tx_key(c.candidate.candidate_id.as_str(), c.candidate.candidate_revision), Bytes(bytes.to_vec()));
            for signature in &tx.signatures {
                if let Some(obs) = self.observation(signature)? {
                    items.insert(tx_key(signature), Bytes(oic_canonical_encoding::canonical_bytes(&obs)?));
                }
            }
        }
        self.bundle(view, items)
    }

    fn head(&self) -> StateReference {
        self.state_reference(Commitment::Latest)
    }

    fn finalized(&self) -> StateReference {
        self.state_reference(Commitment::Finalized)
    }
}

impl SolanaRpcClient {
    fn check_source(&self, source: &EvidenceSourceId) -> OicResult<()> {
        if *source == self.cfg.source_id {
            Ok(())
        } else {
            Err(OicError::invalid_request(format!("evidence source {source} is not configured for this client")))
        }
    }

    /// `head`/`finalized` cannot return errors; an unreachable node reports
    /// slot 0 with an empty hash, which no fresh evidence check accepts.
    fn state_reference(&self, commitment: Commitment) -> StateReference {
        let c = Self::commitment_arg(commitment);
        match self.view(commitment) {
            Ok(view) => StateReference { height: view.slot, hash: Bytes(view.blockhash.to_vec()), commitment: c.to_string() },
            Err(_) => StateReference { height: 0, hash: Bytes(Vec::new()), commitment: c.to_string() },
        }
    }
}

impl BlockSource for SolanaRpcClient {
    fn profile(&self) -> ChainProfile {
        SolanaRpcClient::profile(self)
    }

    fn source_id(&self) -> EvidenceSourceId {
        self.cfg.source_id.clone()
    }

    fn now(&self) -> UnixSeconds {
        wall_clock()
    }

    fn head(&self) -> StateReference {
        // The scan head must sit at the tier the block reader serves: a
        // processed-tip head makes sync chase slots `getBlock(confirmed)`
        // cannot serve yet, which surfaces as a permanent "missing block".
        match self.view_at(COMMITMENT_CONFIRMED) {
            Ok(view) => StateReference {
                height: view.slot,
                hash: Bytes(view.blockhash.to_vec()),
                commitment: COMMITMENT_CONFIRMED.to_string(),
            },
            Err(_) => StateReference { height: 0, hash: Bytes(Vec::new()), commitment: COMMITMENT_CONFIRMED.to_string() },
        }
    }

    fn finalized(&self) -> StateReference {
        self.state_reference(Commitment::Finalized)
    }

    /// Discover lamport and classic-token deltas, separating fees and newly
    /// funded token-account rent from transfers — the simulator source's
    /// semantics applied to `getBlock` metadata.
    ///
    /// Requests transaction version 1: public clusters already carry v1
    /// transactions, and a lower limit makes the RPC refuse the whole block.
    /// The parser reads only fields every version has (account keys, loaded
    /// addresses, balances).
    fn block(&self, height: u64) -> OicResult<IndexedBlock> {
        self.block_scoped(height, None)
    }

    /// Blockhash only (`getBlock` with `transactionDetails: none`).
    fn block_hash(&self, height: u64) -> OicResult<Bytes> {
        let block = self.rpc.call_value(
            "getBlock",
            json!([height, { "transactionDetails": "none", "rewards": false, "commitment": COMMITMENT_CONFIRMED, "maxSupportedTransactionVersion": MAX_TX_VERSION }]),
        )?;
        if block.is_null() {
            return Err(OicError::stale_evidence("missing block; backfill required"));
        }
        Ok(Bytes(from_base58(block["blockhash"].as_str().unwrap_or_default())?.to_vec()))
    }
    /// Plain RPC has no historical balances: this answers only while the node
    /// still stands at the checkpoint's slot, and otherwise reports stale
    /// evidence so the caller re-anchors the checkpoint.
    fn balance(&self, state: &StateReference, address: &Bytes, asset: &AssetKind) -> OicResult<Amount> {
        let address: Pubkey = address
            .as_slice()
            .try_into()
            .map_err(|_| OicError::invalid_request("Solana address length"))?;
        let c = if state.commitment == COMMITMENT_FINALIZED { COMMITMENT_FINALIZED } else { COMMITMENT_PROCESSED };
        match asset {
            AssetKind::Native => {
                let v = self.rpc.call_value("getBalance", json!([to_base58(&address), { "commitment": c, "minContextSlot": state.height }]))?;
                let slot = v["context"]["slot"].as_u64().unwrap_or(0);
                if slot != state.height {
                    return Err(OicError::stale_evidence(format!(
                        "balance at slot {} is not queryable over RPC; the node answers at slot {slot}",
                        state.height
                    )));
                }
                Ok(Amount(v["value"].as_u64().unwrap_or(0) as u128))
            }
            AssetKind::SplToken { mint, .. } => {
                let v = self.rpc.call_value(
                    "getTokenAccountsByOwner",
                    json!([to_base58(&address), { "mint": to_base58(mint.as_slice()) }, { "encoding": "base64", "commitment": c, "minContextSlot": state.height }]),
                )?;
                let slot = v["context"]["slot"].as_u64().unwrap_or(0);
                if slot != state.height {
                    return Err(OicError::stale_evidence(format!(
                        "balance at slot {} is not queryable over RPC; the node answers at slot {slot}",
                        state.height
                    )));
                }
                let mut total: u128 = 0;
                for account in v["value"].as_array().unwrap_or(&Vec::new()) {
                    let data = account_data(&account["account"])?;
                    total = total
                        .checked_add(decode_spl_token_account(&data)?.amount as u128)
                        .ok_or_else(|| OicError::unverifiable("token balance overflows u128"))?;
                }
                Ok(Amount(total))
            }
            AssetKind::Erc20 { .. } => Err(OicError::unsupported("ERC-20 is not a Solana asset")),
        }
    }
}

fn wall_clock() -> UnixSeconds {
    UnixSeconds(SystemTime::now().duration_since(UNIX_EPOCH).expect("time went backwards").as_secs())
}

fn account_data(account: &Value) -> OicResult<Vec<u8>> {
    use base64::Engine as _;
    let encoded = account["data"][0]
        .as_str()
        .ok_or_else(|| OicError::stale_evidence("account data is not base64"))?;
    base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|_| OicError::stale_evidence("account data is not valid base64"))
}

fn u64_list(v: &Value, what: &str) -> OicResult<Vec<u64>> {
    v.as_array()
        .ok_or_else(|| OicError::stale_evidence(format!("{what} is not a list")))?
        .iter()
        .map(|x| x.as_u64().ok_or_else(|| OicError::stale_evidence(format!("{what} entry is not a u64"))))
        .collect()
}

fn pubkey_list(v: &Value, what: &str) -> OicResult<Vec<Pubkey>> {
    v.as_array()
        .ok_or_else(|| OicError::stale_evidence(format!("{what} is not a list")))?
        .iter()
        .map(|x| from_base58(x.as_str().unwrap_or_default()))
        .collect()
}

/// One decoded `preTokenBalances`/`postTokenBalances` entry.
struct TokenBalance {
    index: usize,
    mint: Pubkey,
    owner: Pubkey,
    amount: u64,
}

/// Account indexes of token accounts this transaction created.
fn created_token_accounts(meta: &Value) -> OicResult<Vec<usize>> {
    let pre = token_balances(&meta["preTokenBalances"])?;
    Ok(token_balances(&meta["postTokenBalances"])?
        .into_iter()
        .filter(|t| !pre.iter().any(|p| p.index == t.index))
        .map(|t| t.index)
        .collect())
}

fn token_balances(v: &Value) -> OicResult<Vec<TokenBalance>> {
    let Some(list) = v.as_array() else { return Ok(Vec::new()) };
    list.iter()
        .map(|t| {
            Ok(TokenBalance {
                index: t["accountIndex"]
                    .as_u64()
                    .ok_or_else(|| OicError::stale_evidence("token balance has no accountIndex"))? as usize,
                mint: from_base58(t["mint"].as_str().unwrap_or_default())?,
                owner: from_base58(t["owner"].as_str().unwrap_or_default())?,
                amount: t["uiTokenAmount"]["amount"]
                    .as_str()
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(|| OicError::stale_evidence("token balance amount is not a u64 string"))?,
            })
        })
        .collect()
}

/// Decode the classic SPL token account layout (165 bytes).
fn decode_spl_token_account(data: &[u8]) -> OicResult<TokenAccountEvidence> {
    if data.len() != TOKEN_ACCOUNT_LEN {
        return Err(OicError::stale_evidence(format!("an SPL token account has {TOKEN_ACCOUNT_LEN} bytes, got {}", data.len())));
    }
    let coption_pubkey = |offset: usize| -> Option<Bytes> {
        let tag = u32::from_le_bytes(data[offset..offset + 4].try_into().expect("4 bytes"));
        (tag == 1).then(|| Bytes(data[offset + 4..offset + 36].to_vec()))
    };
    Ok(TokenAccountEvidence {
        mint: Bytes(data[0..32].to_vec()),
        owner: Bytes(data[32..64].to_vec()),
        amount: u64::from_le_bytes(data[64..72].try_into().expect("8 bytes")),
        delegate: coption_pubkey(72),
        state: data[108],
        close_authority: coption_pubkey(129),
    })
}

/// Metaplex Token Metadata program, where most SPL mints keep their symbol.
const METADATA_PROGRAM: &str = "metaqbxxUerdq28cj1RbAWkYQm3ybzjb6a8bt518x1s";

impl SolanaRpcClient {
    /// Raw account at `confirmed`: owner program and data, `None` when absent.
    fn account(&self, key: &Pubkey) -> OicResult<Option<(Pubkey, Vec<u8>)>> {
        let v = self
            .rpc
            .call_value("getAccountInfo", json!([to_base58(key), { "encoding": "base64", "commitment": COMMITMENT_CONFIRMED }]))?;
        let value = &v["value"];
        if value.is_null() {
            return Ok(None);
        }
        let owner = from_base58(value["owner"].as_str().ok_or_else(|| OicError::stale_evidence("account has no owner"))?)?;
        Ok(Some((owner, account_data(value)?)))
    }

    /// The symbol in the mint's Metaplex metadata account, if it has one:
    /// key (1), update authority (32), mint (32), then Borsh `name` and
    /// `symbol` strings (u32 length + bytes).
    fn metaplex_symbol(&self, mint: &Pubkey) -> OicResult<Option<String>> {
        let program = from_base58(METADATA_PROGRAM)?;
        let (pda, _) = oic_adapter_solana::address::find_program_address(&[b"metadata", &program, mint], &program)?;
        let Some((owner, data)) = self.account(&pda)? else { return Ok(None) };
        if owner != program || data.len() < 65 || data[33..65] != mint[..] {
            return Ok(None);
        }
        let string_at = |at: usize| -> Option<(&[u8], usize)> {
            let len = u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?) as usize;
            Some((data.get(at + 4..at + 4 + len)?, at + 4 + len))
        };
        Ok(string_at(65).and_then(|(_, next)| string_at(next)).and_then(|(symbol, _)| crate::tokens::clean_symbol(symbol)))
    }
}

impl crate::tokens::TokenDirectory for SolanaRpcClient {
    fn token_network(&self) -> NetworkId {
        self.network_id.clone()
    }

    /// Reads the mint account itself (not a token account): an SPL Token
    /// mint is exactly 82 bytes; a Token-2022 mint is 82 bytes, or longer
    /// with account type 1 at byte 165. Token-2022 mints come back watch
    /// only.
    fn token_facts(&self, address: &str) -> OicResult<crate::tokens::TokenFacts> {
        let mint = from_base58(address.trim()).map_err(|_| OicError::invalid_request("a Solana mint address is 32 bytes of base58"))?;
        let (program, data) = self.account(&mint)?.ok_or_else(|| OicError::invalid_request(format!("no account at {} on this network", to_base58(&mint))))?;
        let is_mint = data.len() == MINT_LEN || (program == oic_adapter_solana::address::TOKEN_2022_PROGRAM_ID && data.len() > TOKEN_ACCOUNT_LEN && data[TOKEN_ACCOUNT_LEN] == 1);
        let (behavior, note) = if program == TOKEN_PROGRAM_ID {
            (AssetBehaviorProfile::Standard, None)
        } else if program == oic_adapter_solana::address::TOKEN_2022_PROGRAM_ID {
            (
                AssetBehaviorProfile::Nonstandard,
                Some("Token-2022 mint: extensions such as transfer hooks and transfer fees are not modelled, so it is watch only".to_string()),
            )
        } else {
            return Err(OicError::invalid_request("this account is not owned by the SPL Token or Token-2022 program"));
        };
        if !is_mint {
            return Err(OicError::invalid_request("this account is a token account, not a mint; paste the mint address"));
        }
        let parsed = MintData::unpack(&data[..MINT_LEN])?;
        if !parsed.is_initialized {
            return Err(OicError::invalid_request("this mint is not initialized"));
        }
        Ok(crate::tokens::TokenFacts {
            network_id: self.network_id.clone(),
            asset: AssetKind::SplToken { mint: Bytes(mint.to_vec()), token_program: Bytes(program.to_vec()) },
            decimals: parsed.decimals,
            symbol: self.metaplex_symbol(&mint)?,
            behavior,
            note,
        })
    }

    /// SOL in lamports, or the SPL amount in the owner's associated token
    /// account for the asset's program (zero when that account is absent).
    fn balance(&self, owner: &Bytes, asset: &AssetKind) -> OicResult<Amount> {
        let owner = oic_adapter_solana::address::to_pubkey(owner.as_slice(), "owner")?;
        match asset {
            AssetKind::Native => {
                let v = self.rpc.call_value("getBalance", json!([to_base58(&owner), { "commitment": COMMITMENT_CONFIRMED }]))?;
                Ok(Amount(u128::from(v["value"].as_u64().ok_or_else(|| OicError::stale_evidence("getBalance has no value"))?)))
            }
            AssetKind::SplToken { mint, token_program } => {
                let mint = oic_adapter_solana::address::to_pubkey(mint.as_slice(), "mint")?;
                let program = oic_adapter_solana::address::to_pubkey(token_program.as_slice(), "token program")?;
                let ata = oic_adapter_solana::address::associated_token_address(&owner, &mint, &program)?;
                let Some((holder, data)) = self.account(&ata)? else { return Ok(Amount::ZERO) };
                if holder != program || data.len() < 72 || data[0..32] != mint[..] || data[32..64] != owner[..] {
                    return Err(OicError::stale_evidence(format!("{} is not the owner's token account for this mint", to_base58(&ata))));
                }
                Ok(Amount(u128::from(u64::from_le_bytes(data[64..72].try_into().expect("8 bytes")))))
            }
            AssetKind::Erc20 { .. } => Err(OicError::scope("an ERC-20 asset is not on a Solana network")),
        }
    }
}

impl SolanaRpcClient {
    /// [`BlockSource::block`], counting token balance changes only of the
    /// token accounts in `token_accounts` (all of them when `None`). A
    /// source that monitors a wallet through chosen token accounts (such as
    /// its associated token accounts) passes them, so its effects cover the
    /// same accounts as its balance reads.
    ///
    /// Verify: `cargo test -p oic-service-local-stack --lib solana`.
    pub fn block_scoped(&self, height: u64, token_accounts: Option<&std::collections::BTreeSet<Pubkey>>) -> OicResult<IndexedBlock> {
        self.block_listing(height, token_accounts, &std::collections::BTreeSet::new())
    }

    /// [`Self::block_scoped`], refusing a block that lacks one of the
    /// `listed` transaction signatures: the endpoint answered with another
    /// block than the one it listed them in.
    pub fn block_listing(&self, height: u64, token_accounts: Option<&std::collections::BTreeSet<Pubkey>>, listed: &std::collections::BTreeSet<String>) -> OicResult<IndexedBlock> {
        let block = self.rpc.call_value(
            "getBlock",
            json!([height, { "encoding": "json", "transactionDetails": "full", "rewards": false, "commitment": COMMITMENT_CONFIRMED, "maxSupportedTransactionVersion": MAX_TX_VERSION }]),
        );
        let block = match block {
            Ok(v) if !v.is_null() => v,
            // A skipped or not-yet-available slot is backfillable history.
            Ok(_) => return Err(OicError::stale_evidence("missing block; backfill required")),
            // Any other node error keeps its reason (still StaleEvidence), so
            // a refusal such as an unsupported transaction version is visible
            // instead of looking like a skipped slot forever.
            Err(e) => return Err(e),
        };
        let blockhash = from_base58(block["blockhash"].as_str().unwrap_or_default())?;
        let parent = from_base58(block["previousBlockhash"].as_str().unwrap_or_default())?;
        let state = StateReference { height, hash: Bytes(blockhash.to_vec()), commitment: COMMITMENT_PROCESSED.to_string() };
        let mut effects = Vec::new();
        let txs = block["transactions"]
            .as_array()
            .ok_or_else(|| OicError::stale_evidence("block transactions is not a list"))?;
        if let Some(missing) = listed.iter().find(|sig| !txs.iter().any(|t| t["transaction"]["signatures"][0] == sig.as_str())) {
            return Err(OicError::stale_evidence(format!("the block served for slot {height} lacks listed transaction {missing}")));
        }
        for entry in txs {
            let meta = &entry["meta"];
            let message = &entry["transaction"]["message"];
            let signature = entry["transaction"]["signatures"][0]
                .as_str()
                .ok_or_else(|| OicError::stale_evidence("transaction has no signature"))?;
            let id = ChainTxId::unchecked(signature.to_string());
            let mut account_keys = pubkey_list(&message["accountKeys"], "accountKeys")?;
            for key in &["writable", "readonly"] {
                if let Some(loaded) = meta["loadedAddresses"][key].as_array() {
                    for a in loaded {
                        account_keys.push(from_base58(a.as_str().unwrap_or_default())?);
                    }
                }
            }
            let fee = meta["fee"].as_u64().ok_or_else(|| OicError::stale_evidence("transaction has no fee"))?;
            let pre = u64_list(&meta["preBalances"], "preBalances")?;
            let post = u64_list(&meta["postBalances"], "postBalances")?;
            if pre.len() != account_keys.len() || post.len() != account_keys.len() {
                return Err(OicError::stale_evidence("balance lists do not match the account keys"));
            }
            let pre_tokens = token_balances(&meta["preTokenBalances"])?;
            let post_tokens = token_balances(&meta["postTokenBalances"])?;
            // Every token-balance index is untrusted RPC data: it must name
            // one of this transaction's accounts.
            for t in pre_tokens.iter().chain(&post_tokens) {
                if t.index >= account_keys.len() {
                    return Err(OicError::stale_evidence("token balance names an account index outside the transaction"));
                }
            }
            if account_keys.is_empty() {
                return Err(OicError::stale_evidence("a transaction needs at least its fee payer account"));
            }
            let mut index = 0;
            let mut push = |address: Pubkey, asset, pre_amount: u128, post_amount: u128, mechanism, kind| {
                if pre_amount != post_amount {
                    effects.push(ChainEffect {
                        tx_id: id.clone(),
                        index,
                        address: Bytes(address.to_vec()),
                        counterparty: Bytes::default(),
                        direction: if pre_amount > post_amount { MovementDirection::Outbound } else { MovementDirection::Inbound },
                        asset,
                        amount: Amount(pre_amount.abs_diff(post_amount)),
                        mechanism,
                        kind,
                    });
                }
                index += 1;
            };
            let payer = account_keys[0];
            push(payer, AssetKind::Native, fee as u128, 0, DiscoveryMechanism::SolanaLamportDelta, EffectKind::Fee);
            // Attribute newly created token-account rent separately from fees.
            let created: Vec<usize> = post_tokens
                .iter()
                .filter(|t| !pre_tokens.iter().any(|p| p.index == t.index))
                .map(|t| t.index)
                .collect();
            let mut rent = 0u128;
            for i in &created {
                let amount = post[*i] as u128;
                rent = rent.checked_add(amount).ok_or_else(|| OicError::unverifiable("rent overflow"))?;
                push(
                    payer,
                    AssetKind::Native,
                    amount,
                    0,
                    DiscoveryMechanism::SolanaLamportDelta,
                    EffectKind::AccountFunding { account: Bytes(account_keys[*i].to_vec()) },
                );
            }
            for (i, account) in account_keys.iter().enumerate() {
                // Token-account rent is not the owner's spendable native holdings.
                if pre_tokens.iter().chain(&post_tokens).any(|t| t.index == i) {
                    continue;
                }
                let post_adjusted = post[i] as u128 + if i == 0 { fee as u128 + rent } else { 0 };
                push(*account, AssetKind::Native, pre[i] as u128, post_adjusted, DiscoveryMechanism::SolanaLamportDelta, EffectKind::Transfer);
            }
            // Accounts with a post balance first (as before), then accounts
            // the transaction closed: present before, absent after, so a
            // drain and close in one transaction still debits the owner.
            let closed = pre_tokens.iter().filter(|p| !post_tokens.iter().any(|t| t.index == p.index));
            let rows = post_tokens
                .iter()
                .map(|t| (t, pre_tokens.iter().find(|p| p.index == t.index).map_or(0, |p| p.amount), t.amount))
                .chain(closed.map(|p| (p, p.amount, 0)));
            for (t, pre_amount, post_amount) in rows {
                if token_accounts.is_some_and(|scope| !scope.contains(&account_keys[t.index])) {
                    continue;
                }
                push(
                    t.owner,
                    AssetKind::SplToken { mint: Bytes(t.mint.to_vec()), token_program: Bytes(TOKEN_PROGRAM_ID.to_vec()) },
                    pre_amount as u128,
                    post_amount as u128,
                    DiscoveryMechanism::SolanaTokenBalanceDelta,
                    EffectKind::Transfer,
                );
            }
        }
        Ok(IndexedBlock { state, parent_hash: Bytes(parent.to_vec()), effects, approvals: Vec::new() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read, Write};

    /// Connect to a fake node with a practice-chain genesis hash that answers
    /// `eth_chainId` with this HTTP status and body.
    fn connect(status: &'static str, chain_id_reply: Value) -> OicResult<SolanaRpcClient> {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let (mut line, mut length) = (String::new(), 0);
                while reader.read_line(&mut line).unwrap() > 2 {
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        length = v.trim().parse().unwrap();
                    }
                    line.clear();
                }
                let mut body = vec![0; length];
                reader.read_exact(&mut body).unwrap();
                let request: Value = serde_json::from_slice(&body).unwrap();
                let (status, reply) = match request["method"].as_str().unwrap() {
                    "getGenesisHash" => ("200 OK", json!({ "result": "48e8a6FHB3CANQetLYE83frAu5zUy12uBiE75bdq5tYo" })),
                    _ => (status, chain_id_reply.clone()),
                };
                let reply = reply.to_string();
                write!(stream, "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{reply}", reply.len()).unwrap();
            }
        });
        SolanaRpcClient::connect(SolanaRpcConfig::development(url))
    }

    /// Singularity release-0 is refused while mainnet is off, and a node that
    /// does not clearly say it has no EVM chain id is refused too.
    #[test]
    fn network_singularity_release_0_is_refused_while_mainnet_is_off() {
        let missing = json!({ "error": { "code": -32601, "message": "method is not available" } });
        assert!(connect("200 OK", json!({ "result": "0x454f" })).is_ok(), "the practice chain connects");
        assert!(connect("200 OK", missing.clone()).is_ok(), "a Solana cluster connects");
        assert!(connect("400 Bad Request", missing).is_ok(), "some gateways send the same answer as HTTP 400");

        let release_0 = connect("200 OK", json!({ "result": "0x181e" })).err().unwrap();
        assert_eq!(release_0.code, ErrorCode::InvalidRequest, "{}", release_0.detail);
        assert!(release_0.detail.contains("Singularity chain id 6174"), "{}", release_0.detail);
        for (status, reply) in [("503 Service Unavailable", json!({})), ("200 OK", json!({ "error": { "code": -32000, "message": "busy" } })), ("200 OK", json!({ "result": null }))] {
            assert_eq!(connect(status, reply).err().unwrap().code, ErrorCode::StaleEvidence, "{status}");
        }
    }
}
