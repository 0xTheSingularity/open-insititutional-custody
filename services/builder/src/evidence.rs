//! Evidence acquisition (RFC 0001 §1.1 "Evidence service", §12.3).
//!
//! The builder never performs I/O itself: chain state reaches it only
//! through an [`EvidenceSource`]. A source is asked for exactly the items the
//! pinned adapter consumes for one transfer:
//!
//! | Adapter | Asset | Items |
//! |---|---|---|
//! | EVM | native, ERC-20 | `chain_id`, `genesis_hash`, `base_fee`, `priority_fee`, `nonce:<sender>`, `code:<sender>`, `allowances:<sender>`, `gas_estimate` for the exact transfer call; ERC-20 adds `code:<contract>`, `code_bytes:<contract>`, the contract's proxy slots `storage:<contract>:<slot>` (`PROXY_SLOTS`) and `loupe:<contract>` (EIP-2535 loupe probe) |
//! | Bitcoin | native | `genesis_hash`, `fee_rate`, and `utxo:<txid>:<vout>` for every unspent output paying the wallet's `wpkh()` script |
//! | XRPL | native | `network_id`, `ledger`, `account:<sender>`, `account:<destination>` (from the validated ledger) |
//! | Solana | native, SPL | `genesis_hash`, `recent_blockhash`, `blockhash_last_valid_height`, `lamports_per_signature`, `rent_exempt_minimum:token_account` (and `cu_limit`/`cu_price` when the chain publishes them); SPL adds `token_account:<source ATA>`, `token_account:<destination ATA>` and `mint:<mint>`; v0 candidates add `alt:<table>` per lookup table |
//! | Cosmos | native denom | `chain_id`, `gas_limit`, `fee_amount`, `account:<bech32 wallet>` |
//! | Sui | native SUI | `chain_identifier`, `epoch`, `reference_gas_price`, `gas_budget`, `object:0x<id>` for every SUI coin the wallet owns (all become gas) |
//! | Aptos | native APT | `chain_id`, `ledger_timestamp`, `gas_unit_price`, `max_gas_amount`, `account:0x<wallet>` |
//!
//! A source never invents an item. An absent account (for example a
//! destination ATA that does not exist yet, or a source ATA that was never
//! created) is simply missing from the bundle, so the adapter decides what
//! that means and fails with its own error when the item is mandatory.

use oic_adapter_api::ChainProfile;
use oic_adapter_evm::address::Address;
use oic_adapter_solana::address::{associated_token_address, to_pubkey, Pubkey};
use oic_adapter_solana::message::Message;
use oic_chain_simulator::bitcoin::{BitcoinEvidenceQuery, BitcoinSimulator};
use oic_chain_simulator::evm::{EvmEvidenceQuery, EvmGasCall, EvmSimulator};
use oic_chain_simulator::aptos::{AptosEvidenceQuery, AptosSimulator};
use oic_chain_simulator::cosmos::{CosmosEvidenceQuery, CosmosSimulator};
use oic_chain_simulator::sui::{SuiEvidenceQuery, SuiSimulator};
use oic_chain_simulator::solana::{SolanaEvidenceQuery, SolanaSimulator};
use oic_chain_simulator::xrpl::{XrplEvidenceQuery, XrplSimulator};
use oic_domain_types::*;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// Which chain view the evidence is taken from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceCommitment {
    /// The newest state the source knows (EVM `latest`, Solana `processed`).
    Latest,
    /// The profile's finality commitment (EVM `finalized`, Solana `finalized`).
    Finalized,
}

/// One evidence request: everything a source needs to decide which items
/// the adapter will read for this transfer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
///
/// Every object must be on the source's network and `profile` must be the
/// source's own profile, or the source refuses with `ScopeMismatch` before
/// it reads the chain.
pub struct EvidenceRequest {
    /// The chain profile to read; must be the source's enrolled profile.
    pub profile: ChainProfile,
    /// The sending wallet.
    pub wallet: ChainWallet,
    /// The asset being transferred; selects the per-asset items.
    pub asset: Asset,
    /// The recipient; EVM uses it for the gas estimate, Solana SPL for the
    /// destination token account.
    pub destination: CounterpartyDestination,
    /// Which chain view to read.
    pub commitment: EvidenceCommitment,
    /// Amount of the transfer the evidence is for, in base units. EVM
    /// sources estimate gas for exactly this call (the adapter refuses an
    /// estimate for any other call); Solana sources ignore it.
    pub amount_base_units: Amount,
    /// Solana address lookup tables a (v0) candidate reads; empty for
    /// candidates the builder constructs (legacy messages) and always empty
    /// for EVM. See [`solana_lookup_tables`].
    pub lookup_tables: Vec<Bytes>,
    /// Native resources of the signed candidate a replacement spends again
    /// (RFC 0001 §9.4). Bitcoin sources include these inputs even when a
    /// mempool transaction (the stuck one) spends them, which an ordinary
    /// UTXO listing leaves out; a confirmed spend still leaves them out.
    /// Other sources ignore it. Empty for a first candidate.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub replaced: Vec<NativeResource>,
    /// The evidence is for a same-resource cancellation (RFC 0001 §12.2),
    /// not for the transfer: EVM sources estimate gas for the 0-value
    /// self-transfer, so a transfer that would now revert (a paused token,
    /// a blocked recipient) does not stop the cancellation being built.
    /// Other sources ignore it. Absent in older requests.
    #[serde(default)]
    pub cancellation: bool,
}

/// A chain-state provider. Implementations package state in the item
/// formats of the pinned adapters (see the module docs).
///
/// Implement it for a real RPC client, or use one of the simulator sources
/// in tests and the local stack. Wrap several providers in
/// [`CrossCheckedEvidence`] for production-style trust levels.
pub trait EvidenceSource: Send + Sync {
    /// Return the evidence bundle for `req`. Refuse requests outside the
    /// source's profile or network (`ScopeMismatch`), unsupported assets
    /// (`UnsupportedCapability`) and inputs that make no sense for the chain
    /// (`InvalidRequest`); never invent a missing item.
    fn evidence(&self, req: &EvidenceRequest) -> OicResult<EvidenceBundle>;
}

/// The request's objects must all describe the network the source serves,
/// and the requested profile must be exactly the source's enrolled profile.
fn check_request_scope(req: &EvidenceRequest, served: &ChainProfile) -> OicResult<()> {
    if req.profile.hash()? != served.hash()? {
        return Err(OicError::scope(format!(
            "requested chain profile {} is not the profile this evidence source serves ({})",
            req.profile.chain_profile_id, served.chain_profile_id
        )));
    }
    let net = &served.network_id;
    if &req.wallet.network_id != net || req.wallet.chain_profile_id != served.chain_profile_id {
        return Err(OicError::scope("wallet is enrolled on a different network or chain profile"));
    }
    if &req.asset.network_id != net {
        return Err(OicError::scope("asset is registered on a different network"));
    }
    if &req.destination.network_id != net {
        return Err(OicError::scope("destination is registered on a different network"));
    }
    Ok(())
}

fn evm_address(b: &Bytes, what: &str) -> OicResult<Address> {
    b.as_slice().try_into().map_err(|_| OicError::scope(format!("{what} must be a 20-byte EVM address")))
}

/// Evidence from the in-process EVM development simulator.
///
/// Wrap a shared simulator and pass it wherever an [`EvidenceSource`] is
/// expected. Refuses a request for another profile or network and a wallet,
/// destination or ERC-20 contract that is not a 20-byte address
/// (`ScopeMismatch`), lookup tables (`InvalidRequest`) and non-EVM assets
/// (`UnsupportedCapability`). Shown by
/// `tests/builder.rs::evidence_sources_refuse_foreign_requests_and_fetch_lookup_tables`.
#[derive(Clone)]
pub struct EvmSimulatorEvidence(pub Arc<EvmSimulator>);

impl EvidenceSource for EvmSimulatorEvidence {
    fn evidence(&self, req: &EvidenceRequest) -> OicResult<EvidenceBundle> {
        check_request_scope(req, &self.0.profile())?;
        if !req.lookup_tables.is_empty() {
            return Err(OicError::invalid_request("EVM evidence has no address lookup tables"));
        }
        let sender = evm_address(&req.wallet.address, "wallet address")?;
        let recipient = evm_address(&req.destination.address, "destination address")?;
        // The sender's own code hash shows whether it is delegated (EIP-7702).
        let mut q = match req.commitment {
            EvidenceCommitment::Latest => EvmEvidenceQuery::latest(),
            EvidenceCommitment::Finalized => EvmEvidenceQuery::finalized(),
        }
        .sender(sender)
        .contract(sender)
        .allowances(sender);
        match &req.asset.asset {
            AssetKind::Native => {}
            AssetKind::Erc20 { contract } => {
                let c = evm_address(contract, "ERC-20 contract")?;
                q = q.contract(c).proxy_slots(c);
            }
            other => return Err(OicError::unsupported(format!("asset kind {other:?} is not an EVM asset"))),
        }
        let gas = if req.cancellation {
            EvmGasCall { from: sender, to: sender, value: 0, data: vec![] }
        } else {
            let call = oic_adapter_evm::transfer_call(&req.asset.asset, &recipient, req.amount_base_units.0)?;
            EvmGasCall { from: sender, to: call.to, value: call.value, data: call.data }
        };
        self.0.evidence(&q.gas_call(gas))
    }
}

/// Evidence from the in-process Solana development simulator.
///
/// Reads `processed` for `Latest` and `finalized` for `Finalized`. SPL
/// requests add both associated token accounts and the mint; each requested
/// lookup table is fetched. Refuses a request for another profile or network
/// (`ScopeMismatch`), a malformed address and a non-Solana asset
/// (`UnsupportedCapability`). Shown by
/// `tests/builder.rs::evidence_sources_refuse_foreign_requests_and_fetch_lookup_tables`.
#[derive(Clone)]
pub struct SolanaSimulatorEvidence(pub Arc<SolanaSimulator>);

impl EvidenceSource for SolanaSimulatorEvidence {
    fn evidence(&self, req: &EvidenceRequest) -> OicResult<EvidenceBundle> {
        check_request_scope(req, &self.0.profile())?;
        let mut q = match req.commitment {
            EvidenceCommitment::Latest => SolanaEvidenceQuery::processed(),
            EvidenceCommitment::Finalized => SolanaEvidenceQuery::finalized(),
        };
        match &req.asset.asset {
            AssetKind::Native => {}
            AssetKind::SplToken { mint, token_program } => {
                let wallet: Pubkey = to_pubkey(req.wallet.address.as_slice(), "wallet address")?;
                let owner: Pubkey = to_pubkey(req.destination.address.as_slice(), "destination address")?;
                let mint: Pubkey = to_pubkey(mint.as_slice(), "asset mint")?;
                let program: Pubkey = to_pubkey(token_program.as_slice(), "asset token program")?;
                q = q
                    .token_account(associated_token_address(&wallet, &mint, &program)?)
                    .token_account(associated_token_address(&owner, &mint, &program)?)
                    .mint(mint);
            }
            other => return Err(OicError::unsupported(format!("asset kind {other:?} is not a Solana asset"))),
        }
        for t in &req.lookup_tables {
            q = q.lookup_table(to_pubkey(t.as_slice(), "lookup table address")?);
        }
        self.0.evidence(&q)
    }
}

/// Evidence from the in-process Bitcoin development simulator: every
/// unspent output of the wallet script, at the head (`Latest`) or the depth
/// finality view (`Finalized`). Refuses lookup tables and non-native assets.
///
/// Also refuses a request for another profile or network (`ScopeMismatch`).
/// Shown by `tests/bitcoin_xrpl.rs`.
#[derive(Clone)]
pub struct BitcoinSimulatorEvidence(pub Arc<BitcoinSimulator>);

impl EvidenceSource for BitcoinSimulatorEvidence {
    fn evidence(&self, req: &EvidenceRequest) -> OicResult<EvidenceBundle> {
        check_request_scope(req, &self.0.profile())?;
        if !req.lookup_tables.is_empty() {
            return Err(OicError::invalid_request("Bitcoin evidence has no address lookup tables"));
        }
        if req.asset.asset != AssetKind::Native {
            return Err(OicError::unsupported(format!("asset kind {:?} is not native BTC", req.asset.asset)));
        }
        let q = match req.commitment {
            EvidenceCommitment::Latest => BitcoinEvidenceQuery::latest(),
            EvidenceCommitment::Finalized => BitcoinEvidenceQuery::finality(),
        };
        self.0.evidence(&q.script(req.wallet.address.as_slice()))
    }
}

/// Evidence from the in-process XRPL development simulator: the sender's
/// and destination's account roots. Account items always come from the
/// validated ledger; `commitment` only chooses the bundle's anchor.
/// Refuses lookup tables, non-native assets and a destination that is not
/// an AccountID (+ tag).
///
/// Also refuses a request for another profile or network (`ScopeMismatch`).
/// Shown by `tests/bitcoin_xrpl.rs`.
#[derive(Clone)]
pub struct XrplSimulatorEvidence(pub Arc<XrplSimulator>);

impl EvidenceSource for XrplSimulatorEvidence {
    fn evidence(&self, req: &EvidenceRequest) -> OicResult<EvidenceBundle> {
        check_request_scope(req, &self.0.profile())?;
        if !req.lookup_tables.is_empty() {
            return Err(OicError::invalid_request("XRPL evidence has no address lookup tables"));
        }
        if req.asset.asset != AssetKind::Native {
            return Err(OicError::unsupported(format!("asset kind {:?} is not native XRP", req.asset.asset)));
        }
        let sender: [u8; 20] = req.wallet.address.as_slice().try_into().map_err(|_| OicError::scope("wallet address must be a 20-byte XRPL AccountID"))?;
        let (dest, _) = oic_adapter_xrpl::address::split_destination(req.destination.address.as_slice())?;
        let q = match req.commitment {
            EvidenceCommitment::Latest => XrplEvidenceQuery::current(),
            EvidenceCommitment::Finalized => XrplEvidenceQuery::validated(),
        };
        self.0.evidence(&q.account(sender).account(dest))
    }
}

/// Refusals shared by the native-asset-only simulators (Cosmos, Sui, Aptos):
/// no lookup tables, only the native asset, and a wallet address of `len` bytes.
fn native_only<const N: usize>(req: &EvidenceRequest, chain: &str) -> OicResult<[u8; N]> {
    if !req.lookup_tables.is_empty() {
        return Err(OicError::invalid_request(format!("{chain} evidence has no address lookup tables")));
    }
    if req.asset.asset != AssetKind::Native {
        return Err(OicError::unsupported(format!("asset kind {:?} is not supported on {chain}; only the native asset is", req.asset.asset)));
    }
    req.wallet.address.as_slice().try_into().map_err(|_| OicError::scope(format!("wallet address must be a {N}-byte {chain} address")))
}

/// Evidence from the in-process Cosmos development simulator: the always-present
/// items plus the wallet's `account:` item (absent until it is first funded,
/// which the adapter refuses with `StaleEvidence`).
///
/// Wrap a shared simulator and pass it wherever an [`EvidenceSource`] is
/// expected. Refuses (before reading the chain) a request for another
/// profile or network (`ScopeMismatch`), lookup tables (`InvalidRequest`),
/// a non-native asset (`UnsupportedCapability`) and a wallet address that is
/// not 20 bytes (`ScopeMismatch`). Shown by
/// `services/builder/tests/cosmos_move.rs`.
#[derive(Clone)]
pub struct CosmosSimulatorEvidence(pub Arc<CosmosSimulator>);

impl EvidenceSource for CosmosSimulatorEvidence {
    fn evidence(&self, req: &EvidenceRequest) -> OicResult<EvidenceBundle> {
        check_request_scope(req, &self.0.profile())?;
        let wallet = native_only::<20>(req, "Cosmos")?;
        let q = match req.commitment {
            EvidenceCommitment::Latest => CosmosEvidenceQuery::latest(),
            EvidenceCommitment::Finalized => CosmosEvidenceQuery::finalized(),
        };
        self.0.evidence(&q.account(wallet))
    }
}

/// Evidence from the in-process Sui development simulator: the always-present
/// items plus an `object:` item for every SUI coin the wallet owns, which the
/// adapter spends as gas.
///
/// Same use and refusals as [`CosmosSimulatorEvidence`], with a 32-byte
/// wallet address. Shown by `services/builder/tests/cosmos_move.rs`.
#[derive(Clone)]
pub struct SuiSimulatorEvidence(pub Arc<SuiSimulator>);

impl EvidenceSource for SuiSimulatorEvidence {
    fn evidence(&self, req: &EvidenceRequest) -> OicResult<EvidenceBundle> {
        check_request_scope(req, &self.0.profile())?;
        let wallet = native_only::<32>(req, "Sui")?;
        let q = match req.commitment {
            EvidenceCommitment::Latest => SuiEvidenceQuery::latest(),
            EvidenceCommitment::Finalized => SuiEvidenceQuery::finalized(),
        };
        self.0.evidence(&q.owner(wallet))
    }
}

/// Evidence from the in-process Aptos development simulator: the
/// always-present items plus the wallet's `account:` item (sequence number
/// and authentication key).
///
/// Same use and refusals as [`CosmosSimulatorEvidence`], with a 32-byte
/// wallet address. Shown by `services/builder/tests/cosmos_move.rs`.
#[derive(Clone)]
pub struct AptosSimulatorEvidence(pub Arc<AptosSimulator>);

impl EvidenceSource for AptosSimulatorEvidence {
    fn evidence(&self, req: &EvidenceRequest) -> OicResult<EvidenceBundle> {
        check_request_scope(req, &self.0.profile())?;
        let wallet = native_only::<32>(req, "Aptos")?;
        let q = match req.commitment {
            EvidenceCommitment::Latest => AptosEvidenceQuery::latest(),
            EvidenceCommitment::Finalized => AptosEvidenceQuery::finalized(),
        };
        self.0.evidence(&q.account(wallet))
    }
}

/// Address lookup tables a Solana candidate's message reads (empty for
/// legacy messages), in message order, for [`EvidenceRequest::lookup_tables`]
/// when re-acquiring evidence to verify an existing candidate.
pub fn solana_lookup_tables(candidate: &Candidate) -> OicResult<Vec<Bytes>> {
    if candidate.adapter_id.as_str() != oic_adapter_solana::ADAPTER_ID {
        return Err(OicError::unsupported(format!("candidate adapter {} is not the Solana adapter", candidate.adapter_id)));
    }
    let msg = Message::decode(candidate.native_unsigned_bytes.as_slice())?;
    Ok(msg.address_table_lookups.iter().map(|l| Bytes(l.account_key.to_vec())).collect())
}

/// One provider behind a [`CrossCheckedEvidence`] source.
#[derive(Clone)]
pub struct EvidenceProvider {
    /// The operator / failure domain (for example the RPC company). Two
    /// endpoints of one provider share one failure domain (RFC 0001 §12.3)
    /// and count once.
    pub provider: String,
    /// The source this provider answers through.
    pub source: Arc<dyn EvidenceSource>,
}

/// An [`EvidenceSource`] that asks several independent providers and returns
/// evidence only when they agree, with a trust level derived from the
/// request profile's enrollment of the sources that attested it, rather
/// than declared by any provider (RFC 0001 §12.3).
///
/// How to use: wrap at least two providers whose sources the profile
/// enrolls in distinct failure domains (`ChainProfile::evidence_sources`),
/// each attesting its bundles (`oic_adapter_api::EvidenceSigner`), and hand
/// the result to the builder (or the API catalog) wherever a single source
/// went before:
///
/// ```ignore
/// let checked = CrossCheckedEvidence::new(vec![
///     EvidenceProvider { provider: "provider-a".into(), source: a },
///     EvidenceProvider { provider: "provider-b".into(), source: b },
/// ])?;
/// let bundle = checked.evidence(&request)?;
/// assert_eq!(bundle.trust_level, EvidenceTrustLevel::TrustedProviderCrossChecked);
/// ```
///
/// `evidence` queries every provider. All bundles must name the same chain
/// profile, network, state (height, hash, commitment), verifier version,
/// and items; the result carries every provider's attestations, their
/// source ids, and the oldest `observed_at`. Its trust level is
/// `ValidatingNode` when every attesting source is enrolled as a validating
/// node, otherwise `TrustedProviderCrossChecked`, which needs attesting
/// sources in at least two enrolled failure domains.
///
/// Refusals: [`CrossCheckedEvidence::new`] returns `InvalidRequest` for fewer
/// than two distinct providers. `evidence` returns `UnverifiableTransaction`
/// when providers disagree (do not build; retry, and investigate a provider
/// that keeps disagreeing), when a provider reports `DevelopmentSimulator`
/// or unattested evidence, when one source attests differently through two
/// providers, or when the attesting sources span one failure domain; it
/// passes through attestation errors
/// (`oic_adapter_api::verify_evidence_attestations`) and any provider error.
/// Tests: `cross_checked_evidence_*` in `tests/builder.rs`.
pub struct CrossCheckedEvidence {
    providers: Vec<EvidenceProvider>,
}

impl CrossCheckedEvidence {
    /// Combine `providers`; refuses with `InvalidRequest` unless at least two
    /// distinct `provider` names are present.
    pub fn new(providers: Vec<EvidenceProvider>) -> OicResult<Self> {
        let distinct: std::collections::BTreeSet<&str> = providers.iter().map(|p| p.provider.as_str()).collect();
        if distinct.len() < 2 {
            return Err(OicError::invalid_request("cross-checked evidence needs at least two distinct providers"));
        }
        Ok(CrossCheckedEvidence { providers })
    }
}

impl EvidenceSource for CrossCheckedEvidence {
    fn evidence(&self, req: &EvidenceRequest) -> OicResult<EvidenceBundle> {
        let mut bundles = Vec::with_capacity(self.providers.len());
        for p in &self.providers {
            let b = p.source.evidence(req)?;
            if b.trust_level == EvidenceTrustLevel::DevelopmentSimulator {
                return Err(OicError::unverifiable(format!("provider {} returned development-simulator evidence", p.provider)));
            }
            if b.attestations.is_empty() {
                return Err(OicError::unverifiable(format!("provider {} returned evidence no enrolled source attested", p.provider)));
            }
            bundles.push((p.provider.as_str(), b));
        }
        let (first_provider, first) = &bundles[0];
        let mut out = first.clone();
        out.attestations.clear();
        for (provider, b) in &bundles {
            let same = b.chain_profile_id == first.chain_profile_id
                && b.network_id == first.network_id
                && b.state == first.state
                && b.verifier_version == first.verifier_version
                && b.items == first.items;
            if !same {
                return Err(OicError::unverifiable(format!(
                    "evidence providers {first_provider} and {provider} disagree (state {} vs {}); nothing is built from conflicting sources",
                    first.state.height, b.state.height
                )));
            }
            out.observed_at = out.observed_at.min(b.observed_at);
            out.max_staleness_seconds = out.max_staleness_seconds.min(b.max_staleness_seconds);
            for a in &b.attestations {
                match out.attestations.iter().find(|x| x.source_id == a.source_id) {
                    Some(x) if x != a => {
                        return Err(OicError::unverifiable(format!("source {} attests differently through provider {provider}", a.source_id)));
                    }
                    Some(_) => {}
                    None => out.attestations.push(a.clone()),
                }
            }
        }
        out.sources = out.attestations.iter().map(|a| a.source_id.clone()).collect();
        let attested = oic_adapter_api::verify_evidence_attestations(&req.profile, &out)?;
        out.trust_level = if attested.sources.values().all(|(kind, _)| *kind == EvidenceSourceKind::ValidatingNode) {
            EvidenceTrustLevel::ValidatingNode
        } else if attested.failure_domains() >= 2 {
            EvidenceTrustLevel::TrustedProviderCrossChecked
        } else {
            return Err(OicError::unverifiable("the attesting sources span one enrolled failure domain; that is not a cross-check"));
        };
        Ok(out)
    }
}
