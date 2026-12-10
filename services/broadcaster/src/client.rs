//! Chain clients: the broadcast target and the evidence sources of one network.
//!
//! A client names one or more [`EvidenceSourceId`]s. The broadcaster fetches
//! the same evidence from every source and cross-checks the adapter's
//! observations; disagreement is a `Conflict` that quarantines the family
//! (RFC 0001 §12.3, A30). Two endpoints of one provider may share a failure
//! domain; the source list is a declaration, not a proof of independence.
//!
//! How to use it: implement [`ChainClient`] for a real network, or use the
//! simulator clients (`new` for one honest source, `with_sources` to read
//! several named sources from one simulator, including lying ones) in tests
//! and the local stack. Pass the client to `Broadcaster::register_network`.

use oic_adapter_api::SignedTransaction;
use oic_adapter_bitcoin::psbt::Psbt;
use oic_adapter_evm::recover_address;
use oic_adapter_evm::tx::{tx_hash, EvmTx};
use oic_adapter_solana::message::Transaction as SolanaTransaction;
use oic_adapter_xrpl::codec::{tx_hash as xrpl_tx_hash, Payment};
use oic_chain_simulator::bitcoin::{BitcoinEvidenceQuery, BitcoinSimulator, SOURCE_ID as BITCOIN_SOURCE_ID};
use oic_chain_simulator::aptos::{self, AptosEvidenceQuery, AptosSimulator, SOURCE_ID as APTOS_SOURCE_ID};
use oic_chain_simulator::cosmos::{self, CosmosEvidenceQuery, CosmosSimulator, SOURCE_ID as COSMOS_SOURCE_ID};
use oic_chain_simulator::evm::{EvmEvidenceQuery, EvmSimulator, SOURCE_ID as EVM_SOURCE_ID};
use oic_chain_simulator::sui::{self, SuiEvidenceQuery, SuiSimulator, SOURCE_ID as SUI_SOURCE_ID};
use oic_chain_simulator::solana::{SolanaEvidenceQuery, SolanaSimulator, SOURCE_ID as SOLANA_SOURCE_ID};
use oic_chain_simulator::xrpl::{XrplEvidenceQuery, XrplSimulator, SOURCE_ID as XRPL_SOURCE_ID};
use oic_domain_types::*;
use std::sync::Arc;

/// Which view of the chain an evidence bundle is anchored at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Commitment {
    /// Head / processed view.
    Latest,
    /// The profile's finality view; only this may produce `Finalized`.
    Finalized,
}

/// A candidate that may have produced a signature, with its signed bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PossiblyIssued {
    /// The candidate the signature would be for.
    pub candidate: Candidate,
    /// Its signed native bytes, exactly as they may exist on the network.
    pub signed: SignedTransaction,
}

/// Broadcast target and evidence provider for one network.
///
/// Every evidence method takes one of [`Self::sources`] and must refuse any
/// other with `InvalidRequest`.
pub trait ChainClient: Send + Sync {
    /// The network this client serves; must match the registered profile.
    fn network_id(&self) -> NetworkId;
    /// Evidence sources this client can query; never empty.
    fn sources(&self) -> Vec<EvidenceSourceId>;
    /// Hand signed bytes to the network. `Ok` is an acknowledgement, not inclusion (I10).
    fn submit(&self, signed: &SignedTransaction) -> OicResult<ChainTxId>;
    /// Evidence about one transaction id from one source.
    fn evidence_for_tx(&self, source: &EvidenceSourceId, tx_id: &ChainTxId, commitment: Commitment) -> OicResult<EvidenceBundle>;
    /// Evidence for `ChainAdapter::prove_invalidation` over possibly issued candidates.
    fn evidence_for_candidates(&self, source: &EvidenceSourceId, candidates: &[PossiblyIssued], commitment: Commitment) -> OicResult<EvidenceBundle>;
    /// The newest block or ledger the client knows.
    fn head(&self) -> StateReference;
    /// The newest state at the profile's finality commitment.
    fn finalized(&self) -> StateReference;
    /// Called before each poll of a transaction the submission store last
    /// saw included at `state`, also after a restart, so a client whose
    /// "not found" must cover that inclusion (XRPL) can prove it rather
    /// than report a reorg. Default: nothing.
    ///
    /// Verify: `cargo test -p oic-service-broadcaster --test bitcoin_xrpl xrpl_restart`
    fn note_inclusion(&self, _tx_id: &ChainTxId, _state: &StateReference) {}
}

fn check_source(sources: &[EvidenceSourceId], source: &EvidenceSourceId) -> OicResult<()> {
    if sources.contains(source) {
        Ok(())
    } else {
        Err(OicError::invalid_request(format!("evidence source {source} is not configured for this client")))
    }
}

fn non_empty(sources: Vec<EvidenceSourceId>) -> OicResult<Vec<EvidenceSourceId>> {
    if sources.is_empty() {
        return Err(OicError::invalid_request("a chain client needs at least one evidence source"));
    }
    Ok(sources)
}

/// Client for the development EVM simulator.
pub struct EvmSimulatorClient {
    sim: Arc<EvmSimulator>,
    sources: Vec<EvidenceSourceId>,
}

impl EvmSimulatorClient {
    /// Single honest source.
    pub fn new(sim: Arc<EvmSimulator>) -> Self {
        EvmSimulatorClient { sim, sources: vec![EvidenceSourceId::unchecked(EVM_SOURCE_ID)] }
    }

    /// Cross-checked sources (each read through `evidence_from`);
    /// `InvalidRequest` when `sources` is empty.
    pub fn with_sources(sim: Arc<EvmSimulator>, sources: Vec<EvidenceSourceId>) -> OicResult<Self> {
        Ok(EvmSimulatorClient { sim, sources: non_empty(sources)? })
    }

    fn query(commitment: Commitment) -> EvmEvidenceQuery {
        match commitment {
            Commitment::Latest => EvmEvidenceQuery::latest(),
            Commitment::Finalized => EvmEvidenceQuery::finalized(),
        }
    }
}

impl ChainClient for EvmSimulatorClient {
    fn network_id(&self) -> NetworkId {
        self.sim.profile().network_id
    }
    fn sources(&self) -> Vec<EvidenceSourceId> {
        self.sources.clone()
    }
    fn submit(&self, signed: &SignedTransaction) -> OicResult<ChainTxId> {
        self.sim.submit(signed.signed_bytes.as_slice())
    }
    fn evidence_for_tx(&self, source: &EvidenceSourceId, tx_id: &ChainTxId, commitment: Commitment) -> OicResult<EvidenceBundle> {
        check_source(&self.sources, source)?;
        self.sim.evidence_from(source, &Self::query(commitment).tx_id(tx_id)?)
    }
    fn evidence_for_candidates(&self, source: &EvidenceSourceId, candidates: &[PossiblyIssued], commitment: Commitment) -> OicResult<EvidenceBundle> {
        check_source(&self.sources, source)?;
        let mut q = Self::query(commitment);
        for c in candidates {
            let bytes = c.signed.signed_bytes.as_slice();
            let (tx, sig) = EvmTx::decode_signed(bytes)?;
            let sender = recover_address(&tx.signing_digest(), &sig)?;
            q = q.sender(sender).tx(tx_hash(bytes)).signed(c.candidate.candidate_id.as_str(), c.candidate.candidate_revision, bytes.to_vec());
        }
        self.sim.evidence_from(source, &q)
    }
    fn head(&self) -> StateReference {
        self.sim.head()
    }
    fn finalized(&self) -> StateReference {
        self.sim.finalized()
    }
}

/// Client for the development Solana simulator.
pub struct SolanaSimulatorClient {
    sim: Arc<SolanaSimulator>,
    sources: Vec<EvidenceSourceId>,
}

impl SolanaSimulatorClient {
    /// Single honest source.
    pub fn new(sim: Arc<SolanaSimulator>) -> Self {
        SolanaSimulatorClient { sim, sources: vec![EvidenceSourceId::unchecked(SOLANA_SOURCE_ID)] }
    }

    /// Cross-checked sources (each read through `evidence_from`);
    /// `InvalidRequest` when `sources` is empty.
    pub fn with_sources(sim: Arc<SolanaSimulator>, sources: Vec<EvidenceSourceId>) -> OicResult<Self> {
        Ok(SolanaSimulatorClient { sim, sources: non_empty(sources)? })
    }

    fn query(commitment: Commitment) -> SolanaEvidenceQuery {
        match commitment {
            Commitment::Latest => SolanaEvidenceQuery::processed(),
            Commitment::Finalized => SolanaEvidenceQuery::finalized(),
        }
    }
}

impl ChainClient for SolanaSimulatorClient {
    fn network_id(&self) -> NetworkId {
        self.sim.profile().network_id
    }
    fn sources(&self) -> Vec<EvidenceSourceId> {
        self.sources.clone()
    }
    fn submit(&self, signed: &SignedTransaction) -> OicResult<ChainTxId> {
        self.sim.submit(signed.signed_bytes.as_slice())
    }
    fn evidence_for_tx(&self, source: &EvidenceSourceId, tx_id: &ChainTxId, commitment: Commitment) -> OicResult<EvidenceBundle> {
        check_source(&self.sources, source)?;
        self.sim.evidence_from(source, &Self::query(commitment).tx_id(tx_id)?)
    }
    fn evidence_for_candidates(&self, source: &EvidenceSourceId, candidates: &[PossiblyIssued], commitment: Commitment) -> OicResult<EvidenceBundle> {
        check_source(&self.sources, source)?;
        let mut q = Self::query(commitment);
        for c in candidates {
            let bytes = c.signed.signed_bytes.as_slice();
            let tx = SolanaTransaction::decode(bytes)?;
            for sig in &tx.signatures {
                q = q.signature(*sig);
            }
            q = q.blockhash(tx.message.recent_blockhash).signed(c.candidate.candidate_id.as_str(), c.candidate.candidate_revision, bytes.to_vec());
        }
        self.sim.evidence_from(source, &q)
    }
    fn head(&self) -> StateReference {
        self.sim.head()
    }
    fn finalized(&self) -> StateReference {
        self.sim.finalized()
    }
}

/// Client for the development Bitcoin simulator.
///
/// `Commitment::Latest` reads the head; `Commitment::Finalized` reads the
/// depth finality view. `evidence_for_candidates` asks for each candidate's
/// `tx:<txid>` (a SegWit txid is fixed before signing) and `spent:` for
/// every input, which is what `prove_invalidation` needs. Construct with
/// [`BitcoinSimulatorClient::new`] (one honest source) or
/// [`BitcoinSimulatorClient::with_sources`] (cross-checked, refuses an
/// empty list); `services/broadcaster/tests/bitcoin_xrpl.rs` shows both.
pub struct BitcoinSimulatorClient {
    sim: Arc<BitcoinSimulator>,
    sources: Vec<EvidenceSourceId>,
}

impl BitcoinSimulatorClient {
    /// One honest source, the simulator's own `SOURCE_ID`.
    pub fn new(sim: Arc<BitcoinSimulator>) -> Self {
        BitcoinSimulatorClient { sim, sources: vec![EvidenceSourceId::unchecked(BITCOIN_SOURCE_ID)] }
    }

    /// Cross-checked named sources (each read through `evidence_from`);
    /// an empty list fails with `InvalidRequest`.
    pub fn with_sources(sim: Arc<BitcoinSimulator>, sources: Vec<EvidenceSourceId>) -> OicResult<Self> {
        Ok(BitcoinSimulatorClient { sim, sources: non_empty(sources)? })
    }

    fn query(commitment: Commitment) -> BitcoinEvidenceQuery {
        match commitment {
            Commitment::Latest => BitcoinEvidenceQuery::latest(),
            Commitment::Finalized => BitcoinEvidenceQuery::finality(),
        }
    }
}

impl ChainClient for BitcoinSimulatorClient {
    fn network_id(&self) -> NetworkId {
        self.sim.profile().network_id
    }
    fn sources(&self) -> Vec<EvidenceSourceId> {
        self.sources.clone()
    }
    fn submit(&self, signed: &SignedTransaction) -> OicResult<ChainTxId> {
        self.sim.submit(signed.signed_bytes.as_slice())
    }
    fn evidence_for_tx(&self, source: &EvidenceSourceId, tx_id: &ChainTxId, commitment: Commitment) -> OicResult<EvidenceBundle> {
        check_source(&self.sources, source)?;
        self.sim.evidence_from(source, &Self::query(commitment).tx_id(tx_id)?)
    }
    fn evidence_for_candidates(&self, source: &EvidenceSourceId, candidates: &[PossiblyIssued], commitment: Commitment) -> OicResult<EvidenceBundle> {
        check_source(&self.sources, source)?;
        let mut q = Self::query(commitment);
        for c in candidates {
            let tx = Psbt::decode_canonical(c.candidate.native_unsigned_bytes.as_slice())?.tx;
            q = q.tx(tx.txid());
            for i in &tx.inputs {
                q = q.outpoint(i.prevout);
            }
        }
        self.sim.evidence_from(source, &q)
    }
    fn head(&self) -> StateReference {
        self.sim.head()
    }
    fn finalized(&self) -> StateReference {
        self.sim.finalized()
    }
}

/// Client for the development XRPL simulator.
///
/// `Commitment::Latest` reads the last closed ledger; `Commitment::Finalized`
/// reads the latest validated ledger. `evidence_for_candidates` asks for each
/// signed transaction's `tx:<HASH>` and its sender's `account:` item, which
/// is what `prove_invalidation` needs. Construct like
/// [`BitcoinSimulatorClient`].
pub struct XrplSimulatorClient {
    sim: Arc<XrplSimulator>,
    sources: Vec<EvidenceSourceId>,
}

impl XrplSimulatorClient {
    /// One honest source, the simulator's own `SOURCE_ID`.
    pub fn new(sim: Arc<XrplSimulator>) -> Self {
        XrplSimulatorClient { sim, sources: vec![EvidenceSourceId::unchecked(XRPL_SOURCE_ID)] }
    }

    /// Cross-checked named sources (each read through `evidence_from`);
    /// an empty list fails with `InvalidRequest`.
    pub fn with_sources(sim: Arc<XrplSimulator>, sources: Vec<EvidenceSourceId>) -> OicResult<Self> {
        Ok(XrplSimulatorClient { sim, sources: non_empty(sources)? })
    }

    fn query(commitment: Commitment) -> XrplEvidenceQuery {
        match commitment {
            Commitment::Latest => XrplEvidenceQuery::current(),
            Commitment::Finalized => XrplEvidenceQuery::validated(),
        }
    }
}

impl ChainClient for XrplSimulatorClient {
    fn network_id(&self) -> NetworkId {
        self.sim.profile().network_id
    }
    fn sources(&self) -> Vec<EvidenceSourceId> {
        self.sources.clone()
    }
    fn submit(&self, signed: &SignedTransaction) -> OicResult<ChainTxId> {
        self.sim.submit(signed.signed_bytes.as_slice())
    }
    fn evidence_for_tx(&self, source: &EvidenceSourceId, tx_id: &ChainTxId, commitment: Commitment) -> OicResult<EvidenceBundle> {
        check_source(&self.sources, source)?;
        self.sim.evidence_from(source, &Self::query(commitment).tx_id(tx_id)?)
    }
    fn evidence_for_candidates(&self, source: &EvidenceSourceId, candidates: &[PossiblyIssued], commitment: Commitment) -> OicResult<EvidenceBundle> {
        check_source(&self.sources, source)?;
        let mut q = Self::query(commitment);
        for c in candidates {
            let p = Payment::decode(c.signed.signed_bytes.as_slice())?;
            q = q.account(p.account).tx(xrpl_tx_hash(c.signed.signed_bytes.as_slice()));
        }
        self.sim.evidence_from(source, &q)
    }
    fn head(&self) -> StateReference {
        self.sim.head()
    }
    fn finalized(&self) -> StateReference {
        self.sim.finalized()
    }
}
/// Generates a client for a development simulator whose transactions are
/// identified from their signed bytes alone. `$extend` adds, for one
/// possibly issued candidate, the items its adapter's `prove_invalidation`
/// reads to the query.
macro_rules! simulator_client {
    ($(#[$doc:meta])* $client:ident, $sim:ty, $query:ty, $source:expr, $latest:ident, $extend:expr) => {
        $(#[$doc])*
        pub struct $client {
            sim: Arc<$sim>,
            sources: Vec<EvidenceSourceId>,
        }

        impl $client {
            /// A client reading only the simulator's honest source.
            pub fn new(sim: Arc<$sim>) -> Self {
                $client { sim, sources: vec![EvidenceSourceId::unchecked($source)] }
            }

            /// A client cross-checking `sources` (each read through
            /// `evidence_from`); `InvalidRequest` when `sources` is empty.
            pub fn with_sources(sim: Arc<$sim>, sources: Vec<EvidenceSourceId>) -> OicResult<Self> {
                Ok($client { sim, sources: non_empty(sources)? })
            }

            fn query(commitment: Commitment) -> $query {
                match commitment {
                    Commitment::Latest => <$query>::$latest(),
                    Commitment::Finalized => <$query>::finalized(),
                }
            }
        }

        impl ChainClient for $client {
            fn network_id(&self) -> NetworkId {
                self.sim.profile().network_id
            }
            fn sources(&self) -> Vec<EvidenceSourceId> {
                self.sources.clone()
            }
            fn submit(&self, signed: &SignedTransaction) -> OicResult<ChainTxId> {
                self.sim.submit(signed.signed_bytes.as_slice())
            }
            fn evidence_for_tx(&self, source: &EvidenceSourceId, tx_id: &ChainTxId, commitment: Commitment) -> OicResult<EvidenceBundle> {
                check_source(&self.sources, source)?;
                self.sim.evidence_from(source, &Self::query(commitment).tx_id(tx_id)?)
            }
            fn evidence_for_candidates(&self, source: &EvidenceSourceId, candidates: &[PossiblyIssued], commitment: Commitment) -> OicResult<EvidenceBundle> {
                check_source(&self.sources, source)?;
                let extend: fn($query, &[u8]) -> OicResult<$query> = $extend;
                let mut q = Self::query(commitment);
                for c in candidates {
                    let bytes = c.signed.signed_bytes.as_slice();
                    q = extend(q, bytes)?.signed(c.candidate.candidate_id.as_str(), c.candidate.candidate_revision, bytes.to_vec());
                }
                self.sim.evidence_from(source, &q)
            }
            fn head(&self) -> StateReference {
                self.sim.head()
            }
            fn finalized(&self) -> StateReference {
                self.sim.finalized()
            }
        }
    };
}

simulator_client!(
    /// Client for the development Cosmos simulator.
    ///
    /// `submit` runs CheckTx; evidence for candidates carries each signer's
    /// `account:` item, `tx:<hash>` and `signed_tx`, which is what
    /// `CosmosAdapter::prove_invalidation` needs to show a sequence was
    /// consumed or a `timeout_height` passed. Shown by
    /// `services/broadcaster/tests/cosmos_move.rs`.
    CosmosSimulatorClient,
    CosmosSimulator,
    CosmosEvidenceQuery,
    COSMOS_SOURCE_ID,
    latest,
    |q, bytes| Ok(q.account(cosmos::sender_of(bytes)?).tx(oic_adapter_cosmos::tx_hash(bytes)))
);

simulator_client!(
    /// Client for the development Sui simulator.
    ///
    /// `submit` certifies and locks the gas coin versions; evidence for
    /// candidates carries every gas coin's `object:` item, `tx:<digest>` and
    /// `signed_tx`, which is what `SuiAdapter::prove_invalidation` needs to
    /// show a coin version moved or the expiration epoch passed. Shown by
    /// `services/broadcaster/tests/cosmos_move.rs`.
    SuiSimulatorClient,
    SuiSimulator,
    SuiEvidenceQuery,
    SUI_SOURCE_ID,
    latest,
    |mut q, bytes| {
        let (_, gas) = sui::inputs_of(bytes)?;
        for id in gas {
            q = q.object(id);
        }
        let (st, _) = oic_adapter_sui::tx::SignedTransaction::decode(bytes)?;
        Ok(q.tx(oic_adapter_sui::tx::transaction_digest(&st.tx_bcs)))
    }
);

simulator_client!(
    /// Client for the development Aptos simulator.
    ///
    /// `submit` is mempool admission. `head`/`finalized` are ledger versions,
    /// the unit Aptos evidence is anchored at. Evidence for candidates
    /// carries the sender's `account:` item, `tx:<hash>` and `signed_tx`,
    /// which is what `AptosAdapter::prove_invalidation` needs to show a
    /// sequence number was consumed or the expiration passed. Shown by
    /// `services/broadcaster/tests/cosmos_move.rs`.
    AptosSimulatorClient,
    AptosSimulator,
    AptosEvidenceQuery,
    APTOS_SOURCE_ID,
    latest,
    |q, bytes| Ok(q.account(aptos::sender_of(bytes)?).tx(oic_adapter_aptos::tx::transaction_hash(bytes)))
);
