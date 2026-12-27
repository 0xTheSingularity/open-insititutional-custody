//! Durable replay of real simulator calls, including unmined signed submissions.
//! The journal is local development storage, not an independent rollback witness.
use crate::storage::{io, replace};
use oic_adapter_api::SignedTransaction;
use oic_canonical_encoding::sha256;
use oic_chain_simulator::{
    bitcoin::{BitcoinSimConfig, BitcoinSimulator},
    evm::{EvmSimConfig, EvmSimulator},
    solana::{SolanaSimConfig, SolanaSimulator},
    xrpl::{XrplSimConfig, XrplSimulator},
    SimClock,
};
use oic_domain_types::*;
use oic_service_broadcaster::{
    BitcoinSimulatorClient, ChainClient, Commitment, EvmSimulatorClient, PossiblyIssued,
    SolanaSimulatorClient, XrplSimulatorClient,
};
use serde::{Deserialize, Serialize};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

/// Which local simulator a control targets (`"evm"`, `"solana"`,
/// `"bitcoin"` or `"xrpl"`). Installs bootstrapped before the Bitcoin and
/// XRPL simulators existed refuse those two with `InvalidRequest`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Chain {
    /// The EVM simulator.
    Evm,
    /// The Solana simulator.
    Solana,
    /// The Bitcoin (P2WPKH) simulator.
    Bitcoin,
    /// The XRP Ledger simulator.
    Xrpl,
}

impl Chain {
    /// Position of this chain's key, wallet and profile in a provisioned
    /// install: EVM, Solana, Bitcoin, XRPL.
    pub(crate) const ALL: [Chain; 4] = [Chain::Evm, Chain::Solana, Chain::Bitcoin, Chain::Xrpl];
    pub(crate) fn index(self) -> usize {
        self as usize
    }
    /// The name `/local/v1/status` and controls use.
    pub(crate) fn name(self) -> &'static str {
        ["evm", "solana", "bitcoin", "xrpl"][self.index()]
    }
}

/// What a [`Control`] does, tagged by `"action"` in JSON.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    /// Pay `amount` base units into the vault wallet (an inbound deposit).
    /// `amount` must be in 1..=10^20 (`InvalidRequest` otherwise).
    Receive { amount: Amount },
    /// Same transfer as `Receive`, used to fund network fees.
    FundFees { amount: Amount },
    /// `Receive` without the sync that follows a control, so a test can
    /// leave a deposit unscanned, as after an outage. Refused unless the
    /// stack was started with `--enable-faults`.
    ReceiveUnscanned { amount: Amount },
    /// Mine `blocks` EVM or Bitcoin blocks, advance that many Solana slots
    /// or close that many XRPL ledgers; `blocks` must be in 1..=64.
    Advance { blocks: u8 },
    /// `Advance` without the sync that follows a control (see
    /// [`Action::ReceiveUnscanned`]).
    AdvanceUnscanned { blocks: u8 },
    /// Accept the next signed submission but drop its acknowledgement.
    /// Refused unless the stack was started with `--enable-faults`.
    LoseNextSubmissionAck,
}

/// One simulator control, posted as JSON to `/local/v1/controls` with the
/// operator bearer, for example
/// `{"id":"fund-1","chain":"evm","action":"receive","amount":"1000"}`.
/// To fund a super wallet user's wallet, name its address in `to`:
/// `{"id":"fund-user","chain":"solana","action":"receive","amount":"200000000","to":"0x<X_u hex>"}`
/// (`X_u` is the `address` of `POST /local/v1/users/{root}/wallet`'s
/// `wallet`). A console asks its operator to post it; the console bearer
/// holds no simulator control.
///
/// Controls are journaled durably and replayed on restart. Reusing an `id`
/// with the same contents returns the recorded [`Outcome`]; reusing it with
/// different contents is `Conflict`.
///
/// Verify: `cargo test -p oic-service-local-stack --test money_loop super_wallet`
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Control {
    /// Caller-chosen idempotency id.
    pub id: String,
    /// The simulator to act on.
    pub chain: Chain,
    /// The action, flattened into the same JSON object.
    #[serde(flatten)]
    pub action: Action,
    /// Solana `receive`/`fund_fees` only: pay this 32-byte address instead
    /// of the provisioned wallet, for example a super wallet user's `X_u`
    /// (`"to":"0x<hex>"`). Absent pays the provisioned wallet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<Bytes>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Mutation {
    Control(Control),
    Submit { chain: Chain, bytes: Bytes },
}

/// What a control or submission did, as journaled.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Outcome {
    /// Transaction created by a funding control or submission.
    pub tx_id: Option<ChainTxId>,
    /// The submission's acknowledgement was dropped by
    /// `LoseNextSubmissionAck` (never set on a replayed outcome).
    pub lost_ack: bool,
    /// EVM head after the mutation.
    pub evm_head: Option<StateReference>,
    /// Solana head after the mutation.
    pub solana_head: Option<StateReference>,
    /// Bitcoin head after the mutation; absent in installs without the
    /// Bitcoin simulator, so their journals replay unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bitcoin_head: Option<StateReference>,
    /// XRPL head after the mutation; absent like `bitcoin_head`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xrpl_head: Option<StateReference>,
}

/// What the durable simulators start from: genesis time, seeds and the
/// provisioned wallets they fund. `ledgers` is `None` for installs
/// bootstrapped with only the EVM and Solana simulators.
#[derive(Clone)]
pub(crate) struct SimSetup {
    pub genesis: UnixSeconds,
    pub seeds: ([u8; 32], [u8; 32]),
    pub evm_wallet: [u8; 20],
    pub solana_wallet: [u8; 32],
    pub ledgers: Option<LedgerSetup>,
}

/// The Bitcoin and XRPL simulators' seeds and the wallets they fund: the
/// wallet's P2WPKH script and its XRPL AccountID.
#[derive(Clone)]
pub(crate) struct LedgerSetup {
    pub bitcoin_seed: [u8; 32],
    pub xrpl_seed: [u8; 32],
    pub bitcoin_script: Vec<u8>,
    pub xrpl_account: [u8; 20],
}

/// The simulators behind an open install.
#[derive(Clone)]
pub(crate) struct Sims {
    pub evm: Arc<EvmSimulator>,
    pub solana: Arc<SolanaSimulator>,
    pub bitcoin: Option<Arc<BitcoinSimulator>>,
    pub xrpl: Option<Arc<XrplSimulator>>,
}

impl Sims {
    fn bitcoin(&self) -> OicResult<&Arc<BitcoinSimulator>> {
        self.bitcoin.as_ref().ok_or_else(missing_ledgers)
    }
    fn xrpl(&self) -> OicResult<&Arc<XrplSimulator>> {
        self.xrpl.as_ref().ok_or_else(missing_ledgers)
    }
    fn set_clocks(&self, at: UnixSeconds) -> OicResult<()> {
        self.evm.clock().set(at)?;
        self.solana.clock().set(at)?;
        if let Some(b) = &self.bitcoin {
            b.clock().set(at)?;
        }
        if let Some(x) = &self.xrpl {
            x.clock().set(at)?;
        }
        Ok(())
    }
    fn latest_clock(&self) -> UnixSeconds {
        let mut at = self.evm.clock().now().max(self.solana.clock().now());
        if let Some(b) = &self.bitcoin {
            at = at.max(b.clock().now());
        }
        if let Some(x) = &self.xrpl {
            at = at.max(x.clock().now());
        }
        at
    }
}

fn missing_ledgers() -> OicError {
    OicError::invalid_request(
        "this install was bootstrapped before the Bitcoin and XRPL simulators existed; bootstrap a new install to use them",
    )
}

#[derive(Clone, Serialize, Deserialize)]
struct Entry {
    sequence: u64,
    previous: Hash32,
    at: UnixSeconds,
    id: String,
    mutation: Mutation,
    outcome: Outcome,
}

struct Pair {
    sims: Sims,
    evm_wallet: [u8; 20],
    solana_wallet: [u8; 32],
    bitcoin_script: Vec<u8>,
    xrpl_account: [u8; 20],
    fault: [bool; 4],
}
impl Pair {
    fn new(setup: &SimSetup) -> OicResult<Self> {
        let clock = || SimClock::new(setup.genesis);
        let ledgers = setup.ledgers.as_ref();
        Ok(Self {
            sims: Sims {
                evm: Arc::new(EvmSimulator::new(EvmSimConfig::with_seed(setup.seeds.0), clock())?),
                solana: Arc::new(SolanaSimulator::new(SolanaSimConfig::with_seed(setup.seeds.1), clock())?),
                bitcoin: ledgers
                    .map(|l| BitcoinSimulator::new(BitcoinSimConfig::with_seed(l.bitcoin_seed), clock()).map(Arc::new))
                    .transpose()?,
                xrpl: ledgers
                    .map(|l| XrplSimulator::new(XrplSimConfig::with_seed(l.xrpl_seed), clock()).map(Arc::new))
                    .transpose()?,
            },
            evm_wallet: setup.evm_wallet,
            solana_wallet: setup.solana_wallet,
            bitcoin_script: ledgers.map(|l| l.bitcoin_script.clone()).unwrap_or_default(),
            xrpl_account: ledgers.map(|l| l.xrpl_account).unwrap_or_default(),
            fault: [false; 4],
        })
    }
    fn apply(&mut self, mutation: &Mutation, at: UnixSeconds) -> OicResult<Outcome> {
        self.sims.set_clocks(at)?;
        let mut result = Outcome::default();
        match mutation {
            Mutation::Control(c) if c.to.is_some() && !matches!(c.action, Action::Receive { .. } | Action::FundFees { .. } | Action::ReceiveUnscanned { .. }) => {
                return Err(OicError::invalid_request("\"to\" names whom a funding control pays"));
            }
            Mutation::Control(c) => match c.action {
                Action::Receive { amount } | Action::FundFees { amount } | Action::ReceiveUnscanned { amount } => {
                    if amount.0 == 0 || amount.0 > 100_000_000_000_000_000_000u128 {
                        return Err(OicError::invalid_request(
                            "development funding amount outside bounds",
                        ));
                    }
                    if c.to.is_some() && c.chain != Chain::Solana {
                        return Err(OicError::invalid_request("\"to\" is for Solana funding only"));
                    }
                    let small = |what: &str| -> OicResult<u64> {
                        amount.0.try_into().map_err(|_| OicError::invalid_request(format!("{what} exceed u64")))
                    };
                    result.tx_id = Some(match c.chain {
                        Chain::Evm => self.sims.evm.fund(self.evm_wallet, amount.0)?,
                        Chain::Solana => self.sims.solana.airdrop(
                            &match &c.to {
                                Some(to) => to.as_slice().try_into().map_err(|_| OicError::invalid_request("\"to\" must be 32 bytes"))?,
                                None => self.solana_wallet,
                            },
                            small("lamports")?,
                        )?,
                        Chain::Bitcoin => self.sims.bitcoin()?.fund(&self.bitcoin_script, small("satoshis")?)?,
                        Chain::Xrpl => self.sims.xrpl()?.fund(self.xrpl_account, small("drops")?)?,
                    });
                }
                Action::Advance { blocks } | Action::AdvanceUnscanned { blocks } => {
                    if !(1..=64).contains(&blocks) {
                        return Err(OicError::invalid_request("advance requires 1..64 blocks"));
                    }
                    match c.chain {
                        Chain::Evm => {
                            self.sims.evm.mine_blocks(u64::from(blocks))?;
                        }
                        Chain::Solana => {
                            self.sims.solana.advance_slots(u64::from(blocks))?;
                        }
                        Chain::Bitcoin => {
                            self.sims.bitcoin()?.mine_blocks(u64::from(blocks))?;
                        }
                        Chain::Xrpl => {
                            self.sims.xrpl()?.close_ledgers(u32::from(blocks))?;
                        }
                    }
                }
                Action::LoseNextSubmissionAck => {
                    if matches!(c.chain, Chain::Bitcoin | Chain::Xrpl) && self.sims.bitcoin.is_none() {
                        return Err(missing_ledgers());
                    }
                    self.fault[c.chain.index()] = true
                }
            },
            Mutation::Submit { chain, bytes } => {
                result.tx_id = Some(match chain {
                    Chain::Evm => self.sims.evm.submit(bytes.as_slice())?,
                    Chain::Solana => self.sims.solana.submit(bytes.as_slice())?,
                    Chain::Bitcoin => self.sims.bitcoin()?.submit(bytes.as_slice())?,
                    Chain::Xrpl => self.sims.xrpl()?.submit(bytes.as_slice())?,
                });
                result.lost_ack = std::mem::take(&mut self.fault[chain.index()]);
            }
        }
        result.evm_head = Some(self.sims.evm.head());
        result.solana_head = Some(self.sims.solana.head());
        result.bitcoin_head = self.sims.bitcoin.as_ref().map(|b| b.head());
        result.xrpl_head = self.sims.xrpl.as_ref().map(|x| x.head());
        Ok(result)
    }
}

struct Journal {
    file: File,
    entries: Vec<Entry>,
    last: Hash32,
    pair: Pair,
    poisoned: bool,
}
pub(crate) struct DurableChains {
    inner: Mutex<Journal>,
    floor: PathBuf,
    setup: SimSetup,
}
impl DurableChains {
    pub(crate) fn open(path: &Path, setup: SimSetup) -> OicResult<Arc<Self>> {
        let floor = path.with_extension("floor");
        let minimum: u64 = if floor.exists() {
            crate::storage::read(&floor)?
        } else {
            0
        };
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .read(true)
            .mode(0o600)
            .open(path)
            .map_err(io)?;
        if file.metadata().map_err(io)?.len() > 64 * 1024 * 1024 {
            return Err(io("simulator journal exceeds 64 MiB"));
        }
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).map_err(io)?;
        let complete = bytes.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
        let mut pair = Pair::new(&setup)?;
        let mut entries: Vec<Entry> = Vec::new();
        let mut last = Hash32::ZERO;
        for line in bytes[..complete]
            .split(|b| *b == b'\n')
            .filter(|l| !l.is_empty())
        {
            let entry: Entry = serde_json::from_slice(line).map_err(io)?;
            if entry.sequence != entries.len() as u64 + 1
                || entry.previous != last
                || entries.iter().any(|e| e.id == entry.id)
            {
                return Err(io("simulator journal sequence/hash/identity mismatch"));
            }
            if pair.apply(&entry.mutation, entry.at)? != entry.outcome {
                return Err(io("simulator replay changed its outcome"));
            }
            last = sha256(line);
            entries.push(entry);
        }
        if (entries.len() as u64) < minimum {
            return Err(io("simulator journal below retained local floor"));
        }
        if complete < bytes.len() {
            file.set_len(complete as u64).map_err(io)?;
            file.sync_all().map_err(io)?;
        }
        replace(&floor, &(entries.len() as u64))?;
        Ok(Arc::new(Self {
            inner: Mutex::new(Journal {
                file,
                entries,
                last,
                pair,
                poisoned: false,
            }),
            floor,
            setup,
        }))
    }
    fn apply(&self, id: String, mutation: Mutation, at: UnixSeconds) -> OicResult<Outcome> {
        let mut journal = self.inner.lock().map_err(io)?;
        if journal.poisoned {
            return Err(io("journal write/effect was ambiguous; restart required"));
        }
        if let Some(existing) = journal.entries.iter().find(|e| e.id == id) {
            if existing.mutation != mutation {
                return Err(OicError::new(
                    ErrorCode::Conflict,
                    "local command id reused with different contents",
                ));
            }
            return Ok(Outcome {
                lost_ack: false,
                ..existing.outcome.clone()
            });
        }
        let at = at.max(journal.pair.sims.latest_clock());
        if journal.entries.len() >= 20_000
            || journal.file.metadata().map_err(io)?.len() > 60 * 1024 * 1024
        {
            return Err(io("development simulator journal capacity reached"));
        }
        // Validate deterministically against a fresh replay before persisting a
        // command. Rejected RPCs must not make the journal unrecoverable.
        let mut scratch = Pair::new(&self.setup)?;
        for e in &journal.entries {
            scratch.apply(&e.mutation, e.at)?;
        }
        let outcome = scratch.apply(&mutation, at)?;
        let entry = Entry {
            sequence: journal.entries.len() as u64 + 1,
            previous: journal.last,
            at,
            id,
            mutation,
            outcome: outcome.clone(),
        };
        let encoded = serde_json::to_vec(&entry).map_err(io)?;
        journal.poisoned = true;
        journal
            .file
            .write_all(&encoded)
            .and_then(|_| journal.file.write_all(b"\n"))
            .and_then(|_| journal.file.sync_all())
            .map_err(io)?;
        replace(&self.floor, &entry.sequence)?;
        if journal.pair.apply(&entry.mutation, entry.at)? != outcome {
            return Err(io("live simulator disagrees with durable replay"));
        }
        journal.last = sha256(&encoded);
        journal.entries.push(entry);
        journal.poisoned = false;
        Ok(outcome)
    }
    pub(crate) fn control(&self, control: Control, at: UnixSeconds) -> OicResult<Outcome> {
        if control.id.is_empty() || control.id.len() > 128 {
            return Err(OicError::invalid_request(
                "local command id must be 1..128 bytes",
            ));
        }
        self.apply(
            format!("operator/{}", control.id),
            Mutation::Control(control),
            at,
        )
    }
    pub(crate) fn simulators(&self) -> OicResult<Sims> {
        let j = self.inner.lock().map_err(io)?;
        Ok(j.pair.sims.clone())
    }
    pub(crate) fn tick(&self, now: UnixSeconds) -> OicResult<()> {
        let j = self.inner.lock().map_err(io)?;
        if j.poisoned {
            return Err(io("ambiguous simulator write; restart required"));
        }
        j.pair.sims.set_clocks(now)
    }
    pub(crate) fn client(
        self: &Arc<Self>,
        chain: Chain,
        clock: Arc<dyn oic_authorization_state::Clock>,
    ) -> OicResult<Arc<dyn ChainClient>> {
        let sims = self.simulators()?;
        let delegate: Arc<dyn ChainClient> = match chain {
            Chain::Evm => Arc::new(EvmSimulatorClient::new(sims.evm)),
            Chain::Solana => Arc::new(SolanaSimulatorClient::new(sims.solana)),
            Chain::Bitcoin => Arc::new(BitcoinSimulatorClient::new(sims.bitcoin()?.clone())),
            Chain::Xrpl => Arc::new(XrplSimulatorClient::new(sims.xrpl()?.clone())),
        };
        Ok(Arc::new(DurableClient {
            journal: self.clone(),
            chain,
            delegate,
            clock,
        }))
    }
}
struct DurableClient {
    journal: Arc<DurableChains>,
    chain: Chain,
    delegate: Arc<dyn ChainClient>,
    clock: Arc<dyn oic_authorization_state::Clock>,
}
impl ChainClient for DurableClient {
    fn network_id(&self) -> NetworkId {
        self.delegate.network_id()
    }
    fn sources(&self) -> Vec<EvidenceSourceId> {
        self.delegate.sources()
    }
    fn submit(&self, signed: &SignedTransaction) -> OicResult<ChainTxId> {
        if signed.signed_bytes.as_slice().len() > 16_384 {
            return Err(OicError::invalid_request(
                "signed transaction exceeds local profile",
            ));
        }
        let result = self.journal.apply(
            format!(
                "submission/{:?}/{}",
                self.chain,
                sha256(signed.signed_bytes.as_slice())
            ),
            Mutation::Submit {
                chain: self.chain,
                bytes: signed.signed_bytes.clone(),
            },
            self.clock.now(),
        )?;
        if result.lost_ack {
            return Err(OicError::new(
                ErrorCode::AuthorityUnavailable,
                "DEVELOPMENT fault: submitted durably but RPC acknowledgement lost",
            ));
        }
        result
            .tx_id
            .ok_or_else(|| OicError::internal("submission missing tx id"))
    }
    fn evidence_for_tx(
        &self,
        source: &EvidenceSourceId,
        tx: &ChainTxId,
        c: Commitment,
    ) -> OicResult<EvidenceBundle> {
        self.delegate.evidence_for_tx(source, tx, c)
    }
    fn evidence_for_candidates(
        &self,
        source: &EvidenceSourceId,
        items: &[PossiblyIssued],
        c: Commitment,
    ) -> OicResult<EvidenceBundle> {
        self.delegate.evidence_for_candidates(source, items, c)
    }
    fn head(&self) -> StateReference {
        self.delegate.head()
    }
    fn finalized(&self) -> StateReference {
        self.delegate.finalized()
    }
}
