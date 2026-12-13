//! Development Sui chain: address-owned SUI coin objects with versions and
//! digests, owned-object locks taken when a transaction is certified,
//! checkpoints, epochs, and evidence in the item formats of `oic-adapter-sui`.
//!
//! ## How to use it
//!
//! ```
//! use oic_chain_simulator::sui::*;
//! use oic_chain_simulator::SimClock;
//! let sim = SuiSimulator::new(SuiSimConfig::with_seed([1; 32]), SimClock::default()).unwrap();
//! let alice = [0xaa; 32];
//! let id = sim.fund(&alice, 5_000_000_000).unwrap(); // a real signed split-and-transfer from the faucet
//! sim.produce_checkpoint().unwrap();                  // executes it
//! assert_eq!(sim.balance(&alice), 5_000_000_000);
//! assert!(sim.tx_result(&id).unwrap().unwrap().success);
//! // The builder asks for every SUI coin the wallet owns.
//! let ev = sim.evidence(&SuiEvidenceQuery::latest().owner(alice)).unwrap();
//! assert_eq!(ev.items.keys().filter(|k| k.starts_with("object:")).count(), 1);
//! ```
//!
//! [`SuiSimulator::submit`] certifies a signed transaction: it decodes the
//! adapter's `SignedTransaction` (BCS `TransactionData` then the signature
//! vector), executes only the programmable shape `SplitCoins(Gas, [amount])`
//! then `TransferObjects([coin], recipient)` with pure inputs, and requires
//! one 97-byte Ed25519 signature by the sender over the intent digest, the
//! gas owner to be the sender (sponsorship is refused as unsupported), every
//! gas coin to be live at exactly the named version and digest and owned by
//! the sender, no other certified transaction to hold a lock on any of
//! those versions, a gas price at least the reference price, gas coins that
//! cover the budget, and an expiration epoch not before the current one.
//! Stale or locked object versions and replays are `ResourceConflict`;
//! other refusals are `InvalidRequest`, `InvalidSignature` or
//! `UnsupportedCapability`.
//!
//! [`SuiSimulator::produce_checkpoint`] executes every certified transaction
//! in order, dropping any whose expiration epoch passed. Execution charges
//! `GAS_UNITS_PER_TRANSFER * price` (the whole budget, and fails, when that
//! exceeds the budget), smashes all gas coins into the first one, gives it
//! and the new recipient coin the Lamport version `max(input versions) + 1`
//! and deletes the other gas coins; when the amount exceeds what is left
//! after gas the transaction fails and only gas is charged.
//! [`SuiSimulator::advance_epoch`] ends the epoch with a checkpoint.
//! Checkpoints are final; `finality_lag` holds the `finalized` view that many
//! checkpoints behind the head so tests can observe `Included` first.

use crate::clock::SimClock;
use crate::{lock, EVIDENCE_MAX_STALENESS_SECONDS, PROFILE_MAX_EVIDENCE_AGE_SECONDS, VERIFIER_VERSION};
use ed25519_dalek::{Signer, SigningKey};
use oic_adapter_api::ChainProfile;
use oic_adapter_sui::evidence::*;
use oic_adapter_sui::tx::*;
use oic_adapter_sui::{SuiNetworkBinding, ADAPTER_ID, VERSION_TRANSACTION_DATA_V1};
use oic_domain_types::*;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

/// `chain_profile_id` of [`SuiSimulator::profile`] and of every bundle it produces.
pub const CHAIN_PROFILE_ID: &str = "sui-devsim-v1";
/// `network_id` of the profile and of every bundle.
pub const NETWORK_ID: &str = "sui-devsim";
/// The honest evidence source.
pub const SOURCE_ID: &str = "devsim-sui";
/// Gas units one split-and-transfer costs; the charge is this times the gas price.
pub const GAS_UNITS_PER_TRANSFER: u64 = 2_000;
/// SUI coins the faucet holds at genesis (one [`SuiSimulator::fund`] per coin per checkpoint).
pub const FAUCET_COINS: u8 = 8;
/// Balance of each faucet coin, in MIST.
pub const FAUCET_COIN_BALANCE: u64 = 1_000_000_000_000_000;

/// Simulator configuration. Use [`SuiSimConfig::with_seed`] and override fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuiSimConfig {
    /// Seeds the faucet key and the genesis checkpoint.
    pub seed: [u8; 32],
    /// Reference gas price, in MIST per unit.
    pub reference_gas_price: u64,
    /// `gas_budget` evidence item the builder writes into `GasPayment`.
    pub gas_budget: u64,
    /// `max_expiration_epochs` of the profile's network binding.
    pub max_expiration_epochs: u64,
    /// Checkpoints the `finalized` view trails the head (0 = final at once).
    pub finality_lag: u64,
}

impl SuiSimConfig {
    /// Defaults for a simulator whose keys and genesis derive from `seed`; override fields before [`SuiSimulator::new`].
    pub fn with_seed(seed: [u8; 32]) -> Self {
        SuiSimConfig { seed, reference_gas_price: 1_000, gas_budget: 5_000_000, max_expiration_epochs: 2, finality_lag: 1 }
    }
}

/// One address-owned `Coin<SUI>` object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuiCoin {
    /// Current object version.
    pub version: u64,
    /// Current object digest.
    pub digest: [u8; 32],
    /// Owning address.
    pub owner: [u8; 32],
    /// Balance, in MIST.
    pub balance: u64,
}

/// An executed transaction's effects.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuiTxRecord {
    /// Transaction digest.
    pub digest: [u8; 32],
    /// Sender address.
    pub sender: [u8; 32],
    /// Recipient address.
    pub recipient: [u8; 32],
    /// MIST moved to `recipient`: the requested amount on success, otherwise 0.
    pub amount: u64,
    /// Net gas charged, in MIST.
    pub gas_charged: u64,
    /// Whether execution succeeded.
    pub success: bool,
    /// The recipient coin created on success.
    pub created: Option<[u8; 32]>,
}

impl SuiTxRecord {
    /// The record's [`ChainTxId`], as `submit` returned it.
    pub fn tx_id(&self) -> ChainTxId {
        tx_id(&self.digest)
    }
}

/// A certified checkpoint; indexers scan its transactions for deposits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuiCheckpoint {
    /// Checkpoint sequence number.
    pub sequence: u64,
    /// Checkpoint digest.
    pub digest: [u8; 32],
    /// Previous checkpoint digest.
    pub previous_digest: [u8; 32],
    /// Epoch it belongs to.
    pub epoch: u64,
    /// Clock time when it was certified.
    pub timestamp: UnixSeconds,
    /// Executed transactions, in order.
    pub transactions: Vec<SuiTxRecord>,
}

/// Transaction digest as Sui prints it: base58.
pub fn tx_id(digest: &[u8; 32]) -> ChainTxId {
    ChainTxId::unchecked(bs58::encode(digest).into_string())
}

/// Inverse of [`tx_id`]; `InvalidRequest` unless canonical base58 of 32 bytes.
pub fn parse_tx_id(id: &ChainTxId) -> OicResult<[u8; 32]> {
    let d: [u8; 32] = bs58::decode(id.as_str())
        .into_vec()
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| OicError::invalid_request("Sui tx id must be base58 of 32 bytes"))?;
    if bs58::encode(d).into_string() != id.as_str() {
        return Err(OicError::invalid_request("Sui tx id is not canonical base58"));
    }
    Ok(d)
}

/// The sender and gas coin ids of signed transaction bytes, without
/// verifying anything. Clients use it to ask for the right `object:` items.
pub fn inputs_of(signed_bytes: &[u8]) -> OicResult<([u8; 32], Vec<[u8; 32]>)> {
    let (_, tx) = SignedTransaction::decode(signed_bytes)?;
    Ok((tx.sender, tx.gas.objects.iter().map(|o| o.object_id).collect()))
}

fn object_digest(id: &[u8; 32], version: u64, owner: &[u8; 32], balance: u64) -> [u8; 32] {
    blake2b256(&[b"oic-devsim-sui-object", id, &version.to_le_bytes(), owner, &balance.to_le_bytes()])
}

fn coin(id: [u8; 32], version: u64, owner: [u8; 32], balance: u64) -> SuiCoin {
    SuiCoin { version, digest: object_digest(&id, version, &owner, balance), owner, balance }
}

/// A certified transaction.
#[derive(Clone)]
struct Certified {
    digest: [u8; 32],
    tx: TransactionData,
    amount: u64,
    recipient: [u8; 32],
}

/// The supported programmable shape: `(amount, recipient)`.
fn shape(tx: &TransactionData) -> OicResult<(u64, [u8; 32])> {
    let [CallArg::Pure(amount), CallArg::Pure(recipient)] = tx.inputs.as_slice() else {
        return Err(OicError::unsupported("the simulator executes only a pure amount and a pure recipient input"));
    };
    let ok = matches!(
        tx.commands.as_slice(),
        [Command::SplitCoins { coin: Argument::Gas, amounts }, Command::TransferObjects { objects, address: Argument::Input(1) }]
            if amounts.as_slice() == [Argument::Input(0)] && matches!(objects.as_slice(), [Argument::Result(0)] | [Argument::NestedResult(0, 0)])
    );
    if !ok {
        return Err(OicError::unsupported("the simulator executes only SplitCoins(Gas, [amount]) then TransferObjects([coin], recipient)"));
    }
    let amount = u64::from_le_bytes(amount.as_slice().try_into().map_err(|_| OicError::invalid_request("amount must be a BCS u64"))?);
    let recipient = recipient.as_slice().try_into().map_err(|_| OicError::invalid_request("recipient must be 32 bytes"))?;
    Ok((amount, recipient))
}

/// Which view of the chain an evidence bundle is anchored at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SuiCommitment {
    Latest,
    Finalized,
}

/// What to put in an evidence bundle beyond the always-present items
/// (`chain_identifier`, `epoch`, `reference_gas_price`, `gas_budget`).
#[derive(Clone, Debug)]
pub struct SuiEvidenceQuery {
    commitment: SuiCommitment,
    owners: Vec<[u8; 32]>,
    objects: Vec<[u8; 32]>,
    txs: Vec<[u8; 32]>,
    signed: Vec<(String, u32, Vec<u8>)>,
}

impl SuiEvidenceQuery {
    /// Anchored at the head checkpoint.
    pub fn latest() -> Self {
        SuiEvidenceQuery { commitment: SuiCommitment::Latest, owners: vec![], objects: vec![], txs: vec![], signed: vec![] }
    }
    /// Anchored at the finalized checkpoint.
    pub fn finalized() -> Self {
        SuiEvidenceQuery { commitment: SuiCommitment::Finalized, ..Self::latest() }
    }
    /// Add an `object:` item for every SUI coin `owner` holds (what the builder needs for gas).
    pub fn owner(mut self, owner: [u8; 32]) -> Self {
        self.owners.push(owner);
        self
    }
    /// Add `object:0x<id>` (omitted when the object does not exist, e.g. deleted by a smash).
    pub fn object(mut self, id: [u8; 32]) -> Self {
        self.objects.push(id);
        self
    }
    /// Add `tx:<digest>`: `Executed` when executed at or below the view, else `NotFound`.
    pub fn tx(mut self, digest: [u8; 32]) -> Self {
        self.txs.push(digest);
        self
    }
    /// [`Self::tx`] from a [`ChainTxId`]; `InvalidRequest` when it is not this chain's format.
    pub fn tx_id(self, id: &ChainTxId) -> OicResult<Self> {
        Ok(self.tx(parse_tx_id(id)?))
    }
    /// Add `signed_tx:<candidate>:<rev>` (must decode as a signed transaction).
    pub fn signed(mut self, candidate_id: impl Into<String>, revision: u32, bytes: Vec<u8>) -> Self {
        self.signed.push((candidate_id.into(), revision, bytes));
        self
    }
}

#[derive(Clone, Default)]
struct State {
    objects: BTreeMap<[u8; 32], SuiCoin>,
    epoch: u64,
}

struct Inner {
    cfg: SuiSimConfig,
    state: State,
    snapshots: Vec<State>,
    checkpoints: Vec<SuiCheckpoint>,
    queue: Vec<Certified>,
    locks: BTreeSet<([u8; 32], u64)>,
    index: BTreeMap<[u8; 32], (u64, usize)>,
    dropped: BTreeMap<[u8; 32], String>,
    lies: BTreeMap<String, BTreeMap<[u8; 32], TxLookup>>,
}

impl Inner {
    fn head(&self) -> &SuiCheckpoint {
        self.checkpoints.last().expect("genesis")
    }

    fn finalized_seq(&self) -> u64 {
        self.head().sequence.saturating_sub(self.cfg.finality_lag)
    }

    fn certify(&mut self, bytes: &[u8]) -> OicResult<[u8; 32]> {
        let (st, tx) = SignedTransaction::decode(bytes)?;
        let (amount, recipient) = shape(&tx)?;
        let digest = transaction_digest(&st.tx_bcs);
        if self.index.contains_key(&digest) || self.queue.iter().any(|c| c.digest == digest) {
            return Err(OicError::resource_conflict("transaction already certified or executed"));
        }
        let [sig] = st.signatures.as_slice() else {
            return Err(OicError::invalid_signature("exactly one signature is required (sponsored transactions are not simulated)"));
        };
        if sig.len() != 97 || sig[0] != ED25519_FLAG {
            return Err(OicError::invalid_signature("signature must be flag 0x00 || 64-byte Ed25519 || 32-byte key"));
        }
        let pk: [u8; 32] = sig[65..].try_into().expect("97 bytes");
        if ed25519_address(&pk) != tx.sender {
            return Err(OicError::invalid_signature("signature key is not the sender"));
        }
        oic_adapter_sui::verify_signature(&pk, &st.tx_bcs, &sig[1..65])?;
        if tx.gas.owner != tx.sender {
            return Err(OicError::unsupported("sponsored gas is not simulated"));
        }
        if tx.gas.objects.is_empty() {
            return Err(OicError::invalid_request("no gas coins"));
        }
        let mut total: u128 = 0;
        let mut seen = BTreeSet::new();
        for o in &tx.gas.objects {
            if !seen.insert(o.object_id) {
                return Err(OicError::invalid_request("a gas coin is listed twice"));
            }
            let live = self.state.objects.get(&o.object_id).ok_or_else(|| OicError::resource_conflict(format!("object 0x{} does not exist", hex::encode(o.object_id))))?;
            if live.version != o.version || live.digest != o.digest {
                return Err(OicError::resource_conflict(format!(
                    "object 0x{} version {} is unavailable for consumption (live version {})",
                    hex::encode(o.object_id),
                    o.version,
                    live.version
                )));
            }
            if live.owner != tx.gas.owner {
                return Err(OicError::invalid_request(format!("object 0x{} is not owned by the gas owner", hex::encode(o.object_id))));
            }
            if self.locks.contains(&(o.object_id, o.version)) {
                return Err(OicError::resource_conflict(format!("object 0x{} version {} is locked by another certified transaction", hex::encode(o.object_id), o.version)));
            }
            total += live.balance as u128;
        }
        if tx.gas.price < self.cfg.reference_gas_price {
            return Err(OicError::invalid_request(format!("gas price {} is below the reference gas price {}", tx.gas.price, self.cfg.reference_gas_price)));
        }
        if tx.gas.budget == 0 || total < tx.gas.budget as u128 {
            return Err(OicError::invalid_request("gas coins do not cover a non-zero gas budget"));
        }
        if let Expiration::Epoch(e) = tx.expiration {
            if e < self.state.epoch {
                return Err(OicError::invalid_request(format!("transaction expired at epoch {e}; current epoch {}", self.state.epoch)));
            }
        }
        for o in &tx.gas.objects {
            self.locks.insert((o.object_id, o.version));
        }
        self.queue.push(Certified { digest, tx, amount, recipient });
        Ok(digest)
    }

    fn execute(&mut self, c: &Certified) -> Result<SuiTxRecord, String> {
        if let Expiration::Epoch(e) = c.tx.expiration {
            if e < self.state.epoch {
                return Err(format!("expired at epoch {e}"));
            }
        }
        let mut total: u64 = 0;
        let mut lamport = 0;
        for o in &c.tx.gas.objects {
            match self.state.objects.get(&o.object_id) {
                Some(live) if live.version == o.version && live.owner == c.tx.gas.owner => {
                    total = total.checked_add(live.balance).ok_or("gas balance overflow")?;
                    lamport = lamport.max(live.version);
                }
                _ => return Err(format!("gas coin 0x{} changed before execution", hex::encode(o.object_id))),
            }
        }
        let lamport = lamport + 1;
        let cost = GAS_UNITS_PER_TRANSFER.saturating_mul(c.tx.gas.price);
        let (charged, moved) = if cost > c.tx.gas.budget {
            (c.tx.gas.budget, 0)
        } else if c.amount > total - cost {
            (cost, 0)
        } else {
            (cost, c.amount)
        };
        let primary = c.tx.gas.objects[0].object_id;
        for o in &c.tx.gas.objects[1..] {
            self.state.objects.remove(&o.object_id);
        }
        let owner = c.tx.gas.owner;
        self.state.objects.insert(primary, coin(primary, lamport, owner, total - charged - moved));
        let created = (moved > 0).then(|| {
            let id = blake2b256(&[b"oic-devsim-sui-created", &c.digest, &0u64.to_le_bytes()]);
            self.state.objects.insert(id, coin(id, lamport, c.recipient, moved));
            id
        });
        Ok(SuiTxRecord { digest: c.digest, sender: c.tx.sender, recipient: c.recipient, amount: moved, gas_charged: charged, success: moved > 0, created })
    }

    fn produce(&mut self, now: UnixSeconds) -> SuiCheckpoint {
        let sequence = self.head().sequence + 1;
        let mut records = Vec::new();
        for c in std::mem::take(&mut self.queue) {
            for o in &c.tx.gas.objects {
                self.locks.remove(&(o.object_id, o.version));
            }
            match self.execute(&c) {
                Ok(r) => {
                    self.index.insert(c.digest, (sequence, records.len()));
                    records.push(r);
                }
                Err(why) => {
                    self.dropped.insert(c.digest, why);
                }
            }
        }
        let previous = self.head().digest;
        let ids: Vec<&[u8]> = records.iter().map(|r| r.digest.as_slice()).collect();
        let cp = SuiCheckpoint {
            sequence,
            digest: crate::block_hash(&previous, sequence, &ids, 0),
            previous_digest: previous,
            epoch: self.state.epoch,
            timestamp: now,
            transactions: records,
        };
        self.checkpoints.push(cp.clone());
        self.snapshots.push(self.state.clone());
        cp
    }

    fn lookup(&self, view: u64, d: &[u8; 32]) -> TxLookup {
        match self.index.get(d) {
            Some(&(seq, i)) if seq <= view => {
                let cp = &self.checkpoints[seq as usize];
                let r = &cp.transactions[i];
                TxLookup::Executed(TxObservation { checkpoint: seq, checkpoint_digest: Bytes(cp.digest.to_vec()), success: r.success, gas_charged: r.gas_charged })
            }
            _ => TxLookup::NotFound,
        }
    }

    fn bundle(&self, source: &EvidenceSourceId, q: &SuiEvidenceQuery, now: UnixSeconds) -> OicResult<EvidenceBundle> {
        let (view, label) = match q.commitment {
            SuiCommitment::Latest => (self.head().sequence, COMMITMENT_LATEST),
            SuiCommitment::Finalized => (self.finalized_seq(), COMMITMENT_FINALIZED),
        };
        let cp = &self.checkpoints[view as usize];
        let snap = &self.snapshots[view as usize];
        let canon = |v: &dyn erased::Canon| v.bytes();
        let mut items = BTreeMap::new();
        items.insert(KEY_CHAIN_IDENTIFIER.to_string(), Bytes(self.checkpoints[0].digest.to_vec()));
        items.insert(KEY_EPOCH.to_string(), Bytes(snap.epoch.to_be_bytes().to_vec()));
        items.insert(KEY_REFERENCE_GAS_PRICE.to_string(), Bytes(self.cfg.reference_gas_price.to_be_bytes().to_vec()));
        items.insert(KEY_GAS_BUDGET.to_string(), Bytes(self.cfg.gas_budget.to_be_bytes().to_vec()));
        let wanted = snap.objects.iter().filter(|(id, o)| q.owners.contains(&o.owner) || q.objects.contains(id));
        for (id, o) in wanted {
            let ev = ObjectEvidence {
                version: o.version,
                digest: Bytes(o.digest.to_vec()),
                owner: ObjectOwner::Address(Bytes(o.owner.to_vec())),
                object_type: SUI_COIN_TYPE.to_string(),
                balance: o.balance,
            };
            items.insert(object_key(id), canon(&ev)?);
        }
        let lies = self.lies.get(source.as_str());
        for d in &q.txs {
            let l = lies.and_then(|l| l.get(d)).cloned().unwrap_or_else(|| self.lookup(view, d));
            items.insert(tx_key(d), canon(&l)?);
        }
        for (c, rev, bytes) in &q.signed {
            SignedTransaction::decode(bytes)?;
            items.insert(signed_tx_key(c, *rev), Bytes(bytes.clone()));
        }
        Ok(EvidenceBundle { attestations: Vec::new(),
            chain_profile_id: ChainProfileId::unchecked(CHAIN_PROFILE_ID),
            network_id: NetworkId::unchecked(NETWORK_ID),
            state: StateReference { height: view, hash: Bytes(cp.digest.to_vec()), commitment: label.to_string() },
            sources: vec![source.clone()],
            trust_level: EvidenceTrustLevel::DevelopmentSimulator,
            observed_at: now,
            max_staleness_seconds: EVIDENCE_MAX_STALENESS_SECONDS,
            verifier_version: VERIFIER_VERSION.to_string(),
            items,
        })
    }
}

mod erased {
    use oic_domain_types::{Bytes, OicResult};
    pub trait Canon {
        fn bytes(&self) -> OicResult<Bytes>;
    }
    impl<T: serde::Serialize> Canon for T {
        fn bytes(&self) -> OicResult<Bytes> {
            Ok(Bytes(oic_canonical_encoding::canonical_bytes(self)?))
        }
    }
}

/// Simulated Sui network. `Send + Sync`; share it with `Arc`.
pub struct SuiSimulator {
    inner: Mutex<Inner>,
    clock: SimClock,
    faucet: SigningKey,
}

impl SuiSimulator {
    /// Checkpoint 0 is genesis at epoch 0; the faucet owns [`FAUCET_COINS`]
    /// coins of [`FAUCET_COIN_BALANCE`]. The chain identifier is the genesis
    /// checkpoint digest. `InvalidRequest` when the reference gas price, gas
    /// budget or expiration window is zero.
    pub fn new(cfg: SuiSimConfig, clock: SimClock) -> OicResult<Self> {
        if cfg.reference_gas_price == 0 || cfg.gas_budget == 0 || cfg.max_expiration_epochs == 0 {
            return Err(OicError::invalid_request("reference_gas_price, gas_budget and max_expiration_epochs must be non-zero"));
        }
        let faucet = SigningKey::from_bytes(&crate::sha256_parts(&[b"oic-devsim-sui-faucet", &cfg.seed]));
        let owner = ed25519_address(&faucet.verifying_key().to_bytes());
        let mut state = State::default();
        for i in 0..FAUCET_COINS {
            let id = blake2b256(&[b"oic-devsim-sui-genesis-coin", &cfg.seed, &[i]]);
            state.objects.insert(id, coin(id, 1, owner, FAUCET_COIN_BALANCE));
        }
        let parent = crate::sha256_parts(&[b"oic-devsim-sui-genesis", &cfg.seed]);
        let genesis = SuiCheckpoint { sequence: 0, digest: crate::block_hash(&parent, 0, &[], 0), previous_digest: parent, epoch: 0, timestamp: clock.now(), transactions: vec![] };
        let inner = Inner {
            cfg,
            snapshots: vec![state.clone()],
            state,
            checkpoints: vec![genesis],
            queue: vec![],
            locks: BTreeSet::new(),
            index: BTreeMap::new(),
            dropped: BTreeMap::new(),
            lies: BTreeMap::new(),
        };
        Ok(SuiSimulator { inner: Mutex::new(inner), clock, faucet })
    }

    /// The configuration the simulator was built with.
    pub fn config(&self) -> SuiSimConfig {
        lock(&self.inner).cfg.clone()
    }

    /// The shared clock; advance it to move ledger time and evidence `observed_at`.
    pub fn clock(&self) -> &SimClock {
        &self.clock
    }

    /// The 32-byte chain identifier (genesis checkpoint digest) the profile binds.
    pub fn chain_identifier(&self) -> [u8; 32] {
        lock(&self.inner).checkpoints[0].digest
    }

    /// The enrolled development profile (`finality_depth` 0: checkpoints are final).
    pub fn profile(&self) -> ChainProfile {
        let cfg = self.config();
        let binding = SuiNetworkBinding { chain_identifier: Bytes(self.chain_identifier().to_vec()), max_expiration_epochs: cfg.max_expiration_epochs };
        ChainProfile { evidence_sources: Vec::new(),
            chain_profile_id: ChainProfileId::unchecked(CHAIN_PROFILE_ID),
            adapter_id: AdapterId::unchecked(ADAPTER_ID),
            network_id: NetworkId::unchecked(NETWORK_ID),
            network_binding: binding.to_profile_bytes().expect("binding encodes"),
            display_name: "OIC Sui development simulator — DEVELOPMENT ONLY".to_string(),
            accepted_versions: vec![VERSION_TRANSACTION_DATA_V1.to_string()],
            finality_commitment: COMMITMENT_FINALIZED.to_string(),
            finality_depth: 0,
            max_evidence_age_seconds: PROFILE_MAX_EVIDENCE_AGE_SECONDS,
            accepted_trust_levels: vec![EvidenceTrustLevel::DevelopmentSimulator],
        }
    }

    /// Address of the faucet account that [`SuiSimulator::fund`] spends from.
    pub fn faucet_address(&self) -> [u8; 32] {
        ed25519_address(&self.faucet.verifying_key().to_bytes())
    }

    /// Send `amount` MIST from the faucet with a real signed
    /// split-and-transfer, certified like any other; [`Self::produce_checkpoint`]
    /// executes it. `ResourceConflict` once every faucet coin is locked in
    /// this checkpoint.
    pub fn fund(&self, to: &[u8; 32], amount: u64) -> OicResult<ChainTxId> {
        let mut g = lock(&self.inner);
        let owner = self.faucet_address();
        let (id, c) = g
            .state
            .objects
            .iter()
            .find(|(id, c)| c.owner == owner && !g.locks.contains(&(**id, c.version)))
            .map(|(id, c)| (*id, c.clone()))
            .ok_or_else(|| OicError::resource_conflict("every faucet coin is locked; produce a checkpoint first"))?;
        let price = g.cfg.reference_gas_price;
        let tx = TransactionData {
            inputs: vec![CallArg::Pure(amount.to_le_bytes().to_vec()), CallArg::Pure(to.to_vec())],
            commands: vec![
                Command::SplitCoins { coin: Argument::Gas, amounts: vec![Argument::Input(0)] },
                Command::TransferObjects { objects: vec![Argument::NestedResult(0, 0)], address: Argument::Input(1) },
            ],
            sender: owner,
            gas: GasPayment { objects: vec![ObjectRef { object_id: id, version: c.version, digest: c.digest }], owner, price, budget: GAS_UNITS_PER_TRANSFER * price },
            expiration: Expiration::None,
        };
        let bcs = tx.encode();
        let sig = self.faucet.sign(&signing_digest(&bcs)).to_bytes();
        let bytes = SignedTransaction { tx_bcs: bcs, signatures: vec![ed25519_user_signature(&sig, &self.faucet.verifying_key().to_bytes())] }.encode();
        g.certify(&bytes).map(|d| tx_id(&d))
    }

    /// Certify signed transaction bytes and lock their gas coin versions.
    /// `Ok` is a certificate, not execution.
    pub fn submit(&self, signed_bytes: &[u8]) -> OicResult<ChainTxId> {
        lock(&self.inner).certify(signed_bytes).map(|d| tx_id(&d))
    }

    /// Execute every certified transaction and seal the next checkpoint.
    pub fn produce_checkpoint(&self) -> OicResult<SuiCheckpoint> {
        let now = self.clock.now();
        Ok(lock(&self.inner).produce(now))
    }

    /// [`Self::produce_checkpoint`] `n` times; returns the checkpoints in order.
    pub fn produce_checkpoints(&self, n: u64) -> OicResult<Vec<SuiCheckpoint>> {
        (0..n).map(|_| self.produce_checkpoint()).collect()
    }

    /// Start the next epoch and seal its first checkpoint (dropping certified
    /// transactions whose expiration epoch is now past).
    pub fn advance_epoch(&self) -> OicResult<SuiCheckpoint> {
        let now = self.clock.now();
        let mut g = lock(&self.inner);
        g.state.epoch += 1;
        Ok(g.produce(now))
    }

    /// The current epoch ([`Self::advance_epoch`] increments it).
    pub fn epoch(&self) -> u64 {
        lock(&self.inner).state.epoch
    }

    /// The head block as a `latest` [`StateReference`] (the anchor of `latest()` evidence).
    pub fn head(&self) -> StateReference {
        let g = lock(&self.inner);
        let c = g.head();
        StateReference { height: c.sequence, hash: Bytes(c.digest.to_vec()), commitment: COMMITMENT_LATEST.to_string() }
    }

    /// The finalized block as a `finalized` [`StateReference`] (`finality_lag` behind the head).
    pub fn finalized(&self) -> StateReference {
        let g = lock(&self.inner);
        let c = &g.checkpoints[g.finalized_seq() as usize];
        StateReference { height: c.sequence, hash: Bytes(c.digest.to_vec()), commitment: COMMITMENT_FINALIZED.to_string() }
    }

    /// Checkpoint `sequence`, or `None` above the head.
    pub fn checkpoint(&self, sequence: u64) -> Option<SuiCheckpoint> {
        lock(&self.inner).checkpoints.get(usize::try_from(sequence).ok()?).cloned()
    }

    /// Current state of a coin object, or `None` when it never existed or was deleted.
    pub fn object(&self, id: &[u8; 32]) -> Option<SuiCoin> {
        lock(&self.inner).state.objects.get(id).cloned()
    }

    /// Current SUI coins `owner` holds, by object id.
    pub fn coins(&self, owner: &[u8; 32]) -> Vec<([u8; 32], SuiCoin)> {
        lock(&self.inner).state.objects.iter().filter(|(_, c)| c.owner == *owner).map(|(id, c)| (*id, c.clone())).collect()
    }

    /// Current total MIST across `owner`'s coins.
    pub fn balance(&self, owner: &[u8; 32]) -> u64 {
        self.coins(owner).iter().map(|(_, c)| c.balance).sum()
    }

    /// Total MIST `owner` held at an exact canonical checkpoint.
    /// `StaleEvidence` for a missing or non-canonical checkpoint,
    /// `UnsupportedCapability` for any asset but native SUI.
    pub fn balance_at(&self, state: &StateReference, owner: &[u8; 32], asset: &AssetKind) -> OicResult<Amount> {
        if *asset != AssetKind::Native {
            return Err(OicError::unsupported("Sui simulator holds only native SUI"));
        }
        let g = lock(&self.inner);
        let i = usize::try_from(state.height).map_err(|_| OicError::stale_evidence("checkpoint out of range"))?;
        let cp = g.checkpoints.get(i).ok_or_else(|| OicError::stale_evidence("checkpoint missing"))?;
        if cp.digest.as_slice() != state.hash.as_slice() {
            return Err(OicError::stale_evidence("checkpoint is not canonical"));
        }
        Ok(Amount(g.snapshots[i].objects.values().filter(|c| c.owner == *owner).map(|c| c.balance as u128).sum()))
    }

    /// Executed effects of a transaction, `None` while certified, dropped or unknown.
    pub fn tx_result(&self, id: &ChainTxId) -> OicResult<Option<SuiTxRecord>> {
        let d = parse_tx_id(id)?;
        let g = lock(&self.inner);
        Ok(g.index.get(&d).map(|&(s, i)| g.checkpoints[s as usize].transactions[i].clone()))
    }

    /// Why a certified transaction was not executed.
    pub fn dropped_reason(&self, id: &ChainTxId) -> OicResult<Option<String>> {
        let d = parse_tx_id(id)?;
        Ok(lock(&self.inner).dropped.get(&d).cloned())
    }

    /// Evidence from the honest source [`SOURCE_ID`].
    pub fn evidence(&self, q: &SuiEvidenceQuery) -> OicResult<EvidenceBundle> {
        self.evidence_from(&EvidenceSourceId::unchecked(SOURCE_ID), q)
    }

    /// Evidence as reported by `source`, honest except for [`Self::set_lie`] overrides.
    pub fn evidence_from(&self, source: &EvidenceSourceId, q: &SuiEvidenceQuery) -> OicResult<EvidenceBundle> {
        let now = self.clock.now();
        lock(&self.inner).bundle(source, q, now)
    }

    /// Make `source` report `lookup` for `digest` (A30). The honest source refuses.
    pub fn set_lie(&self, source: &EvidenceSourceId, digest: [u8; 32], lookup: TxLookup) -> OicResult<()> {
        if source.as_str() == SOURCE_ID {
            return Err(OicError::invalid_request("the honest simulator source cannot be configured to lie"));
        }
        lock(&self.inner).lies.entry(source.as_str().to_string()).or_default().insert(digest, lookup);
        Ok(())
    }

    /// Make `source` honest again.
    pub fn clear_lies(&self, source: &EvidenceSourceId) {
        lock(&self.inner).lies.remove(source.as_str());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tx_id_round_trip() {
        let d = [0x3c; 32];
        assert_eq!(parse_tx_id(&tx_id(&d)).unwrap(), d);
        assert!(parse_tx_id(&ChainTxId::unchecked("0OIl")).is_err());
    }
}
